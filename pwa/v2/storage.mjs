export const OWNER_EPOCH_KEY = '__proxeny_owner_epoch__';

export const PinPersistenceStatus = Object.freeze({
  Saved: 'saved',
  Retry: 'retry',
  Fenced: 'fenced',
  Unavailable: 'unavailable',
});

export const StoragePersistenceState = Object.freeze({
  Granted: 'granted',
  Denied: 'denied',
  Unsupported: 'unsupported',
});

function parseStoredOwnerEpoch(raw) {
  if (raw == null) return 0;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error('Corrupted persisted owner epoch');
  }
  return parsed;
}

function isValidExpectedEpoch(expectedOwnerEpoch) {
  return Number.isSafeInteger(expectedOwnerEpoch) && expectedOwnerEpoch >= 1;
}

function casUpdate(map, key, previous, value) {
  const current = map.get(key) ?? null;
  if (current !== previous) return PinPersistenceStatus.Retry;
  if (value === null) {
    map.delete(key);
  } else if (value !== previous) {
    map.set(key, value);
  }
  return PinPersistenceStatus.Saved;
}

export async function requestPersistentStorage() {
  try {
    if (typeof globalThis.navigator?.storage?.persist !== 'function') {
      return StoragePersistenceState.Unsupported;
    }
    const granted = await globalThis.navigator.storage.persist();
    return granted ? StoragePersistenceState.Granted : StoragePersistenceState.Denied;
  } catch {
    return StoragePersistenceState.Denied;
  }
}

export function createMemoryV2Store({
  durabilityAvailable = true,
  persistentStorage = StoragePersistenceState.Granted,
} = {}) {
  const pins = new Map();
  const progress = new Map();
  const alarms = new Map();
  const originBindings = new Map();
  const appOpenLeases = new Map();

  // Fail closed: expectedOwnerEpoch is strictly REQUIRED on every durable write (never opt-in).
  function fencedCasUpdate(map, key, previous, value, options) {
    if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
    const expectedOwnerEpoch = options?.expectedOwnerEpoch;
    if (!isValidExpectedEpoch(expectedOwnerEpoch)) {
      return PinPersistenceStatus.Fenced;
    }
    const currentEpoch = parseStoredOwnerEpoch(originBindings.get(OWNER_EPOCH_KEY) ?? null);
    if (currentEpoch !== expectedOwnerEpoch) {
      return PinPersistenceStatus.Fenced;
    }
    return casUpdate(map, key, previous, value);
  }

  return {
    isAvailable: durabilityAvailable,
    async readOwnerEpoch() {
      return parseStoredOwnerEpoch(originBindings.get(OWNER_EPOCH_KEY) ?? null);
    },
    async advanceOwnerEpoch() {
      if (!durabilityAvailable) {
        return { status: PinPersistenceStatus.Unavailable, ownerEpoch: null };
      }
      const nextEpoch = parseStoredOwnerEpoch(originBindings.get(OWNER_EPOCH_KEY) ?? null) + 1;
      originBindings.set(OWNER_EPOCH_KEY, String(nextEpoch));
      return { status: PinPersistenceStatus.Saved, ownerEpoch: nextEpoch };
    },
    async readPin(deploymentId) {
      return pins.get(deploymentId) ?? null;
    },
    async listPinKeys() {
      return [...pins.keys()];
    },
    async savePin(deploymentId, previous, value, options) {
      return fencedCasUpdate(pins, deploymentId, previous, value, options);
    },
    async readProgress(deploymentId) {
      return progress.get(deploymentId) ?? null;
    },
    async saveProgress(deploymentId, previous, value, options) {
      return fencedCasUpdate(progress, deploymentId, previous, value, options);
    },
    async readAlarm(deploymentId) {
      return alarms.get(deploymentId) ?? null;
    },
    async saveAlarm(deploymentId, previous, value, options) {
      return fencedCasUpdate(alarms, deploymentId, previous, value, options);
    },
    async clearAlarm(deploymentId, previous, options) {
      return fencedCasUpdate(alarms, deploymentId, previous, null, options);
    },
    async readOriginBinding(originKey) {
      return originBindings.get(originKey) ?? null;
    },
    async saveOriginBinding(originKey, previous, value, options) {
      return fencedCasUpdate(originBindings, originKey, previous, value, options);
    },
    async readAppOpenLease(leaseKey) {
      return appOpenLeases.get(leaseKey) ?? null;
    },
    async saveAppOpenLease(leaseKey, previous, value, options) {
      return fencedCasUpdate(appOpenLeases, leaseKey, previous, value, options);
    },
    async requestPersistentStorage() {
      return persistentStorage;
    },
  };
}

function idbRead(db, storeName, key) {
  if (!db) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const request = db.transaction(storeName).objectStore(storeName).get(key);
    request.onsuccess = () => resolve(request.result ?? null);
    request.onerror = () => reject(request.error);
  });
}

function idbGetAllKeys(db, storeName) {
  if (!db) return Promise.resolve([]);
  return new Promise((resolve, reject) => {
    const store = db.transaction(storeName).objectStore(storeName);
    if (typeof store.getAllKeys !== 'function') {
      resolve([]);
      return;
    }
    const request = store.getAllKeys();
    request.onsuccess = () => resolve(Array.isArray(request.result) ? request.result.map(String) : []);
    request.onerror = () => reject(request.error);
  });
}

function idbAdvanceOwnerEpoch(db) {
  if (!db) return Promise.resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });
  return new Promise(resolve => {
    let tx;
    try {
      tx = db.transaction('originBindings', 'readwrite', { durability: 'strict' });
    } catch {
      resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });
      return;
    }
    if (tx.durability !== 'strict') {
      tx.abort();
      resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });
      return;
    }
    const store = tx.objectStore('originBindings');
    const request = store.get(OWNER_EPOCH_KEY);
    let nextEpoch = null;
    request.onsuccess = () => {
      try {
        nextEpoch = parseStoredOwnerEpoch(request.result ?? null) + 1;
        store.put(String(nextEpoch), OWNER_EPOCH_KEY);
      } catch {
        tx.abort();
      }
    };
    tx.oncomplete = () => resolve({ status: PinPersistenceStatus.Saved, ownerEpoch: nextEpoch });
    tx.onabort = () => resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });
  });
}

// Fail closed: expectedOwnerEpoch is strictly REQUIRED and checked atomically inside the strict IDB transaction.
function idbCasSave(db, storeName, key, previous, value, options) {
  if (!db) return Promise.resolve(PinPersistenceStatus.Unavailable);
  const expectedOwnerEpoch = options?.expectedOwnerEpoch;
  if (!isValidExpectedEpoch(expectedOwnerEpoch)) {
    return Promise.resolve(PinPersistenceStatus.Fenced);
  }
  return new Promise(resolve => {
    const stores = storeName === 'originBindings'
      ? ['originBindings']
      : [storeName, 'originBindings'];
    let tx;
    try {
      tx = db.transaction(stores, 'readwrite', { durability: 'strict' });
    } catch {
      resolve(PinPersistenceStatus.Unavailable);
      return;
    }
    if (tx.durability !== 'strict') {
      tx.abort();
      resolve(PinPersistenceStatus.Unavailable);
      return;
    }
    const targetStore = tx.objectStore(storeName);
    const epochStore = tx.objectStore('originBindings');
    let result = PinPersistenceStatus.Saved;

    const epochReq = epochStore.get(OWNER_EPOCH_KEY);
    epochReq.onsuccess = () => {
      let currentEpoch;
      try {
        currentEpoch = parseStoredOwnerEpoch(epochReq.result ?? null);
      } catch {
        tx.abort();
        return;
      }
      if (currentEpoch !== expectedOwnerEpoch) {
        result = PinPersistenceStatus.Fenced;
        return;
      }
      const request = targetStore.get(key);
      request.onsuccess = () => {
        if ((request.result ?? null) !== previous) {
          result = PinPersistenceStatus.Retry;
        } else if (value === null) {
          if (previous !== null) targetStore.delete(key);
        } else if (value !== previous) {
          targetStore.put(value, key);
        }
      };
    };

    tx.oncomplete = () => resolve(result);
    tx.onabort = () => resolve(PinPersistenceStatus.Unavailable);
  });
}

export async function createIndexedDbV2Store({ dbName = 'proxeny-v2' } = {}) {
  let db = null;
  if (globalThis.indexedDB) {
    db = await new Promise(resolve => {
      const request = indexedDB.open(dbName, 3);
      request.onupgradeneeded = () => {
        const database = request.result;
        for (const name of ['pins', 'progress', 'alarms', 'originBindings', 'appOpenLeases']) {
          if (!database.objectStoreNames.contains(name)) database.createObjectStore(name);
        }
      };
      request.onerror = request.onblocked = () => resolve(null);
      request.onsuccess = () => resolve(request.result);
    });
  }
  return {
    isAvailable: Boolean(db),
    readOwnerEpoch: async () => parseStoredOwnerEpoch(await idbRead(db, 'originBindings', OWNER_EPOCH_KEY)),
    advanceOwnerEpoch: () => idbAdvanceOwnerEpoch(db),
    readPin: key => idbRead(db, 'pins', key),
    listPinKeys: () => idbGetAllKeys(db, 'pins'),
    savePin: (key, prev, val, opts) => idbCasSave(db, 'pins', key, prev, val, opts),
    readProgress: key => idbRead(db, 'progress', key),
    saveProgress: (key, prev, val, opts) => idbCasSave(db, 'progress', key, prev, val, opts),
    readAlarm: key => idbRead(db, 'alarms', key),
    saveAlarm: (key, prev, val, opts) => idbCasSave(db, 'alarms', key, prev, val, opts),
    clearAlarm: (key, prev, opts) => idbCasSave(db, 'alarms', key, prev, null, opts),
    readOriginBinding: key => idbRead(db, 'originBindings', key),
    saveOriginBinding: (key, prev, val, opts) => idbCasSave(db, 'originBindings', key, prev, val, opts),
    readAppOpenLease: key => idbRead(db, 'appOpenLeases', key),
    saveAppOpenLease: (key, prev, val, opts) => idbCasSave(db, 'appOpenLeases', key, prev, val, opts),
    requestPersistentStorage,
  };
}
