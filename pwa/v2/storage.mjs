export const PinPersistenceStatus = Object.freeze({
  Saved: 'saved',
  Retry: 'retry',
  Unavailable: 'unavailable',
});

export const StoragePersistenceState = Object.freeze({
  Granted: 'granted',
  Denied: 'denied',
  Unsupported: 'unsupported',
});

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

function createLocalMutex() {
  const queues = new Map();
  return async function withExclusiveLock(name, fn) {
    const prior = queues.get(name) ?? Promise.resolve();
    let release;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    const tail = prior.then(() => gate);
    queues.set(name, tail);
    await prior;
    try {
      return await fn();
    } finally {
      release();
      if (queues.get(name) === tail) {
        queues.delete(name);
      }
    }
  };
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
  const withLock = createLocalMutex();

  return {
    isAvailable: durabilityAvailable,
    async readPin(deploymentId) {
      return pins.get(deploymentId) ?? null;
    },
    async listPinKeys() {
      return [...pins.keys()];
    },
    async savePin(deploymentId, previous, value) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(pins, deploymentId, previous, value);
    },
    async readProgress(deploymentId) {
      return progress.get(deploymentId) ?? null;
    },
    async saveProgress(deploymentId, previous, value) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(progress, deploymentId, previous, value);
    },
    async readAlarm(deploymentId) {
      return alarms.get(deploymentId) ?? null;
    },
    async saveAlarm(deploymentId, previous, value) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(alarms, deploymentId, previous, value);
    },
    async clearAlarm(deploymentId, previous) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(alarms, deploymentId, previous, null);
    },
    async readOriginBinding(originKey) {
      return originBindings.get(originKey) ?? null;
    },
    async saveOriginBinding(originKey, previous, value) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(originBindings, originKey, previous, value);
    },
    async readAppOpenLease(leaseKey) {
      return appOpenLeases.get(leaseKey) ?? null;
    },
    async saveAppOpenLease(leaseKey, previous, value) {
      if (!durabilityAvailable) return PinPersistenceStatus.Unavailable;
      return casUpdate(appOpenLeases, leaseKey, previous, value);
    },
    async requestPersistentStorage() {
      return persistentStorage;
    },
    withExclusiveLock: withLock,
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

function idbCasSave(db, storeName, key, previous, value) {
  if (!db) return Promise.resolve(PinPersistenceStatus.Unavailable);
  return new Promise(resolve => {
    let tx;
    try {
      tx = db.transaction(storeName, 'readwrite', { durability: 'strict' });
    } catch {
      resolve(PinPersistenceStatus.Unavailable);
      return;
    }
    if (tx.durability !== 'strict') {
      tx.abort();
      resolve(PinPersistenceStatus.Unavailable);
      return;
    }
    const store = tx.objectStore(storeName);
    const request = store.get(key);
    let result = PinPersistenceStatus.Saved;
    request.onsuccess = () => {
      if ((request.result ?? null) !== previous) {
        result = PinPersistenceStatus.Retry;
      } else if (value === null) {
        if (previous !== null) store.delete(key);
      } else if (value !== previous) {
        store.put(value, key);
      }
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
  const fallbackLock = createLocalMutex();
  function withExclusiveLock(name, fn) {
    if (typeof globalThis.navigator?.locks?.request === 'function') {
      return globalThis.navigator.locks.request(name, fn);
    }
    return fallbackLock(name, fn);
  }
  return {
    isAvailable: Boolean(db),
    readPin: key => idbRead(db, 'pins', key),
    listPinKeys: () => idbGetAllKeys(db, 'pins'),
    savePin: (key, prev, val) => idbCasSave(db, 'pins', key, prev, val),
    readProgress: key => idbRead(db, 'progress', key),
    saveProgress: (key, prev, val) => idbCasSave(db, 'progress', key, prev, val),
    readAlarm: key => idbRead(db, 'alarms', key),
    saveAlarm: (key, prev, val) => idbCasSave(db, 'alarms', key, prev, val),
    clearAlarm: (key, prev) => idbCasSave(db, 'alarms', key, prev, null),
    readOriginBinding: key => idbRead(db, 'originBindings', key),
    saveOriginBinding: (key, prev, val) => idbCasSave(db, 'originBindings', key, prev, val),
    readAppOpenLease: key => idbRead(db, 'appOpenLeases', key),
    saveAppOpenLease: (key, prev, val) => idbCasSave(db, 'appOpenLeases', key, prev, val),
    requestPersistentStorage,
    withExclusiveLock,
  };
}
