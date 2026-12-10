import { digest as sha256Hex } from '../../sdk/v2/crypto.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;

function normalizeDigest(digestHex) {
  if (typeof digestHex !== 'string') return null;
  const lowered = digestHex.toLowerCase();
  return HEX_32B_RE.test(lowered) ? lowered : null;
}

/**
 * In-memory content-addressed blob cache for deterministic unit tests.
 * Every read re-verifies SHA-256(bytes) === digestHex (non-authoritative cache).
 */
export function createMemoryBlobCache({ verifyDigest = sha256Hex } = {}) {
  const map = new Map();
  return {
    async getVerified(digestHex) {
      const key = normalizeDigest(digestHex);
      if (!key) return null;
      const stored = map.get(key);
      if (!(stored instanceof Uint8Array)) return null;
      if (verifyDigest(stored) !== key) {
        map.delete(key);
        return null;
      }
      return Uint8Array.from(stored);
    },
    async hasVerified(digestHex) {
      return (await this.getVerified(digestHex)) !== null;
    },
    async putVerified(digestHex, bytes) {
      const key = normalizeDigest(digestHex);
      if (!key || !(bytes instanceof Uint8Array)) return false;
      if (verifyDigest(bytes) !== key) return false;
      map.set(key, Uint8Array.from(bytes));
      return true;
    },
    // Test helper to simulate storage corruption on disk.
    _corruptForTest(digestHex, bytes) {
      map.set(digestHex.toLowerCase(), Uint8Array.from(bytes));
    },
  };
}

/**
 * Browser IndexedDB content-addressed blob cache (`proxeny-v2-blob-cache`).
 * Stored in its own DB so it never blocks `proxeny-v2` schema upgrades across tabs.
 * Non-authoritative: every read and write verifies `sha256(bytes) === digestHex`.
 */
export async function createIndexedDbBlobCache({
  dbName = 'proxeny-v2-blob-cache',
  verifyDigest = sha256Hex,
} = {}) {
  let db = null;
  if (globalThis.indexedDB) {
    db = await new Promise(resolve => {
      const request = indexedDB.open(dbName, 1);
      request.onupgradeneeded = () => {
        const database = request.result;
        if (!database.objectStoreNames.contains('blobs')) {
          database.createObjectStore('blobs');
        }
      };
      request.onerror = request.onblocked = () => resolve(null);
      request.onsuccess = () => resolve(request.result);
    });
  }

  function rawGet(key) {
    if (!db) return Promise.resolve(null);
    return new Promise(resolve => {
      try {
        const req = db.transaction('blobs').objectStore('blobs').get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }

  function rawPut(key, bytes) {
    if (!db) return Promise.resolve(false);
    return new Promise(resolve => {
      try {
        const tx = db.transaction('blobs', 'readwrite');
        tx.objectStore('blobs').put(bytes, key);
        tx.oncomplete = () => resolve(true);
        tx.onabort = tx.onerror = () => resolve(false);
      } catch {
        resolve(false);
      }
    });
  }

  function rawDelete(key) {
    if (!db) return Promise.resolve();
    return new Promise(resolve => {
      try {
        const tx = db.transaction('blobs', 'readwrite');
        tx.objectStore('blobs').delete(key);
        tx.oncomplete = tx.onabort = tx.onerror = () => resolve();
      } catch {
        resolve();
      }
    });
  }

  return {
    isAvailable: Boolean(db),
    async getVerified(digestHex) {
      const key = normalizeDigest(digestHex);
      if (!key) return null;
      const stored = await rawGet(key);
      if (!(stored instanceof Uint8Array)) return null;
      if (verifyDigest(stored) !== key) {
        await rawDelete(key);
        return null;
      }
      return stored;
    },
    async hasVerified(digestHex) {
      return (await this.getVerified(digestHex)) !== null;
    },
    async putVerified(digestHex, bytes) {
      const key = normalizeDigest(digestHex);
      if (!key || !(bytes instanceof Uint8Array)) return false;
      if (verifyDigest(bytes) !== key) return false;
      return rawPut(key, bytes);
    },
  };
}

/**
 * Wraps a v2 transport so immutable content-addressed `transport.blob(digestHex, cred)`
 * reads hit the verified local cache first and populate it after verifying the digest.
 */
export function wrapTransportWithBlobCache(transport, blobCache) {
  if (!blobCache) return transport;
  return {
    ...transport,
    async blob(digestHex, credential) {
      const cached = await blobCache.getVerified(digestHex);
      if (cached !== null) {
        return cached;
      }
      const fetched = await transport.blob(digestHex, credential);
      if (fetched instanceof Uint8Array) {
        await blobCache.putVerified(digestHex, fetched);
      }
      return fetched;
    },
  };
}
