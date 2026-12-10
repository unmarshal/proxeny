export const ORIGIN_WRITER_LOCK_NAME = 'proxeny-v2-session-owner';
export const HANDOFF_CHANNEL_NAME = 'proxeny-v2-tab-handoff';
export const HANDOFF_STORAGE_KEY = 'proxeny-v2-tab-handoff-signal';

export const LockAcquireStatus = Object.freeze({
  Acquired: 'acquired',
  HeldByOtherTab: 'held_by_other_tab',
  Unavailable: 'unavailable',
});

/**
 * In-memory Web Locks implementation for deterministic Node tests (matches `navigator.locks`
 * including `{ ifAvailable: true }` and `{ steal: true }` aborting the superseded holder).
 */
export function createMemoryLockManager() {
  const held = new Map();
  const waiters = new Map();
  let nextToken = 1;

  function grant(name, callback, resolveOuter, rejectOuter) {
    const token = nextToken++;
    const entry = { token, rejectOuter, stolen: false };
    held.set(name, entry);
    Promise.resolve()
      .then(() => callback({ name, mode: 'exclusive' }))
      .then(
        val => {
          if (!entry.stolen) resolveOuter(val);
        },
        err => {
          if (!entry.stolen) rejectOuter(err);
        },
      )
      .finally(() => {
        if (held.get(name) === entry) {
          held.delete(name);
          wakeNext(name);
        }
      });
  }

  function wakeNext(name) {
    if (held.has(name)) return;
    const queue = waiters.get(name);
    if (!queue || queue.length === 0) return;
    const next = queue.shift();
    if (queue.length === 0) waiters.delete(name);
    grant(name, next.callback, next.resolve, next.reject);
  }

  return {
    request(name, optionsOrCallback, maybeCallback) {
      const hasOptions = typeof optionsOrCallback === 'object' && optionsOrCallback !== null;
      const options = hasOptions ? optionsOrCallback : {};
      const callback = hasOptions ? maybeCallback : optionsOrCallback;
      if (typeof callback !== 'function') {
        return Promise.reject(new TypeError('Lock callback is required'));
      }
      if (options.ifAvailable && options.steal) {
        return Promise.reject(new Error('Web Locks options ifAvailable and steal are mutually exclusive'));
      }

      if (options.steal) {
        const previous = held.get(name);
        if (previous) {
          previous.stolen = true;
          held.delete(name);
          const abortErr = new Error('Lock broken by another request with the steal option');
          abortErr.name = 'AbortError';
          previous.rejectOuter(abortErr);
        }
        return new Promise((resolve, reject) => {
          grant(name, callback, resolve, reject);
        });
      }

      if (held.has(name)) {
        if (options.ifAvailable) {
          return Promise.resolve().then(() => callback(null));
        }
        return new Promise((resolve, reject) => {
          const queue = waiters.get(name) ?? [];
          queue.push({ callback, resolve, reject });
          waiters.set(name, queue);
        });
      }

      return new Promise((resolve, reject) => {
        grant(name, callback, resolve, reject);
      });
    },
    isHeld: name => held.has(name),
  };
}

/**
 * Acquires the single-active-tab exclusive Web Lock with `{ ifAvailable: true }` or `{ steal: true }`.
 * Fails CLOSED with `LockAcquireStatus.Unavailable` when `navigator.locks` is missing so two tabs
 * can never silently run concurrent writers without cross-tab exclusion.
 */
export async function tryAcquireOriginWriterLock({
  lockManager = globalThis.navigator?.locks ?? null,
  lockName = ORIGIN_WRITER_LOCK_NAME,
  steal = false,
  onStolen = () => {},
} = {}) {
  if (!lockManager || typeof lockManager.request !== 'function') {
    return {
      status: LockAcquireStatus.Unavailable,
      acquired: false,
      release: () => {},
      isReleased: () => true,
    };
  }

  return new Promise((resolveAcquire, rejectAcquire) => {
    let releaseLock = null;
    let released = false;
    let settled = false;

    const requestOptions = steal ? { steal: true } : { ifAvailable: true };
    const lockPromise = lockManager.request(lockName, requestOptions, lock => {
      if (!lock) {
        if (!settled) {
          settled = true;
          resolveAcquire({
            status: LockAcquireStatus.HeldByOtherTab,
            acquired: false,
            release: () => {},
            isReleased: () => true,
          });
        }
        return;
      }
      return new Promise(resolveHeld => {
        releaseLock = () => {
          if (!released) {
            released = true;
            resolveHeld();
          }
          return lockPromise.catch(() => {});
        };
        if (!settled) {
          settled = true;
          resolveAcquire({
            status: LockAcquireStatus.Acquired,
            acquired: true,
            release: releaseLock,
            isReleased: () => released,
          });
        }
      });
    });

    lockPromise.catch(err => {
      if (!settled) {
        settled = true;
        rejectAcquire(err);
        return;
      }
      if (!released) {
        released = true;
        try { onStolen(err); } catch { /* Ignore steal listener errors. */ }
      }
    });
  });
}

/**
 * Lightweight cross-tab handoff bus for "Use here" single-active-tab takeover.
 */
export function createTabHandoffBus({
  channelName = HANDOFF_CHANNEL_NAME,
  storageKey = HANDOFF_STORAGE_KEY,
  BroadcastChannelCtor = globalThis.BroadcastChannel ?? null,
  storageTarget = globalThis.localStorage ?? null,
  windowTarget = globalThis.window ?? null,
  onYieldRequest = () => {},
  onYieldDeferred = () => {},
  onYielded = () => {},
} = {}) {
  let closed = false;
  let channel = null;

  function dispatch(payload) {
    if (closed || !payload || typeof payload !== 'object') return;
    if (payload.type === 'proxeny-v2-yield-request') {
      onYieldRequest(payload);
    } else if (payload.type === 'proxeny-v2-yield-deferred') {
      onYieldDeferred(payload);
    } else if (payload.type === 'proxeny-v2-yielded') {
      onYielded(payload);
    }
  }

  if (typeof BroadcastChannelCtor === 'function') {
    try {
      channel = new BroadcastChannelCtor(channelName);
      channel.addEventListener?.('message', ev => dispatch(ev?.data));
      channel.unref?.();
    } catch {
      channel = null;
    }
  }

  const onStorage = ev => {
    if (ev?.key !== storageKey || typeof ev.newValue !== 'string') return;
    try {
      dispatch(JSON.parse(ev.newValue));
    } catch {
      // Ignore malformed storage handoff payloads.
    }
  };
  windowTarget?.addEventListener?.('storage', onStorage);

  function post(type) {
    if (closed) return;
    const envelope = { type, sentAtMs: Date.now(), nonce: Math.random().toString(36).slice(2) };
    try { channel?.postMessage?.(envelope); } catch { /* Best-effort. */ }
    try { storageTarget?.setItem?.(storageKey, JSON.stringify(envelope)); } catch { /* Best-effort. */ }
  }

  return {
    requestTakeover: () => post('proxeny-v2-yield-request'),
    announceYieldDeferred: () => post('proxeny-v2-yield-deferred'),
    announceYielded: () => post('proxeny-v2-yielded'),
    close() {
      if (closed) return;
      closed = true;
      try { channel?.close?.(); } catch { /* ignore */ }
      windowTarget?.removeEventListener?.('storage', onStorage);
    },
  };
}
