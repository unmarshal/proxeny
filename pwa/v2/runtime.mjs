import { solveRoutePow } from '../../sdk/v2/client.mjs';
import { detectProtocolVersion, isParsedV2Config, parseV2CommunityConfig, ProtocolVersion } from '../../sdk/v2/config.mjs';
import { PowScope } from '../../sdk/v2/pow.mjs';
import { AuditAlarmKind } from '../../sdk/v2/state.mjs';
import { createDirectTransport } from '../../sdk/v2/transport.mjs';
import { DEFAULT_V2_VERIFYING_KEYS } from '../../sdk/v2/vkeys.mjs';
import {
  initWasmCore,
  isWasmCoreInitialized,
  verifyPinnedWasmSha256,
  wasmGeneration,
} from '../../sdk/v2/wasm.mjs';
import { SessionGate } from './alarm.mjs';
import {
  bootV2Session,
  ORIGIN_ALARM_KEY,
  ORIGIN_BINDING_KEY,
  ORIGIN_TRANSPORT_POLICY_KEY,
} from './session.mjs';
import { createIndexedDbV2Store } from './storage.mjs';

export const V2FeatureGate = Object.freeze({
  Disabled: 'disabled',
  Enabled: 'enabled',
});

export const OriginBootDecision = Object.freeze({
  RunV1: 'run_v1',
  HaltDowngradeAlarm: 'halt_downgrade_alarm',
  HaltPersistedAlarm: 'halt_persisted_alarm',
  V2ConfigOffline: 'v2_config_offline',
  V2Disabled: 'v2_disabled',
  BootV2: 'boot_v2',
});

export const ConfigLoadOutcome = Object.freeze({
  OkV1: 'ok_v1',
  OkV2: 'ok_v2',
  InvalidOrDowngraded: 'invalid_or_downgraded',
  TransientError: 'transient_error',
});

/**
 * Pure boundary classifier for fetched ./community.json responses.
 * Transport-level errors (4xx/5xx HTTP errors, non-JSON captive-portal bodies) classify as
 * TransientError so rate limits (429) or auth/proxy errors (401/403/404) render v2 Offline
 * instead of permanently bricking the origin. Only a parsed JSON config that contradicts v2
 * (e.g. omitted/explicit v1 or unsupported protocolVersion) raises InvalidOrDowngraded / OkV1.
 */
export function classifyCommunityConfigResponse({ ok, status, bodyText }) {
  if (!ok) {
    return {
      outcome: ConfigLoadOutcome.TransientError,
      detectedVersion: null,
      raw: null,
      reason: `Request failed (${status})`,
    };
  }
  let raw;
  try {
    raw = JSON.parse(bodyText);
  } catch {
    return {
      outcome: ConfigLoadOutcome.TransientError,
      detectedVersion: null,
      raw: null,
      reason: 'Unexpected non-JSON community.json response',
    };
  }
  let version;
  try {
    version = detectProtocolVersion(raw);
  } catch (err) {
    return {
      outcome: ConfigLoadOutcome.InvalidOrDowngraded,
      detectedVersion: null,
      raw,
      reason: err?.message || 'Unsupported or invalid protocolVersion',
    };
  }
  return {
    outcome: version === ProtocolVersion.V2 ? ConfigLoadOutcome.OkV2 : ConfigLoadOutcome.OkV1,
    detectedVersion: version,
    raw,
    reason: null,
  };
}

export const V2_STORAGE_FLAG_KEY = 'proxeny-v2-enabled';
export const V2_ORIGIN_BOUND_MARKER_KEY = 'proxeny-v2-origin-bound';
export const ALARM_CHANNEL_NAME = 'proxeny-v2-origin-alarm';
export const ALARM_STORAGE_EVENT_KEY = 'proxeny-v2-origin-alarm-broadcast';
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 60_000;
export const DEFAULT_SYNC_INTERVAL_MS = 30_000;
export const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;

/** Pure feature-gate decision: v2 PWA session stays disabled unless explicitly enabled. */
export function resolveV2FeatureGate({
  buildEnabled = false,
  search = '',
  storageFlag = null,
} = {}) {
  if (typeof search === 'string' && search.length > 0) {
    const params = new URLSearchParams(search);
    const explicit = params.get('v2');
    if (explicit === '0' || explicit === 'false') {
      return V2FeatureGate.Disabled;
    }
    if (explicit === '1' || explicit === 'true') {
      return V2FeatureGate.Enabled;
    }
  }
  if (buildEnabled === true) {
    return V2FeatureGate.Enabled;
  }
  if (storageFlag === '1' || storageFlag === 'true') {
    return V2FeatureGate.Enabled;
  }
  return V2FeatureGate.Disabled;
}

/**
 * Pure origin-level protocol stickiness decision evaluated BEFORE any v1/v2 runtime boot.
 * Once an origin has persisted any v2 binding, pin, transport policy, or alarm, it is v2
 * permanently: serving a v1 config is a compromise alarm, and a persisted alarm is never
 * masked by `?v2=0` or a disabled feature flag.
 */
export function evaluateOriginProtocolStickiness({
  detectedVersion,
  configOutcome = null,
  persistedState,
  featureGate,
}) {
  if (persistedState?.persistedAlarm) {
    return OriginBootDecision.HaltPersistedAlarm;
  }
  if (persistedState?.isV2Sticky && configOutcome === ConfigLoadOutcome.TransientError) {
    return OriginBootDecision.V2ConfigOffline;
  }
  if (persistedState?.isV2Sticky && detectedVersion !== ProtocolVersion.V2) {
    return OriginBootDecision.HaltDowngradeAlarm;
  }
  if (detectedVersion === ProtocolVersion.V1) {
    return OriginBootDecision.RunV1;
  }
  if (featureGate !== V2FeatureGate.Enabled) {
    return OriginBootDecision.V2Disabled;
  }
  return OriginBootDecision.BootV2;
}

/** Pure posture-to-chrome projection for the PWA header badge and notice banner. */
export function formatV2PostureStatus(posture) {
  const topBanner = posture?.banners?.[0] ?? null;
  switch (posture?.gate) {
    case SessionGate.Ready:
      return {
        badgeText: 'v2 Verified',
        tone: 'standing',
        bannerText: topBanner?.message ?? '',
        isError: false,
      };
    case SessionGate.NotSynced:
      return {
        badgeText: 'v2 Offline',
        tone: 'neutral',
        bannerText: topBanner?.message ?? 'Unable to reach coordinator to sync v2 state log.',
        isError: false,
      };
    case SessionGate.HaltedCompromise:
      return {
        badgeText: 'Security Alarm',
        tone: 'alarm',
        bannerText: topBanner?.message ?? 'Coordinator compromise detected. Session halted.',
        isError: true,
      };
    case SessionGate.HaltedRuntimeFault:
      return {
        badgeText: 'v2 Runtime Error',
        tone: 'neutral',
        bannerText: topBanner?.message ?? 'Local WebAssembly runtime fault. Reload to retry.',
        isError: true,
      };
    case SessionGate.HaltedPinUnavailable:
    case SessionGate.HaltedTransportPolicy:
    case SessionGate.HaltedTrustFailure:
      return {
        badgeText: 'v2 Halted',
        tone: 'alarm',
        bannerText: topBanner?.message ?? `Session halted (${posture.gate}).`,
        isError: true,
      };
    default:
      return {
        badgeText: 'v2 Locked',
        tone: 'neutral',
        bannerText: topBanner?.message ?? '',
        isError: false,
      };
  }
}

export async function inspectPersistedV2Origin(store, { storageTarget = null } = {}) {
  let hasStickyMarker = false;
  if (storageTarget) {
    try {
      hasStickyMarker = storageTarget.getItem?.(V2_ORIGIN_BOUND_MARKER_KEY) === '1';
    } catch {
      // Ignore unavailable localStorage marker.
    }
  }
  if (!store) {
    return {
      isV2Sticky: hasStickyMarker,
      hasBinding: false,
      hasAnyPin: false,
      hasTransportPolicy: false,
      hasStickyMarker,
      storageUnavailable: false,
      persistedAlarm: null,
    };
  }
  const storageUnavailable = store.isAvailable === false;
  const [rawBinding, rawAlarm, rawTransport, pinKeys] = await Promise.all([
    store.readOriginBinding(ORIGIN_BINDING_KEY),
    store.readAlarm(ORIGIN_ALARM_KEY),
    store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY),
    typeof store.listPinKeys === 'function' ? store.listPinKeys() : Promise.resolve([]),
  ]);
  let persistedAlarm = null;
  if (rawAlarm != null) {
    const parsed = JSON.parse(rawAlarm);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.kind !== 'string') {
      throw new Error('Corrupted persisted compromise alarm');
    }
    persistedAlarm = parsed;
  }
  const hasBinding = rawBinding != null;
  const hasAnyPin = Array.isArray(pinKeys) && pinKeys.length > 0;
  const hasTransportPolicy = rawTransport != null;
  return {
    isV2Sticky: hasBinding || hasAnyPin || hasTransportPolicy || hasStickyMarker || persistedAlarm !== null,
    hasBinding,
    hasAnyPin,
    hasTransportPolicy,
    hasStickyMarker,
    storageUnavailable,
    persistedAlarm,
  };
}

export async function persistOriginDowngradeAlarm({
  store,
  nowSec = Math.floor(Date.now() / 1000),
  alarmBus = null,
  reason = null,
}) {
  const detail = reason ? ` (${reason})` : '';
  const alarmRecord = {
    kind: AuditAlarmKind.AuditCheckpointMismatch,
    message: `Protocol downgrade detected: non-v2 or invalid community configuration served on a v2-bound origin${detail}. Session halted.`,
    deploymentId: null,
    anchorOrigin: null,
    rawCheckpoint: null,
    localSize: null,
    localRoot: null,
    recordedAtSec: nowSec,
  };
  if (store) {
    const prevRaw = await store.readAlarm(ORIGIN_ALARM_KEY);
    await store.saveAlarm(ORIGIN_ALARM_KEY, prevRaw, JSON.stringify(alarmRecord));
  }
  alarmBus?.broadcastAlarm(alarmRecord);
  return alarmRecord;
}

export function createTimeoutFetch(
  fetchFn = (...args) => globalThis.fetch(...args),
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  label = 'Coordinator request',
) {
  if (typeof fetchFn !== 'function') {
    throw new TypeError('fetch implementation is required');
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError('fetchTimeoutMs must be a positive integer');
  }
  return async function timedFetch(url, init = {}) {
    if (typeof AbortController !== 'function') {
      return fetchFn(url, init);
    }
    const controller = new AbortController();
    const externalSignal = init?.signal;
    const onExternalAbort = () => controller.abort(externalSignal?.reason);
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort(externalSignal.reason);
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }
    let timedOut = false;
    const timer = globalThis.setTimeout(() => {
      timedOut = true;
      controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer?.unref?.();
    try {
      return await fetchFn(url, { ...init, signal: controller.signal });
    } catch (err) {
      if (timedOut) {
        throw new TypeError(`${label} timed out after ${timeoutMs}ms`);
      }
      throw err;
    } finally {
      globalThis.clearTimeout(timer);
      externalSignal?.removeEventListener?.('abort', onExternalAbort);
    }
  };
}

export function createCrossTabAlarmBus({
  channelName = ALARM_CHANNEL_NAME,
  storageEventKey = ALARM_STORAGE_EVENT_KEY,
  BroadcastChannelCtor = globalThis.BroadcastChannel ?? null,
  storageTarget = globalThis.localStorage ?? null,
  windowTarget = globalThis.window ?? null,
  onAlarm = () => {},
} = {}) {
  let closed = false;
  let channel = null;

  function deliver(alarmRecord) {
    if (closed) return;
    if (!alarmRecord || typeof alarmRecord !== 'object' || typeof alarmRecord.kind !== 'string') {
      return;
    }
    onAlarm(structuredClone(alarmRecord));
  }

  if (typeof BroadcastChannelCtor === 'function') {
    try {
      channel = new BroadcastChannelCtor(channelName);
      channel.unref?.();
      channel.addEventListener?.('message', event => {
        if (event?.data?.type === 'proxeny-v2-alarm') {
          deliver(event.data.alarm);
        }
      });
    } catch {
      channel = null;
    }
  }

  const onStorage = event => {
    if (event?.key !== storageEventKey || typeof event.newValue !== 'string') return;
    try {
      const parsed = JSON.parse(event.newValue);
      if (parsed?.type === 'proxeny-v2-alarm') {
        deliver(parsed.alarm);
      }
    } catch {
      // Ignore malformed storage broadcast payloads.
    }
  };
  windowTarget?.addEventListener?.('storage', onStorage);

  function broadcastAlarm(alarmRecord) {
    if (closed || !alarmRecord || typeof alarmRecord !== 'object') return;
    const envelope = { type: 'proxeny-v2-alarm', alarm: alarmRecord, sentAtMs: Date.now() };
    try {
      channel?.postMessage?.(envelope);
    } catch {
      // BroadcastChannel delivery is best-effort alongside IndexedDB persistence.
    }
    try {
      storageTarget?.setItem?.(storageEventKey, JSON.stringify(envelope));
    } catch {
      // localStorage fallback is best-effort.
    }
  }

  function close() {
    if (closed) return;
    closed = true;
    try {
      channel?.close?.();
    } catch {
      // Ignore already-closed channels.
    }
    windowTarget?.removeEventListener?.('storage', onStorage);
  }

  return { broadcastAlarm, close };
}

export function createDefaultBlobCredential({
  transport,
  deploymentId,
  fallbackEpoch = 1n,
  nowSec = () => Math.floor(Date.now() / 1000),
}) {
  return async function blobCredential(_digestHex, context = {}) {
    const targetEpoch = context?.epoch ?? fallbackEpoch;
    return solveRoutePow({
      transport,
      deploymentId,
      epoch: targetEpoch,
      scope: PowScope.BlobFetch,
      nowSecs: nowSec(),
    });
  };
}

export async function sha256HexWebCrypto(bytes, subtle = globalThis.crypto?.subtle) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('Expected Uint8Array for SHA-256 verification');
  }
  if (!subtle || typeof subtle.digest !== 'function') {
    throw new Error('WebCrypto SHA-256 is unavailable in this runtime');
  }
  const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
  let hex = '';
  for (let i = 0; i < digest.length; i += 1) {
    hex += digest[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function loadPinnedBrowserWasm({
  wasmUrl,
  bindings = null,
  bindingsUrl = null,
  expectedSha256,
  fetchFn = (...args) => globalThis.fetch(...args),
  importBindings = url => import(/* @vite-ignore */ url),
  subtle = globalThis.crypto?.subtle,
  allowReinit = false,
  fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
} = {}) {
  const expected = typeof expectedSha256 === 'string' ? expectedSha256.trim() : '';
  if (!SHA256_HEX_RE.test(expected)) {
    throw new RangeError('Invalid pinned WASM SHA-256 format');
  }
  if (isWasmCoreInitialized() && !allowReinit) {
    return {
      generation: wasmGeneration(),
      sha256: expected,
      alreadyInitialized: true,
    };
  }
  if (typeof wasmUrl !== 'string' || wasmUrl.length === 0) {
    throw new TypeError('Pinned WASM URL is required');
  }
  if (!bindings && (typeof bindingsUrl !== 'string' || bindingsUrl.length === 0)) {
    throw new TypeError('Bundled WASM bindings or bindingsUrl is required');
  }
  if (typeof fetchFn !== 'function') {
    throw new TypeError('fetch implementation is required to load WASM');
  }
  const timedFetch = createTimeoutFetch(fetchFn, fetchTimeoutMs, 'Pinned WASM fetch');
  const response = await timedFetch(wasmUrl, {
    cache: 'no-cache',
    credentials: 'same-origin',
    redirect: 'error',
  });
  if (!response || !response.ok || response.status !== 200 || response.redirected || response.type === 'opaque') {
    throw new Error(`Invalid HTTP response loading pinned WASM (${response?.status ?? 'none'})`);
  }
  const wasmBytes = new Uint8Array(await response.arrayBuffer());
  const actualSha256 = await sha256HexWebCrypto(wasmBytes, subtle);
  verifyPinnedWasmSha256(wasmBytes, expected, () => actualSha256);
  const [compiledModule, resolvedBindings] = await Promise.all([
    WebAssembly.compile(wasmBytes),
    bindings ? Promise.resolve(bindings) : importBindings(bindingsUrl),
  ]);
  const gen = initWasmCore(resolvedBindings, compiledModule, { allowReinit });
  return {
    generation: gen,
    sha256: actualSha256,
    alreadyInitialized: false,
  };
}

/**
 * Keeps the cross-tab appOpenLeases lease alive while this tab is visible/focused.
 * Hidden idle tabs skip periodic interval ticks so background tabs do not hold leases indefinitely.
 */
export function startOpenLeaseHeartbeat({
  session,
  intervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
  nowSec = () => Math.floor(Date.now() / 1000),
  setIntervalFn = (fn, ms) => globalThis.setInterval(fn, ms),
  clearIntervalFn = id => globalThis.clearInterval(id),
  visibilityTarget = globalThis.document ?? null,
  focusTarget = globalThis.window ?? null,
  onError = () => {},
} = {}) {
  if (!session || typeof session.heartbeatOpenLease !== 'function') {
    throw new TypeError('Expected v2 session with heartbeatOpenLease()');
  }
  if (!Number.isSafeInteger(intervalMs) || intervalMs <= 0) {
    throw new RangeError('Heartbeat intervalMs must be a positive integer');
  }

  let stopped = false;
  let inFlight = null;

  function beat() {
    if (stopped) return Promise.resolve();
    if (inFlight) return inFlight;
    const run = Promise.resolve()
      .then(() => session.heartbeatOpenLease(nowSec()))
      .catch(err => {
        onError(err);
      })
      .finally(() => {
        if (inFlight === run) {
          inFlight = null;
        }
      });
    inFlight = run;
    return run;
  }

  const timerId = setIntervalFn(() => {
    if (visibilityTarget?.visibilityState === 'hidden') return;
    void beat();
  }, intervalMs);
  timerId?.unref?.();

  const onVisibilityChange = () => {
    if (visibilityTarget?.visibilityState === 'visible') {
      void beat();
    }
  };
  const onFocus = () => {
    void beat();
  };

  visibilityTarget?.addEventListener?.('visibilitychange', onVisibilityChange);
  focusTarget?.addEventListener?.('focus', onFocus);

  function stop() {
    if (stopped) return;
    stopped = true;
    clearIntervalFn(timerId);
    visibilityTarget?.removeEventListener?.('visibilitychange', onVisibilityChange);
    focusTarget?.removeEventListener?.('focus', onFocus);
  }

  return { beat, stop };
}

/**
 * Periodically re-syncs the open v2 session while visible so forks, rollbacks,
 * and stale OpenEpoch deadlines are caught without requiring a page reload.
 */
export function startPeriodicSync({
  session,
  intervalMs = DEFAULT_SYNC_INTERVAL_MS,
  nowSec = () => Math.floor(Date.now() / 1000),
  setIntervalFn = (fn, ms) => globalThis.setInterval(fn, ms),
  clearIntervalFn = id => globalThis.clearInterval(id),
  visibilityTarget = globalThis.document ?? null,
  onPosture = () => {},
  onError = () => {},
} = {}) {
  if (!session || typeof session.sync !== 'function') {
    throw new TypeError('Expected v2 session with sync()');
  }
  if (!Number.isSafeInteger(intervalMs) || intervalMs <= 0) {
    throw new RangeError('Sync intervalMs must be a positive integer');
  }

  let stopped = false;
  let inFlight = null;

  function tick() {
    if (stopped) return Promise.resolve(null);
    const currentPosture = session.getPosture?.();
    const gate = currentPosture?.gate;
    if (gate && ![SessionGate.Ready, SessionGate.NotSynced].includes(gate)) {
      onPosture(currentPosture, session);
      stop();
      return Promise.resolve(null);
    }
    if (inFlight) return inFlight;
    const run = Promise.resolve()
      .then(() => session.sync(nowSec()))
      .then(posture => {
        onPosture(posture, session);
        if (posture && ![SessionGate.Ready, SessionGate.NotSynced].includes(posture.gate)) {
          stop();
        }
        return posture;
      })
      .catch(err => {
        const latestPosture = session.getPosture?.();
        if (latestPosture && ![SessionGate.Ready, SessionGate.NotSynced].includes(latestPosture.gate)) {
          onPosture(latestPosture, session);
          stop();
        }
        onError(err);
        return null;
      })
      .finally(() => {
        if (inFlight === run) {
          inFlight = null;
        }
      });
    inFlight = run;
    return run;
  }

  const timerId = setIntervalFn(() => {
    if (visibilityTarget?.visibilityState === 'hidden') return;
    void tick();
  }, intervalMs);
  timerId?.unref?.();

  function stop() {
    if (stopped) return;
    stopped = true;
    clearIntervalFn(timerId);
  }

  return { tick, stop };
}

function defaultSessionId() {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export async function bootV2BrowserRuntime({
  config: rawConfig,
  buildEnabled = typeof __PROXENY_V2_PWA_ENABLED__ !== 'undefined' ? Boolean(__PROXENY_V2_PWA_ENABLED__) : false,
  search = globalThis.location?.search ?? '',
  storageFlag = null,
  wasmUrl = typeof __PROXENY_WASM_URL__ !== 'undefined' ? __PROXENY_WASM_URL__ : null,
  bindings = null,
  bindingsUrl = null,
  expectedWasmSha256 = typeof __PROXENY_WASM_SHA256__ !== 'undefined' ? __PROXENY_WASM_SHA256__ : null,
  store = null,
  transport = null,
  fetchFn = (...args) => globalThis.fetch(...args),
  fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  importBindings,
  subtle = globalThis.crypto?.subtle,
  nowSec = () => Math.floor(Date.now() / 1000),
  sessionId = defaultSessionId(),
  heartbeatIntervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
  syncIntervalMs = DEFAULT_SYNC_INTERVAL_MS,
  verifyingKeys = DEFAULT_V2_VERIFYING_KEYS,
  blobCredential = null,
  bootstrapSth,
  fetchBootstrap,
  allowReinit = false,
  visibilityTarget = globalThis.document ?? null,
  focusTarget = globalThis.window ?? null,
  unloadTarget = globalThis.window ?? null,
  BroadcastChannelCtor = globalThis.BroadcastChannel ?? null,
  storageTarget = globalThis.localStorage ?? null,
  setIntervalFn = (fn, ms) => globalThis.setInterval(fn, ms),
  clearIntervalFn = id => globalThis.clearInterval(id),
  onPosture = () => {},
  onHeartbeatError = () => {},
  onSyncError = () => {},
} = {}) {
  const gate = resolveV2FeatureGate({ buildEnabled, search, storageFlag });
  if (gate !== V2FeatureGate.Enabled) {
    return {
      gate,
      config: null,
      wasm: null,
      session: null,
      heartbeat: null,
      periodicSync: null,
      alarmBus: null,
      getPosture: () => null,
      sync: async () => null,
      dispose: () => {},
    };
  }

  let session = null;
  let heartbeat = null;
  let periodicSync = null;
  let pendingExternalAlarm = null;
  let disposed = false;

  // Subscribe to cross-tab alarms BEFORE loading WASM or booting the session so alarms
  // broadcast while this tab is still booting are queued and applied instead of dropped.
  const alarmBus = createCrossTabAlarmBus({
    BroadcastChannelCtor,
    storageTarget,
    windowTarget: unloadTarget,
    onAlarm: externalAlarm => {
      heartbeat?.stop();
      periodicSync?.stop();
      if (session) {
        session.haltFromExternalAlarm(externalAlarm);
      } else {
        pendingExternalAlarm = structuredClone(externalAlarm);
      }
    },
  });

  let wasm;
  let config;
  let activeStore;
  try {
    const timedFetch = createTimeoutFetch(fetchFn, fetchTimeoutMs, 'Coordinator request');
    // Load and SHA-256-verify WASM BEFORE parsing raw v2 config (parseV2CommunityConfig validates keys/genesis via WASM).
    wasm = await loadPinnedBrowserWasm({
      wasmUrl,
      bindings,
      bindingsUrl,
      expectedSha256: expectedWasmSha256,
      fetchFn,
      importBindings,
      subtle,
      allowReinit,
      fetchTimeoutMs,
    });
    config = isParsedV2Config(rawConfig) ? rawConfig : parseV2CommunityConfig(rawConfig);

    activeStore = store ?? await createIndexedDbV2Store();
    const activeTransport = transport ?? createDirectTransport({
      baseUrl: config.coordinatorUrl,
      deploymentId: config.deploymentId,
      fetchImpl: timedFetch,
    });
    const effectiveBlobCredential = blobCredential ?? createDefaultBlobCredential({
      transport: activeTransport,
      deploymentId: config.deploymentId,
      fallbackEpoch: BigInt(config.genesis.initial_epoch ?? 1),
      nowSec,
    });

    const timedFetchBootstrap = fetchBootstrap ?? (url => timedFetch(url, { cache: 'no-store' }).then(async response => {
      if (!response.ok) throw new Error(`Static bootstrap fetch failed (${response.status})`);
      return response.json();
    }));

    session = await bootV2Session({
      config,
      store: activeStore,
      transport: activeTransport,
      nowSec: nowSec(),
      clock: nowSec,
      sessionId,
      verifyingKeys,
      blobCredential: effectiveBlobCredential,
      bootstrapSth,
      fetchBootstrap: timedFetchBootstrap,
      onAlarm: alarmRecord => {
        heartbeat?.stop();
        periodicSync?.stop();
        alarmBus.broadcastAlarm(alarmRecord);
      },
      onPostureChange: nextPosture => {
        if (!disposed && session) {
          onPosture(nextPosture, session);
        }
      },
    });
  } catch (bootErr) {
    alarmBus.close();
    throw bootErr;
  }

  if (pendingExternalAlarm !== null) {
    session.haltFromExternalAlarm(pendingExternalAlarm);
    pendingExternalAlarm = null;
  } else if (session.getPosture().gate !== SessionGate.HaltedCompromise) {
    const lateAlarmRaw = await activeStore.readAlarm(ORIGIN_ALARM_KEY);
    if (lateAlarmRaw != null) {
      const parsedLate = JSON.parse(lateAlarmRaw);
      if (parsedLate && typeof parsedLate === 'object' && typeof parsedLate.kind === 'string') {
        session.haltFromExternalAlarm(parsedLate);
      }
    }
  }

  heartbeat = startOpenLeaseHeartbeat({
    session,
    intervalMs: heartbeatIntervalMs,
    nowSec,
    setIntervalFn,
    clearIntervalFn,
    visibilityTarget,
    focusTarget,
    onError: onHeartbeatError,
  });

  periodicSync = startPeriodicSync({
    session,
    intervalMs: syncIntervalMs,
    nowSec,
    setIntervalFn,
    clearIntervalFn,
    visibilityTarget,
    onPosture: () => {},
    onError: onSyncError,
  });

  if (![SessionGate.Ready, SessionGate.NotSynced].includes(session.getPosture().gate)) {
    heartbeat.stop();
    periodicSync.stop();
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    heartbeat.stop();
    periodicSync.stop();
    alarmBus.close();
    unloadTarget?.removeEventListener?.('pagehide', dispose);
    session.dispose();
  }
  unloadTarget?.addEventListener?.('pagehide', dispose);

  onPosture(session.getPosture(), session);

  return {
    gate,
    config,
    wasm,
    session,
    heartbeat,
    periodicSync,
    alarmBus,
    getPosture: () => session.getPosture(),
    async sync(nextNowSec = nowSec()) {
      return session.sync(nextNowSec);
    },
    dispose,
  };
}
