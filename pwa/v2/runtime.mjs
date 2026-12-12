import { solveRoutePow } from '../../sdk/v2/client.mjs';
import {
  ArtifactKind,
  contentAddressedArtifactPath,
  detectProtocolVersion,
  isParsedV2Config,
  parseV2CommunityConfig,
  ProtocolVersion,
} from '../../sdk/v2/config.mjs';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { PowScope } from '../../sdk/v2/pow.mjs';
import { DEFAULT_ARTIFACT_MANIFEST } from '../../sdk/v2/prover.mjs';
import { AuditAlarmKind } from '../../sdk/v2/state.mjs';
import { createDirectTransport } from '../../sdk/v2/transport.mjs';
import { DEFAULT_V2_VERIFYING_KEYS } from '../../sdk/v2/vkeys.mjs';
import {
  initWasmCore,
  isWasmCoreInitialized,
  verifyPinnedWasmSha256,
  wasmGeneration,
} from '../../sdk/v2/wasm.mjs';
import { SessionGate, UiBannerKind } from './alarm.mjs';
import { createIndexedDbBlobCache, wrapTransportWithBlobCache } from './blob_cache.mjs';
import {
  createTabHandoffBus,
  LockAcquireStatus,
  ORIGIN_WRITER_LOCK_NAME,
  tryAcquireOriginWriterLock,
} from './lock.mjs';
import {
  bootV2Session,
  ORIGIN_ALARM_KEY,
  ORIGIN_BINDING_KEY,
  ORIGIN_TRANSPORT_POLICY_KEY,
} from './session.mjs';
import { createIndexedDbV2Store, PinPersistenceStatus } from './storage.mjs';

export const V2FeatureGate = Object.freeze({
  Disabled: 'disabled',
  Enabled: 'enabled',
});

export const OriginBootDecision = Object.freeze({
  HaltDowngradeAlarm: 'halt_downgrade_alarm',
  HaltPersistedAlarm: 'halt_persisted_alarm',
  HaltUnsupportedConfig: 'halt_unsupported_config',
  HaltStorageUnavailable: 'halt_storage_unavailable',
  V2ConfigOffline: 'v2_config_offline',
  V2Disabled: 'v2_disabled',
  BootV2: 'boot_v2',
});

export const ConfigLoadOutcome = Object.freeze({
  OkV2: 'ok_v2',
  InvalidOrDowngraded: 'invalid_or_downgraded',
  TransientError: 'transient_error',
});

/**
 * Pure boundary classifier for fetched ./community.json responses.
 * Transport-level errors (4xx/5xx HTTP errors, non-JSON captive-portal bodies) classify as
 * TransientError so rate limits (429) or auth/proxy errors (401/403/404) render v2 Offline
 * instead of permanently bricking the origin. Only a parsed JSON config that contradicts v2
 * (e.g. omitted/explicit v1 or unsupported protocolVersion) raises InvalidOrDowngraded.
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
    outcome: version === ProtocolVersion.V2 ? ConfigLoadOutcome.OkV2 : ConfigLoadOutcome.InvalidOrDowngraded,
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
export const DEFAULT_ARTIFACT_FETCH_TIMEOUT_MS = 60_000;

/**
 * Builds the pinned content-addressed Groth16 circuit artifact map served from `./artifacts/`
 * by the Service Worker, verified against the immutable SDK `DEFAULT_ARTIFACT_MANIFEST`.
 */
export function createPinnedBrowserProverArtifacts(fetchFn = (...args) => globalThis.fetch(...args)) {
  const artifacts = { fetch: fetchFn };
  for (const [circuit, hashes] of Object.entries(DEFAULT_ARTIFACT_MANIFEST)) {
    artifacts[circuit] = {
      wasm: {
        source: contentAddressedArtifactPath(circuit, ArtifactKind.Wasm, hashes.wasm),
        sha256: hashes.wasm,
      },
      zkey: {
        source: contentAddressedArtifactPath(circuit, ArtifactKind.Zkey, hashes.zkey),
        sha256: hashes.zkey,
      },
    };
  }
  return artifacts;
}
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
  if (persistedState?.isV2Sticky && persistedState?.storageUnavailable) {
    return OriginBootDecision.HaltStorageUnavailable;
  }
  if (configOutcome === ConfigLoadOutcome.TransientError) {
    return OriginBootDecision.V2ConfigOffline;
  }
  if (detectedVersion !== ProtocolVersion.V2) {
    // Only a previously v2-bound origin treats a non-v2 config as a persisted compromise downgrade;
    // a fresh origin halts fail-closed without permanently bricking storage.
    return persistedState?.isV2Sticky
      ? OriginBootDecision.HaltDowngradeAlarm
      : OriginBootDecision.HaltUnsupportedConfig;
  }
  if (featureGate !== V2FeatureGate.Enabled) {
    return OriginBootDecision.V2Disabled;
  }
  return OriginBootDecision.BootV2;
}

const QUIET_READY_BANNER_KINDS = new Set([
  UiBannerKind.WitnessUnwitnessedDisclosure,
  UiBannerKind.FirstTrustOrPinReset,
  UiBannerKind.SpecCheckFallback,
]);

/** Pure posture-to-chrome projection for the PWA header badge, telemetry note, and notice banner. */
export function formatV2PostureStatus(posture) {
  const banners = Array.isArray(posture?.banners) ? posture.banners : [];
  const unwitnessedBanner = banners.find(b => b?.kind === UiBannerKind.WitnessUnwitnessedDisclosure) ?? null;
  const quietDiagnostics = banners
    .filter(b => QUIET_READY_BANNER_KINDS.has(b?.kind) && typeof b?.message === 'string' && b.message)
    .map(b => b.message);
  const topBanner = banners[0] ?? null;
  const topActionableBanner = banners.find(b => !QUIET_READY_BANNER_KINDS.has(b?.kind)) ?? null;
  const telemetryNote = unwitnessedBanner ? 'Unwitnessed (k = 0)' : '';
  const telemetryNoteTitle = quietDiagnostics.join(' · ');

  switch (posture?.gate) {
    case SessionGate.Parked:
      return {
        badgeText: 'Active in another tab',
        tone: 'neutral',
        bannerText: topActionableBanner?.message ?? 'This community is open in another tab. Click "Use here" to switch.',
        isError: false,
        showTakeOver: true,
        telemetryNote,
        telemetryNoteTitle,
      };
    case SessionGate.Ready:
      return {
        badgeText: 'v2 Verified',
        tone: 'standing',
        bannerText: topActionableBanner?.message ?? '',
        isError: false,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
      };
    case SessionGate.NotSynced:
      return {
        badgeText: 'v2 Offline',
        tone: 'neutral',
        bannerText: topActionableBanner?.message ?? 'Unable to reach coordinator to sync v2 state log.',
        isError: false,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
      };
    case SessionGate.HaltedCompromise:
      return {
        badgeText: 'Security Alarm',
        tone: 'alarm',
        bannerText: topBanner?.message ?? 'Coordinator compromise detected. Session halted.',
        isError: true,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
      };
    case SessionGate.HaltedRuntimeFault:
      return {
        badgeText: 'v2 Runtime Error',
        tone: 'neutral',
        bannerText: topBanner?.message ?? 'Local WebAssembly runtime fault. Reload to retry.',
        isError: true,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
      };
    case SessionGate.HaltedPinUnavailable:
    case SessionGate.HaltedTransportPolicy:
    case SessionGate.HaltedTrustFailure:
      return {
        badgeText: 'v2 Halted',
        tone: 'alarm',
        bannerText: topBanner?.message ?? `Session halted (${posture.gate}).`,
        isError: true,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
      };
    default:
      return {
        badgeText: 'v2 Locked',
        tone: 'neutral',
        bannerText: topActionableBanner?.message ?? '',
        isError: false,
        showTakeOver: false,
        telemetryNote,
        telemetryNoteTitle,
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
  let hasAnyStoredAlarm = false;
  if (rawAlarm != null) {
    const parsed = JSON.parse(rawAlarm);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.kind !== 'string') {
      throw new Error('Corrupted persisted compromise alarm');
    }
    hasAnyStoredAlarm = true;
    // Legacy builds persisted StaleOpenEpochDeadline; treat it as a recoverable liveness notice
    // rather than permanently bricking upgraded browsers.
    if (parsed.kind !== AuditAlarmKind.StaleOpenEpochDeadline) {
      persistedAlarm = parsed;
    }
  }
  const hasBinding = rawBinding != null;
  const hasAnyPin = Array.isArray(pinKeys) && pinKeys.length > 0;
  const hasTransportPolicy = rawTransport != null;
  return {
    isV2Sticky: hasBinding || hasAnyPin || hasTransportPolicy || hasStickyMarker || hasAnyStoredAlarm,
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
    if (typeof store.advanceOwnerEpoch === 'function') {
      const adv = await store.advanceOwnerEpoch();
      if (adv.status === PinPersistenceStatus.Saved) {
        await store.saveAlarm(
          ORIGIN_ALARM_KEY,
          prevRaw,
          JSON.stringify(alarmRecord),
          { expectedOwnerEpoch: adv.ownerEpoch },
        );
      }
    }
  }
  alarmBus?.broadcastAlarm(alarmRecord);
  return alarmRecord;
}

export function createTimeoutFetch(
  fetchFn = (...args) => globalThis.fetch(...args),
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  label = 'Coordinator request',
  tenureSignal = null,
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
    const onTenureAbort = () => controller.abort(tenureSignal?.reason);
    if (tenureSignal) {
      if (tenureSignal.aborted) {
        controller.abort(tenureSignal.reason);
      } else {
        tenureSignal.addEventListener('abort', onTenureAbort, { once: true });
      }
    }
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
      tenureSignal?.removeEventListener?.('abort', onTenureAbort);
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
      channel.addEventListener?.('message', event => {
        if (event?.data?.type === 'proxeny-v2-alarm') {
          deliver(event.data.alarm);
        }
      });
      channel.unref?.();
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
  blobCache = null,
  resolveBoardKey = null,
}) {
  return async function blobCredential(digestHex, context = {}) {
    if (blobCache && typeof digestHex === 'string' && await blobCache.hasVerified(digestHex)) {
      return undefined;
    }
    const targetEpoch = context?.epoch ?? fallbackEpoch;
    if (typeof resolveBoardKey === 'function') {
      try {
        const boardKey = await resolveBoardKey(targetEpoch);
        if (boardKey instanceof Uint8Array && boardKey.length === 32) {
          return {
            kind: 'read-token',
            token: deriveReadToken(boardKey, deploymentId, targetEpoch),
          };
        }
      } catch {
        // Fall through to BlobFetch PoW if local board key lookup fails.
      }
    }
    // Yield a frame before synchronous WASM PoW so browser verification progress paints smoothly.
    if (typeof globalThis.requestAnimationFrame === 'function') {
      await new Promise(resolveYield => globalThis.setTimeout(resolveYield, 0));
    }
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
  shouldBeat = () => true,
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
    if (stopped || !shouldBeat()) return Promise.resolve();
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
  shouldSync = () => true,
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
    if (stopped || !shouldSync()) return Promise.resolve(null);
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
  proverArtifacts = null,
  blobCredential = null,
  blobCache = undefined,
  resolveBoardKey = null,
  bootstrapSth,
  fetchBootstrap,
  allowReinit = false,
  visibilityTarget = globalThis.document ?? null,
  focusTarget = globalThis.window ?? null,
  unloadTarget = globalThis.window ?? null,
  BroadcastChannelCtor = globalThis.BroadcastChannel ?? null,
  storageTarget = globalThis.localStorage ?? null,
  lockManager = globalThis.navigator?.locks ?? null,
  lockName = ORIGIN_WRITER_LOCK_NAME,
  setIntervalFn = (fn, ms) => globalThis.setInterval(fn, ms),
  clearIntervalFn = id => globalThis.clearInterval(id),
  onPosture = () => {},
  onBootProgress = () => {},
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
      takeOver: async () => null,
      dispose: () => {},
    };
  }

  let session = null;
  let heartbeat = null;
  let periodicSync = null;
  let leaseRenewalPaused = false;
  let wasm = null;
  let config = null;
  let activeStore = null;
  let currentLock = null;
  let tenureAbortController = null;
  let activating = false;
  let bootYieldRequested = false;
  let lockUnavailable = false;
  let pendingExternalAlarm = null;
  let parkedPosture = null;
  let disposed = false;
  let yieldWaiters = [];
  let onDeferredSignal = null;

  function makeParkedPosture() {
    return {
      gate: SessionGate.Parked,
      banners: [{
        kind: 'parked_other_tab',
        severity: 'info',
        message: 'This community is open in another tab. Close the other tab or click "Use here" to switch.',
      }],
      alarmEvidence: null,
      lastVerifiedAt: null,
    };
  }

  function makeLockUnavailablePosture() {
    return {
      gate: SessionGate.HaltedPinUnavailable,
      banners: [{
        kind: 'lock_unavailable',
        severity: 'error',
        message: 'Web Locks API is unavailable in this browser context. Session halted to prevent multi-tab corruption.',
      }],
      alarmEvidence: null,
      lastVerifiedAt: null,
    };
  }

  function makeStorageUnavailablePosture() {
    return {
      gate: SessionGate.HaltedPinUnavailable,
      banners: [{
        kind: 'storage_unavailable',
        severity: 'error',
        message: 'Strict durable storage is unavailable in this browser context. Session halted to prevent rollback.',
      }],
      alarmEvidence: null,
      lastVerifiedAt: null,
    };
  }

  function makeExternalAlarmPosture(alarmRecord) {
    return {
      gate: SessionGate.HaltedCompromise,
      banners: [{
        kind: 'compromise_alarm',
        severity: 'compromise',
        alarmKind: alarmRecord.kind,
        message: alarmRecord.message || `Integrity violation detected (${alarmRecord.kind}). Session halted.`,
      }],
      alarmEvidence: structuredClone(alarmRecord),
      lastVerifiedAt: null,
    };
  }

  function abortTenure() {
    const controller = tenureAbortController;
    tenureAbortController = null;
    if (controller && !controller.signal.aborted) {
      const abortErr = new Error('Session tenure ended');
      abortErr.name = 'AbortError';
      controller.abort(abortErr);
    }
  }

  function stopBackgroundTimers() {
    heartbeat?.stop();
    heartbeat = null;
    periodicSync?.stop();
    periodicSync = null;
  }

  function releaseCurrentLock({ announce = false } = {}) {
    stopBackgroundTimers();
    abortTenure();
    const lock = currentLock;
    currentLock = null;
    if (lock && !lock.isReleased()) {
      Promise.resolve(lock.release()).finally(() => {
        if (announce) {
          handoffBus.announceYielded();
        }
      });
    }
  }

  function parkUnlessCompromised() {
    if (pendingExternalAlarm !== null) {
      const alarm = pendingExternalAlarm;
      pendingExternalAlarm = null;
      parkedPosture = makeExternalAlarmPosture(alarm);
      return parkedPosture;
    }
    if (parkedPosture?.gate === SessionGate.HaltedCompromise) {
      return parkedPosture;
    }
    parkedPosture = makeParkedPosture();
    return parkedPosture;
  }

  function handleLockStolen() {
    stopBackgroundTimers();
    abortTenure();
    currentLock = null;
    if (session) {
      const next = session.markFencedOut();
      if (next.gate === SessionGate.Parked) {
        session.dispose();
        session = null;
        const finalPosture = parkUnlessCompromised();
        if (!disposed) onPosture(structuredClone(finalPosture), null);
        return;
      }
      if (!disposed) onPosture(structuredClone(next), session);
      return;
    }
    if (!disposed) {
      const finalPosture = parkUnlessCompromised();
      onPosture(structuredClone(finalPosture), null);
    }
  }

  const alarmBus = createCrossTabAlarmBus({
    BroadcastChannelCtor,
    storageTarget,
    windowTarget: unloadTarget,
    onAlarm: externalAlarm => {
      stopBackgroundTimers();
      abortTenure();
      if (session) {
        session.haltFromExternalAlarm(externalAlarm);
      } else {
        pendingExternalAlarm = structuredClone(externalAlarm);
        parkedPosture = makeExternalAlarmPosture(externalAlarm);
        if (!disposed) onPosture(structuredClone(parkedPosture), null);
      }
    },
  });

  const handoffBus = createTabHandoffBus({
    BroadcastChannelCtor,
    storageTarget,
    windowTarget: unloadTarget,
    onYieldRequest: () => {
      if (disposed) return;
      if (session) {
        const yieldedImmediately = session.yieldToOtherTab();
        if (!yieldedImmediately) {
          // Active tab is finishing an atomic claim/join POST; tell requester to wait politely before stealing.
          handoffBus.announceYieldDeferred();
        }
      } else if (activating) {
        // Durable boot-time yield: abort in-flight boot fetch and release lock as soon as activation yields.
        bootYieldRequested = true;
        abortTenure();
      }
    },
    onYieldDeferred: () => {
      if (typeof onDeferredSignal === 'function') {
        onDeferredSignal();
      }
    },
    onYielded: () => {
      const waiting = yieldWaiters;
      yieldWaiters = [];
      for (const resolve of waiting) resolve();
    },
  });

  async function activateWithLock(acquiredLock) {
    activating = true;
    bootYieldRequested = false;
    currentLock = acquiredLock;
    if (parkedPosture?.gate !== SessionGate.HaltedCompromise) {
      parkedPosture = null;
    }
    tenureAbortController = typeof AbortController === 'function' ? new AbortController() : null;
    const tenureSignal = tenureAbortController?.signal ?? null;

    try {
      // Open store and advance monotonic ownerEpoch IMMEDIATELY while holding the Web Lock
      // (before slow WASM network fetches), checking lock ownership right before advancing so a
      // tab that already lost the lock never bumps ownerEpoch after the stealer.
      activeStore = store ?? await createIndexedDbV2Store();
      if (typeof activeStore.advanceOwnerEpoch !== 'function' || typeof activeStore.readOwnerEpoch !== 'function') {
        parkedPosture = makeStorageUnavailablePosture();
        releaseCurrentLock({ announce: false });
        if (!disposed) onPosture(structuredClone(parkedPosture), null);
        return;
      }
      if (disposed || bootYieldRequested || acquiredLock.isReleased() || tenureSignal?.aborted || pendingExternalAlarm !== null) {
        const finalPosture = parkUnlessCompromised();
        releaseCurrentLock({ announce: bootYieldRequested && finalPosture.gate === SessionGate.Parked });
        if (!disposed) onPosture(structuredClone(finalPosture), null);
        return;
      }
      const adv = await activeStore.advanceOwnerEpoch();
      if (adv.status !== PinPersistenceStatus.Saved) {
        parkedPosture = makeStorageUnavailablePosture();
        releaseCurrentLock({ announce: false });
        if (!disposed) onPosture(structuredClone(parkedPosture), null);
        return;
      }
      const ownerEpoch = adv.ownerEpoch;

      const timedFetch = createTimeoutFetch(fetchFn, fetchTimeoutMs, 'Coordinator request', tenureSignal);
      // Load and SHA-256-verify WASM BEFORE parsing raw v2 config (parseV2CommunityConfig validates keys/genesis via WASM).
      onBootProgress({ phase: 'wasm', completed: 0, total: 0 });
      try {
        wasm = await loadPinnedBrowserWasm({
          wasmUrl,
          bindings,
          bindingsUrl,
          expectedSha256: expectedWasmSha256,
          fetchFn: (url, init = {}) => timedFetch(url, init),
          importBindings,
          subtle,
          allowReinit,
          fetchTimeoutMs,
        });
      } catch (wasmErr) {
        // Yield or steal aborting the initial WASM fetch is a clean handoff, NOT an integrity alarm!
        if (wasmErr?.name === 'AbortError' && (disposed || bootYieldRequested || acquiredLock.isReleased() || tenureSignal?.aborted)) {
          const finalPosture = parkUnlessCompromised();
          releaseCurrentLock({ announce: bootYieldRequested && finalPosture.gate === SessionGate.Parked });
          if (!disposed) onPosture(structuredClone(finalPosture), null);
          return;
        }
        throw wasmErr;
      }

      if (disposed || bootYieldRequested || acquiredLock.isReleased() || tenureSignal?.aborted || pendingExternalAlarm !== null) {
        const finalPosture = parkUnlessCompromised();
        releaseCurrentLock({ announce: bootYieldRequested && finalPosture.gate === SessionGate.Parked });
        if (!disposed) onPosture(structuredClone(finalPosture), null);
        return;
      }

      const pageOrigin = typeof globalThis.location?.origin === 'string' && /^https?:/iu.test(globalThis.location.origin)
        ? globalThis.location.origin
        : null;
      config = isParsedV2Config(rawConfig)
        ? rawConfig
        : parseV2CommunityConfig(rawConfig, { pageOrigin });

      const rawTransport = transport ?? createDirectTransport({
        baseUrl: config.coordinatorUrl,
        deploymentId: config.deploymentId,
        fetchImpl: timedFetch,
      });
      const effectiveBlobCache = blobCache !== undefined
        ? blobCache
        : (!transport && globalThis.indexedDB ? await createIndexedDbBlobCache() : null);
      const activeTransport = effectiveBlobCache
        ? wrapTransportWithBlobCache(rawTransport, effectiveBlobCache)
        : rawTransport;
      const effectiveBlobCredential = blobCredential ?? createDefaultBlobCredential({
        transport: activeTransport,
        deploymentId: config.deploymentId,
        fallbackEpoch: BigInt(config.genesis.initial_epoch ?? 1),
        nowSec,
        blobCache: effectiveBlobCache,
        resolveBoardKey,
      });

      const timedFetchBootstrap = fetchBootstrap ?? (url => timedFetch(url, { cache: 'no-store' }).then(async response => {
        if (!response.ok) throw new Error(`Static bootstrap fetch failed (${response.status})`);
        return response.json();
      }));

      const artifactFetch = createTimeoutFetch(
        fetchFn,
        Math.max(fetchTimeoutMs, DEFAULT_ARTIFACT_FETCH_TIMEOUT_MS),
        'Circuit artifact fetch',
        tenureSignal,
      );
      const effectiveProverArtifacts = proverArtifacts ?? createPinnedBrowserProverArtifacts(artifactFetch);

      session = await bootV2Session({
        config,
        store: activeStore,
        transport: activeTransport,
        nowSec: nowSec(),
        clock: nowSec,
        sessionId,
        ownerEpoch,
        signal: tenureSignal,
        verifyingKeys,
        artifacts: effectiveProverArtifacts,
        blobCredential: effectiveBlobCredential,
        bootstrapSth,
        fetchBootstrap: timedFetchBootstrap,
        onAbortTenure: abortTenure,
        onSyncProgress: info => {
          if (!disposed) onBootProgress(info);
        },
        onAlarm: alarmRecord => {
          stopBackgroundTimers();
          alarmBus.broadcastAlarm(alarmRecord);
        },
        onPostureChange: nextPosture => {
          if (!disposed) {
            onPosture(nextPosture, session);
          }
        },
        onReleaseLock: () => {
          const wasYielding = session?.getPosture?.()?.gate === SessionGate.Parked;
          if (wasYielding) {
            const finalPosture = parkUnlessCompromised();
            session?.dispose?.();
            session = null;
            releaseCurrentLock({ announce: finalPosture.gate === SessionGate.Parked });
            return;
          }
          releaseCurrentLock({ announce: false });
        },
      });

      if (pendingExternalAlarm !== null) {
        const alarm = pendingExternalAlarm;
        pendingExternalAlarm = null;
        if (session.getPosture().gate === SessionGate.Parked) {
          session.dispose();
          session = null;
          parkedPosture = makeExternalAlarmPosture(alarm);
          releaseCurrentLock({ announce: false });
          if (!disposed) onPosture(structuredClone(parkedPosture), null);
        } else {
          session.haltFromExternalAlarm(alarm);
          releaseCurrentLock({ announce: false });
          if (!disposed) onPosture(session.getPosture(), session);
        }
        return;
      }

      if (disposed || bootYieldRequested || acquiredLock.isReleased() || tenureSignal?.aborted || session.getPosture().gate === SessionGate.Parked) {
        const announce = bootYieldRequested;
        session.dispose();
        session = null;
        const finalPosture = parkUnlessCompromised();
        releaseCurrentLock({ announce: announce && finalPosture.gate === SessionGate.Parked });
        if (!disposed) onPosture(structuredClone(finalPosture), null);
        return;
      }

      if (session.getPosture().gate !== SessionGate.HaltedCompromise) {
        const lateAlarmRaw = await activeStore.readAlarm(ORIGIN_ALARM_KEY);
        if (lateAlarmRaw != null) {
          const parsedLate = JSON.parse(lateAlarmRaw);
          if (
            parsedLate
            && typeof parsedLate === 'object'
            && typeof parsedLate.kind === 'string'
            && parsedLate.kind !== AuditAlarmKind.StaleOpenEpochDeadline
          ) {
            session.haltFromExternalAlarm(parsedLate);
          }
        }
      }

      if ([SessionGate.Ready, SessionGate.NotSynced].includes(session.getPosture().gate)) {
        heartbeat = startOpenLeaseHeartbeat({
          session,
          intervalMs: heartbeatIntervalMs,
          nowSec,
          setIntervalFn,
          clearIntervalFn,
          visibilityTarget,
          focusTarget,
          shouldBeat: () => !leaseRenewalPaused,
          onError: onHeartbeatError,
        });

        let lastSyncSignature = (() => {
          const st = session.getState?.();
          const p = session.getPosture?.();
          return `${p?.gate ?? ''}:${String(st?.treeSize ?? '')}:${String(st?.liveEpoch ?? '')}:${String(st?.latestEpoch ?? '')}`;
        })();
        periodicSync = startPeriodicSync({
          session,
          intervalMs: syncIntervalMs,
          nowSec,
          setIntervalFn,
          clearIntervalFn,
          visibilityTarget,
          shouldSync: () => !leaseRenewalPaused,
          onPosture: nextPosture => {
            if (disposed) return;
            const st = session?.getState?.();
            const sig = `${nextPosture?.gate ?? ''}:${String(st?.treeSize ?? '')}:${String(st?.liveEpoch ?? '')}:${String(st?.latestEpoch ?? '')}`;
            if (sig !== lastSyncSignature) {
              lastSyncSignature = sig;
              onPosture(nextPosture, session);
            }
          },
          onError: onSyncError,
        });
      } else {
        releaseCurrentLock({ announce: false });
      }

      onPosture(session.getPosture(), session);
    } finally {
      activating = false;
    }
  }

  function onPageHide(ev) {
    if (disposed) return;
    if (ev?.persisted === true) {
      // Tab is entering bfcache: yield ownership cleanly so another tab can run, without permanently disposing.
      stopBackgroundTimers();
      abortTenure();
      if (session) {
        session.dispose();
        session = null;
      }
      if (!lockUnavailable && parkedPosture?.gate !== SessionGate.HaltedCompromise) {
        parkedPosture = makeParkedPosture();
      }
      releaseCurrentLock({ announce: true });
      return;
    }
    dispose();
  }

  function onPageShow(ev) {
    if (disposed || ev?.persisted !== true || lockUnavailable || session) return;
    if (parkedPosture?.gate !== SessionGate.Parked) return;
    void tryAcquireOriginWriterLock({ lockManager, lockName, onStolen: handleLockStolen })
      .then(attempt => {
        if (disposed) {
          attempt.release();
          return;
        }
        if (attempt.acquired) {
          return activateWithLock(attempt).catch(err => {
            session?.dispose?.();
            session = null;
            releaseCurrentLock({ announce: true });
            const finalPosture = parkUnlessCompromised();
            onSyncError(err);
            if (!disposed) onPosture(structuredClone(finalPosture), null);
          });
        }
      })
      .catch(err => onSyncError(err));
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    stopBackgroundTimers();
    abortTenure();
    alarmBus.close();
    handoffBus.close();
    unloadTarget?.removeEventListener?.('pagehide', onPageHide);
    unloadTarget?.removeEventListener?.('pageshow', onPageShow);
    session?.dispose();
    session = null;
    releaseCurrentLock({ announce: true });
  }
  unloadTarget?.addEventListener?.('pagehide', onPageHide);
  unloadTarget?.addEventListener?.('pageshow', onPageShow);

  // Single-active-tab ownership (specs/ClientSession.tla): acquire the exclusive Web Lock BEFORE
  // loading WASM, syncing, or mutating IndexedDB. Missing Web Locks fails closed (never silent single-tab bypass).
  const initialLock = await tryAcquireOriginWriterLock({ lockManager, lockName, onStolen: handleLockStolen });
  if (initialLock.status === LockAcquireStatus.Unavailable) {
    lockUnavailable = true;
    parkedPosture = pendingExternalAlarm
      ? makeExternalAlarmPosture(pendingExternalAlarm)
      : makeLockUnavailablePosture();
    onPosture(structuredClone(parkedPosture), null);
  } else if (!initialLock.acquired) {
    parkedPosture = pendingExternalAlarm
      ? makeExternalAlarmPosture(pendingExternalAlarm)
      : makeParkedPosture();
    onPosture(structuredClone(parkedPosture), null);
  } else {
    try {
      await activateWithLock(initialLock);
    } catch (bootErr) {
      dispose();
      throw bootErr;
    }
  }

  async function activateTakeoverLock(lock) {
    try {
      await activateWithLock(lock);
      return session ? session.getPosture() : structuredClone(parkedPosture);
    } catch (err) {
      session?.dispose?.();
      session = null;
      releaseCurrentLock({ announce: true });
      const finalPosture = parkUnlessCompromised();
      if (!disposed) onPosture(structuredClone(finalPosture), null);
      if (finalPosture.gate === SessionGate.HaltedCompromise) {
        return structuredClone(finalPosture);
      }
      throw err;
    }
  }

  async function takeOver({
    timeoutMs = 1_500,
    deferredTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    stealOnTimeout = true,
    forceStealWhilePosting = false,
  } = {}) {
    if (disposed) return null;
    if (lockUnavailable) {
      return parkedPosture ? structuredClone(parkedPosture) : null;
    }
    if (session && currentLock && !currentLock.isReleased()) {
      return session.getPosture();
    }
    if (pendingExternalAlarm !== null || parkedPosture?.gate === SessionGate.HaltedCompromise) {
      const finalPosture = parkUnlessCompromised();
      if (!disposed) onPosture(structuredClone(finalPosture), null);
      return structuredClone(finalPosture);
    }
    let politeDeadline = Date.now() + Math.min(timeoutMs, 400);
    let peerIsPosting = false;
    onDeferredSignal = () => {
      peerIsPosting = true;
      politeDeadline = Math.max(politeDeadline, Date.now() + deferredTimeoutMs);
    };
    try {
      handoffBus.requestTakeover();
      while (Date.now() < politeDeadline && !disposed) {
        if (pendingExternalAlarm !== null || parkedPosture?.gate === SessionGate.HaltedCompromise) {
          const finalPosture = parkUnlessCompromised();
          if (!disposed) onPosture(structuredClone(finalPosture), null);
          return structuredClone(finalPosture);
        }
        const attempt = await tryAcquireOriginWriterLock({ lockManager, lockName, onStolen: handleLockStolen });
        if (attempt.acquired) {
          return activateTakeoverLock(attempt);
        }
        await new Promise(resolve => {
          const timer = globalThis.setTimeout(() => {
            yieldWaiters = yieldWaiters.filter(fn => fn !== resolve);
            resolve();
          }, 40);
          timer?.unref?.();
          yieldWaiters.push(() => {
            globalThis.clearTimeout(timer);
            resolve();
          });
        });
      }
    } finally {
      onDeferredSignal = null;
    }
    if (pendingExternalAlarm !== null || parkedPosture?.gate === SessionGate.HaltedCompromise) {
      const finalPosture = parkUnlessCompromised();
      if (!disposed) onPosture(structuredClone(finalPosture), null);
      return structuredClone(finalPosture);
    }
    // Never steal while a live peer explicitly announced it is posting an atomic claim/join,
    // unless the caller passed explicit user confirmation (`forceStealWhilePosting: true`).
    if (!disposed && stealOnTimeout && (!peerIsPosting || forceStealWhilePosting)) {
      const stolen = await tryAcquireOriginWriterLock({
        lockManager,
        lockName,
        steal: true,
        onStolen: handleLockStolen,
      });
      if (stolen.acquired) {
        return activateTakeoverLock(stolen);
      }
    }
    return parkedPosture ? structuredClone(parkedPosture) : null;
  }

  return {
    gate,
    get config() { return config; },
    get wasm() { return wasm; },
    get session() { return session; },
    get heartbeat() { return heartbeat; },
    get periodicSync() { return periodicSync; },
    alarmBus,
    handoffBus,
    getPosture: () => (session ? session.getPosture() : (parkedPosture ? structuredClone(parkedPosture) : null)),
    setLeaseRenewalPaused(paused) {
      leaseRenewalPaused = Boolean(paused);
    },
    async sync(nextNowSec = nowSec()) {
      if (!session) return parkedPosture ? structuredClone(parkedPosture) : null;
      return session.sync(nextNowSec);
    },
    takeOver,
    dispose,
  };
}
