import { ed25519 } from '@noble/curves/ed25519.js';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  applyIntroAction,
  bootstrapAndSync,
  claimInviteAndAck,
  claimPersona,
  createBearerInvite,
  createInvite,
  depositIntro,
  directAdmit,
  fetchDirectAdmit,
  fetchWrapForClaim,
  joinEpoch,
  listIntros,
  openEpoch,
  postAnonymousContent,
  postContent,
  publishPersonaName,
  readContentPage,
  resolveHandles,
  submitGovernance,
  submitModAccept,
  submitModeration,
  unwrapAdminEpochKey,
  uploadAdminWrapBatch,
  uploadMemberWrapBatch,
  votePoll,
} from '../../sdk/v2/client.mjs';
import { isParsedV2Config, parseV2CommunityConfig, toClientTrustAnchor, V2TransportMode } from '../../sdk/v2/config.mjs';
import { derivePersonaSeed } from '../../sdk/v2/crypto.mjs';
import { probeWebCryptoSpeccheck } from '../../sdk/v2/ed25519.mjs';
import { AuditAlarmKind, V2AuditAlarm } from '../../sdk/v2/state.mjs';
import { parsePin, serializePin, syncStateLog, verifyClientSync } from '../../sdk/v2/sync.mjs';
import { unpackPaddedBitmapBucket } from '../../sdk/v2/wire.mjs';
import { WasmTrapResetError } from '../../sdk/v2/wasm.mjs';
import { SessionGate } from './alarm.mjs';
import {
  BASE_PROTOCOL_VERSION,
  ClaimPhase,
  createInitialSessionState,
  DEFAULT_MAX_WASM_TRAP_RETRIES,
  DEFAULT_OPEN_LEASE_TTL_SECS,
  DEFAULT_WASM_TRAP_BACKOFF_SECS,
  isHaltedPhase,
  isOpenLeaseActive,
  LeaseResolutionKind,
  PinPresence,
  reduceSession,
  resolveAppOpenLease,
  SessionEffectKind,
  SessionEventKind,
  TabPhase,
} from './reducer.mjs';
import {
  AdmissionStatus,
  assertRolloverActionAllowed,
  BoardKeyStatus,
  ClaimSlotStatus,
  classifyClaimPostOutcome,
  classifyJoinPostOutcome,
  countPendingClaims,
  emptyRolloverProgress,
  EnrollmentStatus,
  JoinStatus,
  MAX_PENDING_CLAIM_RETRIES,
  normalizeProgress,
  planRolloverStep,
  reconcileClaimSlotsFromState,
  reconcileJoinFromState,
  RolloverAction,
  RolloverMode,
  RolloverStep,
  SubmitOutcome,
} from './rollover.mjs';
import { PinPersistenceStatus } from './storage.mjs';
import { VAULT_ENTRY_PREFIX, VAULT_PASSKEY_PREFIX, VAULT_PASSPHRASE_PREFIX } from './vault.mjs';

export const ORIGIN_BINDING_KEY = '__proxeny_origin_binding__';
export const ORIGIN_ALARM_KEY = '__proxeny_origin_alarm__';
export const ORIGIN_LEASE_KEY = '__proxeny_origin_app_open_lease__';
export const ORIGIN_TRANSPORT_POLICY_KEY = '__proxeny_origin_transport_policy__';
const MAX_CAS_RETRIES = 3;

export { DEFAULT_MAX_WASM_TRAP_RETRIES, DEFAULT_WASM_TRAP_BACKOFF_SECS, isOpenLeaseActive };

export class SessionFencedError extends Error {
  constructor(message = 'Session fenced out by a newer active tab') {
    super(message);
    this.name = 'SessionFencedError';
  }
}

function toPersonaPkHex(key) {
  if (key instanceof Uint8Array && key.length === 32) {
    return bytesToHex(key).toLowerCase();
  }
  if (typeof key === 'string' && /^[0-9a-f]{64}$/iu.test(key)) {
    return key.toLowerCase();
  }
  return null;
}

function resolveExpectedPersonaPkHex(options, deploymentId, targetEpoch, slot) {
  if (typeof options.personaPkHex === 'string') {
    return toPersonaPkHex(options.personaPkHex);
  }
  if (options.personaSeed instanceof Uint8Array && options.personaSeed.length === 32) {
    return bytesToHex(ed25519.getPublicKey(options.personaSeed)).toLowerCase();
  }
  if (options.entropy instanceof Uint8Array && options.entropy.length === 16) {
    const seed = derivePersonaSeed(options.entropy, deploymentId, targetEpoch, slot);
    return bytesToHex(ed25519.getPublicKey(seed)).toLowerCase();
  }
  return null;
}

export function toProverArtifacts(config, fetchFn = globalThis.fetch) {
  const parsed = isParsedV2Config(config) ? config : parseV2CommunityConfig(config);
  const out = {};
  for (const [circuit, entry] of Object.entries(parsed.artifactManifest)) {
    out[circuit] = {
      wasm: { source: entry.wasmPath, sha256: entry.wasm },
      zkey: { source: entry.zkeyPath, sha256: entry.zkey },
    };
  }
  if (fetchFn) out.fetch = fetchFn;
  return out;
}

function requireValidClock(nowSec, minSec = null) {
  if (!Number.isSafeInteger(nowSec) || nowSec < 0) {
    throw new Error('Explicit non-negative integer nowSec is required');
  }
  if (minSec !== null && nowSec < minSec) {
    throw new Error('Clock cannot step backwards below lastVerifiedAt');
  }
  return nowSec;
}

function loadStrictPin(rawText) {
  if (rawText == null) return null;
  return parsePin(rawText);
}

function loadStrictProgress(rawText) {
  if (rawText == null) return emptyRolloverProgress();
  return normalizeProgress(JSON.parse(rawText));
}

function loadStoredAlarm(rawText) {
  if (rawText == null) return null;
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || typeof parsed.kind !== 'string') {
    throw new Error('Corrupted persisted compromise alarm');
  }
  return parsed;
}

function defaultStaticFetchBootstrap(url) {
  return globalThis.fetch(url, { cache: 'no-store' }).then(async response => {
    if (!response.ok) throw new Error(`Static bootstrap fetch failed (${response.status})`);
    return response.json();
  });
}

async function resolveStaticBootstrapSth({ config, fetchBootstrap, bootstrapSth, fOrOriginChanged }) {
  // Witnessed mode (k >= 1) verifies first-boot checkpoints via external witness cosignatures
  // and only needs static bootstrap cross-checking when k === 0 or across a key/origin rotation.
  const needsStaticCheck = config.anchor.thresholdK === 0 || fOrOriginChanged;
  if (!needsStaticCheck && bootstrapSth !== undefined) {
    return bootstrapSth;
  }
  if (!needsStaticCheck) {
    return undefined;
  }
  const bundle = await fetchBootstrap(config.bootstrapUrl);
  if (!bundle || typeof bundle.signed_checkpoint !== 'string') {
    throw new Error('Static bootstrap.json missing signed_checkpoint');
  }
  return bundle.signed_checkpoint;
}

function parseOriginBinding(rawText) {
  if (rawText == null) return null;
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Corrupted persisted origin binding');
  }
  return parsed;
}

function bindingMatches(existing, expected) {
  if (!existing) return true;
  const minVer = existing.minProtocolVersion ?? BASE_PROTOCOL_VERSION;
  return existing.deploymentId === expected.deploymentId
    && existing.genesisHash === expected.genesisHash
    && existing.anchorOrigin === expected.anchorOrigin
    && expected.minProtocolVersion >= minVer;
}

/**
 * Single-active-tab v2 session shell built directly over the pure `reduceSession` state machine
 * verified in `specs/ClientSession.tla`, with monotonic `ownerEpoch` fencing on every durable write.
 */
export async function bootV2Session({
  config: rawConfig,
  store,
  transport,
  nowSec,
  clock = null,
  sessionId,
  ownerEpoch = null,
  signal = null,
  openLeaseTtlSecs = DEFAULT_OPEN_LEASE_TTL_SECS,
  maxWasmTrapRetries = DEFAULT_MAX_WASM_TRAP_RETRIES,
  wasmTrapBackoffSecs = DEFAULT_WASM_TRAP_BACKOFF_SECS,
  artifacts,
  verifyingKeys,
  blobCredential,
  bootstrapSth,
  fetchBootstrap = defaultStaticFetchBootstrap,
  allowReonboard = false,
  mode = RolloverMode.Standard,
  joinEpochImpl = joinEpoch,
  claimPersonaImpl = claimPersona,
  onAlarm = () => {},
  onPostureChange = () => {},
  onReleaseLock = () => {},
  onAbortTenure = () => {},
  onSyncProgress = null,
}) {
  if (!store) throw new Error('Persistent pin store is required');
  if (typeof store.advanceOwnerEpoch !== 'function' || typeof store.readOwnerEpoch !== 'function') {
    throw new Error('Persistent store must support monotonic ownerEpoch fencing');
  }
  if (typeof sessionId !== 'string' || sessionId.length === 0) {
    throw new Error('Explicit sessionId is required');
  }
  requireValidClock(nowSec);
  requireValidClock(openLeaseTtlSecs);
  if (clock !== null && typeof clock !== 'function') {
    throw new TypeError('clock must be a function returning nowSec when provided');
  }
  if (!Number.isSafeInteger(maxWasmTrapRetries) || maxWasmTrapRetries < 1) {
    throw new RangeError('maxWasmTrapRetries must be a positive integer');
  }
  requireValidClock(wasmTrapBackoffSecs);

  // Establish monotonic fencing epoch BEFORE any durable write (non-opt-in single-writer fencing).
  let activeOwnerEpoch = null;
  let ownerEpochUnavailable = false;
  if (ownerEpoch !== null) {
    if (!Number.isSafeInteger(ownerEpoch) || ownerEpoch < 1) {
      throw new RangeError('ownerEpoch must be a positive safe integer');
    }
    activeOwnerEpoch = ownerEpoch;
  } else {
    const adv = await store.advanceOwnerEpoch();
    if (adv.status === PinPersistenceStatus.Saved) {
      activeOwnerEpoch = adv.ownerEpoch;
    } else {
      ownerEpochUnavailable = true;
    }
  }
  const writeOpts = { expectedOwnerEpoch: activeOwnerEpoch };

  const config = isParsedV2Config(rawConfig) ? rawConfig : parseV2CommunityConfig(rawConfig);
  const anchor = toClientTrustAnchor(config);
  const speccheckResult = await probeWebCryptoSpeccheck();
  const storagePersistence = await store.requestPersistentStorage();
  const proverArtifacts = artifacts ?? toProverArtifacts(config);

  const rawInitialAlarmText = await store.readAlarm(ORIGIN_ALARM_KEY);
  const rawInitialStoredAlarm = loadStoredAlarm(rawInitialAlarmText);
  // StaleOpenEpochDeadline is a recoverable liveness halt, never a permanent device brick.
  // Clear any legacy persisted record on boot so upgraded devices recover automatically.
  let initialStoredAlarm = rawInitialStoredAlarm;
  if (rawInitialStoredAlarm?.kind === AuditAlarmKind.StaleOpenEpochDeadline) {
    initialStoredAlarm = null;
    if (typeof store.clearAlarm === 'function' && activeOwnerEpoch !== null) {
      try {
        await store.clearAlarm(ORIGIN_ALARM_KEY, rawInitialAlarmText, writeOpts);
      } catch { /* Non-fatal if fenced; live readers also filter this liveness alarm kind. */ }
    }
  }
  let storedPinText = await store.readPin(config.deploymentId);
  let pin = loadStrictPin(storedPinText);
  let progress = loadStrictProgress(await store.readProgress(config.deploymentId));
  const pinPresence = pin === null ? PinPresence.Missing : PinPresence.Present;

  let sessionNowSec = nowSec;
  let state = null;
  let syncResult = null;
  let syncInFlightPromise = null;
  let inFlightStateLeases = 0;
  let joinInFlightEpoch = null;
  const retiredStates = new Set();

  function isTenureAbortedOrParked() {
    return Boolean(signal?.aborted || state?.phase === TabPhase.Parked);
  }

  function resolveActionNowSec(explicitNowSec) {
    if (explicitNowSec !== undefined && explicitNowSec !== null) {
      requireValidClock(explicitNowSec);
      if (explicitNowSec > sessionNowSec) sessionNowSec = explicitNowSec;
      return explicitNowSec;
    }
    if (typeof clock === 'function') {
      const liveNowSec = clock();
      requireValidClock(liveNowSec);
      if (liveNowSec > sessionNowSec) sessionNowSec = liveNowSec;
      return liveNowSec;
    }
    return sessionNowSec;
  }

  function flushRetiredStates() {
    if (inFlightStateLeases > 0 || retiredStates.size === 0) return;
    for (const stale of retiredStates) {
      if (stale !== syncResult?.state) {
        stale.free();
      }
    }
    retiredStates.clear();
  }

  function retireState(target) {
    if (!target || target === syncResult?.state) return;
    if (inFlightStateLeases === 0) {
      target.free();
      return;
    }
    retiredStates.add(target);
  }

  function releaseSyncHandle() {
    const prev = syncResult?.state ?? null;
    syncResult = null;
    if (prev) retireState(prev);
    flushRetiredStates();
  }

  function dispatch(event, { notify = true } = {}) {
    const result = reduceSession(state, event);
    state = result.state;
    for (const effect of result.effects) {
      if (effect.type === SessionEffectKind.AbortTenure) {
        try { onAbortTenure(); } catch { /* Ignore abort listener errors. */ }
      } else if (effect.type === SessionEffectKind.NotifyAlarm) {
        try { onAlarm(structuredClone(effect.alarmRecord)); } catch { /* Fail closed regardless of listeners. */ }
      } else if (effect.type === SessionEffectKind.ReleaseLock) {
        releaseSyncHandle();
        try { onReleaseLock(); } catch { /* Ignore lock release listener errors. */ }
      }
    }
    if (notify) {
      try { onPostureChange(structuredClone(state.posture)); } catch { /* UI listeners never block state transitions. */ }
    }
    return state;
  }

  function markFencedOut({ notify = true } = {}) {
    if (state && !isHaltedPhase(state.phase) && state.phase !== TabPhase.Parked) {
      dispatch({ type: SessionEventKind.FencedOut }, { notify });
    } else {
      releaseSyncHandle();
    }
  }

  const onSignalAbort = () => {
    markFencedOut({ notify: Boolean(state) });
  };
  signal?.addEventListener?.('abort', onSignalAbort, { once: true });

  async function verifyOwnerEpochStillCurrent({ notify = true } = {}) {
    if (isTenureAbortedOrParked()) {
      markFencedOut({ notify });
      return false;
    }
    if (activeOwnerEpoch !== null && typeof store.readOwnerEpoch === 'function') {
      const currentEpoch = await store.readOwnerEpoch();
      if (currentEpoch !== activeOwnerEpoch) {
        markFencedOut({ notify });
        return false;
      }
    }
    return true;
  }

  let currentLeaseLastActiveAtSec = nowSec;

  async function resolveAndPersistLease(atSec, { allowBackwardReset = false } = {}) {
    requireValidClock(atSec);
    if (atSec > sessionNowSec) sessionNowSec = atSec;
    if (ownerEpochUnavailable) {
      return { status: PinPersistenceStatus.Unavailable, openId: sessionId };
    }
    const prevRaw = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
    const existing = prevRaw == null ? null : JSON.parse(prevRaw);
    const resolution = resolveAppOpenLease({
      existing,
      nowSec: atSec,
      ttlSecs: openLeaseTtlSecs,
      sessionId,
      currentOpenId: state?.openId ?? null,
      allowBackwardReset,
    });
    if (resolution.lease.lastActiveAtSec > sessionNowSec) {
      sessionNowSec = resolution.lease.lastActiveAtSec;
    }
    currentLeaseLastActiveAtSec = resolution.lease.lastActiveAtSec;
    if (!resolution.shouldWrite) {
      return { status: PinPersistenceStatus.Saved, openId: resolution.lease.openId };
    }
    const status = await store.saveAppOpenLease(ORIGIN_LEASE_KEY, prevRaw, JSON.stringify(resolution.lease), writeOpts);
    if (status === PinPersistenceStatus.Fenced) {
      markFencedOut({ notify: Boolean(state) });
      return { status, openId: resolution.lease.openId };
    }
    return { status, openId: resolution.lease.openId };
  }

  // Enforce origin-wide binding (identity + genesis + monotonic minProtocolVersion).
  const expectedBindingObj = {
    deploymentId: config.deploymentId,
    genesisHash: config.genesisHash,
    anchorOrigin: config.anchor.origin,
    minProtocolVersion: Math.max(BASE_PROTOCOL_VERSION, config.protocolVersion ?? BASE_PROTOCOL_VERSION),
  };
  const expectedBindingRaw = JSON.stringify(expectedBindingObj);
  const rawBinding = await store.readOriginBinding(ORIGIN_BINDING_KEY);
  const existingBinding = parseOriginBinding(rawBinding);

  let originMismatchAlarm = null;
  let bootFenced = Boolean(signal?.aborted);
  if (!initialStoredAlarm && !ownerEpochUnavailable && !bootFenced) {
    if (rawBinding == null) {
      const s = await store.saveOriginBinding(ORIGIN_BINDING_KEY, null, expectedBindingRaw, writeOpts);
      if (s === PinPersistenceStatus.Fenced) bootFenced = true;
    } else if (!bindingMatches(existingBinding, expectedBindingObj) && !allowReonboard) {
      originMismatchAlarm = new V2AuditAlarm(
        AuditAlarmKind.AuditCheckpointMismatch,
        { localSize: pin?.treeSize ?? 0n, localRoot: pin?.rootHash ?? new Uint8Array(32) },
        'Origin binding mismatch: community identity or genesis changed without explicit re-onboarding',
      );
    } else if (rawBinding !== expectedBindingRaw && (allowReonboard || bindingMatches(existingBinding, expectedBindingObj))) {
      const s = await store.saveOriginBinding(ORIGIN_BINDING_KEY, rawBinding, expectedBindingRaw, writeOpts);
      if (s === PinPersistenceStatus.Fenced) bootFenced = true;
    }
  }

  // Pre-flight transport check BEFORE any Coordinator request so Ohttp/Tor policies never leak Direct HTTP.
  const persistedTransport = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);
  const configRequiredTransport = config.transport !== V2TransportMode.Direct
    ? config.transport
    : config.genesis.transport_mode;
  const preflightRequiredTransport = configRequiredTransport !== V2TransportMode.Direct
    ? configRequiredTransport
    : (persistedTransport && persistedTransport !== V2TransportMode.Direct ? persistedTransport : V2TransportMode.Direct);
  const initialTransportMismatch = preflightRequiredTransport !== V2TransportMode.Direct
    ? { required: preflightRequiredTransport, actual: V2TransportMode.Direct }
    : null;

  const initialLease = bootFenced
    ? { status: PinPersistenceStatus.Fenced, openId: sessionId }
    : await resolveAndPersistLease(nowSec, { allowBackwardReset: true });
  if (initialLease.status === PinPersistenceStatus.Fenced) {
    bootFenced = true;
  }

  state = createInitialSessionState({
    config,
    speccheckResult,
    storagePersistence,
    pinPresence,
    persistedAlarm: initialStoredAlarm,
    pinStatus: ownerEpochUnavailable ? PinPersistenceStatus.Unavailable : (bootFenced ? PinPersistenceStatus.Saved : initialLease.status),
    transportMismatch: initialTransportMismatch,
    maxWasmTrapRetries,
    wasmTrapBackoffSecs,
    openId: initialLease.openId,
    pendingClaimCount: countPendingClaims(progress),
  });

  async function persistObservedTransportPolicy(modeValue, { notify = true } = {}) {
    if (!modeValue || modeValue === V2TransportMode.Direct) return PinPersistenceStatus.Saved;
    const prev = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);
    if (prev === modeValue) return PinPersistenceStatus.Saved;
    const status = await store.saveOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY, prev, modeValue, writeOpts);
    if (status === PinPersistenceStatus.Fenced) {
      markFencedOut({ notify });
    }
    return status;
  }

  async function persistAlarmRecord(err, { notify = true } = {}) {
    const alarmRecord = {
      kind: err.kind,
      message: err.message,
      deploymentId: config.deploymentId,
      anchorOrigin: config.anchor.origin,
      rawCheckpoint: err.evidence?.rawCheckpoint ?? null,
      localSize: err.evidence?.localSize != null ? String(err.evidence.localSize) : null,
      localRoot: err.evidence?.localRoot ? Array.from(err.evidence.localRoot) : null,
      recordedAtSec: resolveActionNowSec(),
    };
    const prevRaw = await store.readAlarm(ORIGIN_ALARM_KEY);
    const status = await store.saveAlarm(ORIGIN_ALARM_KEY, prevRaw, JSON.stringify(alarmRecord), writeOpts);
    if (status === PinPersistenceStatus.Fenced) {
      markFencedOut({ notify });
      return null;
    }
    return alarmRecord;
  }

  async function persistPinSingleWriter(nextPin, rawCheckpoint, atSec, effectiveBootstrapSth, nextState) {
    const candidateText = serializePin(nextPin);
    const status = await store.savePin(config.deploymentId, storedPinText, candidateText, writeOpts);
    if (status === PinPersistenceStatus.Saved) {
      pin = nextPin;
      storedPinText = candidateText;
      return PinPersistenceStatus.Saved;
    }
    if (status === PinPersistenceStatus.Unavailable || status === PinPersistenceStatus.Fenced) {
      return status;
    }
    // Unexpected CAS mismatch (e.g. external test injection): re-read and fail closed on any divergence.
    const latestText = await store.readPin(config.deploymentId);
    const latestPin = loadStrictPin(latestText);
    if (latestPin && latestPin.treeSize === nextPin.treeSize) {
      if (!equalBytes(latestPin.rootHash, nextPin.rootHash)) {
        throw new V2AuditAlarm(
          AuditAlarmKind.AuditCheckpointMismatch,
          { rawCheckpoint, localSize: latestPin.treeSize, localRoot: latestPin.rootHash },
          'Stored pin root diverges at same size',
        );
      }
      pin = latestPin;
      storedPinText = latestText;
      return PinPersistenceStatus.Saved;
    }
    if (latestPin && latestPin.treeSize < nextPin.treeSize) {
      const verified = verifyClientSync(latestPin, {
        state: nextState,
        rawCheckpoint,
        anchor,
        nowSecs: atSec,
        bootstrapSth: effectiveBootstrapSth,
      });
      const retryText = serializePin(verified);
      const retryStatus = await store.savePin(config.deploymentId, latestText, retryText, writeOpts);
      if (retryStatus === PinPersistenceStatus.Saved) {
        pin = verified;
        storedPinText = retryText;
      }
      return retryStatus;
    }
    return PinPersistenceStatus.Retry;
  }

  async function persistProgress(mutator) {
    if (!(await verifyOwnerEpochStillCurrent())) {
      throw new SessionFencedError();
    }
    let expectedPrev = await store.readProgress(config.deploymentId);
    let base = loadStrictProgress(expectedPrev);
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const candidate = normalizeProgress(mutator(base));
      const nextText = JSON.stringify(candidate);
      const status = await store.saveProgress(config.deploymentId, expectedPrev, nextText, writeOpts);
      if (status === PinPersistenceStatus.Fenced) {
        markFencedOut();
        throw new SessionFencedError();
      }
      if (status === PinPersistenceStatus.Unavailable) {
        dispatch({ type: SessionEventKind.StorageUnavailable });
        throw new Error('Strict storage unavailable while recording rollover progress');
      }
      if (status === PinPersistenceStatus.Saved) {
        progress = candidate;
        return structuredClone(progress);
      }
      expectedPrev = await store.readProgress(config.deploymentId);
      base = loadStrictProgress(expectedPrev);
    }
    throw new Error('Rollover progress storage conflict persisted after retries');
  }

  async function reconcileProgressWithLiveState(liveState) {
    if (!liveState) return;
    const hasUnconfirmedClaim = Object.values(progress.claimedSlots).some(
      e => e.status !== ClaimSlotStatus.Confirmed,
    );
    const hasUnconfirmedJoin = progress.joinedEpoch !== null
      && progress.joinStatus !== JoinStatus.Confirmed;
    if (!hasUnconfirmedClaim && !hasUnconfirmedJoin) return;

    const claims = hasUnconfirmedClaim ? liveState.claims : null;
    let enrollmentMembers = [];
    if (hasUnconfirmedJoin) {
      try {
        enrollmentMembers = liveState.epochRecord(BigInt(progress.joinedEpoch))?.enrollmentMembers ?? [];
      } catch {
        enrollmentMembers = [];
      }
    }
    const previewClaim = hasUnconfirmedClaim
      ? reconcileClaimSlotsFromState(progress, claims)
      : { progress, changed: false };
    const previewJoin = hasUnconfirmedJoin
      ? reconcileJoinFromState(previewClaim.progress, enrollmentMembers)
      : { progress: previewClaim.progress, changed: false };
    if (!previewClaim.changed && !previewJoin.changed) return;

    try {
      await persistProgress(current => {
        let next = current;
        if (hasUnconfirmedClaim) {
          next = reconcileClaimSlotsFromState(next, claims).progress;
        }
        if (hasUnconfirmedJoin) {
          next = reconcileJoinFromState(next, enrollmentMembers).progress;
        }
        return next;
      });
    } catch (err) {
      if (err instanceof SessionFencedError) return;
      throw err;
    }
  }

  /**
   * Unified sync cycle used for both initial boot and steady-state `sync()`.
   * Enforces fencing before and after every network `await`, persists pins and transport
   * policies atomically on `activeOwnerEpoch`, and reconciles uncertain joins/claims.
   */
  async function runSyncCycle({ atSec, openId, notify }) {
    if (!(await verifyOwnerEpochStillCurrent({ notify }))) {
      return;
    }
    storedPinText = await store.readPin(config.deploymentId);
    pin = loadStrictPin(storedPinText);
    const fOrOriginChanged = pin !== null && (
      pin.origin !== anchor.origin
      || !equalBytes(pin.coordPk, anchor.coordPk)
    );
    const previousState = syncResult?.state ?? null;
    let trapIncrement = 1;

    try {
      const effectiveBootstrapSth = await resolveStaticBootstrapSth({
        config,
        fetchBootstrap,
        pin,
        bootstrapSth,
        fOrOriginChanged,
      });
      if (config.anchor.thresholdK === 0 && !effectiveBootstrapSth) {
        throw new Error('Unwitnessed static community requires signed static bootstrap.json');
      }
      if (!(await verifyOwnerEpochStillCurrent({ notify }))) {
        return;
      }

      let res;
      if (previousState === null) {
        res = await bootstrapAndSync({
          transport,
          genesis: config.genesis,
          anchor,
          pin,
          verifyingKeys,
          blobCredential,
          bootstrapSth: effectiveBootstrapSth ?? null,
          nowSecs: atSec,
          onProgress: onSyncProgress,
        });
      } else {
        inFlightStateLeases += 1;
        try {
          res = await syncStateLog({
            transport,
            anchor,
            pin,
            state: previousState,
            verifyingKeys,
            blobCredential,
            bootstrapSth: effectiveBootstrapSth ?? null,
            nowSecs: atSec,
            onProgress: onSyncProgress,
          });
        } catch (syncErr) {
          if (syncErr instanceof WasmTrapResetError && !isTenureAbortedOrParked()) {
            if (state.consecutiveWasmTraps + 1 >= maxWasmTrapRetries) {
              throw syncErr;
            }
            trapIncrement = 2;
            res = await bootstrapAndSync({
              transport,
              genesis: config.genesis,
              anchor,
              pin,
              verifyingKeys,
              blobCredential,
              bootstrapSth: effectiveBootstrapSth ?? null,
              nowSecs: atSec,
              onProgress: onSyncProgress,
            });
          } else {
            throw syncErr;
          }
        } finally {
          inFlightStateLeases -= 1;
        }
      }

      // Re-check ownership AFTER async network sync before ANY durable write.
      if (!(await verifyOwnerEpochStillCurrent({ notify }))) {
        if (res.state && res.state !== previousState) {
          retireState(res.state);
        }
        flushRetiredStates();
        return;
      }

      if (res.state.transportMode !== V2TransportMode.Direct) {
        const tpStatus = await persistObservedTransportPolicy(res.state.transportMode, { notify });
        if (tpStatus === PinPersistenceStatus.Fenced) {
          if (res.state && res.state !== previousState) {
            retireState(res.state);
          }
          flushRetiredStates();
          return;
        }
      }

      let saveStatus;
      try {
        saveStatus = await persistPinSingleWriter(res.pin, res.rawCheckpoint, atSec, effectiveBootstrapSth ?? null, res.state);
      } catch (persistErr) {
        if (res.state && res.state !== previousState) {
          retireState(res.state);
        }
        flushRetiredStates();
        throw persistErr;
      }
      if (saveStatus === PinPersistenceStatus.Fenced) {
        if (res.state && res.state !== previousState) {
          retireState(res.state);
        }
        flushRetiredStates();
        markFencedOut({ notify });
        return;
      }

      syncResult = res;
      if (previousState && previousState !== res.state) {
        retireState(previousState);
      }
      flushRetiredStates();

      if (saveStatus === PinPersistenceStatus.Saved) {
        await reconcileProgressWithLiveState(res.state);
      }
      if (!isTenureAbortedOrParked()) {
        dispatch({
          type: SessionEventKind.SyncSucceeded,
          nowSec: atSec,
          openId,
          pinStatus: saveStatus,
          transportMode: res.state.transportMode,
          pendingClaimCount: countPendingClaims(progress),
        }, { notify });
      }
    } catch (err) {
      if (isTenureAbortedOrParked() || err instanceof SessionFencedError || (signal?.aborted && err?.name === 'AbortError')) {
        markFencedOut({ notify });
        return;
      }
      let alarmRecord = null;
      if (err instanceof V2AuditAlarm && err.kind !== AuditAlarmKind.StaleOpenEpochDeadline) {
        alarmRecord = await persistAlarmRecord(err, { notify });
      } else if (err instanceof WasmTrapResetError && previousState && syncResult?.state === previousState) {
        releaseSyncHandle();
      }
      if (!isTenureAbortedOrParked()) {
        dispatch({
          type: SessionEventKind.SyncFailed,
          error: err,
          alarmRecord,
          nowSec: atSec,
          trapIncrement,
          clearSyncedState: err instanceof WasmTrapResetError,
        }, { notify });
        if (err instanceof V2AuditAlarm && alarmRecord) {
          try { await fetchBootstrap(config.bootstrapUrl); } catch { /* Fail closed regardless of mirror availability. */ }
        }
      }
    }
  }

  // Initial boot preflight or first sync (matches specs/ClientSession.tla Boot* transitions).
  if (bootFenced) {
    markFencedOut({ notify: false });
  } else if (originMismatchAlarm) {
    const alarmRecord = await persistAlarmRecord(originMismatchAlarm, { notify: false });
    if (alarmRecord) {
      dispatch({ type: SessionEventKind.SyncFailed, error: originMismatchAlarm, alarmRecord, nowSec }, { notify: false });
      try { await fetchBootstrap(config.bootstrapUrl); } catch { /* Fail closed regardless of mirror availability. */ }
    }
  } else if (state.persistedAlarm || initialTransportMismatch || ownerEpochUnavailable || initialLease.status !== PinPersistenceStatus.Saved) {
    dispatch({ type: SessionEventKind.BootPreflightEvaluated }, { notify: false });
  } else {
    await runSyncCycle({ atSec: nowSec, openId: state.openId, notify: false });
  }

  function requireReady() {
    if (state.posture.gate !== SessionGate.Ready || !syncResult) {
      const topBanner = state.posture.banners[0]?.message ?? 'Session is halted or not synced';
      throw new Error(`Session not ready (${state.posture.gate}): ${topBanner}`);
    }
  }

  function assertNoRolloverSubmissionInFlight(joinEpochStr = null) {
    if (joinEpochStr !== null && joinInFlightEpoch === joinEpochStr) {
      throw new Error('Rollover join already in progress for target epoch');
    }
    if (state.claimPhase !== ClaimPhase.Idle) {
      throw new Error('Another rollover proof or claim submission is already in progress');
    }
  }

  async function awaitNoSyncInFlight() {
    while (syncInFlightPromise !== null) {
      await syncInFlightPromise.catch(() => {});
    }
  }

  function loadPersistedCompromiseAlarm(raw) {
    const parsed = loadStoredAlarm(raw);
    return parsed?.kind === AuditAlarmKind.StaleOpenEpochDeadline ? null : parsed;
  }

  async function requireReadyNotHalted() {
    requireReady();
    // Persisted compromise alarms ALWAYS take precedence over fencing/parking!
    const persistedExternalAlarm = loadPersistedCompromiseAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
    if (persistedExternalAlarm) {
      dispatch({ type: SessionEventKind.ExternalAlarmObserved, alarmRecord: persistedExternalAlarm });
      requireReady();
    }
    if (!(await verifyOwnerEpochStillCurrent())) {
      throw new SessionFencedError();
    }
  }

  async function withStateLease(fn) {
    await requireReadyNotHalted();
    const leasedState = syncResult.state;
    inFlightStateLeases += 1;
    try {
      return await fn(leasedState);
    } finally {
      inFlightStateLeases -= 1;
      flushRetiredStates();
    }
  }

  async function refreshLeaseForAction(explicitNowSec) {
    const atSec = resolveActionNowSec(explicitNowSec);
    const updated = await resolveAndPersistLease(atSec);
    if (updated.status === PinPersistenceStatus.Fenced) {
      throw new SessionFencedError();
    }
    if (updated.status === PinPersistenceStatus.Unavailable) {
      dispatch({ type: SessionEventKind.StorageUnavailable });
      throw new Error('Strict storage unavailable while refreshing app-open lease');
    }
    state = { ...state, openId: updated.openId };
    return { atSec, openId: updated.openId };
  }

  return {
    config,
    anchor,
    speccheckResult,
    getOwnerEpoch: () => activeOwnerEpoch,
    getPhase: () => state.phase,
    getClaimPhase: () => state.claimPhase,
    getEffectiveOpenId: () => state.openId,
    getOpenLeaseInfo: () => ({
      openId: state.openId,
      lastActiveAtSec: currentLeaseLastActiveAtSec,
      ttlSecs: openLeaseTtlSecs,
    }),
    getPosture: () => structuredClone(state.posture),
    getState: () => syncResult?.state ?? null,
    getPin: () => pin,
    getProgress: () => structuredClone(progress),

    dispose() {
      signal?.removeEventListener?.('abort', onSignalAbort);
      releaseSyncHandle();
    },

    markFencedOut() {
      markFencedOut({ notify: true });
      return structuredClone(state.posture);
    },

    yieldToOtherTab() {
      dispatch({ type: SessionEventKind.YieldRequested });
      return state.phase === TabPhase.Parked;
    },

    haltFromExternalAlarm(alarmRecord) {
      if (!alarmRecord || typeof alarmRecord !== 'object' || typeof alarmRecord.kind !== 'string') {
        throw new TypeError('Expected valid alarm record');
      }
      dispatch({ type: SessionEventKind.ExternalAlarmObserved, alarmRecord });
      return structuredClone(state.posture);
    },

    async sync(nextNowSec) {
      requireValidClock(nextNowSec, state.lastVerifiedAt);
      if (isHaltedPhase(state.phase)) {
        const topBanner = state.posture.banners[0]?.message ?? 'Session halted';
        throw new Error(`Session halted (${state.posture.gate}): ${topBanner}`);
      }
      // Persisted compromise alarms ALWAYS take precedence over parking or fencing!
      const persistedExternalAlarm = loadPersistedCompromiseAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
      if (persistedExternalAlarm) {
        dispatch({ type: SessionEventKind.ExternalAlarmObserved, alarmRecord: persistedExternalAlarm });
        const topBanner = state.posture.banners[0]?.message ?? 'Session halted';
        throw new Error(`Session halted (${state.posture.gate}): ${topBanner}`);
      }
      if (state.phase === TabPhase.Parked) {
        return structuredClone(state.posture);
      }
      if (!(await verifyOwnerEpochStillCurrent())) {
        return structuredClone(state.posture);
      }
      // Pause periodic/background sync while a claim or join is proving or posting (specs/ClientSession.tla BeginSync).
      if (state.claimPhase !== ClaimPhase.Idle) {
        return structuredClone(state.posture);
      }

      if (syncInFlightPromise !== null) {
        return syncInFlightPromise;
      }

      const run = (async () => {
        const persistedExternalAlarm = loadPersistedCompromiseAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
        if (persistedExternalAlarm) {
          dispatch({ type: SessionEventKind.ExternalAlarmObserved, alarmRecord: persistedExternalAlarm });
        }
        if (![SessionGate.Ready, SessionGate.NotSynced].includes(state.posture.gate)) {
          const topBanner = state.posture.banners[0]?.message ?? 'Session halted';
          throw new Error(`Session halted (${state.posture.gate}): ${topBanner}`);
        }
        if (state.nextTrapRetryAfterSec !== null && nextNowSec < state.nextTrapRetryAfterSec) {
          return structuredClone(state.posture);
        }

        let openId;
        try {
          ({ openId } = await refreshLeaseForAction(nextNowSec));
        } catch (err) {
          if (err instanceof SessionFencedError) return structuredClone(state.posture);
          throw err;
        }

        const currentBindingRaw = await store.readOriginBinding(ORIGIN_BINDING_KEY);
        const currentBinding = parseOriginBinding(currentBindingRaw);
        if (currentBinding !== null && !bindingMatches(currentBinding, expectedBindingObj)) {
          if (!allowReonboard) {
            const mismatchErr = new V2AuditAlarm(
              AuditAlarmKind.AuditCheckpointMismatch,
              { localSize: pin?.treeSize ?? 0n, localRoot: pin?.rootHash ?? new Uint8Array(32) },
              'Origin binding mismatch: community identity or genesis changed without explicit re-onboarding',
            );
            const alarmRecord = await persistAlarmRecord(mismatchErr);
            if (alarmRecord) {
              dispatch({ type: SessionEventKind.SyncFailed, error: mismatchErr, alarmRecord, nowSec: nextNowSec });
              try { await fetchBootstrap(config.bootstrapUrl); } catch { /* Ignore mirror failure. */ }
            }
            return structuredClone(state.posture);
          }
          const bindStatus = await store.saveOriginBinding(ORIGIN_BINDING_KEY, currentBindingRaw, expectedBindingRaw, writeOpts);
          if (bindStatus === PinPersistenceStatus.Fenced) {
            markFencedOut();
            return structuredClone(state.posture);
          }
          if (bindStatus !== PinPersistenceStatus.Saved) {
            dispatch({ type: SessionEventKind.StorageUnavailable });
            return structuredClone(state.posture);
          }
        }

        await runSyncCycle({ atSec: nextNowSec, openId, notify: true });
        return structuredClone(state.posture);
      })();

      syncInFlightPromise = run;
      try {
        return await run;
      } finally {
        if (syncInFlightPromise === run) {
          syncInFlightPromise = null;
        }
      }
    },

    async acknowledgeAndResetAlarm() {
      const currentRaw = await store.readAlarm(ORIGIN_ALARM_KEY);
      if (currentRaw === null) return structuredClone(state.posture);
      const evidence = loadStoredAlarm(currentRaw);
      const status = await store.clearAlarm(ORIGIN_ALARM_KEY, currentRaw, writeOpts);
      if (status !== PinPersistenceStatus.Saved) {
        throw new Error('Could not clear persisted alarm');
      }
      dispatch({ type: SessionEventKind.AlarmAcknowledged });
      return { evidence, posture: structuredClone(state.posture) };
    },

    planRollover({
      targetEpoch,
      admissionStatus = AdmissionStatus.Admitted,
      enrollmentStatus = EnrollmentStatus.NotEnrolled,
      boardKeyStatus = BoardKeyStatus.Missing,
      slot = 0,
      modeOverride = mode,
      currentNowSec,
    }) {
      requireReady();
      requireValidClock(currentNowSec);
      if (currentNowSec > sessionNowSec) sessionNowSec = currentNowSec;
      const liveState = syncResult.state;
      let record = null;
      try {
        record = liveState.epochRecord(targetEpoch);
      } catch {
        return { step: RolloverStep.Idle, epoch: targetEpoch };
      }
      const leadSecs = Number(liveState.policy.open_epoch_lead_secs_min);
      const isZeroLeadEpoch = leadSecs === 0;
      return planRolloverStep({
        targetEpoch,
        openEpochRecord: { epoch: targetEpoch, opens: record.opensAtSecs },
        leadSecs,
        admissionStatus,
        enrollmentStatus,
        boardKeyStatus,
        slot,
        mode: modeOverride,
        isZeroLeadEpoch,
        progress,
        sessionId: state.openId,
        nowSec: currentNowSec,
      });
    },

    async heartbeatOpenLease(nextNowSec) {
      if (isTenureAbortedOrParked() || isHaltedPhase(state.phase)) return;
      const atSec = resolveActionNowSec(nextNowSec);
      const updated = await resolveAndPersistLease(atSec);
      if (updated.status === PinPersistenceStatus.Saved) {
        state = { ...state, openId: updated.openId };
      }
    },

    /**
     * Checks whether the current app-open lease has expired WITHOUT extending an active lease.
     * Once `nowSec - lastActiveAtSec > ttlSecs`, starts and persists a fresh `openId` (maintaining
     * `LeaseMonotonic`) so Rollover Separation unlocks without sliding the timer forward.
     */
    async tryRotateExpiredOpenLease(nextNowSec) {
      if (isTenureAbortedOrParked() || isHaltedPhase(state.phase) || ownerEpochUnavailable) {
        return { rotated: false, openId: state.openId, remainingSecs: openLeaseTtlSecs };
      }
      const atSec = resolveActionNowSec(nextNowSec);
      const prevRaw = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
      const existing = prevRaw == null ? null : JSON.parse(prevRaw);
      const resolution = resolveAppOpenLease({
        existing,
        nowSec: atSec,
        ttlSecs: openLeaseTtlSecs,
        sessionId,
        currentOpenId: state?.openId ?? null,
        allowBackwardReset: false,
      });
      if (resolution.kind !== LeaseResolutionKind.StartFresh) {
        if (existing && typeof existing.lastActiveAtSec === 'number') {
          currentLeaseLastActiveAtSec = existing.lastActiveAtSec;
        }
        const remainingSecs = Math.max(0, currentLeaseLastActiveAtSec + openLeaseTtlSecs - atSec + 1);
        return { rotated: false, openId: state.openId, remainingSecs };
      }
      const status = await store.saveAppOpenLease(ORIGIN_LEASE_KEY, prevRaw, JSON.stringify(resolution.lease), writeOpts);
      if (status === PinPersistenceStatus.Fenced) {
        markFencedOut({ notify: Boolean(state) });
        return { rotated: false, openId: state.openId, remainingSecs: 0 };
      }
      if (status === PinPersistenceStatus.Saved) {
        currentLeaseLastActiveAtSec = resolution.lease.lastActiveAtSec;
        state = { ...state, openId: resolution.lease.openId };
        return { rotated: true, openId: resolution.lease.openId, remainingSecs: 0 };
      }
      return { rotated: false, openId: state.openId, remainingSecs: 0 };
    },

    async recordSealObserved(epoch, { nowSec: actionNowSec } = {}) {
      await requireReadyNotHalted();
      const { openId } = await refreshLeaseForAction(actionNowSec);
      const epochStr = String(epoch);
      return persistProgress(current => {
        if (current.sealObservedEpoch === epochStr) return current;
        return {
          ...current,
          sealObservedEpoch: epochStr,
          sealObservedSessionId: openId,
        };
      });
    },

    async recordJoin(epoch, {
      nowSec: actionNowSec,
      status = JoinStatus.Confirmed,
      joinCommitment = null,
      postedAtSec = null,
    } = {}) {
      await requireReadyNotHalted();
      const { openId } = await refreshLeaseForAction(actionNowSec);
      return persistProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.Join,
          epoch,
          mode,
          progress: current,
          sessionId: openId,
        });
        return {
          ...current,
          joinedEpoch: String(epoch),
          joinSessionId: openId,
          joinStatus: status,
          joinCommitment,
          joinPostedAtSec: postedAtSec,
        };
      });
    },

    async recordClaim(epoch, slot = 0, {
      modeOverride = mode,
      isZeroLeadEpoch = false,
      nowSec: actionNowSec,
      status = ClaimSlotStatus.Confirmed,
      personaPkHex = null,
      nullifier = null,
      postedAtSec = null,
    } = {}) {
      await requireReadyNotHalted();
      const { openId } = await refreshLeaseForAction(actionNowSec);
      return persistProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.Claim,
          epoch,
          slot,
          mode: modeOverride,
          isZeroLeadEpoch,
          progress: current,
          sessionId: openId,
        });
        return {
          ...current,
          claimedSlots: {
            ...current.claimedSlots,
            [`${String(epoch)}:${String(slot)}`]: {
              status,
              sessionId: openId,
              personaPkHex,
              nullifier,
              postedAtSec,
            },
          },
        };
      });
    },

    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {
      await requireReadyNotHalted();
      await refreshLeaseForAction(actionNowSec);
      if (typeof tickId !== 'string' || !tickId) throw new Error('Explicit tickId is required');
      if (!Number.isSafeInteger(totalPages) || totalPages < 1) {
        throw new Error('totalPages must be a positive integer');
      }
      if (!Number.isSafeInteger(pageIndex) || pageIndex < 0 || pageIndex >= totalPages) {
        throw new Error('pageIndex out of bounds for totalPages');
      }
      return persistProgress(current => {
        const sameTick = current.wrapProgress
          && current.wrapProgress.tickId === tickId
          && current.wrapProgress.totalPages === totalPages;
        const fetchedPages = new Set(sameTick ? current.wrapProgress.fetchedPages : []);
        fetchedPages.add(pageIndex);
        const sortedPages = [...fetchedPages].sort((a, b) => a - b);
        const recordMap = new Map();
        for (const r of [...(sameTick ? current.wrapProgress.records : []), ...records]) {
          const key = `${r.claim_seq}:${r.wrapper_role}:${r.kem_pub_field}:${r.aead_nonce}`;
          recordMap.set(key, r);
        }
        const finished = sortedPages.length >= totalPages;
        const completedTicks = finished && !current.completedTicks.includes(tickId)
          ? [...current.completedTicks, tickId]
          : current.completedTicks;
        return {
          ...current,
          wrapProgress: {
            tickId,
            totalPages,
            fetchedPages: sortedPages,
            records: [...recordMap.values()],
          },
          completedTicks,
        };
      });
    },

    async recordPeerWraps(epoch, count, { nowSec: actionNowSec } = {}) {
      await requireReadyNotHalted();
      const { openId } = await refreshLeaseForAction(actionNowSec);
      return persistProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.PeerWrap,
          epoch,
          mode,
          progress: current,
          sessionId: openId,
          peerWrapCount: count,
        });
        const epochStr = String(epoch);
        const baseCount = current.peerWrapEpoch === epochStr && current.peerWrapSessionId === openId
          ? current.peerWrapsInSession
          : 0;
        return {
          ...current,
          peerWrapEpoch: epochStr,
          peerWrapSessionId: openId,
          peerWrapsInSession: baseCount + count,
        };
      });
    },

    /**
     * Two-phase enrollment join symmetric with `claimPersona`:
     *   Phase 1 (`ClaimPhase.Proving`): prove with ZERO DB write while blocking concurrent
     *     duplicate joins in the same tab.
     *   Phase 2 (`ClaimPhase.Posting`): right before sending `transport.joinEpoch`, persist
     *     `joinStatus: 'posting'` atomically BEFORE the POST and settle to `Confirmed` /
     *     `Rejected` (definite non-409 4xx, preserving `joinSessionId` taint) / `Unknown`
     *     (5xx / 409 / timeout, reconciled on subsequent syncs).
     */
    async joinEpoch(options) {
      const targetEpoch = options.epoch;
      const epochStr = String(targetEpoch);
      assertNoRolloverSubmissionInFlight(epochStr);
      await awaitNoSyncInFlight();
      assertNoRolloverSubmissionInFlight(epochStr);
      await requireReadyNotHalted();
      const modeOverride = options.modeOverride ?? mode;
      let isZeroLeadEpoch = Boolean(options.isZeroLeadEpoch);
      try {
        isZeroLeadEpoch ||= Number(syncResult.state.policy.open_epoch_lead_secs_min) === 0;
      } catch { /* Fail closed to false. */ }
      const { openId: startOpenId } = await refreshLeaseForAction(options.nowSec);
      const expectedJoinCommitment = typeof options.expectedJoinCommitment === 'string'
        && /^\d+$/u.test(options.expectedJoinCommitment)
        ? options.expectedJoinCommitment
        : null;
      const currentProgress = loadStrictProgress(await store.readProgress(config.deploymentId));
      assertRolloverActionAllowed({
        action: RolloverAction.Join,
        epoch: targetEpoch,
        mode: modeOverride,
        isZeroLeadEpoch,
        progress: currentProgress,
        sessionId: startOpenId,
        expectedJoinCommitment,
      });

      if (syncInFlightPromise !== null) {
        await awaitNoSyncInFlight();
      }
      assertNoRolloverSubmissionInFlight(epochStr);
      joinInFlightEpoch = epochStr;
      dispatch({ type: SessionEventKind.ClaimProofStarted, slot: null, openId: startOpenId });

      const guardedTransport = {
        ...transport,
        async joinEpoch(epArg, bodyArg, credArg) {
          await requireReadyNotHalted();
          const { atSec: submitAtSec, openId: submitOpenId } = await refreshLeaseForAction();
          const rawCommitment = bodyArg?.commitment_c ?? bodyArg?.join_gate_inputs?.c_e;
          const joinCommitment = rawCommitment != null && /^\d+$/u.test(String(rawCommitment))
            ? String(rawCommitment)
            : null;
          // Persist `{ joinStatus: 'posting' }` atomically BEFORE sending HTTP POST on the wire.
          await persistProgress(current => {
            assertRolloverActionAllowed({
              action: RolloverAction.Join,
              epoch: targetEpoch,
              mode: modeOverride,
              isZeroLeadEpoch,
              progress: current,
              sessionId: submitOpenId,
              expectedJoinCommitment: joinCommitment ?? expectedJoinCommitment,
            });
            return {
              ...current,
              joinedEpoch: epochStr,
              joinSessionId: submitOpenId,
              joinStatus: JoinStatus.Posting,
              joinCommitment,
              joinPostedAtSec: submitAtSec,
            };
          });
          dispatch({
            type: SessionEventKind.ClaimPersistedAndPosting,
            slot: null,
            openId: submitOpenId,
            pendingClaimCount: countPendingClaims(progress),
          });

          try {
            const response = await transport.joinEpoch(epArg, bodyArg, credArg);
            if (await verifyOwnerEpochStillCurrent()) {
              try {
                await persistProgress(current => {
                  if (current.joinedEpoch !== epochStr || current.joinStatus !== JoinStatus.Posting) return current;
                  return { ...current, joinStatus: JoinStatus.Confirmed };
                });
              } catch (settleErr) {
                if (!(settleErr instanceof SessionFencedError)) throw settleErr;
              }
            }
            return response;
          } catch (postErr) {
            if (!(postErr instanceof SessionFencedError) && !isTenureAbortedOrParked()) {
              const outcome = classifyJoinPostOutcome(postErr);
              const settledStatus = outcome === SubmitOutcome.NotLanded
                ? JoinStatus.Rejected
                : JoinStatus.Unknown;
              try {
                await persistProgress(current => {
                  if (current.joinedEpoch !== epochStr || current.joinStatus !== JoinStatus.Posting) return current;
                  return { ...current, joinStatus: settledStatus };
                });
              } catch (settleErr) {
                if (!(settleErr instanceof SessionFencedError)) throw settleErr;
              }
            }
            throw postErr;
          }
        },
      };

      try {
        return await withStateLease(liveState => joinEpochImpl({
          transport: guardedTransport,
          state: liveState,
          artifacts: proverArtifacts,
          ...options,
        }));
      } finally {
        joinInFlightEpoch = null;
        dispatch({ type: SessionEventKind.ClaimSettled, pendingClaimCount: countPendingClaims(progress) });
      }
    },

    /**
     * Two-phase claim with deterministic persona key, typed outcome classification, and
     * bounded same-key retry (verified in specs/ClientSession.tla):
     *   Phase 1 (`ClaimPhase.Proving`): prove under the fenced Web Lock with ZERO DB write so
     *     crashing/stealing mid-proof burns nothing.
     *   Phase 2 (`ClaimPhase.Posting`): right before sending `transport.claimPersona`, re-check
     *     fencing + lease + Rollover/Multi-Handle Separation, persist `{ status: 'posting' }`
     *     atomically BEFORE sending HTTP POST, and classify errors via `classifyClaimPostOutcome`:
     *     `Landed` (`claim_nullifier_spent`) -> halt retries as `Unknown` until sync confirms;
     *     `NotLanded` (409 `work_token_consumed`/`constraint_conflict`/other 4xx) -> `Rejected`;
     *     `Ambiguous` (5xx/timeout/network) -> `Unknown` (bounded same-`personaPkHex` retryable).
     */
    async claimPersona(options) {
      assertNoRolloverSubmissionInFlight();
      // Serialize claims against any in-flight sync (mirrors specs/ClientSession.tla tabSyncEpoch = 0).
      await awaitNoSyncInFlight();
      assertNoRolloverSubmissionInFlight();
      await requireReadyNotHalted();
      const targetEpoch = options.epoch;
      const slot = options.slot ?? 0;
      const modeOverride = options.modeOverride ?? mode;
      const expectedPersonaPkHex = resolveExpectedPersonaPkHex(options, config.deploymentId, targetEpoch, slot);
      let isZeroLeadEpoch = Boolean(options.isZeroLeadEpoch);
      try {
        isZeroLeadEpoch ||= Number(syncResult.state.policy.open_epoch_lead_secs_min) === 0;
      } catch {
        // Leave false when policy is unavailable.
      }
      const { openId: startOpenId } = await refreshLeaseForAction(options.nowSec);
      const currentProgress = loadStrictProgress(await store.readProgress(config.deploymentId));
      assertRolloverActionAllowed({
        action: RolloverAction.Claim,
        epoch: targetEpoch,
        slot,
        mode: modeOverride,
        isZeroLeadEpoch,
        progress: currentProgress,
        sessionId: startOpenId,
        expectedPersonaPkHex,
      });

      // Re-check synchronously right before ClaimProofStarted so no sync started during awaits (W12-C2).
      if (syncInFlightPromise !== null) {
        await awaitNoSyncInFlight();
      }
      assertNoRolloverSubmissionInFlight();
      const claimKey = `${String(targetEpoch)}:${String(slot)}`;
      dispatch({ type: SessionEventKind.ClaimProofStarted, slot, openId: startOpenId });

      const guardedTransport = {
        ...transport,
        async claimPersona(epArg, bodyArg, credArg, authArg) {
          await requireReadyNotHalted();
          const { atSec: submitAtSec, openId: submitOpenId } = await refreshLeaseForAction();
          const personaPkHex = toPersonaPkHex(authArg?.key) ?? expectedPersonaPkHex;
          const nullifier = typeof bodyArg?.claim_gate_inputs?.nullifier === 'string'
            ? bodyArg.claim_gate_inputs.nullifier
            : null;
          const linkTag = typeof bodyArg?.claim_gate_inputs?.link_tag_l === 'string'
            ? bodyArg.claim_gate_inputs.link_tag_l
            : null;
          // Persist `{ status: 'posting' }` atomically BEFORE sending HTTP POST on the wire (specs/ClientSession.tla).
          await persistProgress(current => {
            assertRolloverActionAllowed({
              action: RolloverAction.Claim,
              epoch: targetEpoch,
              slot,
              mode: modeOverride,
              isZeroLeadEpoch,
              progress: current,
              sessionId: submitOpenId,
              expectedPersonaPkHex: personaPkHex,
            });
            const prevEntry = current.claimedSlots[claimKey];
            const isPendingRetry = prevEntry
              && (prevEntry.status === ClaimSlotStatus.Posting || prevEntry.status === ClaimSlotStatus.Unknown);
            const nextRetryCount = isPendingRetry ? prevEntry.retryCount + 1 : 0;
            return {
              ...current,
              claimedSlots: {
                ...current.claimedSlots,
                [claimKey]: {
                  status: ClaimSlotStatus.Posting,
                  sessionId: submitOpenId,
                  personaPkHex,
                  nullifier,
                  linkTag,
                  postedAtSec: submitAtSec,
                  retryCount: nextRetryCount,
                },
              },
            };
          });
          dispatch({
            type: SessionEventKind.ClaimPersistedAndPosting,
            slot,
            openId: submitOpenId,
            pendingClaimCount: countPendingClaims(progress),
          });

          try {
            const response = await transport.claimPersona(epArg, bodyArg, credArg, authArg);
            if (await verifyOwnerEpochStillCurrent()) {
              try {
                await persistProgress(current => {
                  const existing = current.claimedSlots[claimKey];
                  if (!existing || existing.status !== ClaimSlotStatus.Posting) return current;
                  return {
                    ...current,
                    claimedSlots: {
                      ...current.claimedSlots,
                      [claimKey]: { ...existing, status: ClaimSlotStatus.Confirmed },
                    },
                  };
                });
              } catch (settleErr) {
                if (!(settleErr instanceof SessionFencedError)) throw settleErr;
              }
            }
            return response;
          } catch (postErr) {
            if (!(postErr instanceof SessionFencedError) && !isTenureAbortedOrParked()) {
              const outcome = classifyClaimPostOutcome(postErr);
              try {
                await persistProgress(current => {
                  const existing = current.claimedSlots[claimKey];
                  if (!existing || existing.status !== ClaimSlotStatus.Posting) return current;
                  if (outcome === SubmitOutcome.Landed) {
                    // Nullifier already spent on Coordinator: stop retrying and wait for signed log confirmation.
                    return {
                      ...current,
                      claimedSlots: {
                        ...current.claimedSlots,
                        [claimKey]: {
                          ...existing,
                          status: ClaimSlotStatus.Unknown,
                          retryCount: MAX_PENDING_CLAIM_RETRIES,
                        },
                      },
                    };
                  }
                  if (outcome === SubmitOutcome.NotLanded) {
                    return {
                      ...current,
                      claimedSlots: {
                        ...current.claimedSlots,
                        [claimKey]: { ...existing, status: ClaimSlotStatus.Rejected, retryCount: 0 },
                      },
                    };
                  }
                  return {
                    ...current,
                    claimedSlots: {
                      ...current.claimedSlots,
                      [claimKey]: { ...existing, status: ClaimSlotStatus.Unknown },
                    },
                  };
                });
              } catch (settleErr) {
                if (!(settleErr instanceof SessionFencedError)) throw settleErr;
              }
            }
            throw postErr;
          }
        },
      };

      try {
        return await withStateLease(liveState => claimPersonaImpl({
          transport: guardedTransport,
          state: liveState,
          artifacts: proverArtifacts,
          ...options,
        }));
      } finally {
        dispatch({ type: SessionEventKind.ClaimSettled, pendingClaimCount: countPendingClaims(progress) });
      }
    },

    async readVaultEnvelope() {
      return store.readOriginBinding(VAULT_ENTRY_PREFIX + config.deploymentId);
    },

    async saveVaultEnvelope(previous, value) {
      if (!(await verifyOwnerEpochStillCurrent())) {
        return PinPersistenceStatus.Fenced;
      }
      const status = await store.saveOriginBinding(
        VAULT_ENTRY_PREFIX + config.deploymentId,
        previous,
        value,
        writeOpts,
      );
      if (status === PinPersistenceStatus.Fenced) {
        markFencedOut();
      }
      return status;
    },

    async readPasskeyEnvelope() {
      return store.readOriginBinding(VAULT_PASSKEY_PREFIX + config.deploymentId);
    },

    async savePasskeyEnvelope(previous, value) {
      if (!(await verifyOwnerEpochStillCurrent())) {
        return PinPersistenceStatus.Fenced;
      }
      const status = await store.saveOriginBinding(
        VAULT_PASSKEY_PREFIX + config.deploymentId,
        previous,
        value,
        writeOpts,
      );
      if (status === PinPersistenceStatus.Fenced) {
        markFencedOut();
      }
      return status;
    },

    async readPassphraseEnvelope() {
      return store.readOriginBinding(VAULT_PASSPHRASE_PREFIX + config.deploymentId);
    },

    async savePassphraseEnvelope(previous, value) {
      if (!(await verifyOwnerEpochStillCurrent())) {
        return PinPersistenceStatus.Fenced;
      }
      const status = await store.saveOriginBinding(
        VAULT_PASSPHRASE_PREFIX + config.deploymentId,
        previous,
        value,
        writeOpts,
      );
      if (status === PinPersistenceStatus.Fenced) {
        markFencedOut();
      }
      return status;
    },

    async claimInviteAndAck(options) {
      await requireReadyNotHalted();
      await refreshLeaseForAction(options.nowSec);
      return withStateLease(liveState => claimInviteAndAck({
        transport,
        state: liveState,
        ...options,
      }));
    },

    publishPersonaName(options) {
      requireReady();
      return withStateLease(liveState => publishPersonaName({ transport, state: liveState, ...options }));
    },

    resolveHandles(options) {
      requireReady();
      return withStateLease(liveState => resolveHandles({ transport, state: liveState, ...options }));
    },

    async fetchWrapForClaim(options) {
      requireReady();
      const tickId = options.tickId;
      const onProgress = options.onProgress;
      const resumed = progress.wrapProgress && progress.wrapProgress.tickId === tickId
        ? structuredClone(progress.wrapProgress)
        : options.progress;
      return withStateLease(liveState => fetchWrapForClaim({
        transport,
        state: liveState,
        ...options,
        progress: resumed,
        onProgress: async snap => {
          if (tickId && snap?.totalPages > 0 && snap.fetchedPages?.length > 0) {
            const lastPage = snap.fetchedPages.at(-1);
            await this.recordWrapPageProgress({
              tickId,
              pageIndex: lastPage,
              totalPages: snap.totalPages,
              records: snap.records ?? [],
            });
          }
          await onProgress?.(snap);
        },
      }));
    },

    async fetchWrapBitmap({ epoch, credential }) {
      requireReady();
      const raw = await transport.fetchWrapBitmap(epoch, credential);
      const unpacked = unpackPaddedBitmapBucket(raw.bytes);
      if (unpacked.epoch !== String(BigInt(epoch))) {
        throw new Error('Wrong bitmap epoch');
      }
      return {
        epoch: unpacked.epoch,
        bitmap: unpacked.bitmap,
        slotCount: unpacked.slotCount,
        totalPages: raw.totalPages,
      };
    },

    async uploadMemberWrapBatch(options) {
      requireReady();
      const count = Array.isArray(options.claimSeqs)
        ? options.claimSeqs.length
        : (Array.isArray(options.records) ? options.records.length : 0);
      if (count < 1) {
        throw new Error('Member batch must contain one to three wraps');
      }
      await this.recordPeerWraps(options.epoch, count, { nowSec: options.nowSec });
      return withStateLease(liveState => uploadMemberWrapBatch({ transport, state: liveState, artifacts: proverArtifacts, ...options }));
    },

    postContent(kind, options) {
      requireReady();
      return withStateLease(liveState => postContent(kind, { transport, state: liveState, artifacts: proverArtifacts, ...options }));
    },

    postAnonymousContent(kind, options) {
      requireReady();
      return withStateLease(liveState => postAnonymousContent(kind, { transport, state: liveState, artifacts: proverArtifacts, ...options }));
    },

    readContentPage(options) {
      requireReady();
      return withStateLease(liveState => readContentPage({ transport, state: liveState, ...options }));
    },

    async readAllContent({ epoch, kind, credential, maxPages = 64, onTruncated = null }) {
      requireReady();
      const allItems = [];
      let page = 0;
      let truncated = false;
      let lastTotalPages = 1;
      while (page < maxPages) {
        const res = await withStateLease(liveState => readContentPage({
          transport,
          state: liveState,
          epoch,
          kind,
          page,
          credential,
        }));
        allItems.push(...(res.items ?? []));
        const totalPages = Number(res.total_pages ?? 1);
        lastTotalPages = Number.isFinite(totalPages) ? totalPages : 1;
        if (!Number.isFinite(totalPages) || page + 1 >= totalPages) break;
        page += 1;
        if (page === maxPages) {
          truncated = true;
        }
      }
      allItems.truncated = truncated;
      allItems.totalPages = lastTotalPages;
      if (truncated && typeof onTruncated === 'function') {
        onTruncated({ epoch, kind, loadedPages: maxPages, totalPages: lastTotalPages });
      }
      return allItems;
    },

    votePoll(options) {
      requireReady();
      return withStateLease(liveState => votePoll({ transport, state: liveState, artifacts: proverArtifacts, ...options }));
    },

    listIntros(options) {
      requireReady();
      return withStateLease(liveState => listIntros({ transport, state: liveState, ...options }));
    },

    depositIntro(options) {
      requireReady();
      return withStateLease(liveState => depositIntro({ transport, state: liveState, artifacts: proverArtifacts, ...options }));
    },

    applyIntroAction(action, options) {
      requireReady();
      return withStateLease(liveState => applyIntroAction(action, { transport, state: liveState, ...options }));
    },

    submitModAccept(options) {
      requireReady();
      return withStateLease(liveState => submitModAccept({ transport, state: liveState, ...options }));
    },

    submitModeration(options) {
      requireReady();
      return withStateLease(liveState => submitModeration({ transport, state: liveState, ...options }));
    },

    submitGovernance(options) {
      requireReady();
      return withStateLease(liveState => submitGovernance({ transport, state: liveState, ...options }));
    },

    createInvite(options) {
      requireReady();
      return createInvite({ transport, deploymentId: config.deploymentId, ...options });
    },

    createBearerInvite(options) {
      requireReady();
      return createBearerInvite({ transport, deploymentId: config.deploymentId, ...options });
    },

    directAdmit(options) {
      requireReady();
      return directAdmit({ transport, deploymentId: config.deploymentId, ...options });
    },

    fetchDirectAdmit(options) {
      requireReady();
      return withStateLease(liveState => fetchDirectAdmit({ transport, state: liveState, ...options }));
    },

    openEpoch(options) {
      requireReady();
      return withStateLease(liveState => openEpoch({ transport, state: liveState, ...options }));
    },

    uploadAdminWrapBatch(options) {
      requireReady();
      return withStateLease(liveState => uploadAdminWrapBatch({ transport, state: liveState, ...options }));
    },

    unwrapAdminEpochKey(options) {
      requireReady();
      return withStateLease(liveState => unwrapAdminEpochKey({ state: liveState, ...options }));
    },

    getRawHeadCheckpoint() {
      return transport.checkpointHead();
    },
  };
}
