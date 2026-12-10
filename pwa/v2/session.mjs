import { equalBytes } from '@noble/curves/utils.js';
import {
  bootstrapAndSync,
  claimPersona,
  fetchWrapForClaim,
  joinEpoch,
  postContent,
  publishPersonaName,
  uploadMemberWrapBatch,
  votePoll,
} from '../../sdk/v2/client.mjs';
import { isParsedV2Config, parseV2CommunityConfig, toClientTrustAnchor, V2TransportMode } from '../../sdk/v2/config.mjs';
import { probeWebCryptoSpeccheck } from '../../sdk/v2/ed25519.mjs';
import { AuditAlarmKind, V2AuditAlarm, V2ClientState } from '../../sdk/v2/state.mjs';
import { StateOwnership, parsePin, pinFromState, serializePin, syncStateLog, verifyClientSync } from '../../sdk/v2/sync.mjs';
import { WasmTrapResetError } from '../../sdk/v2/wasm.mjs';
import { evaluateSessionPosture, SessionGate, WasmTrapState } from './alarm.mjs';
import {
  AdmissionStatus,
  assertRolloverActionAllowed,
  BoardKeyStatus,
  DEFAULT_CLAIM_RESERVATION_TTL_SECS,
  emptyRolloverProgress,
  EnrollmentStatus,
  MAX_WRAPS_PER_OPEN,
  normalizeProgress,
  planRolloverStep,
  RolloverAction,
  RolloverMode,
  RolloverStep,
} from './rollover.mjs';
import { PinPersistenceStatus } from './storage.mjs';

export const ORIGIN_BINDING_KEY = '__proxeny_origin_binding__';
export const ORIGIN_ALARM_KEY = '__proxeny_origin_alarm__';
export const ORIGIN_LEASE_KEY = '__proxeny_origin_app_open_lease__';
export const ORIGIN_TRANSPORT_POLICY_KEY = '__proxeny_origin_transport_policy__';
const DEFAULT_OPEN_LEASE_TTL_SECS = 300;
const OPEN_LEASE_CLOCK_SKEW_SECS = 60;
const MAX_CAS_RETRIES = 3;
export const DEFAULT_MAX_WASM_TRAP_RETRIES = 3;
export const DEFAULT_WASM_TRAP_BACKOFF_SECS = 5;

export const StatePinAlignment = Object.freeze({
  NoInMemoryState: 'no_in_memory_state',
  Aligned: 'aligned',
  StoredPinAhead: 'stored_pin_ahead',
  Divergent: 'divergent',
});

export const LeaseRefreshAction = Object.freeze({
  AdoptNewer: 'adopt_newer',
  ExtendActive: 'extend_active',
  StartFresh: 'start_fresh',
});

export function classifyStatePinAlignment(previousState, pin) {
  if (previousState === null) {
    return StatePinAlignment.NoInMemoryState;
  }
  if (pin === null) {
    return StatePinAlignment.Aligned;
  }
  const sameIdentity = previousState.origin === pin.origin
    && equalBytes(previousState.coordCheckpointPk, pin.coordPk);
  if (!sameIdentity) {
    return StatePinAlignment.Divergent;
  }
  if (pin.treeSize > previousState.treeSize) {
    return StatePinAlignment.StoredPinAhead;
  }
  if (pin.treeSize === previousState.treeSize && equalBytes(pin.rootHash, previousState.rootHash)) {
    return StatePinAlignment.Aligned;
  }
  return StatePinAlignment.Divergent;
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

async function resolveStaticBootstrapSth({ config, fetchBootstrap, pin, bootstrapSth, fOrOriginChanged }) {
  const needsStaticCheck = config.anchor.thresholdK === 0 || pin === null || fOrOriginChanged;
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

function isValidOpenLease(existing) {
  return Boolean(
    existing
    && typeof existing.openId === 'string'
    && existing.openId.length > 0
    && Number.isSafeInteger(existing.startedAtSec)
    && Number.isSafeInteger(existing.lastActiveAtSec),
  );
}

export function isOpenLeaseActive(existing, nowSec, ttlSecs, maxBackwardSkewSecs = OPEN_LEASE_CLOCK_SKEW_SECS) {
  return Boolean(
    isValidOpenLease(existing)
    && nowSec + maxBackwardSkewSecs >= existing.lastActiveAtSec
    && nowSec - existing.lastActiveAtSec <= ttlSecs,
  );
}

export function classifyLeaseRefresh(existing, atSec, ttlSecs, maxBackwardSkewSecs = OPEN_LEASE_CLOCK_SKEW_SECS) {
  if (isValidOpenLease(existing) && existing.lastActiveAtSec > atSec) {
    return LeaseRefreshAction.AdoptNewer;
  }
  if (isOpenLeaseActive(existing, atSec, ttlSecs, maxBackwardSkewSecs)) {
    return LeaseRefreshAction.ExtendActive;
  }
  return LeaseRefreshAction.StartFresh;
}

async function resolveSharedOpenLease({ store, sessionId, nowSec, ttlSecs }) {
  return store.withExclusiveLock(`lease:${ORIGIN_LEASE_KEY}`, async () => {
    let prev = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const existing = prev == null ? null : JSON.parse(prev);
      const active = isOpenLeaseActive(existing, nowSec, ttlSecs);
      const nextLease = active
        ? {
          openId: existing.openId,
          startedAtSec: existing.startedAtSec,
          lastActiveAtSec: Math.max(existing.lastActiveAtSec, nowSec),
        }
        : { openId: sessionId, startedAtSec: nowSec, lastActiveAtSec: nowSec };
      const status = await store.saveAppOpenLease(ORIGIN_LEASE_KEY, prev, JSON.stringify(nextLease));
      if (status === PinPersistenceStatus.Unavailable) {
        return { status, openId: sessionId };
      }
      if (status === PinPersistenceStatus.Saved) {
        return { status, openId: nextLease.openId };
      }
      prev = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
    }
    return { status: PinPersistenceStatus.Retry, openId: sessionId };
  });
}

// Keep storage locks strictly local to short CAS checks so hung network requests cannot stall other tabs.
async function persistMonotonicPin({
  store,
  deploymentId,
  previousText,
  nextPin,
  transport,
  genesis,
  verifyingKeys,
  blobCredential,
  anchor,
  nowSec,
  bootstrapSth,
  initialResult,
}) {
  let workingResult = initialResult;
  let workingPin = nextPin;
  let expectedPrev = previousText;

  try {
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const step = await store.withExclusiveLock(`pin:${deploymentId}`, async () => {
        const candidateText = serializePin(workingPin);
        const status = await store.savePin(deploymentId, expectedPrev, candidateText);
        if (status !== PinPersistenceStatus.Retry) {
          return { done: true, status, pin: workingPin, result: workingResult, storedText: status === PinPersistenceStatus.Saved ? candidateText : expectedPrev };
        }
        const concurrentText = await store.readPin(deploymentId);
        return { done: false, concurrentText, concurrentPin: loadStrictPin(concurrentText) };
      });

      if (step.done) {
        return step;
      }

      const { concurrentText, concurrentPin } = step;
      if (!concurrentPin) {
        expectedPrev = null;
        continue;
      }

      if (concurrentPin.treeSize > workingPin.treeSize) {
        const tempState = V2ClientState.fromGenesis(genesis, verifyingKeys);
        let caughtUp;
        try {
          caughtUp = await syncStateLog({
            transport,
            pin: concurrentPin,
            state: tempState,
            anchor,
            verifyingKeys,
            blobCredential,
            bootstrapSth,
            nowSecs: nowSec,
            ownership: StateOwnership.DisposeSupersededState,
          });
        } catch (err) {
          tempState.free();
          throw err;
        }
        if (workingResult?.state && workingResult.state !== caughtUp.state && workingResult !== initialResult) {
          workingResult.state.free();
        }
        workingResult = caughtUp;
        workingPin = caughtUp.pin;
        expectedPrev = concurrentText;
      } else if (concurrentPin.treeSize === workingPin.treeSize) {
        if (!equalBytes(concurrentPin.rootHash, workingPin.rootHash)) {
          throw new V2AuditAlarm(
            AuditAlarmKind.AuditCheckpointMismatch,
            { rawCheckpoint: workingResult.rawCheckpoint, localSize: concurrentPin.treeSize, localRoot: concurrentPin.rootHash },
            'Concurrent pin root diverges at same size',
          );
        }
        return {
          status: PinPersistenceStatus.Saved,
          pin: concurrentPin,
          result: workingResult,
          storedText: concurrentText,
        };
      } else {
        workingPin = verifyClientSync(concurrentPin, {
          state: workingResult.state,
          rawCheckpoint: workingResult.rawCheckpoint,
          anchor,
          nowSecs: nowSec,
          bootstrapSth,
        });
        expectedPrev = concurrentText;
      }
    }

    return {
      status: PinPersistenceStatus.Retry,
      pin: workingPin,
      result: workingResult,
      storedText: expectedPrev,
    };
  } catch (err) {
    if (workingResult !== initialResult) {
      workingResult?.state?.free?.();
    }
    throw err;
  }
}

export async function bootV2Session({
  config: rawConfig,
  store,
  transport,
  nowSec,
  clock = null,
  sessionId,
  openLeaseTtlSecs = DEFAULT_OPEN_LEASE_TTL_SECS,
  claimReservationTtlSecs = DEFAULT_CLAIM_RESERVATION_TTL_SECS,
  claimReservationRenewIntervalMs = null,
  maxWasmTrapRetries = DEFAULT_MAX_WASM_TRAP_RETRIES,
  wasmTrapBackoffSecs = DEFAULT_WASM_TRAP_BACKOFF_SECS,
  artifacts,
  verifyingKeys,
  blobCredential,
  bootstrapSth,
  fetchBootstrap = defaultStaticFetchBootstrap,
  allowReonboard = false,
  mode = RolloverMode.Standard,
  claimPersonaImpl = claimPersona,
  onAlarm = () => {},
  onPostureChange = () => {},
}) {
  if (!store) throw new Error('Persistent pin store is required');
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

  const config = isParsedV2Config(rawConfig) ? rawConfig : parseV2CommunityConfig(rawConfig);
  const anchor = toClientTrustAnchor(config);
  const speccheckResult = await probeWebCryptoSpeccheck();
  const storagePersistence = await store.requestPersistentStorage();
  const proverArtifacts = artifacts ?? toProverArtifacts(config);

  let storedAlarm = loadStoredAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
  let storedPinText = await store.readPin(config.deploymentId);
  let pin = loadStrictPin(storedPinText);
  let storedProgressText = await store.readProgress(config.deploymentId);
  let progress = loadStrictProgress(storedProgressText);
  const pinWasMissing = pin === null;

  const lease = await resolveSharedOpenLease({
    store,
    sessionId,
    nowSec,
    ttlSecs: openLeaseTtlSecs,
  });
  let effectiveOpenId = lease.openId;
  let sessionNowSec = nowSec;

  function resolveActionNowSec(explicitNowSec) {
    if (explicitNowSec !== undefined && explicitNowSec !== null) {
      requireValidClock(explicitNowSec);
      if (explicitNowSec > sessionNowSec) {
        sessionNowSec = explicitNowSec;
      }
      return explicitNowSec;
    }
    if (typeof clock === 'function') {
      const liveNowSec = clock();
      requireValidClock(liveNowSec);
      if (liveNowSec > sessionNowSec) {
        sessionNowSec = liveNowSec;
      }
      return liveNowSec;
    }
    return sessionNowSec;
  }

  async function refreshOpenLease(atSec = resolveActionNowSec()) {
    requireValidClock(atSec);
    if (atSec > sessionNowSec) {
      sessionNowSec = atSec;
    }
    await store.withExclusiveLock(`lease:${ORIGIN_LEASE_KEY}`, async () => {
      let prev = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
      for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
        const existing = prev == null ? null : JSON.parse(prev);
        const action = classifyLeaseRefresh(existing, atSec, openLeaseTtlSecs);
        if (action === LeaseRefreshAction.AdoptNewer) {
          // Never roll back or replace another tab's lease whose lastActiveAtSec is ahead of our clock.
          effectiveOpenId = existing.openId;
          if (existing.lastActiveAtSec > sessionNowSec) {
            sessionNowSec = existing.lastActiveAtSec;
          }
          return;
        }
        const active = action === LeaseRefreshAction.ExtendActive;
        const nextOpenId = active
          ? existing.openId
          : (existing?.openId === effectiveOpenId ? `${sessionId}:${atSec}` : sessionId);
        const nextLease = active
          ? {
            openId: nextOpenId,
            startedAtSec: existing.startedAtSec,
            lastActiveAtSec: Math.max(existing?.lastActiveAtSec ?? 0, atSec),
          }
          : {
            openId: nextOpenId,
            startedAtSec: atSec,
            lastActiveAtSec: atSec,
          };
        const status = await store.saveAppOpenLease(ORIGIN_LEASE_KEY, prev, JSON.stringify(nextLease));
        if (status === PinPersistenceStatus.Saved) {
          effectiveOpenId = nextOpenId;
          return;
        }
        if (status === PinPersistenceStatus.Unavailable) {
          return;
        }
        prev = await store.readAppOpenLease(ORIGIN_LEASE_KEY);
      }
    });
  }

  // Enforce a single origin-wide binding across web origin so swapping anchor.origin + deploymentId cannot reset pins or escape alarms.
  const rawBinding = await store.readOriginBinding(ORIGIN_BINDING_KEY);
  const expectedBinding = JSON.stringify({
    deploymentId: config.deploymentId,
    genesisHash: config.genesisHash,
    anchorOrigin: config.anchor.origin,
  });
  let originMismatchAlarm = null;
  if (!storedAlarm) {
    if (rawBinding == null) {
      await store.saveOriginBinding(ORIGIN_BINDING_KEY, null, expectedBinding);
    } else if (rawBinding !== expectedBinding && !allowReonboard) {
      originMismatchAlarm = new V2AuditAlarm(
        AuditAlarmKind.AuditCheckpointMismatch,
        { localSize: pin?.treeSize ?? 0n, localRoot: pin?.rootHash ?? new Uint8Array(32) },
        'Origin binding mismatch: community identity or genesis changed without explicit re-onboarding',
      );
    } else if (rawBinding !== expectedBinding && allowReonboard) {
      await store.saveOriginBinding(ORIGIN_BINDING_KEY, rawBinding, expectedBinding);
    }
  }

  // Pre-flight transport check BEFORE any Coordinator request so Ohttp/Tor configs or previously
  // observed governance SetTransport policies never leak client IP via Direct HTTP on returning boots.
  const persistedTransport = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);
  const configRequiredTransport = config.transport !== V2TransportMode.Direct
    ? config.transport
    : config.genesis.transport_mode;
  const preflightRequiredTransport = configRequiredTransport !== V2TransportMode.Direct
    ? configRequiredTransport
    : (persistedTransport && persistedTransport !== V2TransportMode.Direct ? persistedTransport : V2TransportMode.Direct);
  let transportMismatch = preflightRequiredTransport !== V2TransportMode.Direct
    ? { required: preflightRequiredTransport, actual: V2TransportMode.Direct }
    : null;

  async function persistObservedTransportPolicy(modeValue) {
    if (!modeValue || modeValue === V2TransportMode.Direct) return;
    await store.withExclusiveLock(`transport:${ORIGIN_TRANSPORT_POLICY_KEY}`, async () => {
      let prev = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);
      for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
        if (prev === modeValue) return;
        const status = await store.saveOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY, prev, modeValue);
        if (status === PinPersistenceStatus.Saved || status === PinPersistenceStatus.Unavailable) return;
        prev = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);
      }
    });
  }

  let syncResult = null;
  let syncError = null;
  let pinStatus = lease.status === PinPersistenceStatus.Saved ? PinPersistenceStatus.Saved : lease.status;
  let lastVerifiedAt = null;
  let hasSyncedState = false;
  let consecutiveWasmTraps = 0;
  let nextTrapRetryAfterSec = null;
  let wasmTrapState = WasmTrapState.None;
  let posture = null;

  function notifyPosture() {
    if (!posture) return;
    try {
      onPostureChange(structuredClone(posture));
    } catch {
      // UI posture listeners must never disrupt fail-closed session transitions.
    }
  }

  function recomputePosture({ notify = true } = {}) {
    posture = evaluateSessionPosture({
      config,
      speccheckResult,
      syncError,
      persistedAlarm: storedAlarm,
      pinStatus,
      pinWasMissing,
      transportMismatch,
      storagePersistence,
      hasSyncedState,
      lastVerifiedAt,
      wasmTrapState,
    });
    if (notify) {
      notifyPosture();
    }
    return posture;
  }

  function resetWasmTrapTracking() {
    consecutiveWasmTraps = 0;
    nextTrapRetryAfterSec = null;
    wasmTrapState = WasmTrapState.None;
  }

  function recordWasmTrapFailure(trapErr, atSec, { poisonedState = null } = {}) {
    consecutiveWasmTraps += 1;
    if (poisonedState && syncResult?.state === poisonedState) {
      syncResult = null;
      retireState(poisonedState);
      flushRetiredStates();
      hasSyncedState = false;
    }
    if (consecutiveWasmTraps >= maxWasmTrapRetries) {
      wasmTrapState = WasmTrapState.Exhausted;
      nextTrapRetryAfterSec = null;
    } else {
      wasmTrapState = WasmTrapState.Recoverable;
      const backoff = wasmTrapBackoffSecs * (2 ** (consecutiveWasmTraps - 1));
      nextTrapRetryAfterSec = atSec + backoff;
    }
    syncError = trapErr;
  }

  async function recordAuditAlarm(err) {
    const evidenceRecord = {
      kind: err.kind,
      message: err.message,
      deploymentId: config.deploymentId,
      anchorOrigin: config.anchor.origin,
      rawCheckpoint: err.evidence?.rawCheckpoint ?? null,
      localSize: err.evidence?.localSize != null ? String(err.evidence.localSize) : null,
      localRoot: err.evidence?.localRoot ? Array.from(err.evidence.localRoot) : null,
      recordedAtSec: resolveActionNowSec(),
    };
    const encoded = JSON.stringify(evidenceRecord);
    const prevRaw = await store.readAlarm(ORIGIN_ALARM_KEY);
    await store.saveAlarm(ORIGIN_ALARM_KEY, prevRaw, encoded);
    storedAlarm = evidenceRecord;
    // Recompute and notify posture BEFORE awaiting bootstrap mirror fetch so UI redraws immediately.
    recomputePosture();
    try {
      onAlarm(structuredClone(evidenceRecord));
    } catch {
      // Alarm broadcast listeners must never prevent fail-closed halting.
    }
    try {
      await fetchBootstrap(config.bootstrapUrl);
    } catch {
      // Fail closed regardless of bootstrap mirror availability when compromise is already detected.
    }
  }

  if (originMismatchAlarm) {
    syncError = originMismatchAlarm;
    await recordAuditAlarm(originMismatchAlarm);
  } else if (!storedAlarm && !transportMismatch && pinStatus === PinPersistenceStatus.Saved) {
    storedPinText = await store.readPin(config.deploymentId);
    pin = loadStrictPin(storedPinText);
    const fOrOriginChanged = pin !== null && (
      pin.origin !== anchor.origin
      || !equalBytes(pin.coordPk, anchor.coordPk)
    );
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
      const res = await bootstrapAndSync({
        transport,
        genesis: config.genesis,
        anchor,
        pin,
        verifyingKeys,
        blobCredential,
        bootstrapSth: effectiveBootstrapSth ?? null,
        nowSecs: nowSec,
      });
      if (res.state.transportMode !== V2TransportMode.Direct) {
        transportMismatch = { required: res.state.transportMode, actual: V2TransportMode.Direct };
        await persistObservedTransportPolicy(res.state.transportMode);
      }
      let saved;
      try {
        saved = await persistMonotonicPin({
          store,
          deploymentId: config.deploymentId,
          previousText: storedPinText,
          nextPin: res.pin,
          transport,
          genesis: config.genesis,
          verifyingKeys,
          blobCredential,
          anchor,
          nowSec,
          bootstrapSth: effectiveBootstrapSth ?? null,
          initialResult: res,
        });
      } catch (persistErr) {
        res.state?.free?.();
        throw persistErr;
      }
      if (res.state && res.state !== saved.result.state) {
        res.state.free();
      }
      syncResult = saved.result;
      pinStatus = saved.status;
      pin = saved.pin;
      storedPinText = saved.storedText;
      hasSyncedState = true;
      if (pinStatus === PinPersistenceStatus.Saved && !transportMismatch) {
        lastVerifiedAt = nowSec;
      }
      resetWasmTrapTracking();
    } catch (err) {
      syncError = err;
      if (err instanceof V2AuditAlarm) {
        await recordAuditAlarm(err);
      } else if (err instanceof WasmTrapResetError) {
        recordWasmTrapFailure(err, nowSec);
      }
    }
  }

  recomputePosture({ notify: false });

  function requireReady() {
    if (posture.gate !== SessionGate.Ready || !syncResult) {
      const topBanner = posture.banners[0]?.message ?? 'Session is halted or not synced';
      throw new Error(`Session not ready (${posture.gate}): ${topBanner}`);
    }
  }

  function applyExternalAlarm(alarmRecord) {
    if (!alarmRecord || typeof alarmRecord !== 'object' || typeof alarmRecord.kind !== 'string') {
      throw new TypeError('Expected valid alarm record');
    }
    storedAlarm = structuredClone(alarmRecord);
    const prev = syncResult?.state ?? null;
    syncResult = null;
    if (prev) retireState(prev);
    flushRetiredStates();
    recomputePosture();
    return structuredClone(posture);
  }

  async function requireReadyNotExternallyHalted() {
    requireReady();
    const persistedExternalAlarm = loadStoredAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
    if (persistedExternalAlarm) {
      applyExternalAlarm(persistedExternalAlarm);
      requireReady();
    }
  }

  let inFlightStateLeases = 0;
  const retiredStates = new Set();

  function flushRetiredStates() {
    if (inFlightStateLeases > 0 || retiredStates.size === 0) return;
    for (const stale of retiredStates) {
      if (stale !== syncResult?.state) {
        stale.free();
      }
    }
    retiredStates.clear();
  }

  function retireState(state) {
    if (!state || state === syncResult?.state) return;
    if (inFlightStateLeases === 0) {
      state.free();
      return;
    }
    retiredStates.add(state);
  }

  async function withStateLease(fn) {
    await requireReadyNotExternallyHalted();
    const leasedState = syncResult.state;
    inFlightStateLeases += 1;
    try {
      return await fn(leasedState);
    } finally {
      inFlightStateLeases -= 1;
      flushRetiredStates();
    }
  }

  async function updateProgress(mutator) {
    return store.withExclusiveLock(`progress:${config.deploymentId}`, async () => {
      let expectedPrev = await store.readProgress(config.deploymentId);
      let base = loadStrictProgress(expectedPrev);

      for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
        const candidate = normalizeProgress(mutator(base));
        const nextText = JSON.stringify(candidate);
        const status = await store.saveProgress(config.deploymentId, expectedPrev, nextText);
        if (status === PinPersistenceStatus.Unavailable) {
          posture = evaluateSessionPosture({
            config,
            speccheckResult,
            syncError,
            persistedAlarm: storedAlarm,
            pinStatus: PinPersistenceStatus.Unavailable,
            pinWasMissing,
            transportMismatch,
            storagePersistence,
            hasSyncedState,
            lastVerifiedAt,
            wasmTrapState,
          });
          notifyPosture();
          throw new Error('Strict storage unavailable while recording rollover progress');
        }
        if (status === PinPersistenceStatus.Saved) {
          progress = candidate;
          storedProgressText = nextText;
          return structuredClone(progress);
        }
        expectedPrev = await store.readProgress(config.deploymentId);
        base = loadStrictProgress(expectedPrev);
      }

      throw new Error('Rollover progress CAS conflict persisted after retries');
    });
  }

  return {
    config,
    anchor,
    speccheckResult,
    getEffectiveOpenId: () => effectiveOpenId,
    getPosture: () => structuredClone(posture),
    getState: () => syncResult?.state ?? null,
    getPin: () => pin,
    getProgress: () => structuredClone(progress),
    dispose() {
      const prev = syncResult?.state ?? null;
      syncResult = null;
      if (prev) retireState(prev);
      flushRetiredStates();
    },

    haltFromExternalAlarm(alarmRecord) {
      return applyExternalAlarm(alarmRecord);
    },

    async sync(nextNowSec) {
      requireValidClock(nextNowSec, lastVerifiedAt);
      const persistedExternalAlarm = loadStoredAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));
      if (persistedExternalAlarm) {
        applyExternalAlarm(persistedExternalAlarm);
      }
      if (![SessionGate.Ready, SessionGate.NotSynced].includes(posture.gate)) {
        const topBanner = posture.banners[0]?.message ?? 'Session halted';
        throw new Error(`Session halted (${posture.gate}): ${topBanner}`);
      }
      if (nextTrapRetryAfterSec !== null && nextNowSec < nextTrapRetryAfterSec) {
        return structuredClone(posture);
      }
      await refreshOpenLease(nextNowSec);
      const currentBinding = await store.readOriginBinding(ORIGIN_BINDING_KEY);
      if (currentBinding !== null && currentBinding !== expectedBinding) {
        if (!allowReonboard) {
          const mismatchErr = new V2AuditAlarm(
            AuditAlarmKind.AuditCheckpointMismatch,
            { localSize: pin?.treeSize ?? 0n, localRoot: pin?.rootHash ?? new Uint8Array(32) },
            'Origin binding mismatch: community identity or genesis changed without explicit re-onboarding',
          );
          syncError = mismatchErr;
          await recordAuditAlarm(mismatchErr);
          recomputePosture();
          return structuredClone(posture);
        }
        const bindStatus = await store.saveOriginBinding(ORIGIN_BINDING_KEY, currentBinding, expectedBinding);
        if (bindStatus !== PinPersistenceStatus.Saved) {
          pinStatus = bindStatus;
          recomputePosture();
          return structuredClone(posture);
        }
      }
      storedPinText = await store.readPin(config.deploymentId);
      pin = loadStrictPin(storedPinText);
      const fOrOriginChanged = pin !== null && (
        pin.origin !== anchor.origin
        || !equalBytes(pin.coordPk, anchor.coordPk)
      );
      const previousState = syncResult?.state ?? null;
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
        let alignment;
        let staleStateTrap = null;
        try {
          alignment = classifyStatePinAlignment(previousState, pin);
        } catch (alignErr) {
          if (alignErr instanceof WasmTrapResetError) {
            staleStateTrap = alignErr;
            alignment = StatePinAlignment.Aligned;
          } else {
            throw alignErr;
          }
        }
        let res;
        switch (alignment) {
          case StatePinAlignment.NoInMemoryState:
            res = await bootstrapAndSync({
              transport,
              genesis: config.genesis,
              anchor,
              pin,
              verifyingKeys,
              blobCredential,
              bootstrapSth: effectiveBootstrapSth ?? null,
              nowSecs: nextNowSec,
            });
            break;
          case StatePinAlignment.StoredPinAhead: {
            // Another tab advanced the persisted pin for the same identity while this tab lagged behind.
            // Rebuild from genesis + persisted pin and verify that this tab's prior state is a consistent prefix.
            const previousPin = pinFromState(previousState);
            res = await bootstrapAndSync({
              transport,
              genesis: config.genesis,
              anchor,
              pin,
              verifyingKeys,
              blobCredential,
              bootstrapSth: effectiveBootstrapSth ?? null,
              nowSecs: nextNowSec,
            });
            try {
              verifyClientSync(previousPin, {
                state: res.state,
                rawCheckpoint: res.rawCheckpoint,
                anchor,
                nowSecs: nextNowSec,
                bootstrapSth: effectiveBootstrapSth ?? null,
              });
            } catch (prefixErr) {
              res.state?.free?.();
              throw prefixErr;
            }
            break;
          }
          case StatePinAlignment.Aligned:
          case StatePinAlignment.Divergent:
            inFlightStateLeases += 1;
            try {
              if (staleStateTrap) {
                throw staleStateTrap;
              }
              res = await syncStateLog({
                transport,
                anchor,
                pin,
                state: previousState,
                verifyingKeys,
                blobCredential,
                bootstrapSth: effectiveBootstrapSth ?? null,
                nowSecs: nextNowSec,
              });
            } catch (syncErr) {
              if (syncErr instanceof WasmTrapResetError) {
                consecutiveWasmTraps += 1;
                if (consecutiveWasmTraps >= maxWasmTrapRetries) {
                  throw syncErr;
                }
                // Rebuild protocol state cleanly from trusted genesis + persisted pin after a WASM trap reset.
                res = await bootstrapAndSync({
                  transport,
                  genesis: config.genesis,
                  anchor,
                  pin,
                  verifyingKeys,
                  blobCredential,
                  bootstrapSth: effectiveBootstrapSth ?? null,
                  nowSecs: nextNowSec,
                });
              } else {
                throw syncErr;
              }
            } finally {
              inFlightStateLeases -= 1;
            }
            break;
          default:
            throw new Error(`Unexpected state pin alignment: ${alignment}`);
        }
        if (res.state.transportMode !== V2TransportMode.Direct) {
          transportMismatch = { required: res.state.transportMode, actual: V2TransportMode.Direct };
          await persistObservedTransportPolicy(res.state.transportMode);
        }
        let saved;
        try {
          saved = await persistMonotonicPin({
            store,
            deploymentId: config.deploymentId,
            previousText: storedPinText,
            nextPin: res.pin,
            transport,
            genesis: config.genesis,
            verifyingKeys,
            blobCredential,
            anchor,
            nowSec: nextNowSec,
            bootstrapSth: effectiveBootstrapSth ?? null,
            initialResult: res,
          });
        } catch (persistErr) {
          if (res.state && res.state !== previousState) {
            retireState(res.state);
          }
          flushRetiredStates();
          throw persistErr;
        }
        syncResult = saved.result;
        if (res.state && res.state !== saved.result.state && res.state !== previousState) {
          retireState(res.state);
        }
        if (previousState && previousState !== saved.result.state) {
          retireState(previousState);
        }
        flushRetiredStates();
        pinStatus = saved.status;
        pin = saved.pin;
        storedPinText = saved.storedText;
        syncError = null;
        hasSyncedState = true;
        resetWasmTrapTracking();
        if (pinStatus === PinPersistenceStatus.Saved && !transportMismatch) {
          lastVerifiedAt = nextNowSec;
        }
      } catch (err) {
        syncError = err;
        if (err instanceof V2AuditAlarm) {
          await recordAuditAlarm(err);
        }
      }
      if (syncError instanceof WasmTrapResetError) {
        recordWasmTrapFailure(syncError, nextNowSec, { poisonedState: previousState });
      }

      recomputePosture();
      return structuredClone(posture);
    },

    async acknowledgeAndResetAlarm() {
      const currentRaw = await store.readAlarm(ORIGIN_ALARM_KEY);
      if (currentRaw === null) return structuredClone(posture);
      const evidence = loadStoredAlarm(currentRaw);
      const status = await store.clearAlarm(ORIGIN_ALARM_KEY, currentRaw);
      if (status !== PinPersistenceStatus.Saved) {
        throw new Error('Could not clear persisted alarm');
      }
      storedAlarm = null;
      syncError = null;
      resetWasmTrapTracking();
      recomputePosture();
      return { evidence, posture: structuredClone(posture) };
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
      if (currentNowSec > sessionNowSec) {
        sessionNowSec = currentNowSec;
      }
      const state = syncResult.state;
      let record = null;
      try {
        record = state.epochRecord(targetEpoch);
      } catch {
        return { step: RolloverStep.Idle, epoch: targetEpoch };
      }
      const leadSecs = Number(state.policy.open_epoch_lead_secs_min);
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
        sessionId: effectiveOpenId,
        nowSec: currentNowSec,
      });
    },

    async heartbeatOpenLease(nextNowSec) {
      await refreshOpenLease(nextNowSec);
    },

    async recordSealObserved(epoch, { nowSec: actionNowSec } = {}) {
      await requireReadyNotExternallyHalted();
      await refreshOpenLease(resolveActionNowSec(actionNowSec));
      const epochStr = String(epoch);
      return updateProgress(current => {
        if (current.sealObservedEpoch === epochStr) return current;
        return {
          ...current,
          sealObservedEpoch: epochStr,
          sealObservedSessionId: effectiveOpenId,
        };
      });
    },

    async recordJoin(epoch, { nowSec: actionNowSec } = {}) {
      await requireReadyNotExternallyHalted();
      await refreshOpenLease(resolveActionNowSec(actionNowSec));
      return updateProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.Join,
          epoch,
          mode,
          progress: current,
          sessionId: effectiveOpenId,
        });
        return {
          ...current,
          joinedEpoch: String(epoch),
          joinSessionId: effectiveOpenId,
        };
      });
    },

    async recordClaim(epoch, slot = 0, { modeOverride = mode, isZeroLeadEpoch = false, nowSec: actionNowSec } = {}) {
      await requireReadyNotExternallyHalted();
      const effectiveNow = resolveActionNowSec(actionNowSec);
      await refreshOpenLease(effectiveNow);
      return updateProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.Claim,
          epoch,
          slot,
          mode: modeOverride,
          isZeroLeadEpoch,
          progress: current,
          sessionId: effectiveOpenId,
          nowSec: effectiveNow,
        });
        const epochStr = String(epoch);
        const slotStr = String(slot);
        const nextPending = { ...current.pendingClaims };
        delete nextPending[`${epochStr}:${slotStr}`];
        return {
          ...current,
          pendingClaims: nextPending,
          claimedSlots: {
            ...current.claimedSlots,
            [`${epochStr}:${slotStr}`]: effectiveOpenId,
          },
        };
      });
    },

    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {
      requireReady();
      await refreshOpenLease(resolveActionNowSec(actionNowSec));
      if (typeof tickId !== 'string' || !tickId) throw new Error('Explicit tickId is required');
      if (!Number.isSafeInteger(totalPages) || totalPages < 1) {
        throw new Error('totalPages must be a positive integer');
      }
      if (!Number.isSafeInteger(pageIndex) || pageIndex < 0 || pageIndex >= totalPages) {
        throw new Error('pageIndex out of bounds for totalPages');
      }
      return updateProgress(current => {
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
      await requireReadyNotExternallyHalted();
      await refreshOpenLease(resolveActionNowSec(actionNowSec));
      return updateProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.PeerWrap,
          epoch,
          mode,
          progress: current,
          sessionId: effectiveOpenId,
          peerWrapCount: count,
        });
        const epochStr = String(epoch);
        const baseCount = current.peerWrapEpoch === epochStr && current.peerWrapSessionId === effectiveOpenId
          ? current.peerWrapsInSession
          : 0;
        return {
          ...current,
          peerWrapEpoch: epochStr,
          peerWrapSessionId: effectiveOpenId,
          peerWrapsInSession: baseCount + count,
        };
      });
    },

    async joinEpoch(options) {
      await requireReadyNotExternallyHalted();
      const targetEpoch = options.epoch;
      await this.recordJoin(targetEpoch, { nowSec: options.nowSec });
      try {
        return await withStateLease(state => joinEpoch({ transport, state, artifacts: proverArtifacts, ...options }));
      } catch (err) {
        const epochStr = String(targetEpoch);
        await updateProgress(current => {
          if (current.joinedEpoch !== epochStr || current.joinSessionId !== effectiveOpenId) {
            return current;
          }
          return { ...current, joinedEpoch: null, joinSessionId: null };
        });
        throw err;
      }
    },

    async claimPersona(options) {
      await requireReadyNotExternallyHalted();
      const targetEpoch = options.epoch;
      const slot = options.slot ?? 0;
      const modeOverride = options.modeOverride ?? mode;
      const effectiveNow = resolveActionNowSec(options.nowSec);
      let isZeroLeadEpoch = Boolean(options.isZeroLeadEpoch);
      try {
        isZeroLeadEpoch ||= Number(syncResult.state.policy.open_epoch_lead_secs_min) === 0;
      } catch {
        // Leave false when policy is unavailable.
      }
      // Reserve an expiring pending claim BEFORE proving/submitting so concurrent tabs serialize
      // cleanly without permanently burning the slot if the tab crashes mid-proof.
      await refreshOpenLease(effectiveNow);
      const claimKey = `${String(targetEpoch)}:${String(slot)}`;
      const reservationSessionId = effectiveOpenId;
      await updateProgress(current => {
        assertRolloverActionAllowed({
          action: RolloverAction.Claim,
          epoch: targetEpoch,
          slot,
          mode: modeOverride,
          isZeroLeadEpoch,
          progress: current,
          sessionId: reservationSessionId,
          nowSec: effectiveNow,
        });
        return {
          ...current,
          pendingClaims: {
            ...current.pendingClaims,
            [claimKey]: {
              sessionId: reservationSessionId,
              expiresAtSec: effectiveNow + claimReservationTtlSecs,
            },
          },
        };
      });

      let claimSettled = false;
      let activeRenewal = null;
      const renewIntervalMs = claimReservationRenewIntervalMs
        ?? Math.max(1_000, Math.floor((claimReservationTtlSecs * 1000) / 3));

      async function renewClaimReservation() {
        if (claimSettled) return;
        const renewNow = resolveActionNowSec();
        await refreshOpenLease(renewNow);
        await updateProgress(current => {
          if (claimSettled || current.claimedSlots[claimKey]) return current;
          const existing = current.pendingClaims[claimKey];
          if (!existing || existing.sessionId !== reservationSessionId) return current;
          const withoutSelf = { ...current.pendingClaims };
          delete withoutSelf[claimKey];
          assertRolloverActionAllowed({
            action: RolloverAction.Claim,
            epoch: targetEpoch,
            slot,
            mode: modeOverride,
            isZeroLeadEpoch,
            progress: { ...current, pendingClaims: withoutSelf },
            sessionId: reservationSessionId,
            nowSec: renewNow,
          });
          return {
            ...current,
            pendingClaims: {
              ...current.pendingClaims,
              [claimKey]: {
                sessionId: reservationSessionId,
                expiresAtSec: Math.max(existing.expiresAtSec, renewNow + claimReservationTtlSecs),
              },
            },
          };
        });
      }

      const renewTimer = renewIntervalMs > 0
        ? globalThis.setInterval(() => {
          if (claimSettled || activeRenewal) return;
          const run = renewClaimReservation()
            .catch(() => {})
            .finally(() => {
              if (activeRenewal === run) activeRenewal = null;
            });
          activeRenewal = run;
        }, renewIntervalMs)
        : null;
      renewTimer?.unref?.();

      async function stopRenewals() {
        claimSettled = true;
        if (renewTimer !== null) {
          globalThis.clearInterval(renewTimer);
        }
        if (activeRenewal) {
          await activeRenewal;
        }
      }

      const guardedTransport = {
        ...transport,
        async claimPersona(...args) {
          await requireReadyNotExternallyHalted();
          const submitNow = Math.max(effectiveNow, resolveActionNowSec());
          await refreshOpenLease(submitNow);
          // Re-check Multi-Handle Separation and rollover separation right before network submission
          // in case this tab froze past TTL and another tab claimed or reserved the sibling slot.
          await updateProgress(current => {
            const withoutSelf = { ...current.pendingClaims };
            delete withoutSelf[claimKey];
            assertRolloverActionAllowed({
              action: RolloverAction.Claim,
              epoch: targetEpoch,
              slot,
              mode: modeOverride,
              isZeroLeadEpoch,
              progress: { ...current, pendingClaims: withoutSelf },
              sessionId: reservationSessionId,
              nowSec: submitNow,
            });
            return {
              ...current,
              pendingClaims: {
                ...withoutSelf,
                [claimKey]: {
                  sessionId: reservationSessionId,
                  expiresAtSec: Math.max(current.pendingClaims[claimKey]?.expiresAtSec ?? 0, submitNow + claimReservationTtlSecs),
                },
              },
            };
          });
          return transport.claimPersona(...args);
        },
      };

      try {
        const claimed = await withStateLease(state => claimPersonaImpl({
          transport: guardedTransport,
          state,
          artifacts: proverArtifacts,
          ...options,
        }));
        await stopRenewals();
        const commitNow = Math.max(effectiveNow, resolveActionNowSec());
        await updateProgress(current => {
          const nextPending = { ...current.pendingClaims };
          delete nextPending[claimKey];
          assertRolloverActionAllowed({
            action: RolloverAction.Claim,
            epoch: targetEpoch,
            slot,
            mode: modeOverride,
            isZeroLeadEpoch,
            progress: { ...current, pendingClaims: nextPending },
            sessionId: reservationSessionId,
            nowSec: commitNow,
          });
          return {
            ...current,
            pendingClaims: nextPending,
            claimedSlots: {
              ...current.claimedSlots,
              [claimKey]: reservationSessionId,
            },
          };
        });
        return claimed;
      } catch (err) {
        await stopRenewals();
        await updateProgress(current => {
          if (current.pendingClaims[claimKey]?.sessionId !== reservationSessionId) return current;
          const nextPending = { ...current.pendingClaims };
          delete nextPending[claimKey];
          return { ...current, pendingClaims: nextPending };
        });
        throw err;
      }
    },

    publishPersonaName(options) {
      requireReady();
      return withStateLease(state => publishPersonaName({ transport, state, ...options }));
    },

    async fetchWrapForClaim(options) {
      requireReady();
      const tickId = options.tickId;
      const onProgress = options.onProgress;
      const resumed = progress.wrapProgress && progress.wrapProgress.tickId === tickId
        ? structuredClone(progress.wrapProgress)
        : options.progress;
      return withStateLease(state => fetchWrapForClaim({
        transport,
        state,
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

    async uploadMemberWrapBatch(options) {
      requireReady();
      const count = Array.isArray(options.claimSeqs)
        ? options.claimSeqs.length
        : (Array.isArray(options.records) ? options.records.length : 0);
      if (count < 1) {
        throw new Error('Member batch must contain one to three wraps');
      }
      await this.recordPeerWraps(options.epoch, count, { nowSec: options.nowSec });
      return withStateLease(state => uploadMemberWrapBatch({ transport, state, artifacts: proverArtifacts, ...options }));
    },

    postContent(kind, options) {
      requireReady();
      return withStateLease(state => postContent(kind, { transport, state, artifacts: proverArtifacts, ...options }));
    },

    votePoll(options) {
      requireReady();
      return withStateLease(state => votePoll({ transport, state, artifacts: proverArtifacts, ...options }));
    },
  };
}
