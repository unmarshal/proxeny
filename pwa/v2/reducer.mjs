import { V2TransportMode } from '../../sdk/v2/config.mjs';
import { V2AuditAlarm } from '../../sdk/v2/state.mjs';
import { WasmTrapResetError } from '../../sdk/v2/wasm.mjs';
import { evaluateSessionPosture, SessionGate, WasmTrapState } from './alarm.mjs';
import { PinPersistenceStatus } from './storage.mjs';

export const BASE_PROTOCOL_VERSION = 2;
export const DEFAULT_OPEN_LEASE_TTL_SECS = 300;
export const OPEN_LEASE_CLOCK_SKEW_SECS = 60;
export const DEFAULT_MAX_WASM_TRAP_RETRIES = 3;
export const DEFAULT_WASM_TRAP_BACKOFF_SECS = 5;

/** Explicit lifecycle phase for a single-active-tab v2 client session (mirrors specs/ClientSession.tla). */
export const TabPhase = Object.freeze({
  Parked: 'parked',
  Booting: 'booting',
  Ready: 'ready',
  Offline: 'offline',
  InClaim: 'in_claim',
  PostingClaim: 'posting_claim',
  HaltedCompromise: 'halted_compromise',
  HaltedTransport: 'halted_transport',
  HaltedStorage: 'halted_storage',
  HaltedTrust: 'halted_trust',
  HaltedRuntime: 'halted_runtime',
});

/** Orthogonal submission sub-state so gate updates can never erase an active claim/join POST. */
export const ClaimPhase = Object.freeze({
  Idle: 'idle',
  Proving: 'proving',
  Posting: 'posting',
});

export const PinPresence = Object.freeze({
  Present: 'present',
  Missing: 'missing',
});

export const SyncLifecycle = Object.freeze({
  Unsynced: 'unsynced',
  Synced: 'synced',
});

export const YieldState = Object.freeze({
  None: 'none',
  DeferredUntilPostSettles: 'deferred_until_post_settles',
});

export const SessionEventKind = Object.freeze({
  YieldRequested: 'yield_requested',
  FencedOut: 'fenced_out',
  BootPreflightEvaluated: 'boot_preflight_evaluated',
  SyncSucceeded: 'sync_succeeded',
  SyncFailed: 'sync_failed',
  ClaimProofStarted: 'claim_proof_started',
  ClaimPersistedAndPosting: 'claim_persisted_and_posting',
  ClaimSettled: 'claim_settled',
  StorageUnavailable: 'storage_unavailable',
  ExternalAlarmObserved: 'external_alarm_observed',
  AlarmAcknowledged: 'alarm_acknowledged',
});

const KNOWN_EVENTS = new Set(Object.values(SessionEventKind));

/**
 * Explicit phase -> allowed event transition table (mirrors specs/ClientSession.tla).
 * Any known event outside a phase's allowed set is a safe no-op (guaranteeing HaltedIsFinal
 * and parked isolation without scattered boolean guards).
 */
export const ALLOWED_TRANSITIONS = Object.freeze({
  [TabPhase.Parked]: new Set([
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.Booting]: new Set([
    SessionEventKind.YieldRequested,
    SessionEventKind.FencedOut,
    SessionEventKind.BootPreflightEvaluated,
    SessionEventKind.SyncSucceeded,
    SessionEventKind.SyncFailed,
    SessionEventKind.StorageUnavailable,
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.Ready]: new Set([
    SessionEventKind.YieldRequested,
    SessionEventKind.FencedOut,
    SessionEventKind.SyncSucceeded,
    SessionEventKind.SyncFailed,
    SessionEventKind.ClaimProofStarted,
    SessionEventKind.ClaimPersistedAndPosting,
    SessionEventKind.StorageUnavailable,
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.Offline]: new Set([
    SessionEventKind.YieldRequested,
    SessionEventKind.FencedOut,
    SessionEventKind.SyncSucceeded,
    SessionEventKind.SyncFailed,
    SessionEventKind.StorageUnavailable,
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.InClaim]: new Set([
    SessionEventKind.YieldRequested,
    SessionEventKind.FencedOut,
    SessionEventKind.SyncSucceeded,
    SessionEventKind.SyncFailed,
    SessionEventKind.ClaimPersistedAndPosting,
    SessionEventKind.ClaimSettled,
    SessionEventKind.StorageUnavailable,
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.PostingClaim]: new Set([
    SessionEventKind.YieldRequested,
    SessionEventKind.FencedOut,
    SessionEventKind.SyncSucceeded,
    SessionEventKind.SyncFailed,
    SessionEventKind.ClaimSettled,
    SessionEventKind.StorageUnavailable,
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.HaltedCompromise]: new Set([
    SessionEventKind.AlarmAcknowledged,
  ]),
  [TabPhase.HaltedTransport]: new Set([
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.HaltedStorage]: new Set([
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.HaltedTrust]: new Set([
    SessionEventKind.ExternalAlarmObserved,
  ]),
  [TabPhase.HaltedRuntime]: new Set([
    SessionEventKind.ExternalAlarmObserved,
  ]),
});

export const SessionEffectKind = Object.freeze({
  ReleaseLock: 'release_lock',
  AbortTenure: 'abort_tenure',
  StopTimers: 'stop_timers',
  NotifyAlarm: 'notify_alarm',
});

export const LeaseResolutionKind = Object.freeze({
  AdoptActive: 'adopt_active',
  AdoptNewerClock: 'adopt_newer_clock',
  StartFresh: 'start_fresh',
});

export function isValidOpenLease(existing) {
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

/**
 * Pure single-writer app-open lease resolution.
 * Within bounded backward clock skew (`<= maxBackwardSkewSecs`, matching specs/ClientSession.tla
 * `LeaseMonotonic`) and on all active-tab refreshes (`allowBackwardReset = false`), never rolls
 * `lastActiveAtSec` backwards; cold boots beyond `maxBackwardSkewSecs` reset cleanly to a fresh open.
 */
export function resolveAppOpenLease({
  existing,
  nowSec,
  ttlSecs = DEFAULT_OPEN_LEASE_TTL_SECS,
  sessionId,
  currentOpenId = null,
  allowBackwardReset = false,
  maxBackwardSkewSecs = OPEN_LEASE_CLOCK_SKEW_SECS,
}) {
  if (isValidOpenLease(existing) && existing.lastActiveAtSec > nowSec) {
    if (!allowBackwardReset || nowSec + maxBackwardSkewSecs >= existing.lastActiveAtSec) {
      return {
        kind: LeaseResolutionKind.AdoptNewerClock,
        lease: {
          openId: existing.openId,
          startedAtSec: existing.startedAtSec,
          lastActiveAtSec: existing.lastActiveAtSec,
        },
        shouldWrite: false,
      };
    }
  }
  if (isOpenLeaseActive(existing, nowSec, ttlSecs, maxBackwardSkewSecs)) {
    const nextLastActive = Math.max(existing.lastActiveAtSec, nowSec);
    return {
      kind: LeaseResolutionKind.AdoptActive,
      lease: {
        openId: existing.openId,
        startedAtSec: existing.startedAtSec,
        lastActiveAtSec: nextLastActive,
      },
      shouldWrite: nextLastActive !== existing.lastActiveAtSec,
    };
  }
  const freshOpenId = existing?.openId === currentOpenId ? `${sessionId}:${nowSec}` : sessionId;
  return {
    kind: LeaseResolutionKind.StartFresh,
    lease: {
      openId: freshOpenId,
      startedAtSec: nowSec,
      lastActiveAtSec: nowSec,
    },
    shouldWrite: true,
  };
}

/** Pure helper: projects orthogonal (SessionGate, ClaimPhase) to canonical TabPhase. */
export function phaseFromGate(gate, claimPhase = ClaimPhase.Idle) {
  switch (gate) {
    case SessionGate.Parked:
      return TabPhase.Parked;
    case SessionGate.HaltedCompromise:
      return TabPhase.HaltedCompromise;
    case SessionGate.HaltedTransportPolicy:
      return TabPhase.HaltedTransport;
    case SessionGate.HaltedPinUnavailable:
      return TabPhase.HaltedStorage;
    case SessionGate.HaltedTrustFailure:
      return TabPhase.HaltedTrust;
    case SessionGate.HaltedRuntimeFault:
      return TabPhase.HaltedRuntime;
    case SessionGate.NotSynced:
      if (claimPhase === ClaimPhase.Posting) return TabPhase.PostingClaim;
      if (claimPhase === ClaimPhase.Proving) return TabPhase.InClaim;
      return TabPhase.Offline;
    case SessionGate.Ready:
      if (claimPhase === ClaimPhase.Posting) return TabPhase.PostingClaim;
      if (claimPhase === ClaimPhase.Proving) return TabPhase.InClaim;
      return TabPhase.Ready;
    default:
      return TabPhase.HaltedTrust;
  }
}

export function isYieldablePhase(phase, claimPhase = ClaimPhase.Idle) {
  if (claimPhase === ClaimPhase.Posting || phase === TabPhase.PostingClaim) {
    return false;
  }
  return [
    TabPhase.Booting,
    TabPhase.Ready,
    TabPhase.Offline,
    TabPhase.InClaim,
  ].includes(phase);
}

export function isHaltedPhase(phase) {
  return [
    TabPhase.HaltedCompromise,
    TabPhase.HaltedTransport,
    TabPhase.HaltedStorage,
    TabPhase.HaltedTrust,
    TabPhase.HaltedRuntime,
  ].includes(phase);
}

export function createInitialSessionState({
  config,
  speccheckResult = null,
  storagePersistence = null,
  pinPresence = PinPresence.Present,
  persistedAlarm = null,
  pinStatus = PinPersistenceStatus.Saved,
  transportMismatch = null,
  maxWasmTrapRetries = DEFAULT_MAX_WASM_TRAP_RETRIES,
  wasmTrapBackoffSecs = DEFAULT_WASM_TRAP_BACKOFF_SECS,
  openId = null,
  pendingClaimCount = 0,
}) {
  const base = {
    config,
    speccheckResult,
    storagePersistence,
    pinPresence,
    persistedAlarm,
    pinStatus,
    transportMismatch,
    syncError: null,
    syncLifecycle: SyncLifecycle.Unsynced,
    lastVerifiedAt: null,
    openId,
    pendingClaimCount,
    claimSlot: null,
    claimPhase: ClaimPhase.Idle,
    yieldState: YieldState.None,
    consecutiveWasmTraps: 0,
    nextTrapRetryAfterSec: null,
    wasmTrapState: WasmTrapState.None,
    maxWasmTrapRetries,
    wasmTrapBackoffSecs,
    phase: TabPhase.Booting,
    posture: null,
  };
  return withEvaluatedPosture(base, { initialBooting: true });
}

function withEvaluatedPosture(state, { initialBooting = false } = {}) {
  if (state.phase === TabPhase.Parked) {
    return {
      ...state,
      claimPhase: ClaimPhase.Idle,
      claimSlot: null,
      yieldState: YieldState.None,
      posture: {
        gate: SessionGate.Parked,
        banners: [{
          kind: 'parked_other_tab',
          severity: 'info',
          message: 'This community is open in another tab. Close the other tab or click "Use here" to switch.',
        }],
        alarmEvidence: null,
        lastVerifiedAt: state.lastVerifiedAt,
      },
    };
  }
  const posture = evaluateSessionPosture({
    config: state.config,
    speccheckResult: state.speccheckResult,
    syncError: state.syncError,
    persistedAlarm: state.persistedAlarm,
    pinStatus: state.pinStatus,
    pinWasMissing: state.pinPresence === PinPresence.Missing,
    transportMismatch: state.transportMismatch,
    storagePersistence: state.storagePersistence,
    hasSyncedState: state.syncLifecycle === SyncLifecycle.Synced,
    lastVerifiedAt: state.lastVerifiedAt,
    wasmTrapState: state.wasmTrapState,
    pendingClaimCount: state.pendingClaimCount,
  });
  const nextPhase = initialBooting && posture.gate === SessionGate.NotSynced
    ? TabPhase.Booting
    : phaseFromGate(posture.gate, state.claimPhase);
  const halted = isHaltedPhase(nextPhase);
  return {
    ...state,
    phase: nextPhase,
    claimPhase: halted ? ClaimPhase.Idle : state.claimPhase,
    claimSlot: halted ? null : state.claimSlot,
    yieldState: halted ? YieldState.None : state.yieldState,
    posture,
  };
}

/**
 * Pure session state-machine reducer: `(state, event) -> { state, effects }`.
 * Guarded by explicit `ALLOWED_TRANSITIONS` table (mirrors specs/ClientSession.tla).
 */
export function reduceSession(state, event) {
  const effects = [];
  if (!KNOWN_EVENTS.has(event?.type)) {
    throw new Error(`Unknown session event type: ${event?.type}`);
  }
  const allowed = ALLOWED_TRANSITIONS[state.phase];
  if (!allowed || !allowed.has(event.type)) {
    return { state, effects };
  }

  switch (event.type) {
    case SessionEventKind.AlarmAcknowledged: {
      const next = withEvaluatedPosture({
        ...state,
        phase: TabPhase.Offline,
        persistedAlarm: null,
        syncError: null,
        claimSlot: null,
        claimPhase: ClaimPhase.Idle,
        yieldState: YieldState.None,
        consecutiveWasmTraps: 0,
        nextTrapRetryAfterSec: null,
        wasmTrapState: WasmTrapState.None,
      });
      return { state: next, effects };
    }

    case SessionEventKind.FencedOut: {
      const next = withEvaluatedPosture({
        ...state,
        phase: TabPhase.Parked,
        claimPhase: ClaimPhase.Idle,
        claimSlot: null,
        yieldState: YieldState.None,
        syncLifecycle: SyncLifecycle.Unsynced,
      });
      effects.push({ type: SessionEffectKind.AbortTenure });
      effects.push({ type: SessionEffectKind.StopTimers });
      effects.push({ type: SessionEffectKind.ReleaseLock });
      return { state: next, effects };
    }

    case SessionEventKind.YieldRequested: {
      if (state.claimPhase === ClaimPhase.Posting) {
        // Never release the Web Lock while a claim/join HTTP POST is in flight; yield once it settles.
        return { state: { ...state, yieldState: YieldState.DeferredUntilPostSettles }, effects };
      }
      if (!isYieldablePhase(state.phase, state.claimPhase)) {
        return { state, effects };
      }
      const next = withEvaluatedPosture({
        ...state,
        phase: TabPhase.Parked,
        claimPhase: ClaimPhase.Idle,
        claimSlot: null,
        yieldState: YieldState.None,
        syncLifecycle: SyncLifecycle.Unsynced,
      });
      effects.push({ type: SessionEffectKind.AbortTenure });
      effects.push({ type: SessionEffectKind.StopTimers });
      effects.push({ type: SessionEffectKind.ReleaseLock });
      return { state: next, effects };
    }

    case SessionEventKind.BootPreflightEvaluated: {
      const next = withEvaluatedPosture({
        ...state,
        persistedAlarm: event.persistedAlarm ?? state.persistedAlarm,
        pinStatus: event.pinStatus ?? state.pinStatus,
        transportMismatch: event.transportMismatch ?? state.transportMismatch,
        syncError: event.syncError ?? state.syncError,
        openId: event.openId ?? state.openId,
      });
      if (isHaltedPhase(next.phase)) {
        effects.push({ type: SessionEffectKind.AbortTenure });
        effects.push({ type: SessionEffectKind.StopTimers });
        effects.push({ type: SessionEffectKind.ReleaseLock });
      }
      return { state: next, effects };
    }

    case SessionEventKind.SyncSucceeded: {
      const observedTransport = event.transportMode ?? V2TransportMode.Direct;
      const transportMismatch = observedTransport !== V2TransportMode.Direct
        ? { required: observedTransport, actual: V2TransportMode.Direct }
        : state.transportMismatch;
      const pinStatus = event.pinStatus ?? PinPersistenceStatus.Saved;
      const verified = pinStatus === PinPersistenceStatus.Saved && !transportMismatch;
      const next = withEvaluatedPosture({
        ...state,
        openId: event.openId ?? state.openId,
        pendingClaimCount: event.pendingClaimCount ?? state.pendingClaimCount,
        pinStatus,
        transportMismatch,
        syncError: null,
        syncLifecycle: SyncLifecycle.Synced,
        lastVerifiedAt: verified ? event.nowSec : state.lastVerifiedAt,
        consecutiveWasmTraps: 0,
        nextTrapRetryAfterSec: null,
        wasmTrapState: WasmTrapState.None,
      });
      if (isHaltedPhase(next.phase)) {
        effects.push({ type: SessionEffectKind.AbortTenure });
        effects.push({ type: SessionEffectKind.StopTimers });
        effects.push({ type: SessionEffectKind.ReleaseLock });
      }
      return { state: next, effects };
    }

    case SessionEventKind.SyncFailed: {
      const err = event.error;
      if (err instanceof WasmTrapResetError) {
        const nextTraps = state.consecutiveWasmTraps + (event.trapIncrement ?? 1);
        const exhausted = nextTraps >= state.maxWasmTrapRetries;
        const backoffSecs = state.wasmTrapBackoffSecs * (2 ** Math.max(0, nextTraps - 1));
        const next = withEvaluatedPosture({
          ...state,
          syncError: err,
          syncLifecycle: event.clearSyncedState ? SyncLifecycle.Unsynced : state.syncLifecycle,
          consecutiveWasmTraps: nextTraps,
          wasmTrapState: exhausted ? WasmTrapState.Exhausted : WasmTrapState.Recoverable,
          nextTrapRetryAfterSec: exhausted ? null : event.nowSec + backoffSecs,
        });
        if (exhausted) {
          effects.push({ type: SessionEffectKind.AbortTenure });
          effects.push({ type: SessionEffectKind.StopTimers });
          effects.push({ type: SessionEffectKind.ReleaseLock });
        }
        return { state: next, effects };
      }

      const persistedAlarm = err instanceof V2AuditAlarm && event.alarmRecord
        ? structuredClone(event.alarmRecord)
        : state.persistedAlarm;
      const next = withEvaluatedPosture({
        ...state,
        syncError: err,
        persistedAlarm,
        syncLifecycle: err instanceof V2AuditAlarm ? SyncLifecycle.Unsynced : state.syncLifecycle,
      });
      if (err instanceof V2AuditAlarm && event.alarmRecord) {
        effects.push({ type: SessionEffectKind.NotifyAlarm, alarmRecord: structuredClone(event.alarmRecord) });
      }
      if (isHaltedPhase(next.phase)) {
        effects.push({ type: SessionEffectKind.AbortTenure });
        effects.push({ type: SessionEffectKind.StopTimers });
        effects.push({ type: SessionEffectKind.ReleaseLock });
      }
      return { state: next, effects };
    }

    case SessionEventKind.ClaimProofStarted: {
      const next = withEvaluatedPosture({
        ...state,
        openId: event.openId ?? state.openId,
        claimSlot: event.slot,
        claimPhase: ClaimPhase.Proving,
      });
      return { state: next, effects };
    }

    case SessionEventKind.ClaimPersistedAndPosting: {
      const next = withEvaluatedPosture({
        ...state,
        openId: event.openId ?? state.openId,
        pendingClaimCount: event.pendingClaimCount ?? state.pendingClaimCount,
        claimSlot: event.slot,
        claimPhase: ClaimPhase.Posting,
      });
      return { state: next, effects };
    }

    case SessionEventKind.ClaimSettled: {
      if (state.yieldState === YieldState.DeferredUntilPostSettles) {
        const parked = withEvaluatedPosture({
          ...state,
          phase: TabPhase.Parked,
          pendingClaimCount: event.pendingClaimCount ?? state.pendingClaimCount,
          claimSlot: null,
          claimPhase: ClaimPhase.Idle,
          yieldState: YieldState.None,
          syncLifecycle: SyncLifecycle.Unsynced,
        });
        effects.push({ type: SessionEffectKind.AbortTenure });
        effects.push({ type: SessionEffectKind.StopTimers });
        effects.push({ type: SessionEffectKind.ReleaseLock });
        return { state: parked, effects };
      }
      const next = withEvaluatedPosture({
        ...state,
        pendingClaimCount: event.pendingClaimCount ?? state.pendingClaimCount,
        claimSlot: null,
        claimPhase: ClaimPhase.Idle,
      });
      return { state: next, effects };
    }

    case SessionEventKind.StorageUnavailable: {
      const next = withEvaluatedPosture({
        ...state,
        pinStatus: PinPersistenceStatus.Unavailable,
      });
      effects.push({ type: SessionEffectKind.AbortTenure });
      effects.push({ type: SessionEffectKind.StopTimers });
      effects.push({ type: SessionEffectKind.ReleaseLock });
      return { state: next, effects };
    }

    case SessionEventKind.ExternalAlarmObserved: {
      const next = withEvaluatedPosture({
        ...state,
        phase: TabPhase.HaltedCompromise,
        persistedAlarm: structuredClone(event.alarmRecord),
        syncLifecycle: SyncLifecycle.Unsynced,
        claimSlot: null,
        claimPhase: ClaimPhase.Idle,
        yieldState: YieldState.None,
      });
      effects.push({ type: SessionEffectKind.AbortTenure });
      effects.push({ type: SessionEffectKind.StopTimers });
      effects.push({ type: SessionEffectKind.ReleaseLock });
      return { state: next, effects };
    }

    default:
      throw new Error(`Unhandled session event type: ${event.type}`);
  }
}
