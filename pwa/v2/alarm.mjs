import { WitnessTrustMode } from '../../sdk/v2/config.mjs';
import { AuditAlarmKind, V2AuditAlarm } from '../../sdk/v2/state.mjs';
import { V2HttpError } from '../../sdk/v2/transport.mjs';
import { WasmTrapResetError } from '../../sdk/v2/wasm.mjs';
import { PinPersistenceStatus, StoragePersistenceState } from './storage.mjs';

export const SessionGate = Object.freeze({
  Parked: 'parked',
  Ready: 'ready',
  NotSynced: 'not_synced',
  HaltedCompromise: 'halted_compromise',
  HaltedTrustFailure: 'halted_trust_failure',
  HaltedTransportPolicy: 'halted_transport_policy',
  HaltedPinUnavailable: 'halted_pin_unavailable',
  HaltedRuntimeFault: 'halted_runtime_fault',
});

export const WasmTrapState = Object.freeze({
  None: 'none',
  Recoverable: 'recoverable',
  Exhausted: 'exhausted',
});

export const BannerSeverity = Object.freeze({
  Info: 'info',
  Warning: 'warning',
  Compromise: 'compromise',
});

export const UiBannerKind = Object.freeze({
  CompromiseAlarm: 'compromise_alarm',
  StaleLog: 'stale_log',
  WitnessUnwitnessedDisclosure: 'witness_unwitnessed_disclosure',
  SpecCheckFallback: 'speccheck_fallback',
  PinStorageUnavailable: 'pin_storage_unavailable',
  TrustFailure: 'trust_failure',
  TransportPolicyBlocked: 'transport_policy_blocked',
  FirstTrustOrPinReset: 'first_trust_or_pin_reset',
  StorageNotPersistent: 'storage_not_persistent',
  NetworkOffline: 'network_offline',
  ServerRefused: 'server_refused',
  WasmRuntimeFault: 'wasm_runtime_fault',
  PendingClaimRetry: 'pending_claim_retry',
});

function describeAuditAlarm(kind, message) {
  switch (kind) {
    case AuditAlarmKind.StaleOpenEpochDeadline:
      return {
        kind: UiBannerKind.StaleLog,
        severity: BannerSeverity.Compromise,
        alarmKind: kind,
        message: 'Static log deadline expired without a new witnessed or bootstrap checkpoint. Session halted.',
      };
    case AuditAlarmKind.ConsistencyProofFailed:
    case AuditAlarmKind.AuditCheckpointMismatch:
    case AuditAlarmKind.NonMonotonicAuditCheckpoint:
    case AuditAlarmKind.TypeHeadsStepMismatch:
    case AuditAlarmKind.ContiguousTileReplayFailed:
    case AuditAlarmKind.CheckpointKeyRollbackBelowAudit:
    case AuditAlarmKind.BelowCheckpointWalkFailed:
    case AuditAlarmKind.InvalidEnrollmentSeal:
    case AuditAlarmKind.InvalidPollSeal:
    case AuditAlarmKind.InvalidEpochActivate:
    default:
      return {
        kind: UiBannerKind.CompromiseAlarm,
        severity: BannerSeverity.Compromise,
        alarmKind: kind,
        message: `Integrity violation detected (${kind}: ${message}). Session halted.`,
      };
  }
}

function isNetworkFailure(error) {
  if (error instanceof TypeError) return true;
  return error instanceof V2HttpError && (error.status === 0 || error.status >= 500);
}

export function evaluateSessionPosture({
  config,
  speccheckResult = null,
  syncError = null,
  persistedAlarm = null,
  pinStatus = PinPersistenceStatus.Saved,
  pinWasMissing = false,
  transportMismatch = null,
  storagePersistence = null,
  hasSyncedState = false,
  lastVerifiedAt = null,
  wasmTrapState = WasmTrapState.None,
  pendingClaimCount = 0,
}) {
  const banners = [];
  let gate = hasSyncedState ? SessionGate.Ready : SessionGate.NotSynced;
  let alarmEvidence = persistedAlarm ? structuredClone(persistedAlarm) : null;

  const isUnwitnessed = config?.anchor?.thresholdK === 0
    || config?.anchor?.trustMode === WitnessTrustMode.UnwitnessedStatic;
  if (isUnwitnessed) {
    banners.push({
      kind: UiBannerKind.WitnessUnwitnessedDisclosure,
      severity: BannerSeverity.Warning,
      message: 'Unwitnessed static mode (k = 0): no external witness cosignatures protect against split-view equivocation.',
    });
  }

  if (pinWasMissing && !persistedAlarm && !(syncError instanceof V2AuditAlarm)) {
    banners.push({
      kind: UiBannerKind.FirstTrustOrPinReset,
      severity: BannerSeverity.Warning,
      message: 'No stored checkpoint pin found on this device; bootstrapped from trusted community anchor and genesis.',
    });
  }

  if (storagePersistence === StoragePersistenceState.Denied) {
    banners.push({
      kind: UiBannerKind.StorageNotPersistent,
      severity: BannerSeverity.Warning,
      message: 'Browser storage persistence was not granted; browser eviction could clear the local pin.',
    });
  }

  if (speccheckResult && !speccheckResult.passed) {
    banners.push({
      kind: UiBannerKind.SpecCheckFallback,
      severity: BannerSeverity.Info,
      message: 'Browser WebCrypto Ed25519 failed strict verification self-test; using strict software verifier.',
    });
  }

  if (pendingClaimCount > 0) {
    banners.push({
      kind: UiBannerKind.PendingClaimRetry,
      severity: BannerSeverity.Warning,
      message: 'A persona claim is awaiting log confirmation. Sync to verify or retry the pending claim.',
    });
  }

  if (persistedAlarm) {
    gate = SessionGate.HaltedCompromise;
    banners.unshift(describeAuditAlarm(persistedAlarm.kind, persistedAlarm.message));
    return { gate, banners, alarmEvidence, lastVerifiedAt };
  }

  if (syncError instanceof V2AuditAlarm) {
    gate = SessionGate.HaltedCompromise;
    alarmEvidence = {
      kind: syncError.kind,
      message: syncError.message,
      rawCheckpoint: syncError.evidence?.rawCheckpoint ?? null,
      localSize: syncError.evidence?.localSize != null ? String(syncError.evidence.localSize) : null,
      localRoot: syncError.evidence?.localRoot ? Array.from(syncError.evidence.localRoot) : null,
    };
    banners.unshift(describeAuditAlarm(syncError.kind, syncError.message));
    return { gate, banners, alarmEvidence, lastVerifiedAt };
  }

  if (pinStatus === PinPersistenceStatus.Unavailable || pinStatus === PinPersistenceStatus.Retry) {
    gate = SessionGate.HaltedPinUnavailable;
    banners.unshift({
      kind: UiBannerKind.PinStorageUnavailable,
      severity: BannerSeverity.Compromise,
      message: 'Strict persistent pin storage is unavailable or contended in this browser context. Session halted to prevent rollback.',
    });
    return { gate, banners, alarmEvidence, lastVerifiedAt };
  }

  if (transportMismatch) {
    gate = SessionGate.HaltedTransportPolicy;
    banners.unshift({
      kind: UiBannerKind.TransportPolicyBlocked,
      severity: BannerSeverity.Compromise,
      message: `Required transport mode ${transportMismatch.required} cannot run over ${transportMismatch.actual}. Session halted.`,
    });
    return { gate, banners, alarmEvidence, lastVerifiedAt };
  }

  if (syncError) {
    if (isNetworkFailure(syncError)) {
      gate = hasSyncedState ? SessionGate.Ready : SessionGate.NotSynced;
      banners.push({
        kind: UiBannerKind.NetworkOffline,
        severity: BannerSeverity.Warning,
        message: 'Coordinator could not be reached cleanly; keeping locally verified state.',
      });
    } else if (syncError instanceof V2HttpError) {
      gate = hasSyncedState ? SessionGate.Ready : SessionGate.NotSynced;
      banners.push({
        kind: UiBannerKind.ServerRefused,
        severity: BannerSeverity.Warning,
        message: `Coordinator refused request (${syncError.status}): ${syncError.message}`,
      });
    } else if (syncError instanceof WasmTrapResetError) {
      if (wasmTrapState === WasmTrapState.Exhausted) {
        gate = SessionGate.HaltedRuntimeFault;
        banners.unshift({
          kind: UiBannerKind.WasmRuntimeFault,
          severity: BannerSeverity.Warning,
          message: 'Local WebAssembly runtime repeatedly trapped; automatic sync paused. Reload the page to retry.',
        });
      } else {
        gate = hasSyncedState ? SessionGate.Ready : SessionGate.NotSynced;
        banners.push({
          kind: UiBannerKind.WasmRuntimeFault,
          severity: BannerSeverity.Warning,
          message: 'Local WebAssembly runtime reset after a transient trap; automatic sync will retry after backoff.',
        });
      }
    } else {
      gate = SessionGate.HaltedTrustFailure;
      banners.unshift({
        kind: UiBannerKind.TrustFailure,
        severity: BannerSeverity.Compromise,
        message: `Trust verification failed: ${syncError.message}`,
      });
    }
  }

  return { gate, banners, alarmEvidence, lastVerifiedAt };
}
