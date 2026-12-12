import { V2HttpError } from '../../sdk/v2/transport.mjs';
import { isSuspendedPersona } from './unread.mjs';

export const RolloverStep = Object.freeze({
  Idle: 'idle',
  JoinNextEpoch: 'join_next_epoch',
  AwaitEnrollmentSeal: 'await_enrollment_seal',
  ClaimNextEpoch: 'claim_next_epoch',
  RetryPendingClaim: 'retry_pending_claim',
  FetchWraps: 'fetch_wraps',
  PeerWrap: 'peer_wrap',
});

export const WrapTickKind = Object.freeze({
  MidLead: 'mid_lead',
  EpochOpens: 'epoch_opens',
  DailyCadence: 'daily_cadence',
});

export const AdmissionStatus = Object.freeze({
  NotAdmitted: 'not_admitted',
  Admitted: 'admitted',
});

export const EnrollmentStatus = Object.freeze({
  NotEnrolled: 'not_enrolled',
  PendingSeal: 'pending_seal',
  Sealed: 'sealed',
});

export const BoardKeyStatus = Object.freeze({
  Missing: 'missing',
  Held: 'held',
});

export const RolloverMode = Object.freeze({
  Standard: 'standard',
  Day1Onboarding: 'day1_onboarding',
  EmergencyZeroLead: 'emergency_zero_lead',
  Strict: 'strict',
});

export const RolloverAction = Object.freeze({
  Join: 'join',
  Claim: 'claim',
  FetchWraps: 'fetch_wraps',
  PeerWrap: 'peer_wrap',
});

export const ClaimSlotStatus = Object.freeze({
  Posting: 'posting',
  Confirmed: 'confirmed',
  Rejected: 'rejected',
  Unknown: 'unknown',
});

export const JoinStatus = ClaimSlotStatus;

export const SubmitOutcome = Object.freeze({
  Landed: 'landed',
  NotLanded: 'not_landed',
  Ambiguous: 'ambiguous',
});

const VALID_CLAIM_STATUSES = new Set(Object.values(ClaimSlotStatus));
const PERSONA_PK_HEX_RE = /^[0-9a-f]{64}$/iu;

export const MAX_WRAPS_PER_OPEN = 3;
export const MAX_PENDING_CLAIM_RETRIES = 3;
export const DAILY_TICK_SECONDS = 86400;

/**
 * Pure classification of Coordinator HTTP / transport errors on `POST /persona-claims`.
 * Uses typed Coordinator `body.code` rather than bare HTTP status codes so:
 *   - 400 `claim_nullifier_spent` ("Repeated claim nullifier") -> `Landed` (never `Rejected`!)
 *   - 409 `work_token_consumed` / `constraint_conflict` -> `NotLanded` (retryable, never wedges!)
 *   - 400 `claim_link_tag_replayed` / 408 / unknown 409 / 5xx / network -> `Ambiguous`
 */
export function classifyClaimPostOutcome(err) {
  if (!(err instanceof V2HttpError)) {
    return SubmitOutcome.Ambiguous;
  }
  const code = err.body && typeof err.body === 'object' && typeof err.body.code === 'string'
    ? err.body.code
    : null;
  const msg = err.body && typeof err.body === 'object' && typeof err.body.error === 'string'
    ? err.body.error
    : (typeof err.message === 'string' ? err.message : '');

  if (code === 'claim_nullifier_spent' || msg === 'Repeated claim nullifier') {
    return SubmitOutcome.Landed;
  }
  if (code === 'claim_link_tag_replayed' || msg === 'Repeated claim link tag') {
    return SubmitOutcome.Ambiguous;
  }
  if (code === 'work_token_consumed' || code === 'constraint_conflict') {
    return SubmitOutcome.NotLanded;
  }
  if (err.status === 409) {
    if (msg === 'Work token already consumed' || msg === 'Database constraint conflict') {
      return SubmitOutcome.NotLanded;
    }
    return SubmitOutcome.Ambiguous;
  }
  if (err.status >= 400 && err.status < 500 && err.status !== 408) {
    return SubmitOutcome.NotLanded;
  }
  return SubmitOutcome.Ambiguous;
}

/**
 * Pure classification of Coordinator HTTP / transport errors on `POST /join`.
 */
export function classifyJoinPostOutcome(err) {
  if (!(err instanceof V2HttpError)) {
    return SubmitOutcome.Ambiguous;
  }
  const code = err.body && typeof err.body === 'object' && typeof err.body.code === 'string'
    ? err.body.code
    : null;
  const msg = err.body && typeof err.body === 'object' && typeof err.body.error === 'string'
    ? err.body.error
    : (typeof err.message === 'string' ? err.message : '');

  if (code === 'join_link_tag_replayed' || msg === 'Repeated enrollment link tag') {
    return SubmitOutcome.Ambiguous;
  }
  if (code === 'work_token_consumed' || msg === 'Work token already consumed') {
    return SubmitOutcome.NotLanded;
  }
  if (code === 'constraint_conflict' || err.status === 409) {
    // On `v2_pending_joins`, a constraint conflict may mean this commitment is already queued.
    return SubmitOutcome.Ambiguous;
  }
  if (err.status >= 400 && err.status < 500 && err.status !== 408) {
    return SubmitOutcome.NotLanded;
  }
  return SubmitOutcome.Ambiguous;
}

export function countPendingClaims(progress) {
  const p = normalizeProgress(progress);
  return Object.values(p.claimedSlots).filter(
    e => e.status === ClaimSlotStatus.Posting || e.status === ClaimSlotStatus.Unknown,
  ).length;
}

export function emptyRolloverProgress() {
  return {
    joinedEpoch: null,
    joinSessionId: null,
    joinStatus: null,
    joinCommitment: null,
    joinPostedAtSec: null,
    sealObservedEpoch: null,
    sealObservedSessionId: null,
    claimedSlots: {},
    wrapProgress: null,
    completedTicks: [],
    peerWrapEpoch: null,
    peerWrapSessionId: null,
    peerWrapsInSession: 0,
  };
}

function validateSafeNonNegInt(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Invalid ' + label);
  }
  return value;
}

function normalizeClaimSlotEntry(rawEntry) {
  if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
    throw new Error('Invalid claimedSlots progress entry');
  }
  if (!VALID_CLAIM_STATUSES.has(rawEntry.status)) {
    throw new Error('Invalid claimedSlots status');
  }
  if (typeof rawEntry.sessionId !== 'string' || !rawEntry.sessionId) {
    throw new Error('Invalid claimedSlots sessionId');
  }
  let personaPkHex = null;
  if (rawEntry.personaPkHex != null) {
    if (typeof rawEntry.personaPkHex !== 'string' || !PERSONA_PK_HEX_RE.test(rawEntry.personaPkHex)) {
      throw new Error('Invalid claimedSlots personaPkHex');
    }
    personaPkHex = rawEntry.personaPkHex.toLowerCase();
  }
  let nullifier = null;
  if (rawEntry.nullifier != null) {
    if (typeof rawEntry.nullifier !== 'string' || !rawEntry.nullifier) {
      throw new Error('Invalid claimedSlots nullifier');
    }
    nullifier = rawEntry.nullifier;
  }
  let linkTag = null;
  if (rawEntry.linkTag != null) {
    if (typeof rawEntry.linkTag !== 'string' || !rawEntry.linkTag) {
      throw new Error('Invalid claimedSlots linkTag');
    }
    linkTag = rawEntry.linkTag;
  }
  let postedAtSec = null;
  if (rawEntry.postedAtSec != null) {
    postedAtSec = validateSafeNonNegInt(rawEntry.postedAtSec, 'claimedSlots.postedAtSec');
  }
  const retryCount = rawEntry.retryCount == null
    ? 0
    : validateSafeNonNegInt(rawEntry.retryCount, 'claimedSlots.retryCount');
  return {
    status: rawEntry.status,
    sessionId: rawEntry.sessionId,
    personaPkHex,
    nullifier,
    linkTag,
    postedAtSec,
    retryCount,
  };
}

export function normalizeProgress(raw) {
  if (raw == null) return emptyRolloverProgress();
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid stored rollover progress');
  }
  const base = emptyRolloverProgress();
  const joinedEpoch = raw.joinedEpoch == null ? null : String(raw.joinedEpoch);
  const joinSessionId = raw.joinSessionId == null ? null : String(raw.joinSessionId);
  let joinStatus = null;
  if (joinedEpoch !== null) {
    joinStatus = raw.joinStatus == null ? JoinStatus.Confirmed : raw.joinStatus;
    if (!VALID_CLAIM_STATUSES.has(joinStatus)) {
      throw new Error('Invalid joinStatus progress entry');
    }
  }
  let joinCommitment = null;
  if (raw.joinCommitment != null) {
    const str = String(raw.joinCommitment);
    if (!/^\d+$/u.test(str)) {
      throw new Error('Invalid joinCommitment progress entry');
    }
    joinCommitment = str;
  }
  const joinPostedAtSec = raw.joinPostedAtSec == null
    ? null
    : validateSafeNonNegInt(raw.joinPostedAtSec, 'joinPostedAtSec');
  const sealObservedEpoch = raw.sealObservedEpoch == null ? null : String(raw.sealObservedEpoch);
  const sealObservedSessionId = raw.sealObservedSessionId == null ? null : String(raw.sealObservedSessionId);

  const claimedSlots = {};
  if (raw.claimedSlots && typeof raw.claimedSlots === 'object' && !Array.isArray(raw.claimedSlots)) {
    for (const [key, entry] of Object.entries(raw.claimedSlots)) {
      if (!/^\d+:(?:0|1)$/u.test(key)) {
        throw new Error('Invalid claimedSlots progress entry');
      }
      claimedSlots[key] = normalizeClaimSlotEntry(entry);
    }
  }

  let wrapProgress = null;
  if (raw.wrapProgress != null) {
    const wp = raw.wrapProgress;
    if (typeof wp !== 'object' || Array.isArray(wp) || typeof wp.tickId !== 'string' || !wp.tickId) {
      throw new Error('Invalid wrapProgress entry');
    }
    const totalPages = validateSafeNonNegInt(wp.totalPages, 'wrapProgress.totalPages');
    if (totalPages < 1) throw new Error('wrapProgress.totalPages must be >= 1');
    if (!Array.isArray(wp.fetchedPages) || !Array.isArray(wp.records)) {
      throw new Error('Invalid wrapProgress page lists');
    }
    const fetchedPages = [...new Set(wp.fetchedPages.map(p => {
      const n = validateSafeNonNegInt(p, 'wrapProgress.fetchedPage');
      if (n >= totalPages) throw new Error('wrapProgress.fetchedPage out of range');
      return n;
    }))].sort((a, b) => a - b);
    wrapProgress = {
      tickId: wp.tickId,
      totalPages,
      fetchedPages,
      records: [...wp.records],
    };
  }

  const completedTicks = Array.isArray(raw.completedTicks)
    ? [...new Set(raw.completedTicks.filter(t => typeof t === 'string' && t.length > 0))]
    : [];

  const peerWrapEpoch = raw.peerWrapEpoch == null ? null : String(raw.peerWrapEpoch);
  const peerWrapSessionId = raw.peerWrapSessionId == null ? null : String(raw.peerWrapSessionId);
  const rawWraps = raw.peerWrapsInSession ?? 0;
  if (!Number.isSafeInteger(rawWraps) || rawWraps < 0 || rawWraps > MAX_WRAPS_PER_OPEN) {
    throw new Error('Invalid peerWrapsInSession count');
  }

  return {
    ...base,
    joinedEpoch,
    joinSessionId,
    joinStatus,
    joinCommitment,
    joinPostedAtSec,
    sealObservedEpoch,
    sealObservedSessionId,
    claimedSlots,
    wrapProgress,
    completedTicks,
    peerWrapEpoch,
    peerWrapSessionId,
    peerWrapsInSession: rawWraps,
  };
}

function claimMatchesEntry(claim, epochStr, slotStr, entry) {
  if (String(claim?.epoch) !== epochStr || String(claim?.slot) !== slotStr) {
    return false;
  }
  if (entry.nullifier !== null && claim?.nullifier != null && String(claim.nullifier) === entry.nullifier) {
    return true;
  }
  if (entry.linkTag !== null && claim?.linkTag != null && String(claim.linkTag) === entry.linkTag) {
    return true;
  }
  if (entry.personaPkHex !== null && typeof claim?.pk === 'string' && claim.pk.toLowerCase() === entry.personaPkHex) {
    return true;
  }
  return false;
}

/**
 * Sound claim reconciliation against the verified Coordinator state log (`state.claims`).
 * - `Posting`, `Unknown`, AND `Rejected` all heal to `Confirmed` if a matching claim
 *   (by `nullifier`, `linkTag`, or `personaPkHex`) appears in the verified log.
 * - NEVER auto-releases `Posting` or `Unknown` to `Rejected` on mere absence from the log:
 *   a slow in-flight POST may still commit later; only a definite pre-send or non-409 4xx
 *   response can mark a slot `Rejected`.
 */
export function reconcileClaimSlotsFromState(progress, stateClaims) {
  const p = normalizeProgress(progress);
  const claimList = stateClaims instanceof Map
    ? [...stateClaims.values()]
    : (Array.isArray(stateClaims) ? stateClaims : []);

  let changed = false;
  const nextClaimedSlots = { ...p.claimedSlots };
  for (const [key, entry] of Object.entries(p.claimedSlots)) {
    if (entry.status === ClaimSlotStatus.Confirmed) {
      continue;
    }
    const [epochStr, slotStr] = key.split(':');
    const matched = claimList.some(c => claimMatchesEntry(c, epochStr, slotStr, entry));
    if (matched) {
      nextClaimedSlots[key] = { ...entry, status: ClaimSlotStatus.Confirmed };
      changed = true;
    }
  }

  if (!changed) {
    return { progress: p, changed: false };
  }
  return {
    progress: { ...p, claimedSlots: nextClaimedSlots },
    changed: true,
  };
}

/**
 * Sound enrollment join reconciliation against synced `enrollmentMembers` commitments.
 * - `Posting`, `Unknown`, AND `Rejected` heal to `Confirmed` when `joinCommitment` lands.
 * - NEVER auto-releases `Posting` or `Unknown` on absence from the log.
 */
export function reconcileJoinFromState(progress, enrollmentMembers) {
  const p = normalizeProgress(progress);
  if (p.joinedEpoch === null || p.joinStatus === JoinStatus.Confirmed) {
    return { progress: p, changed: false };
  }
  const members = Array.isArray(enrollmentMembers) ? enrollmentMembers : [];
  const matched = p.joinCommitment !== null
    && members.some(m => String(m) === p.joinCommitment);
  if (matched) {
    return {
      progress: { ...p, joinStatus: JoinStatus.Confirmed },
      changed: true,
    };
  }
  return { progress: p, changed: false };
}

/**
 * Pure schedule for randomized all-page wrap fetches derived strictly from
 * public log/policy fields (never local caller timestamps or wrap-bitmap hints).
 */
export function computePublicWrapTick({ epoch, opensAtSecs, leadSecs, cadenceSecs = DAILY_TICK_SECONDS, nowSec }) {
  validateSafeNonNegInt(nowSec, 'nowSec');
  if (opensAtSecs == null || leadSecs == null) return null;
  const opens = validateSafeNonNegInt(Number(opensAtSecs), 'opensAtSecs');
  const lead = validateSafeNonNegInt(Number(leadSecs), 'leadSecs');
  const cadence = validateSafeNonNegInt(Number(cadenceSecs), 'cadenceSecs');
  if (cadence < 1) throw new Error('Invalid wrap cadenceSecs');

  const epochStr = String(epoch);
  const midLead = Math.max(0, opens - Math.floor(lead / 2));

  if (nowSec < midLead) return null;
  if (nowSec < opens) {
    return {
      tickKind: WrapTickKind.MidLead,
      tickId: `e${epochStr}:mid`,
      dueAtSec: midLead,
    };
  }
  const sinceOpen = nowSec - opens;
  if (sinceOpen < cadence) {
    return {
      tickKind: WrapTickKind.EpochOpens,
      tickId: `e${epochStr}:opens`,
      dueAtSec: opens,
    };
  }
  const dayIndex = Math.floor(sinceOpen / cadence);
  return {
    tickKind: WrapTickKind.DailyCadence,
    tickId: `e${epochStr}:d${dayIndex}`,
    dueAtSec: opens + dayIndex * cadence,
  };
}

export function assertRolloverActionAllowed({
  action,
  epoch,
  slot = 0,
  mode = RolloverMode.Standard,
  isZeroLeadEpoch = false,
  progress = emptyRolloverProgress(),
  sessionId,
  expectedPersonaPkHex = null,
  expectedJoinCommitment = null,
  peerWrapCount = 1,
}) {
  if (!Object.values(RolloverMode).includes(mode)) {
    throw new Error('Invalid rollover mode: ' + mode);
  }
  if (typeof sessionId !== 'string' || !sessionId) {
    throw new Error('Explicit sessionId is required');
  }
  const p = normalizeProgress(progress);
  const epochStr = String(epoch);
  const emergencyOverride = mode === RolloverMode.EmergencyZeroLead && isZeroLeadEpoch;
  const sameOpenAllowed = mode === RolloverMode.Day1Onboarding || emergencyOverride;

  switch (action) {
    case RolloverAction.Join: {
      const sameJoinIdentity = !(
        typeof expectedJoinCommitment === 'string'
        && expectedJoinCommitment.length > 0
        && p.joinCommitment !== null
        && p.joinCommitment !== expectedJoinCommitment
      );
      if (p.joinedEpoch === epochStr && sameJoinIdentity) {
        if (p.joinStatus === JoinStatus.Confirmed) {
          throw new Error('Rollover join already recorded for target epoch');
        }
        if (p.joinStatus === JoinStatus.Posting || p.joinStatus === JoinStatus.Unknown) {
          throw new Error('Rollover join for target epoch is pending log reconciliation');
        }
      }
      // Symmetric Rollover Separation (verified in specs/ClientSession.tla): join_gate and claim_gate
      // NEVER share an app-open regardless of order or claim outcome.
      const claimUsedThisOpen = Object.values(p.claimedSlots).some(entry => entry.sessionId === sessionId);
      if (!sameOpenAllowed && claimUsedThisOpen) {
        throw new Error('Rollover Separation: join_gate and claim_gate require separate app-opens');
      }
      return;
    }
    case RolloverAction.Claim: {
      const slotStr = String(slot);
      if (slotStr !== '0' && slotStr !== '1') {
        throw new Error('Persona claim slot must be 0 or 1');
      }
      const existing = p.claimedSlots[`${epochStr}:${slotStr}`];
      const differentConfirmedIdentity = Boolean(
        existing?.status === ClaimSlotStatus.Confirmed
        && typeof expectedPersonaPkHex === 'string'
        && existing.personaPkHex !== null
        && expectedPersonaPkHex.toLowerCase() !== existing.personaPkHex,
      );
      if (existing && !differentConfirmedIdentity) {
        if (existing.status === ClaimSlotStatus.Confirmed) {
          throw new Error(`Slot ${slotStr} already claimed in epoch ${epochStr}`);
        }
        if (existing.status === ClaimSlotStatus.Posting || existing.status === ClaimSlotStatus.Unknown) {
          const sameDeterministicKey = typeof expectedPersonaPkHex === 'string'
            && existing.personaPkHex !== null
            && expectedPersonaPkHex.toLowerCase() === existing.personaPkHex;
          if (!sameDeterministicKey) {
            throw new Error(`Slot ${slotStr} claim in epoch ${epochStr} is pending log reconciliation`);
          }
          if (existing.retryCount >= MAX_PENDING_CLAIM_RETRIES) {
            throw new Error(`Slot ${slotStr} claim in epoch ${epochStr} reached pending retry limit; sync to verify`);
          }
        }
      }
      // Multi-Handle Separation (§2.3): slot-0 and slot-1 NEVER transmit claims in the same open,
      // even if the other slot's claim is Posting, Unknown, or Rejected.
      const otherSlot = slotStr === '0' ? '1' : '0';
      const sameOpenOtherSlot = Object.entries(p.claimedSlots).some(
        ([key, entry]) => key.endsWith(`:${otherSlot}`) && entry.sessionId === sessionId,
      );
      if (sameOpenOtherSlot) {
        throw new Error('Multi-Handle Separation: slot 0 and slot 1 claims require separate app-opens');
      }

      if (!sameOpenAllowed) {
        if (p.joinedEpoch === epochStr && p.joinSessionId === sessionId) {
          throw new Error('Rollover Separation: join_gate and claim_gate require separate app-opens');
        }
        if (p.sealObservedEpoch === epochStr && p.sealObservedSessionId === sessionId) {
          throw new Error('Rollover Separation: claim_gate must run in a later app-open after EnrollmentSeal');
        }
      }
      return;
    }
    case RolloverAction.PeerWrap: {
      if (!Number.isSafeInteger(peerWrapCount) || peerWrapCount < 1 || peerWrapCount > MAX_WRAPS_PER_OPEN) {
        throw new Error('Invalid peer wrap count');
      }
      const current = p.peerWrapEpoch === epochStr && p.peerWrapSessionId === sessionId
        ? p.peerWrapsInSession
        : 0;
      if (current + peerWrapCount > MAX_WRAPS_PER_OPEN) {
        throw new Error(`Cannot exceed ${MAX_WRAPS_PER_OPEN} peer wraps per open`);
      }
      return;
    }
    case RolloverAction.FetchWraps:
      return;
    default:
      throw new Error('Unknown rollover action: ' + action);
  }
}

export function planRolloverStep({
  targetEpoch,
  openEpochRecord,
  leadSecs,
  admissionStatus,
  enrollmentStatus,
  boardKeyStatus,
  slot = 0,
  mode = RolloverMode.Standard,
  isZeroLeadEpoch = false,
  progress = emptyRolloverProgress(),
  sessionId,
  nowSec,
}) {
  if (!Object.values(AdmissionStatus).includes(admissionStatus)) {
    throw new Error('Invalid admissionStatus');
  }
  if (!Object.values(EnrollmentStatus).includes(enrollmentStatus)) {
    throw new Error('Invalid enrollmentStatus');
  }
  if (!Object.values(BoardKeyStatus).includes(boardKeyStatus)) {
    throw new Error('Invalid boardKeyStatus');
  }
  if (typeof sessionId !== 'string' || sessionId.length === 0) {
    throw new Error('Explicit sessionId is required for Rollover Separation');
  }

  const p = normalizeProgress(progress);
  if (admissionStatus !== AdmissionStatus.Admitted || !openEpochRecord) {
    return { step: RolloverStep.Idle, epoch: targetEpoch };
  }

  const epochStr = String(targetEpoch);
  const slotStr = String(slot);

  if (enrollmentStatus === EnrollmentStatus.NotEnrolled) {
    if (p.joinedEpoch === epochStr && p.joinStatus !== JoinStatus.Rejected) {
      return { step: RolloverStep.AwaitEnrollmentSeal, epoch: targetEpoch };
    }
    return { step: RolloverStep.JoinNextEpoch, epoch: targetEpoch };
  }

  if (enrollmentStatus === EnrollmentStatus.PendingSeal) {
    return { step: RolloverStep.AwaitEnrollmentSeal, epoch: targetEpoch };
  }

  const slotEntry = p.claimedSlots[`${epochStr}:${slotStr}`];
  if (!slotEntry || slotEntry.status !== ClaimSlotStatus.Confirmed) {
    if (slotEntry && (slotEntry.status === ClaimSlotStatus.Posting || slotEntry.status === ClaimSlotStatus.Unknown)) {
      return {
        step: RolloverStep.RetryPendingClaim,
        epoch: targetEpoch,
        slot,
        status: slotEntry.status,
        personaPkHex: slotEntry.personaPkHex,
        retryCount: slotEntry.retryCount,
        retriesRemaining: Math.max(0, MAX_PENDING_CLAIM_RETRIES - slotEntry.retryCount),
      };
    }
    try {
      assertRolloverActionAllowed({
        action: RolloverAction.Claim,
        epoch: targetEpoch,
        slot,
        mode,
        isZeroLeadEpoch,
        progress: p,
        sessionId,
      });
      return { step: RolloverStep.ClaimNextEpoch, epoch: targetEpoch, slot };
    } catch {
      return { step: RolloverStep.AwaitEnrollmentSeal, epoch: targetEpoch };
    }
  }

  if (boardKeyStatus === BoardKeyStatus.Missing) {
    const tick = computePublicWrapTick({
      epoch: targetEpoch,
      opensAtSecs: openEpochRecord.opens,
      leadSecs,
      nowSec,
    });
    if (!tick || p.completedTicks.includes(tick.tickId)) {
      return { step: RolloverStep.Idle, epoch: targetEpoch };
    }
    const wrapProgress = p.wrapProgress && p.wrapProgress.tickId === tick.tickId
      ? structuredClone(p.wrapProgress)
      : { tickId: tick.tickId, totalPages: null, fetchedPages: [], records: [] };
    return {
      step: RolloverStep.FetchWraps,
      epoch: targetEpoch,
      tick,
      wrapProgress,
    };
  }

  const wrapsUsed = p.peerWrapEpoch === epochStr && p.peerWrapSessionId === sessionId
    ? p.peerWrapsInSession
    : 0;
  const remaining = Math.max(0, MAX_WRAPS_PER_OPEN - wrapsUsed);
  if (remaining > 0) {
    return {
      step: RolloverStep.PeerWrap,
      epoch: targetEpoch,
      maxWraps: remaining,
    };
  }
  return { step: RolloverStep.Idle, epoch: targetEpoch };
}

/**
 * Pure selector for peer key-wrap delivery (`uploadMemberWrapBatch`).
 * Matches Rust `audit::compute_wrap_bitmap`: slot-0 claims in `epoch` sorted ascending by
 * `log_seq`, where bit `(i & 7)` of `bitmapBytes[i >> 3]` is `1` when already wrapped.
 */
export function selectUnwrappedPeerClaims({
  protocolState,
  epoch,
  bitmapBytes = null,
  excludeClaimSeq = null,
  maxCount = MAX_WRAPS_PER_OPEN,
}) {
  if (!Number.isSafeInteger(maxCount) || maxCount < 1 || maxCount > MAX_WRAPS_PER_OPEN) {
    throw new Error(`Peer wrap count must be between 1 and ${MAX_WRAPS_PER_OPEN}`);
  }
  if (bitmapBytes !== null && !(bitmapBytes instanceof Uint8Array)) {
    throw new Error('Expected Uint8Array wrap bitmap');
  }
  if (!(protocolState?.claims instanceof Map)) {
    return [];
  }
  const targetEp = BigInt(epoch);
  const excludeSeq = excludeClaimSeq == null ? null : BigInt(excludeClaimSeq);
  const slot0Seqs = [];
  for (const [seq, claim] of protocolState.claims.entries()) {
    if (BigInt(claim.epoch) === targetEp && Number(claim.slot) === 0) {
      slot0Seqs.push(BigInt(seq));
    }
  }
  slot0Seqs.sort((a, b) => (a < b ? -1 : (a > b ? 1 : 0)));

  const unwrapped = [];
  for (let i = 0; i < slot0Seqs.length; i += 1) {
    const seq = slot0Seqs[i];
    if (excludeSeq !== null && seq === excludeSeq) continue;
    const claim = protocolState.claims.get(seq);
    if (claim?.pk && isSuspendedPersona({ protocolState, personaPkHex: claim.pk })) {
      continue;
    }
    const byteIdx = i >> 3;
    const isWrapped = bitmapBytes !== null
      && byteIdx < bitmapBytes.length
      && ((bitmapBytes[byteIdx] & (1 << (i & 7))) !== 0);
    if (isWrapped) continue;
    unwrapped.push(seq);
    if (unwrapped.length >= maxCount) break;
  }
  return unwrapped;
}
