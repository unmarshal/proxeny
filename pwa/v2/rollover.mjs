export const RolloverStep = Object.freeze({
  Idle: 'idle',
  JoinNextEpoch: 'join_next_epoch',
  AwaitEnrollmentSeal: 'await_enrollment_seal',
  ClaimNextEpoch: 'claim_next_epoch',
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

export const MAX_WRAPS_PER_OPEN = 3;
export const DAILY_TICK_SECONDS = 86400;
export const DEFAULT_CLAIM_RESERVATION_TTL_SECS = 120;

export function emptyRolloverProgress() {
  return {
    joinedEpoch: null,
    joinSessionId: null,
    sealObservedEpoch: null,
    sealObservedSessionId: null,
    claimedSlots: {},
    pendingClaims: {},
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

export function normalizeProgress(raw) {
  if (raw == null) return emptyRolloverProgress();
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid stored rollover progress');
  }
  const base = emptyRolloverProgress();
  const joinedEpoch = raw.joinedEpoch == null ? null : String(raw.joinedEpoch);
  const joinSessionId = raw.joinSessionId == null ? null : String(raw.joinSessionId);
  const sealObservedEpoch = raw.sealObservedEpoch == null ? null : String(raw.sealObservedEpoch);
  const sealObservedSessionId = raw.sealObservedSessionId == null ? null : String(raw.sealObservedSessionId);

  const claimedSlots = {};
  if (raw.claimedSlots && typeof raw.claimedSlots === 'object' && !Array.isArray(raw.claimedSlots)) {
    for (const [key, session] of Object.entries(raw.claimedSlots)) {
      if (!/^\d+:(?:0|1)$/u.test(key) || typeof session !== 'string' || !session) {
        throw new Error('Invalid claimedSlots progress entry');
      }
      claimedSlots[key] = session;
    }
  }

  const pendingClaims = {};
  if (raw.pendingClaims && typeof raw.pendingClaims === 'object' && !Array.isArray(raw.pendingClaims)) {
    for (const [key, entry] of Object.entries(raw.pendingClaims)) {
      if (
        !/^\d+:(?:0|1)$/u.test(key)
        || !entry
        || typeof entry !== 'object'
        || Array.isArray(entry)
        || typeof entry.sessionId !== 'string'
        || !entry.sessionId
      ) {
        throw new Error('Invalid pendingClaims progress entry');
      }
      pendingClaims[key] = {
        sessionId: entry.sessionId,
        expiresAtSec: validateSafeNonNegInt(entry.expiresAtSec, 'pendingClaims.expiresAtSec'),
      };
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
    sealObservedEpoch,
    sealObservedSessionId,
    claimedSlots,
    pendingClaims,
    wrapProgress,
    completedTicks,
    peerWrapEpoch,
    peerWrapSessionId,
    peerWrapsInSession: rawWraps,
  };
}

export function mergeProgressMonotonic(current, incoming) {
  const a = normalizeProgress(current);
  const b = normalizeProgress(incoming);

  const joinedEpoch = a.joinedEpoch ?? b.joinedEpoch;
  const joinSessionId = joinedEpoch === a.joinedEpoch ? (a.joinSessionId ?? b.joinSessionId) : b.joinSessionId;
  const sealObservedEpoch = a.sealObservedEpoch ?? b.sealObservedEpoch;
  const sealObservedSessionId = sealObservedEpoch === a.sealObservedEpoch
    ? (a.sealObservedSessionId ?? b.sealObservedSessionId)
    : b.sealObservedSessionId;

  const claimedSlots = { ...a.claimedSlots, ...b.claimedSlots };
  const pendingClaims = {};
  for (const [key, entry] of [...Object.entries(a.pendingClaims), ...Object.entries(b.pendingClaims)]) {
    if (claimedSlots[key]) continue;
    const prev = pendingClaims[key];
    if (!prev || entry.expiresAtSec >= prev.expiresAtSec) {
      pendingClaims[key] = { ...entry };
    }
  }
  const completedTicks = [...new Set([...a.completedTicks, ...b.completedTicks])];

  let wrapProgress = a.wrapProgress ?? b.wrapProgress;
  if (a.wrapProgress && b.wrapProgress) {
    if (a.wrapProgress.tickId === b.wrapProgress.tickId && a.wrapProgress.totalPages === b.wrapProgress.totalPages) {
      const fetchedPages = [...new Set([...a.wrapProgress.fetchedPages, ...b.wrapProgress.fetchedPages])].sort((x, y) => x - y);
      const recordMap = new Map();
      for (const r of [...a.wrapProgress.records, ...b.wrapProgress.records]) {
        const key = `${r.claim_seq}:${r.wrapper_role}:${r.kem_pub_field}:${r.aead_nonce}`;
        recordMap.set(key, r);
      }
      wrapProgress = {
        tickId: a.wrapProgress.tickId,
        totalPages: a.wrapProgress.totalPages,
        fetchedPages,
        records: [...recordMap.values()],
      };
    } else {
      wrapProgress = b.wrapProgress;
    }
  }

  let peerWrapEpoch = b.peerWrapEpoch ?? a.peerWrapEpoch;
  let peerWrapSessionId = b.peerWrapSessionId ?? a.peerWrapSessionId;
  let peerWrapsInSession = b.peerWrapsInSession;
  if (a.peerWrapEpoch === peerWrapEpoch && a.peerWrapSessionId === peerWrapSessionId) {
    peerWrapsInSession = Math.min(MAX_WRAPS_PER_OPEN, Math.max(a.peerWrapsInSession, b.peerWrapsInSession));
  }

  return {
    joinedEpoch,
    joinSessionId,
    sealObservedEpoch,
    sealObservedSessionId,
    claimedSlots,
    pendingClaims,
    wrapProgress,
    completedTicks,
    peerWrapEpoch,
    peerWrapSessionId,
    peerWrapsInSession,
  };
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
  peerWrapCount = 1,
  nowSec = null,
}) {
  if (!Object.values(RolloverMode).includes(mode)) {
    throw new Error('Invalid rollover mode: ' + mode);
  }
  if (typeof sessionId !== 'string' || !sessionId) {
    throw new Error('Explicit sessionId is required');
  }
  const p = normalizeProgress(progress);
  const epochStr = String(epoch);

  switch (action) {
    case RolloverAction.Join: {
      if (p.joinedEpoch === epochStr) {
        throw new Error('Rollover join already recorded for target epoch');
      }
      return;
    }
    case RolloverAction.Claim: {
      const slotStr = String(slot);
      if (slotStr !== '0' && slotStr !== '1') {
        throw new Error('Persona claim slot must be 0 or 1');
      }
      if (p.claimedSlots[`${epochStr}:${slotStr}`]) {
        throw new Error(`Slot ${slotStr} already claimed in epoch ${epochStr}`);
      }
      // Multi-Handle Separation (§2.3 line 110): slot-0 and slot-1 NEVER claim in the same open.
      const otherSlot = slotStr === '0' ? '1' : '0';
      const sameOpenOtherSlot = Object.entries(p.claimedSlots).some(
        ([key, sess]) => key.endsWith(`:${otherSlot}`) && sess === sessionId,
      );
      if (sameOpenOtherSlot) {
        throw new Error('Multi-Handle Separation: slot 0 and slot 1 claims require separate app-opens');
      }
      const activePending = p.pendingClaims[`${epochStr}:${slotStr}`];
      if (activePending && (nowSec === null || nowSec < activePending.expiresAtSec)) {
        throw new Error(`Slot ${slotStr} has an active pending claim in epoch ${epochStr}`);
      }
      const sameOpenPendingOtherSlot = Object.entries(p.pendingClaims).some(
        ([key, entry]) => key.endsWith(`:${otherSlot}`)
          && entry.sessionId === sessionId
          && (nowSec === null || nowSec < entry.expiresAtSec),
      );
      if (sameOpenPendingOtherSlot) {
        throw new Error('Multi-Handle Separation: slot 0 and slot 1 claims require separate app-opens');
      }

      const emergencyOverride = mode === RolloverMode.EmergencyZeroLead && isZeroLeadEpoch;
      const sameOpenAllowed = mode === RolloverMode.Day1Onboarding || emergencyOverride;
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
    if (p.joinedEpoch === epochStr) {
      return { step: RolloverStep.AwaitEnrollmentSeal, epoch: targetEpoch };
    }
    return { step: RolloverStep.JoinNextEpoch, epoch: targetEpoch };
  }

  if (enrollmentStatus === EnrollmentStatus.PendingSeal) {
    return { step: RolloverStep.AwaitEnrollmentSeal, epoch: targetEpoch };
  }

  if (!p.claimedSlots[`${epochStr}:${slotStr}`]) {
    try {
      assertRolloverActionAllowed({
        action: RolloverAction.Claim,
        epoch: targetEpoch,
        slot,
        mode,
        isZeroLeadEpoch,
        progress: p,
        sessionId,
        nowSec,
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
