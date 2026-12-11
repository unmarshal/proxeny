import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deploymentHash, derivePersonaTag } from '../../sdk/v2/crypto.mjs';
import { SessionGate } from './alarm.mjs';
import { ClaimSlotStatus, JoinStatus, MAX_PENDING_CLAIM_RETRIES, RolloverMode } from './rollover.mjs';
import { deriveMemberIdentity } from './vault.mjs';

export const HandleAvailability = Object.freeze({
  Available: 'available',
  Taken: 'taken',
  Suspended: 'suspended',
  Invalid: 'invalid',
  Unknown: 'unknown',
});

/**
 * Selects the session rollover mode for claiming a persona in `targetEpoch`.
 * Term 1 (`targetEpoch === initialEpoch`) always runs in `Day1Onboarding` mode so
 * direct-admitted or restored members who claim without holding `K_board` yet are
 * never falsely blocked by cross-term rollover separation.
 */
export function resolveClaimRolloverMode({
  targetEpoch,
  initialEpoch = 1n,
  emergencyOverride = false,
}) {
  if (BigInt(targetEpoch) === BigInt(initialEpoch)) {
    return RolloverMode.Day1Onboarding;
  }
  if (emergencyOverride) {
    return RolloverMode.EmergencyZeroLead;
  }
  return undefined;
}

/**
 * Returns true only when a peer key-wrap batch upload failed because that
 * random batch slot's nullifier was already spent (e.g. after locking and
 * restoring on the same device), so the caller can safely pick another slot.
 */
export function isRetryablePeerWrapBatchError(err) {
  if (!err || typeof err !== 'object') {
    return false;
  }
  if (err.status === 409) {
    return true;
  }
  if (err.status === 400 && /Repeated wrap batch nullifier/iu.test(String(err.message ?? ''))) {
    return true;
  }
  return false;
}

/**
 * Pure, fail-closed handle availability check against the WASM-verified handle registry.
 * Because the Coordinator is operator-blind to encrypted PersonaName ciphertexts, uniqueness
 * ("FirstClaimWinsByPersonaName") is enforced by clients via `resolveHandles`.
 */
export function checkHandleAvailability({
  rawHandle,
  resolvedHandles,
  validateHandle,
  normalizeHandle,
}) {
  const cleaned = typeof rawHandle === 'string' ? rawHandle.trim().replace(/^@/u, '') : '';
  if (!cleaned || !validateHandle(cleaned)) {
    return { status: HandleAvailability.Invalid, normalized: null, owner: null };
  }
  const normalized = normalizeHandle(cleaned);
  if (!resolvedHandles || !(resolvedHandles.owners instanceof Map)) {
    return { status: HandleAvailability.Unknown, normalized, owner: null };
  }
  const owner = resolvedHandles.owners.get(normalized) ?? null;
  if (!owner) {
    return { status: HandleAvailability.Available, normalized, owner: null };
  }
  if (owner.status === 'suspended') {
    return { status: HandleAvailability.Suspended, normalized, owner };
  }
  return { status: HandleAvailability.Taken, normalized, owner };
}

/**
 * Finds the cryptographically verified handle owned by `personaPkHex` in `resolvedHandles`.
 */
export function findOwnedHandle({ resolvedHandles, personaPkHex }) {
  if (!resolvedHandles || !(resolvedHandles.owners instanceof Map) || typeof personaPkHex !== 'string') {
    return null;
  }
  const target = personaPkHex.toLowerCase();
  for (const [handle, owner] of resolvedHandles.owners.entries()) {
    const ownerPkHex = owner?.personaPk instanceof Uint8Array
      ? bytesToHex(owner.personaPk).toLowerCase()
      : (typeof owner?.personaPk === 'string' ? owner.personaPk.toLowerCase() : '');
    if (ownerPkHex === target) {
      return {
        handle,
        status: owner.status,
        ownerClaimSeq: String(owner.ownerClaimSeq),
      };
    }
  }
  return null;
}

export const OnboardingStep = Object.freeze({
  SessionNotReady: 'session_not_ready',
  CreateOrRestoreSeed: 'create_or_restore_seed',
  ConfirmSeedBackup: 'confirm_seed_backup',
  AwaitAdmission: 'await_admission',
  BannedFromEpoch: 'banned_from_epoch',
  ReadyToJoinEpoch: 'ready_to_join_epoch',
  AwaitEnrollmentSeal: 'await_enrollment_seal',
  ClaimRolloverPersona: 'claim_rollover_persona',
  ClaimHandle: 'claim_handle',
  RetryPendingClaim: 'retry_pending_claim',
  AwaitClaimConfirmation: 'await_claim_confirmation',
  AwaitRolloverWrap: 'await_rollover_wrap',
  NameHandle: 'name_handle',
  EnrolledReady: 'enrolled_ready',
});

/**
 * Pure local check matching `JoinGate` / `BanChunkCheck` in Circom:
 * returns `true` iff any active (non-tombstoned) `[tagNonce, tag]` in `epochRecord(ep).frozenBans`
 * matches `derivePersonaTag(deploymentHash(deploymentId), rootS, tagNonce)`.
 */
export function isIdentityBannedForEpoch({ deploymentId, rootS, protocolState, targetEpoch }) {
  if (!deploymentId || rootS == null || !protocolState || targetEpoch == null) {
    return false;
  }
  let frozenBans = [];
  try {
    const record = protocolState.epochRecord?.(BigInt(targetEpoch));
    if (Array.isArray(record?.frozenBans)) {
      frozenBans = record.frozenBans;
    }
  } catch {
    return false;
  }
  if (frozenBans.length === 0) return false;
  const dHash = deploymentHash(deploymentId);
  for (const entry of frozenBans) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const tagNonce = BigInt(entry[0]);
    if (tagNonce === 0n) continue;
    const bannedTag = BigInt(entry[1]);
    if (derivePersonaTag(dHash, rootS, tagNonce) === bannedTag) {
      return true;
    }
  }
  return false;
}

/**
 * Pure inspection of a member's cryptographic standing in the verified `protocolState`
 * for `targetEpoch` (works identically on fresh onboarding AND 12-word restore on a new device).
 */
export function detectMemberStanding({ identity, protocolState, targetEpoch, deploymentId = '' }) {
  if (!identity || !protocolState || targetEpoch == null) {
    return {
      admitted: false,
      bannedInEpoch: false,
      sealedInEpoch: false,
      confirmedClaimSeq: null,
      hasPublishedName: false,
    };
  }
  const ep = BigInt(targetEpoch);
  let admitted = false;
  try {
    const roster = protocolState.admissionRoster(ep);
    admitted = Array.isArray(roster) && roster.some(entry => String(entry) === identity.directoryId);
  } catch {
    admitted = false;
  }

  let sealedInEpoch = false;
  try {
    const record = protocolState.epochRecord(ep);
    const members = record?.enrollmentMembers ?? [];
    sealedInEpoch = Array.isArray(members) && members.some(m => String(m) === identity.epochCommitment);
  } catch {
    sealedInEpoch = false;
  }

  let confirmedClaimSeq = null;
  const claims = protocolState.claims;
  if (claims instanceof Map) {
    for (const [seq, claim] of claims.entries()) {
      if (
        BigInt(claim.epoch) === ep
        && Number(claim.slot) === 0
        && typeof claim.pk === 'string'
        && claim.pk.toLowerCase() === identity.personaPk0Hex
      ) {
        confirmedClaimSeq = String(seq);
        break;
      }
    }
  }

  let hasPublishedName = false;
  if (protocolState.names instanceof Map && claims instanceof Map) {
    for (const name of protocolState.names.values()) {
      const claimSeqBig = BigInt(name.claimSeq);
      if (confirmedClaimSeq !== null && String(claimSeqBig) === confirmedClaimSeq && BigInt(name.epoch) === ep) {
        hasPublishedName = true;
        break;
      }
      const namedClaim = claims.get(claimSeqBig);
      if (
        namedClaim
        && BigInt(namedClaim.epoch) <= ep
        && Number(namedClaim.slot) === 0
        && typeof namedClaim.pk === 'string'
        && namedClaim.pk.toLowerCase() === identity.personaPk0Hex
      ) {
        hasPublishedName = true;
        break;
      }
    }
  }

  const bannedInEpoch = isIdentityBannedForEpoch({
    deploymentId,
    rootS: identity.rootS,
    protocolState,
    targetEpoch: ep,
  });

  return {
    admitted,
    bannedInEpoch,
    sealedInEpoch,
    confirmedClaimSeq,
    hasPublishedName,
  };
}

/**
 * Pure onboarding state-machine projection:
 * `(vault, protocolState, progress, sessionPosture, deploymentId) -> OnboardingView`.
 * Zero DOM access, zero network calls, zero clocks.
 */
export function deriveOnboardingView({
  deploymentId,
  initialEpoch = 1n,
  vault = null,
  protocolState = null,
  progress = null,
  sessionPosture = null,
  resolvedHandles = null,
  effectiveOpenId = null,
}) {
  if (!sessionPosture || sessionPosture.gate !== SessionGate.Ready || !protocolState) {
    return {
      step: OnboardingStep.SessionNotReady,
      targetEpoch: null,
      identity: null,
      standing: null,
      boardKeyHex: null,
      pendingClaim: null,
      handle: null,
      verifiedHandle: null,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  const targetEpoch = protocolState.liveEpoch ?? protocolState.latestEpoch ?? null;
  if (targetEpoch == null) {
    return {
      step: OnboardingStep.SessionNotReady,
      targetEpoch: null,
      identity: null,
      standing: null,
      boardKeyHex: null,
      pendingClaim: null,
      handle: null,
      verifiedHandle: null,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }
  const epochStr = String(targetEpoch);

  if (!vault) {
    return {
      step: OnboardingStep.CreateOrRestoreSeed,
      targetEpoch: epochStr,
      identity: null,
      standing: null,
      boardKeyHex: null,
      pendingClaim: null,
      handle: null,
      verifiedHandle: null,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  const isZeroLeadEpoch = Number(protocolState?.policy?.open_epoch_lead_secs_min) === 0;
  const entropy = hexToBytes(vault.entropyHex);
  const identity = deriveMemberIdentity({ entropy, deploymentId, epoch: targetEpoch, initialEpoch, protocolState });
  const standing = detectMemberStanding({ identity, protocolState, targetEpoch, deploymentId });
  const boardKeyHex = vault.boardKeys?.[epochStr] ?? null;
  const verifiedHandle = findOwnedHandle({ resolvedHandles, personaPkHex: identity.personaPk0Hex });
  const handleCollision = standing.hasPublishedName && resolvedHandles !== null && verifiedHandle === null;

  if (!vault.backedUp) {
    return {
      step: OnboardingStep.ConfirmSeedBackup,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  const slotKey = `${epochStr}:0`;
  const rawSlotEntry = progress?.claimedSlots?.[slotKey] ?? null;
  const slotEntry = (
    rawSlotEntry
    && (
      !rawSlotEntry.personaPkHex
      || rawSlotEntry.personaPkHex === identity.personaPk0Hex
      || rawSlotEntry.personaPkHex === identity.rotatedPersonaPk0Hex
    )
  ) ? rawSlotEntry : null;

  if (standing.confirmedClaimSeq !== null) {
    if (!boardKeyHex) {
      return {
        step: OnboardingStep.AwaitRolloverWrap,
        targetEpoch: epochStr,
        identity,
        standing,
        boardKeyHex: null,
        pendingClaim: null,
        handle: null,
        verifiedHandle: null,
        handleCollision: false,
        rolloverSeparationBlocked: false,
      };
    }
    if (standing.hasPublishedName) {
      const displayHandle = handleCollision
        ? null
        : (verifiedHandle?.handle ?? vault.handle ?? null);
      return {
        step: OnboardingStep.EnrolledReady,
        targetEpoch: epochStr,
        identity,
        standing,
        boardKeyHex,
        pendingClaim: null,
        handle: displayHandle,
        verifiedHandle,
        handleCollision,
        rolloverSeparationBlocked: false,
      };
    }
    return {
      step: OnboardingStep.NameHandle,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  if (!standing.admitted) {
    return {
      step: OnboardingStep.AwaitAdmission,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  if (standing.bannedInEpoch) {
    return {
      step: OnboardingStep.BannedFromEpoch,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  if (!standing.sealedInEpoch) {
    const isInitialEpoch = BigInt(epochStr) === BigInt(initialEpoch);
    const joinMatchesIdentity = !progress?.joinCommitment || progress.joinCommitment === identity.epochCommitment;
    const joinPending = progress?.joinedEpoch === epochStr
      && progress?.joinStatus !== null
      && progress?.joinStatus !== JoinStatus.Rejected
      && joinMatchesIdentity;
    const claimUsedThisOpen = Boolean(
      effectiveOpenId
      && progress?.claimedSlots
      && Object.values(progress.claimedSlots).some(entry => entry.sessionId === effectiveOpenId),
    );
    return {
      step: joinPending ? OnboardingStep.AwaitEnrollmentSeal : OnboardingStep.ReadyToJoinEpoch,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: !isInitialEpoch && !joinPending && claimUsedThisOpen,
      isZeroLeadEpoch,
    };
  }

  if (slotEntry && slotEntry.status === ClaimSlotStatus.Confirmed) {
    return {
      step: OnboardingStep.AwaitClaimConfirmation,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  if (slotEntry && (slotEntry.status === ClaimSlotStatus.Posting || slotEntry.status === ClaimSlotStatus.Unknown)) {
    return {
      step: OnboardingStep.RetryPendingClaim,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: {
        status: slotEntry.status,
        retryCount: slotEntry.retryCount,
        retriesRemaining: Math.max(0, MAX_PENDING_CLAIM_RETRIES - slotEntry.retryCount),
      },
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: false,
    };
  }

  const joinOrSealSameOpen = Boolean(
    effectiveOpenId
    && ((progress?.joinedEpoch === epochStr && progress?.joinSessionId === effectiveOpenId)
      || (progress?.sealObservedEpoch === epochStr && progress?.sealObservedSessionId === effectiveOpenId)),
  );
  const isInitialEpoch = BigInt(epochStr) === BigInt(initialEpoch);

  // On Term 2+ rollovers (when we don't hold K_board(e) yet OR already own a persistent @handle
  // from an earlier term), claim the persona directly without re-asking to pick a new @handle.
  if (!boardKeyHex || standing.hasPublishedName) {
    return {
      step: OnboardingStep.ClaimRolloverPersona,
      targetEpoch: epochStr,
      identity,
      standing,
      boardKeyHex,
      pendingClaim: null,
      handle: vault.handle ?? null,
      verifiedHandle,
      handleCollision: false,
      rolloverSeparationBlocked: !isInitialEpoch && joinOrSealSameOpen,
      isZeroLeadEpoch,
    };
  }

  return {
    step: OnboardingStep.ClaimHandle,
    targetEpoch: epochStr,
    identity,
    standing,
    boardKeyHex,
    pendingClaim: null,
    handle: vault.handle ?? null,
    verifiedHandle,
    handleCollision: false,
    rolloverSeparationBlocked: !isInitialEpoch && joinOrSealSameOpen,
    isZeroLeadEpoch,
  };
}
