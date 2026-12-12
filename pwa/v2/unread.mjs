import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { banCertPreimage, digest } from '../../sdk/v2/crypto.mjs';
import { canonical } from '../../sdk/v2/types.mjs';

const HEX_16B_RE = /^[0-9a-f]{32}$/u;
const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;

export const MAX_SEEN_IDS = 500;
export const MAX_MOD_REASON_LEN = 200;

export const ServerMuteOp = Object.freeze({
  Mute: 'mute',
  Unmute: 'unmute',
});

/**
 * Counts unread private replies by comparing against the member's persisted `seenReplyIds`.
 */
export function countUnreadPrivateReplies({ privateReplies = [], seenReplyIds = [] }) {
  const seen = new Set(seenReplyIds.map(id => String(id).toLowerCase()));
  const unreadIds = new Set();
  for (const reply of privateReplies) {
    const id = typeof reply?.objectId === 'string' ? reply.objectId.toLowerCase() : '';
    if (id && !seen.has(id)) {
      unreadIds.add(id);
    }
  }
  return { unreadCount: unreadIds.size, unreadIds };
}

/**
 * Counts unread incoming direct messages across non-ignored conversations against `seenDmIds`.
 */
export function countUnreadDirectMessages({ conversations = [], seenDmIds = [] }) {
  const seen = new Set(seenDmIds.map(id => String(id).toLowerCase()));
  const unreadByPeer = new Map();
  let totalUnread = 0;
  for (const conv of conversations) {
    if (conv.ignored) continue;
    let peerUnread = 0;
    for (const msg of conv.messages ?? []) {
      if (msg.isOwn || msg.deleted) continue;
      const id = typeof msg.objectId === 'string' ? msg.objectId.toLowerCase() : '';
      if (id && !seen.has(id)) {
        peerUnread += 1;
      }
    }
    if (peerUnread > 0) {
      unreadByPeer.set(conv.peerPkHex, peerUnread);
      totalUnread += peerUnread;
    }
  }
  return { totalUnread, unreadByPeer };
}

/**
 * Pure bounded merge of newly viewed 32-byte hex object IDs into a persisted seen list.
 */
export function mergeSeenObjectIds(existingIds = [], newlySeenIds = [], maxSize = MAX_SEEN_IDS) {
  const out = [];
  const seen = new Set();
  for (const raw of [...existingIds, ...newlySeenIds]) {
    if (typeof raw !== 'string') continue;
    const norm = raw.toLowerCase();
    if (!HEX_32B_RE.test(norm) || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
  }
  if (out.length > maxSize) {
    return out.slice(out.length - maxSize);
  }
  return out;
}

/**
 * Returns true only when no local passkey or device passphrase protects the vault.
 * Passkey/passphrase-protected sessions MUST NEVER write secrets to `sessionStorage`
 * or bypass the unlock ceremony on refresh or browser tab restore.
 */
export function shouldAllowTabSession({ hasSavedPasskey = false, hasSavedPassphrase = false } = {}) {
  return !hasSavedPasskey && !hasSavedPassphrase;
}

/**
 * Serializes an unprotected in-tab unlock session (entropy only, bound to `genesisHash`)
 * for `sessionStorage`. Never stores `boardKeys`, `revealedContacts`, or vault snapshots,
 * and must never be used when a passkey or device passphrase is configured.
 * Note: browser session-restore / reopen-closed-tab may preserve `sessionStorage` until
 * explicitly cleared via Lock.
 */
export function serializeTabSession({ entropyHex, genesisHash }) {
  const cleanEntropy = typeof entropyHex === 'string' ? entropyHex.toLowerCase() : '';
  const cleanGenesis = typeof genesisHash === 'string' ? genesisHash.toLowerCase() : '';
  if (!HEX_16B_RE.test(cleanEntropy)) {
    throw new Error('Invalid entropyHex for tab session');
  }
  if (!HEX_32B_RE.test(cleanGenesis)) {
    throw new Error('Invalid genesisHash for tab session');
  }
  return JSON.stringify({ v: 2, entropyHex: cleanEntropy, genesisHash: cleanGenesis });
}

/**
 * Parses an unprotected in-tab unlock session, failing closed if `genesisHash` does not match.
 * Intentionally ignores any legacy `snapshot` field so `boardKeys`/`revealedContacts` are never
 * restored from `sessionStorage`.
 */
export function parseTabSession(raw, expectedGenesisHash) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const expected = typeof expectedGenesisHash === 'string' ? expectedGenesisHash.toLowerCase() : '';
  if (!HEX_32B_RE.test(expected)) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (
    !parsed
    || typeof parsed !== 'object'
    || parsed.v !== 2
    || typeof parsed.entropyHex !== 'string'
    || !HEX_16B_RE.test(parsed.entropyHex.toLowerCase())
    || typeof parsed.genesisHash !== 'string'
    || parsed.genesisHash.toLowerCase() !== expected
  ) {
    return null;
  }
  return {
    entropyHex: parsed.entropyHex.toLowerCase(),
    genesisHash: expected,
  };
}

/**
 * Replays `protocolState.moderationLog` in ascending `log_seq` order to determine whether
 * `personaPkHex` is currently muted by server-side moderation (`MutePersona` / `UnmutePersona`).
 */
export function isServerMutedPersona({ protocolState, personaPkHex }) {
  if (!(protocolState?.moderationLog instanceof Map) || typeof personaPkHex !== 'string') {
    return false;
  }
  const target = personaPkHex.toLowerCase();
  if (!HEX_32B_RE.test(target)) return false;
  const entries = [...protocolState.moderationLog.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
  let muted = false;
  for (const [, payload] of entries) {
    if (!payload || typeof payload !== 'object') continue;
    const pk = typeof payload.target_persona_pk === 'string' ? payload.target_persona_pk.toLowerCase() : '';
    if (pk !== target) continue;
    if (payload.kind === 'MutePersona') muted = true;
    else if (payload.kind === 'UnmutePersona') muted = false;
  }
  return muted;
}

/**
 * Checks whether `personaPkHex` is currently suspended by an active ban in `protocolState.globalBans`
 * (mirroring `V2ProtocolState::is_suspended_persona`).
 */
export function isSuspendedPersona({ protocolState, personaPkHex }) {
  if (typeof personaPkHex !== 'string') return false;
  const target = personaPkHex.toLowerCase();
  if (!HEX_32B_RE.test(target)) return false;
  const globalBans = Array.isArray(protocolState?.globalBans) ? protocolState.globalBans : [];
  if (globalBans.length === 0 || !(protocolState?.claims instanceof Map)) {
    return false;
  }
  const bannedPairs = new Set(globalBans.map(([nonce, tag]) => `${String(nonce)}:${String(tag)}`));
  for (const claim of protocolState.claims.values()) {
    if (typeof claim?.pk !== 'string' || claim.pk.toLowerCase() !== target) continue;
    if (claim.tagNonce == null || claim.tag == null) continue;
    if (bannedPairs.has(`${String(claim.tagNonce)}:${String(claim.tag)}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Defense-in-depth reader check: returns true if `personaPkHex` is currently server-muted
 * OR suspended by an active ban, so honest readers drop their content even if a malicious
 * Coordinator skips its own write-gate check.
 */
export function isModeratedAuthor({ protocolState, personaPkHex }) {
  return isServerMutedPersona({ protocolState, personaPkHex })
    || isSuspendedPersona({ protocolState, personaPkHex });
}

/**
 * Precomputes the set of currently moderator-hidden objects (`"${epoch}|${objectKind}|${objectId}"`)
 * once per fetch by replaying `protocolState.moderationLog` in ascending `log_seq` order.
 */
export function buildHiddenObjectsSet(protocolState) {
  const hidden = new Set();
  const modLog = protocolState?.moderationLog;
  if (!(modLog instanceof Map)) return hidden;
  const entries = [...modLog.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
  for (const [, payload] of entries) {
    if (!payload || typeof payload !== 'object') continue;
    if (payload.kind !== 'HideObject' && payload.kind !== 'UnhideObject') continue;
    const ep = payload.epoch != null ? String(payload.epoch) : '';
    const kind = typeof payload.object_kind === 'string' ? payload.object_kind : '';
    const id = typeof payload.object_id === 'string' ? payload.object_id.toLowerCase() : '';
    if (!ep || !kind || !HEX_32B_RE.test(id)) continue;
    const key = `${ep}|${kind}|${id}`;
    if (payload.kind === 'HideObject') {
      hidden.add(key);
    } else {
      hidden.delete(key);
    }
  }
  return hidden;
}

/**
 * Replays verified `protocolState.moderationLog` in ascending `log_seq` order (or queries
 * a precomputed `hiddenObjects` Set in O(1)) to determine whether `(epoch, objectKind, objectId)`
 * is currently hidden by `HideObject` / `UnhideObject`.
 * Clients derive moderator-hidden visibility strictly from the authenticated state log and
 * never trust the Coordinator's advisory `rawItem.visibility` field.
 */
export function isObjectHiddenByModeration({ protocolState, hiddenObjects = null, epoch, objectKind, objectId }) {
  if (
    epoch == null
    || typeof objectKind !== 'string'
    || typeof objectId !== 'string'
  ) {
    return false;
  }
  const targetId = objectId.toLowerCase();
  if (!HEX_32B_RE.test(targetId)) return false;
  const targetEpoch = String(BigInt(epoch));
  if (hiddenObjects instanceof Set) {
    return hiddenObjects.has(`${targetEpoch}|${objectKind}|${targetId}`);
  }
  const modLog = protocolState?.moderationLog;
  if (!(modLog instanceof Map)) {
    return false;
  }
  const entries = [...modLog.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
  let hidden = false;
  for (const [, payload] of entries) {
    if (!payload || typeof payload !== 'object') continue;
    if (payload.kind !== 'HideObject' && payload.kind !== 'UnhideObject') continue;
    if (String(payload.epoch ?? '') !== targetEpoch) continue;
    if (payload.object_kind !== objectKind) continue;
    const id = typeof payload.object_id === 'string' ? payload.object_id.toLowerCase() : '';
    if (id !== targetId) continue;
    hidden = payload.kind === 'HideObject';
  }
  return hidden;
}

/**
 * Replays `protocolState.moderationLog` in ascending `log_seq` order and returns all personas
 * currently muted by server-side moderation (`MutePersona` not followed by `UnmutePersona`),
 * enriched with their latest claim sequence and resolved `@handle` when available.
 */
export function listServerMutedPersonas({ protocolState, resolvedHandles = null, epoch = null } = {}) {
  if (!(protocolState?.moderationLog instanceof Map)) return [];
  const entries = [...protocolState.moderationLog.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
  const active = new Map();
  for (const [, payload] of entries) {
    if (!payload || typeof payload !== 'object') continue;
    const pk = typeof payload.target_persona_pk === 'string' ? payload.target_persona_pk.toLowerCase() : '';
    if (!HEX_32B_RE.test(pk)) continue;
    if (payload.kind === 'MutePersona') {
      active.set(pk, {
        personaPkHex: pk,
        epoch: payload.epoch != null ? String(payload.epoch) : (epoch != null ? String(epoch) : ''),
        claimSeq: payload.target_claim_log_seq != null ? String(payload.target_claim_log_seq) : null,
        reason: typeof payload.reason === 'string' ? payload.reason : '',
      });
    } else if (payload.kind === 'UnmutePersona') {
      active.delete(pk);
    }
  }
  const owners = resolvedHandles?.owners instanceof Map ? resolvedHandles.owners : null;
  const out = [];
  for (const entry of active.values()) {
    let handle = null;
    if (owners) {
      for (const [h, owner] of owners.entries()) {
        if (!owner?.personaPk) continue;
        const pkHex = bytesToHex(owner.personaPk).toLowerCase();
        if (pkHex === entry.personaPkHex) {
          handle = h;
          break;
        }
      }
    }
    let claimSeq = entry.claimSeq;
    if (!claimSeq && protocolState?.claims instanceof Map) {
      for (const [seq, claim] of protocolState.claims.entries()) {
        if (typeof claim?.pk === 'string' && claim.pk.toLowerCase() === entry.personaPkHex) {
          claimSeq = String(seq);
          break;
        }
      }
    }
    out.push({
      ...entry,
      claimSeq,
      handle,
    });
  }
  return out.sort((a, b) => (a.handle ?? a.personaPkHex).localeCompare(b.handle ?? b.personaPkHex));
}

function cleanModReason(reason, fallback = 'moderated') {
  const text = typeof reason === 'string' && reason.trim() ? reason.trim() : fallback;
  if (text.length > MAX_MOD_REASON_LEN || /[\x00-\x1f\x7f]/u.test(text)) {
    throw new Error('Invalid moderation reason');
  }
  return text;
}

/**
 * Builds a validated `MutePersona` or `UnmutePersona` wire payload.
 */
export function buildServerMuteAction({ epoch, targetPersonaPkHex, targetClaimSeq, op, reason = 'moderated' }) {
  if (op !== ServerMuteOp.Mute && op !== ServerMuteOp.Unmute) {
    throw new Error(`Unknown ServerMuteOp: ${String(op)}`);
  }
  const epStr = String(BigInt(epoch));
  const claimStr = String(targetClaimSeq);
  const pk = typeof targetPersonaPkHex === 'string' ? targetPersonaPkHex.toLowerCase() : '';
  if (!DECIMAL_RE.test(epStr) || BigInt(epStr) < 1n) {
    throw new Error('Epoch must be a positive integer');
  }
  if (!DECIMAL_RE.test(claimStr)) {
    throw new Error('targetClaimSeq must be a canonical decimal string');
  }
  if (!HEX_32B_RE.test(pk)) {
    throw new Error('targetPersonaPkHex must be 32-byte lowercase hex');
  }
  return {
    kind: op === ServerMuteOp.Mute ? 'MutePersona' : 'UnmutePersona',
    epoch: epStr,
    target_persona_pk: pk,
    target_claim_log_seq: claimStr,
    reason: cleanModReason(reason, op === ServerMuteOp.Mute ? 'muted by moderator' : 'unmuted by moderator'),
  };
}

/**
 * Builds and signs a `BanHandleTag` moderation payload matching `proxeny-core::verify_ban_target`.
 */
export function buildBanHandleTagAction({
  deploymentId,
  epoch,
  targetClaimSeq,
  targetTag,
  targetPersonaPkHex,
  banSlotIndex,
  actorEd25519Seed,
  reason = 'banned by moderator',
}) {
  const ep = BigInt(epoch);
  const claimSeq = BigInt(targetClaimSeq);
  const tag = BigInt(targetTag);
  const banSlot = BigInt(banSlotIndex);
  const pkHex = typeof targetPersonaPkHex === 'string' ? targetPersonaPkHex.toLowerCase() : '';
  if (!HEX_32B_RE.test(pkHex)) {
    throw new Error('targetPersonaPkHex must be 32-byte lowercase hex');
  }
  if (!(actorEd25519Seed instanceof Uint8Array) || actorEd25519Seed.length !== 32) {
    throw new Error('Expected 32-byte actorEd25519Seed');
  }
  const targetPersonaPkHashHex = digest(hexToBytes(pkHex));
  const preimage = banCertPreimage(
    deploymentId,
    ep,
    claimSeq,
    tag,
    hexToBytes(targetPersonaPkHashHex),
    banSlot,
  );
  const banCertSig = bytesToHex(ed25519.sign(canonical(preimage), actorEd25519Seed));
  return {
    kind: 'BanHandleTag',
    epoch: String(ep),
    target_claim_log_seq: String(claimSeq),
    target_tag: String(tag),
    target_persona_pk_hash: targetPersonaPkHashHex,
    ban_cert_sig: banCertSig,
    reason: cleanModReason(reason, 'banned by moderator'),
  };
}

/**
 * Pure projection of currently active cryptographic handle bans from `protocolState.globalBans`,
 * skipping tombstoned (`tagNonce === 0n`) slots revoked via `RevokeBan`, and resolving each
 * ban's `@handle`, `claimSeq`, `epoch`, and moderation `reason` where available.
 */
export function listActiveBannedHandles({ protocolState, resolvedHandles = null } = {}) {
  const globalBans = Array.isArray(protocolState?.globalBans) ? protocolState.globalBans : [];
  if (globalBans.length === 0) return [];

  const handleByPk = new Map();
  if (resolvedHandles?.owners instanceof Map) {
    for (const [h, owner] of resolvedHandles.owners.entries()) {
      if (owner?.personaPk instanceof Uint8Array) {
        handleByPk.set(bytesToHex(owner.personaPk).toLowerCase(), h);
      } else if (typeof owner?.personaPk === 'string') {
        handleByPk.set(owner.personaPk.toLowerCase(), h);
      }
    }
  }

  const claimByBanKey = new Map();
  if (protocolState?.claims instanceof Map) {
    for (const [seq, claim] of protocolState.claims.entries()) {
      if (claim?.tagNonce == null || claim?.tag == null) continue;
      const key = `${String(BigInt(claim.tagNonce))}:${String(BigInt(claim.tag))}`;
      if (!claimByBanKey.has(key)) {
        claimByBanKey.set(key, {
          claimSeq: String(seq),
          epoch: claim.epoch != null ? String(claim.epoch) : null,
          personaPkHex: typeof claim.pk === 'string' ? claim.pk.toLowerCase() : null,
        });
      }
    }
  }

  const modInfoByTag = new Map();
  const modLog = protocolState?.moderationLog;
  if (modLog instanceof Map) {
    const ordered = [...modLog.entries()].sort((a, b) => (BigInt(a[0]) < BigInt(b[0]) ? -1 : 1));
    for (const [, entry] of ordered) {
      const action = entry?.action ?? entry;
      if (action?.kind !== 'BanHandleTag' || action.target_tag == null) continue;
      modInfoByTag.set(String(action.target_tag), {
        reason: typeof action.reason === 'string' ? action.reason : '',
        claimSeq: action.target_claim_log_seq != null ? String(action.target_claim_log_seq) : null,
        epoch: action.epoch != null ? String(action.epoch) : null,
      });
    }
  }

  const out = [];
  for (let idx = 0; idx < globalBans.length; idx += 1) {
    const pair = globalBans[idx];
    if (!Array.isArray(pair) || pair.length < 2) continue;
    const tagNonce = BigInt(pair[0]);
    const tag = BigInt(pair[1]);
    // RevokeBan tombstones the slot by zeroing tag_nonce.
    if (tagNonce === 0n) continue;
    const key = `${String(tagNonce)}:${String(tag)}`;
    const matchedClaim = claimByBanKey.get(key) ?? null;
    const modInfo = modInfoByTag.get(String(tag)) ?? null;
    const personaPkHex = matchedClaim?.personaPkHex ?? null;
    const handle = personaPkHex ? (handleByPk.get(personaPkHex) ?? null) : null;
    out.push({
      banId: String(idx),
      tagNonce: String(tagNonce),
      tag: String(tag),
      handle,
      personaPkHex,
      claimSeq: matchedClaim?.claimSeq ?? modInfo?.claimSeq ?? null,
      epoch: matchedClaim?.epoch ?? modInfo?.epoch ?? null,
      reason: modInfo?.reason ?? '',
    });
  }

  return out.sort((a, b) => Number(a.banId) - Number(b.banId));
}

/**
 * Builds a validated `RevokeBan` authority governance payload.
 */
export function buildRevokeBanGovernancePayload({ targetBanId, reason = 'ban revoked by administrator' }) {
  const banIdStr = String(targetBanId ?? '').trim();
  if (!DECIMAL_RE.test(banIdStr)) {
    throw new Error('targetBanId must be a canonical non-negative integer');
  }
  return {
    kind: 'RevokeBan',
    target_ban_id: banIdStr,
    reason: cleanModReason(reason, 'ban revoked by administrator'),
  };
}
