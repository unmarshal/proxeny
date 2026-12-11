import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { deriveHkdf, digest, qrSas6Digit } from '../../sdk/v2/crypto.mjs';
import { decodeBase64, encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { XWING_PUBKEY_BYTES } from './board.mjs';

const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;
const HEX_16B_RE = /^[0-9a-f]{32}$/u;
const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;

export const ModeratorRosterOp = Object.freeze({
  Appoint: 'appoint',
  Revoke: 'revoke',
});

export const MemberStandingOp = Object.freeze({
  Revoke: 'revoke',
  Restore: 'restore',
});

export const ScannedQrKind = Object.freeze({
  DirectAdmit: 'direct_admit',
  DirectoryId: 'directory_id',
  Invalid: 'invalid',
});

export function deriveAdminSigningSeeds(entropy, deploymentId) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  if (typeof deploymentId !== 'string' || deploymentId.length === 0) {
    throw new Error('Expected non-empty deploymentId');
  }
  return {
    ed25519Seed: deriveHkdf(entropy, ['proxeny-admin-ed25519-v2', deploymentId], 32),
    mldsa65Seed: deriveHkdf(entropy, ['proxeny-admin-mldsa65-v2', deploymentId], 32),
  };
}

export function deriveAdminSigningKeypairs(entropy, deploymentId) {
  const { ed25519Seed, mldsa65Seed } = deriveAdminSigningSeeds(entropy, deploymentId);
  const ed25519Pk = ed25519.getPublicKey(ed25519Seed);
  const mldsa = ml_dsa65.keygen(mldsa65Seed);
  return {
    ed25519Seed,
    ed25519Pk,
    ed25519PkHex: bytesToHex(ed25519Pk).toLowerCase(),
    mldsa65SecretKey: mldsa.secretKey,
    mldsa65PublicKey: mldsa.publicKey,
    mldsa65PkHex: bytesToHex(mldsa.publicKey).toLowerCase(),
  };
}

/**
 * Checks whether `(entropy, deploymentId)` corresponds to an active hybrid (Ed25519 + ML-DSA-65)
 * administrator in `adminSet.members`. Fails closed unless BOTH hybrid public key halves match.
 */
export function deriveAdminSigningActor({ entropy, deploymentId, adminSet }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16 || !adminSet || !Array.isArray(adminSet.members)) {
    return { isAdmin: false, index: -1, actor: null, ed25519PkHex: null };
  }
  const keys = deriveAdminSigningKeypairs(entropy, deploymentId);
  for (let i = 0; i < adminSet.members.length; i += 1) {
    const member = adminSet.members[i];
    const edMatch = typeof member?.signing?.ed25519 === 'string'
      && member.signing.ed25519.toLowerCase() === keys.ed25519PkHex;
    const pqMatch = typeof member?.signing?.mldsa65 === 'string'
      && member.signing.mldsa65.toLowerCase() === keys.mldsa65PkHex;
    if (edMatch && pqMatch) {
      return {
        isAdmin: true,
        index: i,
        actor: {
          index: i,
          ed25519: keys.ed25519Seed,
          mldsa65: keys.mldsa65SecretKey,
        },
        ed25519PkHex: keys.ed25519PkHex,
      };
    }
  }
  return { isAdmin: false, index: -1, actor: null, ed25519PkHex: keys.ed25519PkHex };
}

/**
 * Deterministically derives a member's hybrid (Ed25519 + ML-DSA-65) moderator signing keypair
 * from `(personaSeed, deploymentId)` for `ModAccept` and moderator-signed `Moderation` leaves.
 * Binding to `personaSeed` (rather than raw root `entropy`) ensures rotating to a fresh handle
 * derives a fresh unlinkable moderator keypair instead of reusing and linking the old one.
 */
export function deriveModeratorSigningKeypairs(personaSeed, deploymentId) {
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }
  if (typeof deploymentId !== 'string' || deploymentId.length === 0) {
    throw new Error('Expected non-empty deploymentId');
  }
  const ed25519Seed = deriveHkdf(personaSeed, ['proxeny-mod-ed25519-v3', deploymentId], 32);
  const mldsa65Seed = deriveHkdf(personaSeed, ['proxeny-mod-mldsa65-v3', deploymentId], 32);
  const ed25519Pk = ed25519.getPublicKey(ed25519Seed);
  const mldsa = ml_dsa65.keygen(mldsa65Seed);
  return {
    ed25519: ed25519Seed,
    ed25519Seed,
    ed25519Pk,
    ed25519PkHex: bytesToHex(ed25519Pk).toLowerCase(),
    mldsa65: mldsa.secretKey,
    mldsa65SecretKey: mldsa.secretKey,
    mldsa65PublicKey: mldsa.publicKey,
    mldsa65PkHex: bytesToHex(mldsa.publicKey).toLowerCase(),
  };
}

/**
 * Pure lookup of a persona's `ModAccept` and `SetModeratorRoster` standing in `protocolState`.
 * `acceptedModerators` maps `sha256(persona_pk) -> mod_ed25519_pk`; `activeModerators` maps
 * `mod_ed25519_pk -> sha256(persona_pk)`.
 */
export function resolvePersonaModeratorStatus({ protocolState, personaPkHex }) {
  if (!protocolState || typeof personaPkHex !== 'string' || !HEX_32B_RE.test(personaPkHex.toLowerCase())) {
    return { personaPkHashHex: null, acceptedModPkHex: null, isAccepted: false, isActive: false };
  }
  const personaPkHashHex = digest(hexToBytes(personaPkHex.toLowerCase()));
  const acceptedMap = protocolState.acceptedModerators instanceof Map ? protocolState.acceptedModerators : new Map();
  const activeMap = protocolState.activeModerators instanceof Map ? protocolState.activeModerators : new Map();

  let acceptedModPkHex = acceptedMap.get(personaPkHashHex) ?? null;
  let activeModPkHex = null;
  for (const [modPkHex, boundHashHex] of activeMap.entries()) {
    if (String(boundHashHex).toLowerCase() === personaPkHashHex) {
      activeModPkHex = String(modPkHex).toLowerCase();
      break;
    }
  }
  if (!acceptedModPkHex && activeModPkHex) {
    acceptedModPkHex = activeModPkHex;
  }
  return {
    personaPkHashHex,
    acceptedModPkHex: acceptedModPkHex ? String(acceptedModPkHex).toLowerCase() : null,
    isAccepted: Boolean(acceptedModPkHex),
    isActive: Boolean(activeModPkHex),
  };
}

/**
 * Pure builder for the next `AuthorityGovPayload::SetModeratorRoster.moderators` array.
 * Fails closed if appointing a key that has not published `ModAccept` in `protocolState`.
 */
export function buildNextModeratorRoster({ protocolState, targetModPkHex, op }) {
  if (op !== ModeratorRosterOp.Appoint && op !== ModeratorRosterOp.Revoke) {
    throw new Error(`Unknown ModeratorRosterOp: ${String(op)}`);
  }
  const normalizedTarget = typeof targetModPkHex === 'string' ? targetModPkHex.toLowerCase() : '';
  if (!HEX_32B_RE.test(normalizedTarget)) {
    throw new Error('Moderator signing key must be 32-byte lowercase hex');
  }
  const activeMap = protocolState?.activeModerators instanceof Map ? protocolState.activeModerators : new Map();
  const acceptedMap = protocolState?.acceptedModerators instanceof Map ? protocolState.acceptedModerators : new Map();

  const nextSet = new Set([...activeMap.keys()].map(pk => String(pk).toLowerCase()));
  if (op === ModeratorRosterOp.Appoint) {
    const isAccepted = [...acceptedMap.values()].some(pk => String(pk).toLowerCase() === normalizedTarget);
    if (!isAccepted) {
      throw new Error('Target persona must publish ModAccept before being appointed as moderator');
    }
    nextSet.add(normalizedTarget);
  } else {
    nextSet.delete(normalizedTarget);
  }
  return [...nextSet].sort();
}

/**
 * Encodes a member's Direct-Admit QR payload containing their deployment, Directory ID,
 * and ephemeral 1216-byte X-Wing KEM public key.
 */
export function encodeDirectAdmitQr({ deploymentId, directoryId, publicKey }) {
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  const dirStr = String(directoryId);
  if (!DECIMAL_RE.test(dirStr) || BigInt(dirStr) === 0n) {
    throw new Error('directoryId must be a positive canonical decimal');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBKEY_BYTES) {
    throw new Error('Expected 1216-byte X-Wing public key');
  }
  return JSON.stringify({
    v: 2,
    kind: 'direct_admit',
    d: deploymentId,
    dir: dirStr,
    pk: encodeBase64(publicKey),
  });
}

/**
 * Strictly parses a scanned QR or pasted input for Admin admission:
 * - JSON Direct-Admit request `{ v: 2, kind: 'direct_admit', d, dir, pk }`
 * - OR bare canonical decimal `directory_id`
 */
export function parseScannedQrPayload(rawText, expectedDeploymentId) {
  if (typeof rawText !== 'string') {
    return { kind: ScannedQrKind.Invalid, error: 'QR payload must be text' };
  }
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { kind: ScannedQrKind.Invalid, error: 'QR payload is empty' };
  }
  if (DECIMAL_RE.test(trimmed) && BigInt(trimmed) > 0n) {
    return { kind: ScannedQrKind.DirectoryId, directoryId: trimmed };
  }
  if (trimmed.startsWith('{')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid JSON QR payload' };
    }
    if (!parsed || typeof parsed !== 'object' || parsed.v !== 2 || parsed.kind !== 'direct_admit') {
      return { kind: ScannedQrKind.Invalid, error: 'Unsupported QR payload format' };
    }
    if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {
      return { kind: ScannedQrKind.Invalid, error: 'QR payload is for a different community deployment' };
    }
    if (typeof parsed.dir !== 'string' || !DECIMAL_RE.test(parsed.dir) || BigInt(parsed.dir) === 0n) {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid directory ID in Direct-Admit QR' };
    }
    if (typeof parsed.pk !== 'string') {
      return { kind: ScannedQrKind.Invalid, error: 'Missing ephemeral public key in Direct-Admit QR' };
    }
    let publicKey;
    try {
      publicKey = decodeBase64(parsed.pk);
    } catch {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid base64 public key in Direct-Admit QR' };
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBKEY_BYTES) {
      return { kind: ScannedQrKind.Invalid, error: 'Direct-Admit public key must be 1216 bytes (X-Wing)' };
    }
    return {
      kind: ScannedQrKind.DirectAdmit,
      deploymentId: parsed.d,
      directoryId: parsed.dir,
      publicKey,
    };
  }
  return { kind: ScannedQrKind.Invalid, error: 'Expected a Directory ID or Direct-Admit QR payload' };
}

export function computeDirectAdmitSas({ deploymentId, directoryId, publicKey, adminNonce }) {
  const sas = qrSas6Digit(deploymentId, BigInt(directoryId), publicKey, adminNonce);
  return String(sas).padStart(6, '0');
}

/**
 * Encodes the Admin's 16-byte `adminNonce` challenge so the Member can independently compute
 * and compare the identical 6-digit SAS aloud before the Admin signs Direct-Admit.
 */
export function encodeDirectAdmitChallenge({ deploymentId, adminNonce }) {
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  if (!(adminNonce instanceof Uint8Array) || adminNonce.length !== 16) {
    throw new Error('Expected 16-byte adminNonce');
  }
  return JSON.stringify({
    v: 2,
    kind: 'direct_admit_challenge',
    d: deploymentId,
    n: bytesToHex(adminNonce),
  });
}

/**
 * Strictly parses an Admin's Direct-Admit SAS challenge QR or pasted 32-hex nonce.
 */
export function parseDirectAdmitChallenge(rawText, expectedDeploymentId) {
  if (typeof rawText !== 'string') {
    return { ok: false, error: 'Challenge payload must be text' };
  }
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { ok: false, error: 'Challenge payload is empty' };
  }
  if (HEX_16B_RE.test(trimmed.toLowerCase())) {
    return { ok: true, deploymentId: expectedDeploymentId ?? null, adminNonce: hexToBytes(trimmed.toLowerCase()) };
  }
  if (!trimmed.startsWith('{')) {
    return { ok: false, error: 'Expected a Direct-Admit challenge QR or 32-hex nonce' };
  }
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: 'Invalid JSON in Direct-Admit challenge' };
  }
  if (!parsed || typeof parsed !== 'object' || parsed.v !== 2 || parsed.kind !== 'direct_admit_challenge') {
    return { ok: false, error: 'Unsupported Direct-Admit challenge format' };
  }
  if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {
    return { ok: false, error: 'Challenge is for a different community deployment' };
  }
  if (typeof parsed.n !== 'string' || !HEX_16B_RE.test(parsed.n.toLowerCase())) {
    return { ok: false, error: 'Invalid 16-byte nonce in Direct-Admit challenge' };
  }
  return {
    ok: true,
    deploymentId: parsed.d,
    adminNonce: hexToBytes(parsed.n.toLowerCase()),
  };
}

/**
 * Encodes the Admin's signed Direct-Admit confirmation receipt (`cert` + `epoch`) so the Member
 * can fetch and verify the X-Wing wrapped board key from `GET /v2/epochs/:e/direct-admit/:hash`.
 */
export function encodeDirectAdmitConfirm({ deploymentId, epoch, cert }) {
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  const epStr = String(BigInt(epoch));
  if (!DECIMAL_RE.test(epStr) || BigInt(epStr) === 0n) {
    throw new Error('epoch must be a positive integer');
  }
  if (!cert || typeof cert !== 'object' || String(cert.admit_kind) !== '1') {
    throw new Error('Expected DirectQr admission certificate');
  }
  return JSON.stringify({
    v: 2,
    kind: 'direct_admit_confirm',
    d: deploymentId,
    e: epStr,
    cert,
  });
}

/**
 * Strictly parses an Admin's Direct-Admit confirmation receipt for the expected deployment & member.
 */
export function parseDirectAdmitConfirm(rawText, { expectedDeploymentId, expectedDirectoryId } = {}) {
  if (typeof rawText !== 'string') {
    return { ok: false, error: 'Confirmation payload must be text' };
  }
  const trimmed = rawText.trim();
  if (!trimmed.startsWith('{')) {
    return { ok: false, error: 'Expected a Direct-Admit confirmation QR or JSON receipt' };
  }
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: 'Invalid JSON in Direct-Admit confirmation' };
  }
  if (!parsed || typeof parsed !== 'object' || parsed.v !== 2 || parsed.kind !== 'direct_admit_confirm') {
    return { ok: false, error: 'Unsupported Direct-Admit confirmation format' };
  }
  if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {
    return { ok: false, error: 'Confirmation is for a different community deployment' };
  }
  if (typeof parsed.e !== 'string' || !DECIMAL_RE.test(parsed.e) || BigInt(parsed.e) === 0n) {
    return { ok: false, error: 'Invalid epoch in Direct-Admit confirmation' };
  }
  const cert = parsed.cert;
  if (
    !cert
    || typeof cert !== 'object'
    || String(cert.admit_kind) !== '1'
    || cert.code_hash_or_zero !== '00'.repeat(32)
    || typeof cert.directory_id_hash !== 'string'
    || !DECIMAL_RE.test(cert.directory_id_hash)
    || BigInt(cert.directory_id_hash) === 0n
    || typeof cert.e_mint !== 'string'
    || !DECIMAL_RE.test(cert.e_mint)
    || typeof cert.valid_epochs !== 'string'
    || !DECIMAL_RE.test(cert.valid_epochs)
    || typeof cert.admin_pk !== 'string'
    || !HEX_32B_RE.test(cert.admin_pk.toLowerCase())
    || typeof cert.admin_sig !== 'string'
    || !HEX_64B_RE.test(cert.admin_sig.toLowerCase())
  ) {
    return { ok: false, error: 'Malformed Direct-Admit certificate' };
  }
  if (expectedDirectoryId && cert.directory_id_hash !== String(expectedDirectoryId)) {
    return { ok: false, error: 'Direct-Admit certificate is bound to a different Directory ID' };
  }
  return {
    ok: true,
    deploymentId: parsed.d,
    epoch: parsed.e,
    cert,
  };
}

function csvEscape(value) {
  const text = String(value ?? '');
  if (/[",\r\n]/u.test(text)) return '"' + text.replace(/"/gu, '""') + '"';
  return text;
}

/**
 * Formats minted v2 invite records as RFC-4180 CSV for card printing / distribution.
 */
export function formatV2InviteCsv(invites) {
  if (!Array.isArray(invites)) {
    throw new Error('Expected array of invite records');
  }
  const rows = ['card_number,directory_id,code,url,mint_epoch,valid_epochs'];
  for (let i = 0; i < invites.length; i += 1) {
    const inv = invites[i];
    rows.push([
      i + 1,
      inv.directoryId ?? inv.cert?.directory_id_hash ?? '',
      inv.code ?? '',
      inv.url ?? '',
      inv.cert?.e_mint ?? '',
      inv.cert?.valid_epochs ?? '',
    ].map(csvEscape).join(','));
  }
  return rows.join('\n') + '\n';
}

/**
 * Formats minted v2 invite records as plain-text URLs (one per line) for easy sharing.
 */
export function formatV2InviteUrlsTxt(invites) {
  if (!Array.isArray(invites)) {
    throw new Error('Expected array of invite records');
  }
  return invites
    .map(inv => String(inv?.url ?? '').trim())
    .filter(Boolean)
    .join('\n') + '\n';
}

export const NextEpochStatus = Object.freeze({
  CanOpen: 'can_open',
  PendingActivation: 'pending_activation',
});

/**
 * Pure inspection of whether the next term is already opened and awaiting activation
 * (`latestEpoch > liveEpoch`) so Administration hides "Open Term N" and shows a live countdown
 * instead of allowing a duplicate OpenEpoch call with a mismatched previousBoardKey.
 */
export function describeNextEpochStatus({ protocolState, liveEpoch, nowSec }) {
  const live = BigInt(liveEpoch);
  const latest = protocolState?.latestEpoch != null ? BigInt(protocolState.latestEpoch) : null;
  if (latest !== null && latest > live) {
    let opensAtSecs = null;
    try {
      const rec = protocolState.epochRecord?.(latest);
      if (rec?.opensAtSecs != null) opensAtSecs = Number(rec.opensAtSecs);
    } catch {
      opensAtSecs = null;
    }
    const remainingSecs = (opensAtSecs !== null && Number.isFinite(nowSec))
      ? Math.max(0, Math.ceil(opensAtSecs - nowSec))
      : null;
    return {
      status: NextEpochStatus.PendingActivation,
      epoch: String(latest),
      opensAtSecs,
      remainingSecs,
    };
  }
  return {
    status: NextEpochStatus.CanOpen,
    nextEpoch: String(live + 1n),
    opensAtSecs: null,
    remainingSecs: null,
  };
}

/**
 * Builds a validated `AuthorityGovPayload::RevokeMember` or `UnrevokeMember` wire payload.
 * Fails closed on invalid Directory ID, non-positive effective epoch, or disallowed control chars.
 */
export function buildMemberStandingGovernancePayload({
  directoryId,
  effectiveEpoch,
  op,
  reason = '',
}) {
  if (op !== MemberStandingOp.Revoke && op !== MemberStandingOp.Restore) {
    throw new Error(`Unknown MemberStandingOp: ${String(op)}`);
  }
  const dirStr = String(directoryId ?? '').trim();
  if (!DECIMAL_RE.test(dirStr) || BigInt(dirStr) === 0n) {
    throw new Error('directoryId must be a positive canonical decimal');
  }
  const epStr = String(BigInt(effectiveEpoch));
  if (!DECIMAL_RE.test(epStr) || BigInt(epStr) === 0n) {
    throw new Error('effectiveEpoch must be a positive integer');
  }
  const fallback = op === MemberStandingOp.Revoke ? 'revoked by administrator' : 'restored by administrator';
  const cleanReason = typeof reason === 'string' && reason.trim() ? reason.trim() : fallback;
  if (cleanReason.length > 200 || /[\x00-\x1f\x7f]/u.test(cleanReason)) {
    throw new Error('Invalid governance reason');
  }
  return {
    kind: op === MemberStandingOp.Revoke ? 'RevokeMember' : 'UnrevokeMember',
    target_directory_id_hash: dirStr,
    effective_epoch: epStr,
    reason: cleanReason,
  };
}
