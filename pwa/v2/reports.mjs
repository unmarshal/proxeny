import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { digest } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { decodeBase64, encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import { IntroRole, verifyIntroContactEvidence } from './intro.mjs';
import { isModeratedAuthor } from './unread.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;
const GCM_IV_LEN = 12;

export const MAX_REPORT_NOTE_LEN = 800;
export const MAX_REPORT_SNIPPET_LEN = 240;
export const REPORT_PADDED_PLAINTEXT_BYTES = 4096;
// Binary v3 envelope: 1B version + 16B nonce + 1B count + N * 1196B slots + 12B iv + 4112B innerCt + 28B outer AEAD.
// 9 slots = 14,934 raw bytes -> 29,868 hex + ~1.2 KiB JSON/proof overhead < 32,768B STANDARD_BODY_CAP_BYTES.
export const MAX_REPORT_STEWARD_RECIPIENTS = 9;
const REPORT_BINARY_VERSION = 3;
const REPORT_NONCE_LEN = 16;
const REPORT_TAG_LEN = 16;
const REPORT_XWING_CT_LEN = 1120;
const REPORT_WRAP_CT_LEN = 48; // 32B DEK + 16B GCM tag
const REPORT_WRAP_SLOT_LEN = REPORT_TAG_LEN + REPORT_XWING_CT_LEN + GCM_IV_LEN + REPORT_WRAP_CT_LEN; // 1196 bytes

export const ReportOp = Object.freeze({
  SubmitReport: 'submit_report',
  ResolveReport: 'resolve_report',
});

export const ReportTargetKind = Object.freeze({
  Post: 'Post',
  Comment: 'Comment',
  Poll: 'Poll',
  Listing: 'Listing',
  Member: 'Member',
  ContactReveal: 'ContactReveal',
});

export const ReportReason = Object.freeze({
  FakeContact: 'fake_contact',
  Harassment: 'harassment',
  Spam: 'spam',
  Doxxing: 'doxxing',
  Policy: 'policy',
  Other: 'other',
});

export const ReportAttribution = Object.freeze({
  Handle: 'handle',
  Anonymous: 'anonymous',
});

export const ReportResolution = Object.freeze({
  Dismissed: 'dismissed',
  ActionTaken: 'action_taken',
});

export const EvidenceVerification = Object.freeze({
  None: 'none',
  VerifiedSignedContact: 'verified_signed_contact',
  InvalidSignedContact: 'invalid_signed_contact',
});

export const TargetVerification = Object.freeze({
  VerifiedObject: 'verified_object',
  VerifiedMember: 'verified_member',
  VerifiedContactEvidence: 'verified_contact_evidence',
  Unverified: 'unverified',
});

export const ReportRejectReason = Object.freeze({
  WrongTargetHash: 'wrong_target_hash',
  DecryptFailed: 'decrypt_failed',
  BadPayload: 'bad_payload',
  UnknownClaim: 'unknown_claim',
  AuthorModerated: 'author_moderated',
  InvalidReporterSig: 'invalid_reporter_sig',
  UnauthorizedMod: 'unauthorized_mod',
  InvalidModSig: 'invalid_mod_sig',
});

export function reportReasonLabel(reason) {
  switch (reason) {
    case ReportReason.FakeContact: return 'Fake or abusive contact details';
    case ReportReason.Harassment: return 'Harassment or personal attack';
    case ReportReason.Spam: return 'Spam or solicitation';
    case ReportReason.Doxxing: return 'Doxxing or privacy violation';
    case ReportReason.Policy: return 'Community guideline violation';
    case ReportReason.Other: return 'Other';
    default: return 'Report';
  }
}

export function reportTargetKindLabel(kind) {
  switch (kind) {
    case ReportTargetKind.Post: return 'Board post';
    case ReportTargetKind.Comment: return 'Board reply';
    case ReportTargetKind.Poll: return 'Poll';
    case ReportTargetKind.Listing: return 'Role / Profile listing';
    case ReportTargetKind.Member: return 'Member';
    case ReportTargetKind.ContactReveal: return 'Contact reveal';
    default: return 'Item';
  }
}

function randomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function cleanText(raw, label, { min = 0, max, multiline = false }) {
  if (typeof raw !== 'string') throw new Error(`${label} must be text`);
  const normalized = multiline
    ? raw.replace(/\r\n/gu, '\n').trim()
    : raw.replace(/\s+/gu, ' ').trim();
  const forbidden = multiline ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u : /[\x00-\x1f\x7f]/u;
  if (forbidden.test(normalized)) {
    throw new Error(`${label} contains invalid control characters`);
  }
  if (normalized.length < min || normalized.length > max) {
    throw new Error(
      min > 0
        ? `${label} must be ${min}–${max} characters`
        : `${label} must be at most ${max} characters`,
    );
  }
  return normalized;
}

/**
 * Deterministic domain-separated `target_hash` for encrypted abuse reports stored in `content/responses`.
 */
export function deriveReportsTargetHash(deploymentId, epoch) {
  return digest(canonical([
    'proxeny-abuse-reports-v2',
    deploymentId,
    String(BigInt(epoch)),
  ]));
}

/**
 * Collects all active steward X-Wing encryption keys (all Admins + all active Moderators in `targetEpoch`),
 * excluding `excludePersonaPkHex` when specified so an accused moderator never receives a report targeting them.
 */
export function collectStewardRecipients({ protocolState, targetEpoch, excludePersonaPkHex = null }) {
  const recipients = [];
  const seenIds = new Set();
  const excludedPk = typeof excludePersonaPkHex === 'string' && HEX_32B_RE.test(excludePersonaPkHex.toLowerCase())
    ? excludePersonaPkHex.toLowerCase()
    : null;

  const members = Array.isArray(protocolState?.adminSet?.members) ? protocolState.adminSet.members : [];
  for (let i = 0; i < members.length; i += 1) {
    const m = members[i];
    if (typeof m?.admin_kem_pub !== 'string' || !m.admin_kem_pub) continue;
    try {
      const kemPub = decodeBase64(m.admin_kem_pub);
      if (kemPub.length !== 1216) continue;
      const id = `admin:${i}`;
      if (!seenIds.has(id)) {
        seenIds.add(id);
        recipients.push({ id, kind: 'admin', index: i, kemPub });
      }
    } catch { /* Skip malformed key. */ }
  }

  if (protocolState?.activeModerators instanceof Map && protocolState?.claims instanceof Map && targetEpoch != null) {
    const ep = BigInt(targetEpoch);
    const activeModHashes = new Set(
      [...protocolState.activeModerators.values()].map(v => String(v).toLowerCase()),
    );
    if (activeModHashes.size > 0) {
      for (const claim of protocolState.claims.values()) {
        if (
          BigInt(claim.epoch) !== ep
          || Number(claim.slot) !== PersonaSlot.Primary
          || typeof claim.pk !== 'string'
          || typeof claim.kemPubE !== 'string'
        ) {
          continue;
        }
        const pkHex = claim.pk.toLowerCase();
        if (!HEX_32B_RE.test(pkHex)) continue;
        const pkHash = digest(hexToBytes(pkHex));
        if (!activeModHashes.has(pkHash)) continue;
        if (excludedPk && pkHex === excludedPk) {
          // Include a cryptographically indistinguishable decoy slot so neither members
          // nor the accused moderator can infer from slot count or IDs who was excluded.
          const decoyId = `decoy:mod:${pkHex}`;
          if (!seenIds.has(decoyId)) {
            seenIds.add(decoyId);
            recipients.push({ id: decoyId, kind: 'decoy', isDecoy: true });
          }
          continue;
        }
        try {
          const kemPub = decodeBase64(claim.kemPubE);
          if (kemPub.length !== 1216) continue;
          const id = `mod:${pkHex}`;
          if (!seenIds.has(id)) {
            seenIds.add(id);
            recipients.push({ id, kind: 'moderator', pkHex, kemPub, isDecoy: false });
          }
        } catch { /* Skip malformed key. */ }
      }
    }
  }

  return recipients;
}

function deriveReportBoardKey(boardKey, deploymentId, epoch) {
  if (!(boardKey instanceof Uint8Array) || boardKey.length !== 32) {
    throw new Error('Expected 32-byte boardKey for abuse report layer');
  }
  const domain = canonical([
    'proxeny-report-board-key-v2',
    deploymentId,
    String(BigInt(epoch)),
  ]);
  const combined = new Uint8Array(boardKey.length + domain.length);
  combined.set(boardKey, 0);
  combined.set(domain, boardKey.length);
  return sha256(combined);
}

function reportOuterAad({ deploymentId, epoch, objectId }) {
  return canonical([
    'proxeny-report-outer-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
  ]);
}

function reportAad({ deploymentId, epoch, objectId }) {
  return canonical([
    'proxeny-report-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
  ]);
}

function reportWrapAad({ deploymentId, epoch, objectId, recipientId }) {
  return canonical([
    'proxeny-report-wrap-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    recipientId,
  ]);
}

function deriveWrapAesKey(sharedSecret, aad) {
  const combined = new Uint8Array(sharedSecret.length + aad.length);
  combined.set(sharedSecret, 0);
  combined.set(aad, sharedSecret.length);
  return sha256(combined);
}

function computeReportWrapTag({ deploymentId, epoch, objectId, reportNonce, recipientId }) {
  const preimage = canonical([
    'proxeny-report-wrap-tag-v3',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    bytesToHex(reportNonce),
    recipientId,
  ]);
  return sha256(preimage).slice(0, REPORT_TAG_LEN);
}

function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function shuffleSlots(slots) {
  for (let i = slots.length - 1; i > 0; i -= 1) {
    // Rejection-sampled CSPRNG index avoids modulo bias.
    const range = i + 1;
    const limit = 256 - (256 % range);
    let r;
    do {
      r = randomBytes(1)[0];
    } while (r >= limit);
    const j = r % range;
    const tmp = slots[i];
    slots[i] = slots[j];
    slots[j] = tmp;
  }
}

/**
 * Dual-layer report encryption (binary v3):
 * 1. Inner layer: multi-recipient X-Wing KEM to Admins + active Moderators using per-report
 *    opaque hashed tags, decoy slots for excluded accused moderators, and CSPRNG-shuffled
 *    fixed-size 1196-byte binary wrap slots (hiding recipient identities and doubling capacity
 *    under the Coordinator's 32 KiB body cap).
 * 2. Outer layer: AES-256-GCM keyed by `boardKey` (prevents an operator-blind Coordinator from
 *    forging reports or observing steward recipient metadata).
 */
async function sealMultiRecipientPayload({ boardKey, recipients, deploymentId, epoch, objectId, payload }) {
  const reportBoardKey = deriveReportBoardKey(boardKey, deploymentId, epoch);
  const realRecipients = Array.isArray(recipients) ? recipients.filter(r => !r?.isDecoy) : [];
  if (realRecipients.length === 0) {
    throw new Error('No administrator or moderator encryption keys available');
  }
  if (recipients.length > MAX_REPORT_STEWARD_RECIPIENTS) {
    throw new Error(`Abuse report exceeds maximum steward recipient cap (${MAX_REPORT_STEWARD_RECIPIENTS})`);
  }
  const reportNonce = randomBytes(REPORT_NONCE_LEN);
  const dek = randomBytes(32);
  const iv = randomBytes(GCM_IV_LEN);
  const aad = reportAad({ deploymentId, epoch, objectId });
  const aesKey = await globalThis.crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['encrypt']);
  const payloadBytes = utf8ToBytes(JSON.stringify(payload));
  if (payloadBytes.length > REPORT_PADDED_PLAINTEXT_BYTES) {
    throw new Error('Report payload exceeds padded plaintext size');
  }
  // Space-pad inner report JSON to a fixed 4096-byte size so note length and contact evidence presence are hidden.
  const padded = new Uint8Array(REPORT_PADDED_PLAINTEXT_BYTES).fill(0x20);
  padded.set(payloadBytes, 0);
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    padded,
  ));

  const slots = [];
  for (const r of recipients) {
    if (r?.isDecoy) {
      // Encapsulate to a fresh throwaway X-Wing keypair and encrypt a random 32-byte dummy key
      // under a random 16-byte tag so decoy slots are cryptographically indistinguishable.
      const dummyKp = xwing.keygen(randomBytes(32));
      const encap = xwing.encapsulate(dummyKp.publicKey);
      const decoyTag = randomBytes(REPORT_TAG_LEN);
      const dummyAad = reportWrapAad({ deploymentId, epoch, objectId, recipientId: bytesToHex(decoyTag) });
      const dummyWrapKey = await globalThis.crypto.subtle.importKey(
        'raw',
        deriveWrapAesKey(encap.sharedSecret, dummyAad),
        'AES-GCM',
        false,
        ['encrypt'],
      );
      const wIv = randomBytes(GCM_IV_LEN);
      const wCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: wIv, additionalData: dummyAad },
        dummyWrapKey,
        randomBytes(32),
      ));
      slots.push(concatBytes(decoyTag, encap.cipherText, wIv, wCt));
      continue;
    }
    const encap = xwing.encapsulate(r.kemPub);
    const tag = computeReportWrapTag({ deploymentId, epoch, objectId, reportNonce, recipientId: r.id });
    const wAad = reportWrapAad({ deploymentId, epoch, objectId, recipientId: r.id });
    const wrapKey = await globalThis.crypto.subtle.importKey(
      'raw',
      deriveWrapAesKey(encap.sharedSecret, wAad),
      'AES-GCM',
      false,
      ['encrypt'],
    );
    const wIv = randomBytes(GCM_IV_LEN);
    const wCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: wIv, additionalData: wAad },
      wrapKey,
      dek,
    ));
    slots.push(concatBytes(tag, encap.cipherText, wIv, wCt));
  }
  shuffleSlots(slots);

  const header = new Uint8Array(1 + REPORT_NONCE_LEN + 1);
  header[0] = REPORT_BINARY_VERSION;
  header.set(reportNonce, 1);
  header[1 + REPORT_NONCE_LEN] = slots.length;
  const innerBytes = concatBytes(header, ...slots, iv, ct);

  const outerIv = randomBytes(GCM_IV_LEN);
  const outerKey = await globalThis.crypto.subtle.importKey('raw', reportBoardKey, 'AES-GCM', false, ['encrypt']);
  const outerCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: outerIv, additionalData: reportOuterAad({ deploymentId, epoch, objectId }) },
    outerKey,
    innerBytes,
  ));
  return concatBytes(outerIv, outerCt);
}

function submitReportSigPreimage({
  deploymentId,
  epoch,
  objectId,
  targetKind,
  targetId,
  targetEpoch,
  targetAuthorPkHex,
  reason,
  note,
  contactEvidence,
}) {
  return canonical([
    'proxeny-report-submit-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    targetKind,
    targetId,
    String(targetEpoch ?? ''),
    targetAuthorPkHex ?? '',
    reason,
    note,
    contactEvidence ?? null,
  ]);
}

function resolveReportSigPreimage({
  deploymentId,
  epoch,
  objectId,
  reportObjectId,
  resolution,
  note,
}) {
  return canonical([
    'proxeny-report-resolve-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    reportObjectId.toLowerCase(),
    resolution,
    note,
  ]);
}

function normalizeContactEvidence(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid contact evidence');
  }
  const hid = typeof raw.hid === 'string' ? raw.hid.toLowerCase() : '';
  const senderPkHex = typeof raw.senderPkHex === 'string' ? raw.senderPkHex.toLowerCase() : '';
  const senderSig = typeof raw.senderSig === 'string' ? raw.senderSig.toLowerCase() : '';
  const epochStr = raw.epoch != null ? String(BigInt(raw.epoch)) : '';
  const senderRole = raw.senderRole;
  if (!HEX_32B_RE.test(hid) || !HEX_32B_RE.test(senderPkHex) || !HEX_64B_RE.test(senderSig)) {
    throw new Error('Invalid contact evidence cryptographic fields');
  }
  if (senderRole !== IntroRole.Requester && senderRole !== IntroRole.Responder) {
    throw new Error('Invalid contact evidence role');
  }
  return {
    hid,
    epoch: epochStr,
    senderRole,
    senderPkHex,
    name: cleanText(raw.name ?? '', 'Contact name', { min: 1, max: 120 }),
    contact: cleanText(raw.contact ?? '', 'Contact details', { min: 1, max: 240 }),
    note: cleanText(raw.note ?? '', 'Contact note', { min: 0, max: 400, multiline: true }),
    senderSig,
  };
}

/**
 * Encrypts an end-to-end Abuse Report to all community Admins and active Moderators,
 * wrapped in an outer `boardKey` AES-GCM layer so an operator-blind Coordinator cannot forge reports.
 * Reporter-supplied handles, claim sequences, and content snippets are intentionally omitted from
 * the wire payload so stewards resolve accused identities and excerpts strictly from verified state.
 */
export async function sealAbuseReport({
  boardKey,
  recipients,
  deploymentId,
  epoch,
  objectId,
  targetKind,
  targetId,
  targetEpoch = null,
  targetAuthorPkHex = null,
  reason,
  note = '',
  contactEvidence = null,
  reporterAttribution = ReportAttribution.Handle,
  reporterClaimSeq = null,
  reporterSeed = null,
}) {
  if (!Object.values(ReportTargetKind).includes(targetKind)) {
    throw new Error(`Invalid ReportTargetKind: ${String(targetKind)}`);
  }
  if (!Object.values(ReportReason).includes(reason)) {
    throw new Error(`Invalid ReportReason: ${String(reason)}`);
  }
  if (reporterAttribution !== ReportAttribution.Handle && reporterAttribution !== ReportAttribution.Anonymous) {
    throw new Error(`Invalid ReportAttribution: ${String(reporterAttribution)}`);
  }
  const cleanTargetId = cleanText(String(targetId ?? ''), 'Target ID', { min: 1, max: 128 });
  const cleanAuthorPk = targetAuthorPkHex ? String(targetAuthorPkHex).toLowerCase() : null;
  if (cleanAuthorPk && !HEX_32B_RE.test(cleanAuthorPk)) {
    throw new Error('Invalid targetAuthorPkHex');
  }
  const cleanNote = cleanText(note ?? '', 'Report note', { min: 0, max: MAX_REPORT_NOTE_LEN, multiline: true });
  const cleanEvidence = normalizeContactEvidence(contactEvidence);
  const targetEpStr = targetEpoch != null ? String(BigInt(targetEpoch)) : String(BigInt(epoch));

  const payload = {
    op: ReportOp.SubmitReport,
    targetKind,
    targetId: cleanTargetId,
    targetEpoch: targetEpStr,
    targetAuthorPkHex: cleanAuthorPk,
    reason,
    note: cleanNote,
    contactEvidence: cleanEvidence,
    reporterAttribution,
  };

  if (reporterAttribution === ReportAttribution.Handle) {
    if (reporterClaimSeq == null || !DECIMAL_RE.test(String(reporterClaimSeq))) {
      throw new Error('Named report requires reporterClaimSeq');
    }
    if (!(reporterSeed instanceof Uint8Array) || reporterSeed.length !== 32) {
      throw new Error('Named report requires 32-byte reporterSeed');
    }
    const sigPreimage = submitReportSigPreimage({
      deploymentId,
      epoch,
      objectId,
      targetKind,
      targetId: cleanTargetId,
      targetEpoch: targetEpStr,
      targetAuthorPkHex: cleanAuthorPk,
      reason,
      note: cleanNote,
      contactEvidence: cleanEvidence,
    });
    payload.reporterClaimSeq = String(reporterClaimSeq);
    payload.reporterSig = bytesToHex(ed25519.sign(sigPreimage, reporterSeed));
  }

  return sealMultiRecipientPayload({ boardKey, recipients, deploymentId, epoch, objectId, payload });
}

/**
 * Encrypts a steward-signed `ResolveReport` operation so all Admins and Moderators see a report cleared.
 */
export async function sealReportResolution({
  boardKey,
  recipients,
  deploymentId,
  epoch,
  objectId,
  reportObjectId,
  resolution,
  note = '',
  resolverKind,
  resolverAdminIndex = null,
  resolverSeed,
}) {
  if (resolution !== ReportResolution.Dismissed && resolution !== ReportResolution.ActionTaken) {
    throw new Error(`Invalid ReportResolution: ${String(resolution)}`);
  }
  if (resolverKind !== 'admin' && resolverKind !== 'moderator') {
    throw new Error(`Invalid resolverKind: ${String(resolverKind)}`);
  }
  const cleanReportId = String(reportObjectId ?? '').toLowerCase();
  if (!HEX_32B_RE.test(cleanReportId)) {
    throw new Error('Invalid reportObjectId');
  }
  if (!(resolverSeed instanceof Uint8Array) || resolverSeed.length !== 32) {
    throw new Error('Expected 32-byte resolverSeed');
  }
  const cleanNote = cleanText(note ?? '', 'Resolution note', { min: 0, max: 300 });
  const resolverPkHex = bytesToHex(ed25519.getPublicKey(resolverSeed)).toLowerCase();
  const sigPreimage = resolveReportSigPreimage({
    deploymentId,
    epoch,
    objectId,
    reportObjectId: cleanReportId,
    resolution,
    note: cleanNote,
  });
  const payload = {
    op: ReportOp.ResolveReport,
    reportObjectId: cleanReportId,
    resolution,
    note: cleanNote,
    resolverKind,
    ...(resolverKind === 'admin' ? { resolverAdminIndex: Number(resolverAdminIndex) } : {}),
    resolverPkHex,
    resolverSig: bytesToHex(ed25519.sign(sigPreimage, resolverSeed)),
  };
  return sealMultiRecipientPayload({ boardKey, recipients, deploymentId, epoch, objectId, payload });
}

function findHandleForPk(resolvedHandles, pkHex) {
  if (!(resolvedHandles?.owners instanceof Map) || !pkHex) return null;
  const target = pkHex.toLowerCase();
  for (const [handle, owner] of resolvedHandles.owners.entries()) {
    if (owner?.personaPk instanceof Uint8Array && bytesToHex(owner.personaPk).toLowerCase() === target) {
      return handle;
    }
  }
  return null;
}

/**
 * Resolves `personaPkHex` strictly against on-log Primary claims in `protocolState.claims`.
 * Never trusts reporter-supplied claim sequences or handles.
 */
export function resolveOnLogPrimaryClaim({
  protocolState,
  personaPkHex,
  requiredEpoch = null,
  preferredEpoch = null,
}) {
  if (!(protocolState?.claims instanceof Map) || typeof personaPkHex !== 'string') {
    return null;
  }
  const target = personaPkHex.toLowerCase();
  if (!HEX_32B_RE.test(target)) return null;
  const reqEp = requiredEpoch != null ? BigInt(requiredEpoch) : null;
  const prefEp = preferredEpoch != null ? BigInt(preferredEpoch) : null;
  let bestPreferred = null;
  let bestAny = null;
  for (const [seq, claim] of protocolState.claims.entries()) {
    if (!claim || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
      continue;
    }
    if (claim.pk.toLowerCase() !== target) continue;
    const claimEp = BigInt(claim.epoch);
    if (reqEp !== null && claimEp !== reqEp) continue;
    const seqBig = BigInt(seq);
    const entry = { seq: String(seqBig), seqBig, claim };
    if (prefEp !== null && claimEp === prefEp) {
      if (!bestPreferred || seqBig > bestPreferred.seqBig) bestPreferred = entry;
    }
    if (!bestAny || seqBig > bestAny.seqBig) bestAny = entry;
  }
  const chosen = bestPreferred ?? bestAny;
  return chosen ? { claimSeq: chosen.seq, claim: chosen.claim } : null;
}

function truncateExcerpt(text) {
  const cleaned = typeof text === 'string' ? text.replace(/\s+/gu, ' ').trim() : '';
  return cleaned.length > MAX_REPORT_SNIPPET_LEN ? `${cleaned.slice(0, MAX_REPORT_SNIPPET_LEN - 1)}…` : cleaned;
}

/**
 * Builds a locally verified lookup index from steward-decrypted board posts, comments,
 * polls, and role listings so abuse reports resolve targets strictly from verified content.
 */
export function buildVerifiedTargetsIndex({
  posts = [],
  comments = [],
  polls = [],
  listings = [],
} = {}) {
  const index = {
    posts: new Map(),
    comments: new Map(),
    polls: new Map(),
    listings: new Map(),
  };
  for (const post of posts) {
    if (!post?.objectId) continue;
    const id = String(post.objectId).toLowerCase();
    index.posts.set(id, {
      epoch: post.epoch != null ? String(post.epoch) : null,
      authorPkHex: post.authorPkHex ? String(post.authorPkHex).toLowerCase() : null,
      authorClaimSeq: post.authorClaimSeq != null ? String(post.authorClaimSeq) : null,
      authorHandle: post.authorHandle ?? null,
      snippet: truncateExcerpt(post.subject ? `${post.subject} — ${post.body ?? ''}` : (post.body ?? '')),
    });
  }
  for (const comment of comments) {
    if (!comment?.objectId) continue;
    const id = String(comment.objectId).toLowerCase();
    index.comments.set(id, {
      epoch: comment.epoch != null ? String(comment.epoch) : null,
      authorPkHex: comment.authorPkHex ? String(comment.authorPkHex).toLowerCase() : null,
      authorClaimSeq: comment.authorClaimSeq != null ? String(comment.authorClaimSeq) : null,
      authorHandle: comment.authorHandle ?? null,
      snippet: truncateExcerpt(comment.body ?? ''),
    });
  }
  for (const poll of polls) {
    const id = String(poll?.pollId ?? poll?.objectId ?? '').toLowerCase();
    if (!id) continue;
    index.polls.set(id, {
      epoch: poll.epoch != null ? String(poll.epoch) : null,
      authorPkHex: poll.authorPkHex ? String(poll.authorPkHex).toLowerCase() : null,
      authorClaimSeq: poll.authorClaimSeq != null ? String(poll.authorClaimSeq) : null,
      authorHandle: poll.authorHandle ?? null,
      snippet: truncateExcerpt(poll.question ?? ''),
    });
  }
  for (const listing of listings) {
    if (!listing?.objectId) continue;
    const id = String(listing.objectId).toLowerCase();
    index.listings.set(id, {
      epoch: listing.epoch != null ? String(listing.epoch) : null,
      authorPkHex: listing.authorPkHex ? String(listing.authorPkHex).toLowerCase() : null,
      authorClaimSeq: listing.authorClaimSeq != null ? String(listing.authorClaimSeq) : null,
      authorHandle: listing.authorHandle ?? null,
      snippet: truncateExcerpt(listing.title ? `${listing.title} — ${listing.body ?? ''}` : (listing.body ?? '')),
    });
  }
  return index;
}

/**
 * Resolves an opened abuse report's target strictly against locally verified projections
 * (`verifiedTargets`) and on-log claims (`protocolState.claims`). Never trusts reporter-asserted
 * target handles, claim sequences, or content excerpts.
 */
export function resolveVerifiedReportTarget({
  report,
  verifiedTargets = null,
  protocolState,
  resolvedHandles = null,
}) {
  const targetIdLower = typeof report?.targetId === 'string' ? report.targetId.toLowerCase() : '';
  const resolveClaimMeta = (pkHex, { requiredEpoch = null, preferredEpoch = null } = {}) => {
    const found = pkHex
      ? resolveOnLogPrimaryClaim({ protocolState, personaPkHex: pkHex, requiredEpoch, preferredEpoch })
      : null;
    if (!found) {
      return { authorPkHex: null, authorClaimSeq: null, authorHandle: null };
    }
    const cleanPk = found.claim.pk.toLowerCase();
    return {
      authorPkHex: cleanPk,
      authorClaimSeq: found.claimSeq,
      authorHandle: findHandleForPk(resolvedHandles, cleanPk),
    };
  };

  if (
    report.targetKind === ReportTargetKind.Post
    || report.targetKind === ReportTargetKind.Comment
    || report.targetKind === ReportTargetKind.Poll
    || report.targetKind === ReportTargetKind.Listing
  ) {
    const mapKey = report.targetKind === ReportTargetKind.Post
      ? 'posts'
      : (report.targetKind === ReportTargetKind.Comment
        ? 'comments'
        : (report.targetKind === ReportTargetKind.Poll ? 'polls' : 'listings'));
    const lookupMap = verifiedTargets?.[mapKey];
    const verifiedObj = lookupMap instanceof Map ? lookupMap.get(targetIdLower) ?? null : null;
    if (!verifiedObj) {
      return {
        targetVerification: TargetVerification.Unverified,
        targetEpoch: report.targetEpoch,
        targetAuthorPkHex: null,
        targetAuthorClaimSeq: null,
        targetAuthorHandle: null,
        verifiedSnippet: '',
      };
    }
    const authorMeta = verifiedObj.authorPkHex
      ? resolveClaimMeta(verifiedObj.authorPkHex, { preferredEpoch: verifiedObj.epoch ?? report.targetEpoch })
      : { authorPkHex: null, authorClaimSeq: null, authorHandle: null };
    return {
      targetVerification: TargetVerification.VerifiedObject,
      targetEpoch: verifiedObj.epoch ?? report.targetEpoch,
      targetAuthorPkHex: authorMeta.authorPkHex,
      targetAuthorClaimSeq: authorMeta.authorClaimSeq,
      targetAuthorHandle: authorMeta.authorHandle,
      verifiedSnippet: verifiedObj.snippet ?? '',
    };
  }

  if (report.targetKind === ReportTargetKind.ContactReveal) {
    if (report.evidenceStatus !== EvidenceVerification.VerifiedSignedContact || !report.contactEvidence) {
      return {
        targetVerification: TargetVerification.Unverified,
        targetEpoch: report.targetEpoch,
        targetAuthorPkHex: null,
        targetAuthorClaimSeq: null,
        targetAuthorHandle: null,
        verifiedSnippet: '',
      };
    }
    const ev = report.contactEvidence;
    const authorMeta = resolveClaimMeta(ev.senderPkHex, { requiredEpoch: BigInt(ev.epoch) });
    if (!authorMeta.authorPkHex) {
      return {
        targetVerification: TargetVerification.Unverified,
        targetEpoch: ev.epoch,
        targetAuthorPkHex: null,
        targetAuthorClaimSeq: null,
        targetAuthorHandle: null,
        verifiedSnippet: '',
      };
    }
    return {
      targetVerification: TargetVerification.VerifiedContactEvidence,
      targetEpoch: ev.epoch,
      targetAuthorPkHex: authorMeta.authorPkHex,
      targetAuthorClaimSeq: authorMeta.authorClaimSeq,
      targetAuthorHandle: authorMeta.authorHandle,
      verifiedSnippet: '',
    };
  }

  if (report.targetKind === ReportTargetKind.Member) {
    const candidatePk = HEX_32B_RE.test(targetIdLower)
      ? targetIdLower
      : (typeof report.claimedTargetAuthorPkHex === 'string' && HEX_32B_RE.test(report.claimedTargetAuthorPkHex)
        ? report.claimedTargetAuthorPkHex
        : null);
    const authorMeta = resolveClaimMeta(candidatePk, { preferredEpoch: report.targetEpoch });
    if (!authorMeta.authorPkHex) {
      return {
        targetVerification: TargetVerification.Unverified,
        targetEpoch: report.targetEpoch,
        targetAuthorPkHex: null,
        targetAuthorClaimSeq: null,
        targetAuthorHandle: null,
        verifiedSnippet: '',
      };
    }
    return {
      targetVerification: TargetVerification.VerifiedMember,
      targetEpoch: report.targetEpoch,
      targetAuthorPkHex: authorMeta.authorPkHex,
      targetAuthorClaimSeq: authorMeta.authorClaimSeq,
      targetAuthorHandle: authorMeta.authorHandle,
      verifiedSnippet: '',
    };
  }

  return {
    targetVerification: TargetVerification.Unverified,
    targetEpoch: report.targetEpoch,
    targetAuthorPkHex: null,
    targetAuthorClaimSeq: null,
    targetAuthorHandle: null,
    verifiedSnippet: '',
  };
}

/**
 * Decrypts and strictly verifies an Abuse Report or Resolution item from `content/responses`.
 * Requires both the epoch `boardKey` (outer AEAD layer preventing operator forgery) and at least
 * one matching steward X-Wing secret key (`stewardKeys`).
 */
export async function openAndVerifyReportItem({
  rawItem,
  boardKey,
  stewardKeys = [],
  deploymentId,
  epoch,
  protocolState,
  resolvedHandles = null,
  verifiedTargets = null,
}) {
  const objectId = typeof rawItem?.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const targetHash = typeof rawItem?.target_hash === 'string' ? rawItem.target_hash.toLowerCase() : '';
  const expectedTarget = deriveReportsTargetHash(deploymentId, epoch);
  if (!HEX_32B_RE.test(objectId) || targetHash !== expectedTarget) {
    return { ok: false, reason: ReportRejectReason.WrongTargetHash };
  }
  if (
    !(boardKey instanceof Uint8Array)
    || boardKey.length !== 32
    || typeof rawItem?.ciphertext !== 'string'
    || !rawItem.ciphertext
    || rawItem.ciphertext.length % 2 !== 0
  ) {
    return { ok: false, reason: ReportRejectReason.DecryptFailed };
  }

  let innerBytes;
  try {
    const rawBytes = hexToBytes(rawItem.ciphertext.toLowerCase());
    if (rawBytes.length < GCM_IV_LEN + 16) {
      return { ok: false, reason: ReportRejectReason.DecryptFailed };
    }
    const outerIv = rawBytes.slice(0, GCM_IV_LEN);
    const outerCt = rawBytes.slice(GCM_IV_LEN);
    const reportBoardKey = deriveReportBoardKey(boardKey, deploymentId, epoch);
    const outerKey = await globalThis.crypto.subtle.importKey('raw', reportBoardKey, 'AES-GCM', false, ['decrypt']);
    innerBytes = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: outerIv, additionalData: reportOuterAad({ deploymentId, epoch, objectId }) },
      outerKey,
      outerCt,
    ));
  } catch {
    return { ok: false, reason: ReportRejectReason.DecryptFailed };
  }

  let dek = null;
  let innerIv = null;
  let innerCt = null;

  if (innerBytes.length > 0 && innerBytes[0] === REPORT_BINARY_VERSION) {
    const headerLen = 1 + REPORT_NONCE_LEN + 1;
    if (innerBytes.length < headerLen + GCM_IV_LEN + 16) {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    const reportNonce = innerBytes.slice(1, 1 + REPORT_NONCE_LEN);
    const wrapCount = innerBytes[1 + REPORT_NONCE_LEN];
    const wrapsEnd = headerLen + wrapCount * REPORT_WRAP_SLOT_LEN;
    if (wrapCount < 1 || wrapCount > MAX_REPORT_STEWARD_RECIPIENTS || innerBytes.length < wrapsEnd + GCM_IV_LEN + 16) {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    innerIv = innerBytes.slice(wrapsEnd, wrapsEnd + GCM_IV_LEN);
    innerCt = innerBytes.slice(wrapsEnd + GCM_IV_LEN);

    const expectedTags = stewardKeys.map(k => ({
      id: k.id,
      secretKey: k.secretKey,
      tag: computeReportWrapTag({ deploymentId, epoch, objectId, reportNonce, recipientId: k.id }),
    }));
    for (let i = 0; i < wrapCount && !dek; i += 1) {
      const base = headerLen + i * REPORT_WRAP_SLOT_LEN;
      const slotTag = innerBytes.slice(base, base + REPORT_TAG_LEN);
      const match = expectedTags.find(entry => bytesEqual(entry.tag, slotTag));
      if (!match) continue;
      try {
        const kemStart = base + REPORT_TAG_LEN;
        const ivStart = kemStart + REPORT_XWING_CT_LEN;
        const ctStart = ivStart + GCM_IV_LEN;
        const sharedSecret = xwing.decapsulate(innerBytes.slice(kemStart, ivStart), match.secretKey);
        const wAad = reportWrapAad({ deploymentId, epoch, objectId, recipientId: match.id });
        const wrapKey = await globalThis.crypto.subtle.importKey(
          'raw',
          deriveWrapAesKey(sharedSecret, wAad),
          'AES-GCM',
          false,
          ['decrypt'],
        );
        dek = new Uint8Array(await globalThis.crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: innerBytes.slice(ivStart, ctStart), additionalData: wAad },
          wrapKey,
          innerBytes.slice(ctStart, base + REPORT_WRAP_SLOT_LEN),
        ));
      } catch {
        dek = null;
      }
    }
  } else {
    // Legacy v2 JSON outer-wrapped format (read compatibility for existing reports).
    let env;
    try {
      env = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(innerBytes));
    } catch {
      return { ok: false, reason: ReportRejectReason.DecryptFailed };
    }
    if (!env || typeof env !== 'object' || env.v !== 2 || !Array.isArray(env.wraps)) {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    try {
      innerIv = decodeBase64(env.iv);
      innerCt = decodeBase64(env.ct);
    } catch {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    const keyMap = new Map(stewardKeys.map(k => [k.id, k.secretKey]));
    for (const wrap of env.wraps) {
      const sk = keyMap.get(wrap?.id);
      if (!sk) continue;
      try {
        const sharedSecret = xwing.decapsulate(decodeBase64(wrap.kemCt), sk);
        const wAad = reportWrapAad({ deploymentId, epoch, objectId, recipientId: wrap.id });
        const wrapKey = await globalThis.crypto.subtle.importKey(
          'raw',
          deriveWrapAesKey(sharedSecret, wAad),
          'AES-GCM',
          false,
          ['decrypt'],
        );
        dek = new Uint8Array(await globalThis.crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: decodeBase64(wrap.iv), additionalData: wAad },
          wrapKey,
          decodeBase64(wrap.ct),
        ));
        break;
      } catch {
        dek = null;
      }
    }
  }
  if (!dek || dek.length !== 32 || !innerIv || !innerCt) {
    return { ok: false, reason: ReportRejectReason.DecryptFailed };
  }

  let parsed;
  try {
    const aad = reportAad({ deploymentId, epoch, objectId });
    const aesKey = await globalThis.crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['decrypt']);
    const pt = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: innerIv, additionalData: aad },
      aesKey,
      innerCt,
    ));
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(pt));
  } catch {
    return { ok: false, reason: ReportRejectReason.DecryptFailed };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: ReportRejectReason.BadPayload };
  }

  const createdAt = Number(rawItem.created_at) || 0;
  const ep = BigInt(epoch);

  if (parsed.op === ReportOp.SubmitReport) {
    if (
      !Object.values(ReportTargetKind).includes(parsed.targetKind)
      || !Object.values(ReportReason).includes(parsed.reason)
      || (parsed.reporterAttribution !== ReportAttribution.Handle && parsed.reporterAttribution !== ReportAttribution.Anonymous)
      || typeof parsed.targetId !== 'string'
      || !parsed.targetId
    ) {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    const claimedTargetAuthorPkHex = typeof parsed.targetAuthorPkHex === 'string' && HEX_32B_RE.test(parsed.targetAuthorPkHex.toLowerCase())
      ? parsed.targetAuthorPkHex.toLowerCase()
      : null;

    let cleanEvidence = null;
    let evidenceStatus = EvidenceVerification.None;
    if (parsed.contactEvidence != null) {
      try {
        cleanEvidence = normalizeContactEvidence(parsed.contactEvidence);
      } catch {
        return { ok: false, reason: ReportRejectReason.BadPayload };
      }
      const sigMatches = verifyIntroContactEvidence({
        deploymentId,
        epoch: BigInt(cleanEvidence.epoch),
        hid: cleanEvidence.hid,
        senderRole: cleanEvidence.senderRole,
        senderPkHex: cleanEvidence.senderPkHex,
        name: cleanEvidence.name,
        contact: cleanEvidence.contact,
        note: cleanEvidence.note,
        senderSig: cleanEvidence.senderSig,
      });
      // Accused contact signer MUST be a verified on-log Primary claim in the evidence epoch.
      const onLogEvidenceClaim = resolveOnLogPrimaryClaim({
        protocolState,
        personaPkHex: cleanEvidence.senderPkHex,
        requiredEpoch: BigInt(cleanEvidence.epoch),
      });
      const authorMatches = Boolean(
        onLogEvidenceClaim
        && claimedTargetAuthorPkHex
        && cleanEvidence.senderPkHex === claimedTargetAuthorPkHex,
      );
      evidenceStatus = (sigMatches && authorMatches)
        ? EvidenceVerification.VerifiedSignedContact
        : EvidenceVerification.InvalidSignedContact;
    }

    let reporterPkHex = null;
    let reporterHandle = null;
    let reporterClaimSeq = null;
    if (parsed.reporterAttribution === ReportAttribution.Handle) {
      if (
        typeof parsed.reporterClaimSeq !== 'string'
        || !DECIMAL_RE.test(parsed.reporterClaimSeq)
        || typeof parsed.reporterSig !== 'string'
        || !HEX_64B_RE.test(parsed.reporterSig.toLowerCase())
      ) {
        return { ok: false, reason: ReportRejectReason.BadPayload };
      }
      const claim = protocolState?.claims instanceof Map
        ? protocolState.claims.get(BigInt(parsed.reporterClaimSeq))
        : null;
      if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
        return { ok: false, reason: ReportRejectReason.UnknownClaim };
      }
      reporterPkHex = claim.pk.toLowerCase();
      reporterClaimSeq = parsed.reporterClaimSeq;
      const sigPreimage = submitReportSigPreimage({
        deploymentId,
        epoch,
        objectId,
        targetKind: parsed.targetKind,
        targetId: parsed.targetId,
        targetEpoch: parsed.targetEpoch,
        targetAuthorPkHex: claimedTargetAuthorPkHex,
        reason: parsed.reason,
        note: typeof parsed.note === 'string' ? parsed.note : '',
        contactEvidence: cleanEvidence,
      });
      let sigOk = false;
      try {
        sigOk = verifyEd25519StrictBytes(hexToBytes(reporterPkHex), sigPreimage, hexToBytes(parsed.reporterSig.toLowerCase()));
      } catch {
        sigOk = false;
      }
      if (!sigOk) {
        return { ok: false, reason: ReportRejectReason.InvalidReporterSig };
      }
      reporterHandle = findHandleForPk(resolvedHandles, reporterPkHex);
    }

    const baseItem = {
      op: ReportOp.SubmitReport,
      objectId,
      epoch: String(ep),
      createdAt,
      targetKind: parsed.targetKind,
      targetId: parsed.targetId,
      targetEpoch: String(parsed.targetEpoch ?? ep),
      claimedTargetAuthorPkHex,
      reason: parsed.reason,
      note: typeof parsed.note === 'string' ? parsed.note : '',
      contactEvidence: cleanEvidence,
      evidenceStatus,
      reporterAttribution: parsed.reporterAttribution,
      reporterClaimSeq,
      reporterPkHex,
      reporterHandle,
      reporterCurrentlyMuted: reporterPkHex
        ? isModeratedAuthor({ protocolState, personaPkHex: reporterPkHex })
        : false,
    };

    const resolvedTarget = resolveVerifiedReportTarget({
      report: baseItem,
      verifiedTargets,
      protocolState,
      resolvedHandles,
    });

    return {
      ok: true,
      item: {
        ...baseItem,
        ...resolvedTarget,
      },
    };
  }

  if (parsed.op === ReportOp.ResolveReport) {
    if (
      typeof parsed.reportObjectId !== 'string'
      || !HEX_32B_RE.test(parsed.reportObjectId.toLowerCase())
      || (parsed.resolution !== ReportResolution.Dismissed && parsed.resolution !== ReportResolution.ActionTaken)
      || typeof parsed.resolverPkHex !== 'string'
      || !HEX_32B_RE.test(parsed.resolverPkHex.toLowerCase())
      || typeof parsed.resolverSig !== 'string'
      || !HEX_64B_RE.test(parsed.resolverSig.toLowerCase())
    ) {
      return { ok: false, reason: ReportRejectReason.BadPayload };
    }
    const resolverPkHex = parsed.resolverPkHex.toLowerCase();
    let authorized = false;
    let resolverAdminIndex = null;
    let resolverBoundPkHash = null;
    let resolverHandle = null;
    if (parsed.resolverKind === 'admin') {
      const members = Array.isArray(protocolState?.adminSet?.members) ? protocolState.adminSet.members : [];
      const idx = Number(parsed.resolverAdminIndex);
      const member = members[idx];
      authorized = Boolean(
        Number.isSafeInteger(idx)
        && idx >= 0
        && typeof member?.signing?.ed25519 === 'string'
        && member.signing.ed25519.toLowerCase() === resolverPkHex,
      );
      if (authorized) resolverAdminIndex = idx;
    } else if (parsed.resolverKind === 'moderator') {
      const boundHash = protocolState?.activeModerators instanceof Map
        ? protocolState.activeModerators.get(resolverPkHex)
        : null;
      authorized = Boolean(typeof boundHash === 'string' && HEX_32B_RE.test(boundHash.toLowerCase()));
      if (authorized) {
        resolverBoundPkHash = boundHash.toLowerCase();
        if (protocolState?.claims instanceof Map) {
          for (const claim of protocolState.claims.values()) {
            if (typeof claim?.pk !== 'string' || Number(claim.slot) !== PersonaSlot.Primary) continue;
            const pkLower = claim.pk.toLowerCase();
            if (HEX_32B_RE.test(pkLower) && digest(hexToBytes(pkLower)) === resolverBoundPkHash) {
              resolverHandle = findHandleForPk(resolvedHandles, pkLower);
              if (resolverHandle) break;
            }
          }
        }
      }
    }
    if (!authorized) {
      return { ok: false, reason: ReportRejectReason.UnauthorizedMod };
    }
    const cleanNote = typeof parsed.note === 'string' ? parsed.note : '';
    const sigPreimage = resolveReportSigPreimage({
      deploymentId,
      epoch,
      objectId,
      reportObjectId: parsed.reportObjectId.toLowerCase(),
      resolution: parsed.resolution,
      note: cleanNote,
    });
    let sigOk = false;
    try {
      sigOk = verifyEd25519StrictBytes(hexToBytes(resolverPkHex), sigPreimage, hexToBytes(parsed.resolverSig.toLowerCase()));
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      return { ok: false, reason: ReportRejectReason.InvalidModSig };
    }
    return {
      ok: true,
      item: {
        op: ReportOp.ResolveReport,
        objectId,
        epoch: String(ep),
        createdAt,
        reportObjectId: parsed.reportObjectId.toLowerCase(),
        resolution: parsed.resolution,
        note: cleanNote,
        resolverKind: parsed.resolverKind,
        resolverAdminIndex,
        resolverBoundPkHash,
        resolverHandle,
        resolverPkHex,
      },
    };
  }

  return { ok: false, reason: ReportRejectReason.BadPayload };
}

/**
 * Pure projection of Abuse Reports & Resolutions (processing SubmitReport before ResolveReport
 * so same-60s-bucket resolutions always apply cleanly).
 * Rejects moderator self-resolution when a moderator attempts to resolve/dismiss a report targeting themselves.
 */
export function projectAbuseReports({ items = [] } = {}) {
  const rank = op => (op === ReportOp.SubmitReport ? 0 : 1);
  const sorted = [...items].sort((a, b) => {
    const rDiff = rank(a.op) - rank(b.op);
    if (rDiff !== 0) return rDiff;
    const epA = BigInt(a.epoch ?? 0);
    const epB = BigInt(b.epoch ?? 0);
    if (epA !== epB) return epA < epB ? -1 : 1;
    if ((a.createdAt ?? 0) !== (b.createdAt ?? 0)) return (a.createdAt ?? 0) - (b.createdAt ?? 0);
    return String(a.objectId ?? '').localeCompare(String(b.objectId ?? ''));
  });

  const byId = new Map();
  for (const item of sorted) {
    if (item.op === ReportOp.SubmitReport) {
      if (byId.has(item.objectId)) continue;
      byId.set(item.objectId, {
        ...item,
        resolved: false,
        resolution: null,
        resolutionNote: '',
        resolvedAt: null,
        resolvedByKind: null,
        resolvedByAdminIndex: null,
        resolvedByHandle: null,
        resolvedByPkHex: null,
      });
    } else if (item.op === ReportOp.ResolveReport) {
      const target = byId.get(item.reportObjectId);
      if (!target) continue;
      // An accused moderator MUST NOT be able to dismiss or resolve a report targeting themselves.
      if (item.resolverKind === 'moderator' && typeof item.resolverBoundPkHash === 'string') {
        const accusedPk = target.targetAuthorPkHex ?? target.claimedTargetAuthorPkHex ?? null;
        if (accusedPk && HEX_32B_RE.test(accusedPk) && digest(hexToBytes(accusedPk)) === item.resolverBoundPkHash) {
          continue;
        }
      }
      target.resolved = true;
      target.resolution = item.resolution;
      target.resolutionNote = item.note;
      target.resolvedAt = item.createdAt;
      target.resolvedByKind = item.resolverKind;
      target.resolvedByAdminIndex = item.resolverAdminIndex ?? null;
      target.resolvedByHandle = item.resolverHandle ?? null;
      target.resolvedByPkHex = item.resolverPkHex ?? null;
    }
  }

  const allReports = [...byId.values()]
    .sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
  return {
    openReports: allReports.filter(r => !r.resolved),
    resolvedReports: allReports.filter(r => r.resolved),
    allReports,
  };
}
