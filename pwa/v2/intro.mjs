import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveHkdf, digest } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { canonical } from '../../sdk/v2/types.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const XWING_CT_LEN = 1120;
const GCM_IV_LEN = 12;
const GCM_TAG_LEN = 16;

export const INTRO_PADDED_PLAINTEXT_BYTES = 2048;
// Matches proxeny_core::v2::intro::MIN_INTRO_CIPHERTEXT_BYTES (12B IV + >=1B plaintext + 16B tag).
export const MIN_INTRO_CIPHERTEXT_BYTES = GCM_IV_LEN + GCM_TAG_LEN + 1;
export const MAX_INTRO_CIPHERTEXT_BYTES = 8192;
export const INTRO_KEY_WRAP_BYTES = XWING_CT_LEN + GCM_IV_LEN + 32 + GCM_TAG_LEN;
export const MAX_INTRO_NAME_LEN = 120;
export const MAX_INTRO_CONTACT_LEN = 240;
export const MAX_INTRO_NOTE_LEN = 400;

export const IntroRole = Object.freeze({
  Requester: 'requester',
  Responder: 'responder',
});

export const IntroAction = Object.freeze({
  Accept: 'accept',
  Ack: 'ack',
  Cancel: 'cancel',
});

export const IntroRejectReason = Object.freeze({
  InvalidHex: 'invalid_hex',
  TooShort: 'too_short',
  TooLarge: 'too_large',
  InvalidKeyWrap: 'invalid_key_wrap',
  MissingLocalPin: 'missing_local_pin',
  HashMismatch: 'hash_mismatch',
  DecryptFailed: 'decrypt_failed',
  BadPayload: 'bad_payload',
  InvalidSenderSig: 'invalid_sender_sig',
});

export const IntroFailureAttribution = Object.freeze({
  MissingLocalPin: 'missing_local_pin',
  ServerTamper: 'server_tamper',
  UnverifiedFailure: 'unverified_failure',
});

/**
 * Pure classification of a post-release contact-exchange verification failure.
 * Keeps UI attribution honest:
 * - MissingLocalPin: local device lacks the pin (second device or restored vault) -> never blame peer or clear.
 * - HashMismatch: server served ciphertext not matching the signed Accept hash -> server substitution/corruption, never offer peer report.
 * - Other decrypt/wrap/sig failures: could be a bad deposit by the peer OR server wrap tampering -> disclose ambiguity.
 */
export function classifyIntroDecryptFailure(reason) {
  switch (reason) {
    case IntroRejectReason.MissingLocalPin:
      return IntroFailureAttribution.MissingLocalPin;
    case IntroRejectReason.HashMismatch:
      return IntroFailureAttribution.ServerTamper;
    default:
      return IntroFailureAttribution.UnverifiedFailure;
  }
}

export const IntroPhase = Object.freeze({
  Idle: 'idle',
  WaitingPeerDeposit: 'waiting_peer_deposit',
  PeerDeposited: 'peer_deposited',
  ReadyToAccept: 'ready_to_accept',
  WaitingPeerAccept: 'waiting_peer_accept',
  Committed: 'committed',
});

function randomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function cleanText(raw, label, { min = 0, max, multiline = false }) {
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be text`);
  }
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

function normalizePkHex(raw, label) {
  if (typeof raw !== 'string') throw new Error(`Expected ${label} hex`);
  const norm = raw.toLowerCase();
  if (!HEX_32B_RE.test(norm)) throw new Error(`Invalid ${label} hex`);
  return norm;
}

function assertRole(role) {
  if (role !== IntroRole.Requester && role !== IntroRole.Responder) {
    throw new Error(`Invalid IntroRole: ${String(role)}`);
  }
}

/**
 * Canonically orders two member public keys (`reqPkHex < respPkHex`) so both peers
 * unconditionally agree on `IntroRole` and `hid` without any pre-negotiation message.
 */
export function resolveIntroRoleAndKeys({ viewerPkHex, peerPkHex }) {
  const viewer = normalizePkHex(viewerPkHex, 'viewerPkHex');
  const peer = normalizePkHex(peerPkHex, 'peerPkHex');
  if (viewer === peer) {
    throw new Error('Cannot start a contact exchange with yourself');
  }
  const viewerIsRequester = viewer < peer;
  return {
    role: viewerIsRequester ? IntroRole.Requester : IntroRole.Responder,
    peerRole: viewerIsRequester ? IntroRole.Responder : IntroRole.Requester,
    reqPkHex: viewerIsRequester ? viewer : peer,
    respPkHex: viewerIsRequester ? peer : viewer,
  };
}

/**
 * Deterministic handshake ID matching `proxeny_core::v2::intro::derive_intro_hid` byte-for-byte.
 */
export function deriveIntroHid({ deploymentId, epoch, reqPkHex, respPkHex }) {
  const req = normalizePkHex(reqPkHex, 'reqPkHex');
  const resp = normalizePkHex(respPkHex, 'respPkHex');
  if (req >= resp) {
    throw new Error('Invalid introduction keys');
  }
  return digest(canonical([
    'proxeny-intro-hid-v2',
    deploymentId,
    String(BigInt(epoch)),
    req,
    resp,
  ]));
}

/**
 * Generates a fresh per-deposit random 32-byte symmetric key `K` for stage-1 contact escrow.
 * Because `K` is unique per deposit (never reused across Cancel + retry in the same term) and
 * is NOT wrapped to the peer until `Accept`, cancelling a deposit permanently prevents decryption
 * even if the Coordinator colludes with the peer or a later exchange succeeds.
 */
export function generateIntroDepositKey(randomBytesFn = randomBytes) {
  const key = randomBytesFn(32);
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    throw new Error('Expected 32-byte random intro deposit key');
  }
  return key;
}

/**
 * Canonical signing payload for party-authenticated bulk intro listing
 * (`POST /v2/epochs/:epoch/intros/list`), matching `proxeny_core::v2::intro::intro_list_signing_value`.
 */
export function introListSigningValue({ deploymentId, epoch, personaPkHex, timestamp }) {
  const normPk = normalizePkHex(personaPkHex, 'personaPkHex');
  const ts = Number(timestamp);
  if (!Number.isSafeInteger(ts) || ts < 0) {
    throw new Error('Invalid intro list timestamp');
  }
  return ['proxeny-intro-list-v3', deploymentId, String(BigInt(epoch)), normPk, ts];
}

export function signIntroList({ deploymentId, epoch, personaSeed, timestamp }) {
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }
  const personaPkHex = bytesToHex(ed25519.getPublicKey(personaSeed)).toLowerCase();
  const value = introListSigningValue({ deploymentId, epoch, personaPkHex, timestamp });
  return {
    personaPkHex,
    timestamp: Number(timestamp),
    signature: bytesToHex(ed25519.sign(canonical(value), personaSeed)),
  };
}

/**
 * Canonical action signing payload matching `proxeny_core::v2::intro::intro_action_signing_value`.
 */
export function introActionSigningValue({
  deploymentId,
  epoch,
  hid,
  role,
  action,
  reqPkgHash = null,
  respPkgHash = null,
  keyWrapHash = null,
}) {
  assertRole(role);
  const normHid = normalizePkHex(hid, 'hid');
  const epStr = String(BigInt(epoch));
  switch (action) {
    case IntroAction.Accept: {
      const reqHash = normalizePkHex(reqPkgHash, 'reqPkgHash');
      const respHash = normalizePkHex(respPkgHash, 'respPkgHash');
      const wrapHash = normalizePkHex(keyWrapHash, 'keyWrapHash');
      return ['proxeny-intro-accept-v3', deploymentId, epStr, normHid, role, reqHash, respHash, wrapHash];
    }
    case IntroAction.Ack: {
      const reqHash = normalizePkHex(reqPkgHash, 'reqPkgHash');
      const respHash = normalizePkHex(respPkgHash, 'respPkgHash');
      return ['proxeny-intro-ack-v3', deploymentId, epStr, normHid, role, reqHash, respHash];
    }
    case IntroAction.Cancel: {
      const reqHash = reqPkgHash ? normalizePkHex(reqPkgHash, 'reqPkgHash') : '';
      const respHash = respPkgHash ? normalizePkHex(respPkgHash, 'respPkgHash') : '';
      return ['proxeny-intro-cancel-v3', deploymentId, epStr, normHid, role, reqHash, respHash];
    }
    default:
      throw new Error(`Invalid IntroAction: ${String(action)}`);
  }
}

export function signIntroAction({
  deploymentId,
  epoch,
  hid,
  role,
  action,
  reqPkgHash = null,
  respPkgHash = null,
  keyWrapHash = null,
  personaSeed,
}) {
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }
  const value = introActionSigningValue({
    deploymentId,
    epoch,
    hid,
    role,
    action,
    reqPkgHash,
    respPkgHash,
    keyWrapHash,
  });
  return bytesToHex(ed25519.sign(canonical(value), personaSeed));
}

function introKeyWrapKdf(sharedSecret, { deploymentId, epoch, hid, role }) {
  return deriveHkdf(
    sharedSecret,
    ['proxeny-intro-keywrap-kdf-v3', deploymentId, String(BigInt(epoch)), hid.toLowerCase(), role],
    32,
  );
}

function introKeyWrapAad({ deploymentId, epoch, hid, role }) {
  return canonical([
    'proxeny-intro-keywrap-aad-v3',
    deploymentId,
    String(BigInt(epoch)),
    hid.toLowerCase(),
    role,
  ]);
}

function introAad({ deploymentId, epoch, hid, role }) {
  return canonical([
    'proxeny-intro-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    hid.toLowerCase(),
    role,
  ]);
}

function introContactSigPreimage({ deploymentId, epoch, hid, role, name, contact, note }) {
  return canonical([
    'proxeny-intro-contact-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    hid.toLowerCase(),
    role,
    name,
    contact,
    note,
  ]);
}

/**
 * Pure verification of a revealed contact packet's non-repudiable Ed25519 signature.
 * Used both when opening a committed escrow and when Admins/Moderators verify an abuse report.
 */
export function verifyIntroContactEvidence({
  deploymentId,
  epoch,
  hid,
  senderRole,
  senderPkHex,
  name,
  contact,
  note = '',
  senderSig,
}) {
  try {
    assertRole(senderRole);
    const normHid = normalizePkHex(hid, 'hid');
    const normSender = normalizePkHex(senderPkHex, 'senderPkHex');
    if (typeof senderSig !== 'string' || !HEX_64B_RE.test(senderSig.toLowerCase())) {
      return false;
    }
    const cleanName = cleanText(name, 'Display name', { min: 1, max: MAX_INTRO_NAME_LEN });
    const cleanDetail = cleanText(contact, 'Contact details', { min: 1, max: MAX_INTRO_CONTACT_LEN });
    const cleanNote = cleanText(note ?? '', 'Note', { min: 0, max: MAX_INTRO_NOTE_LEN, multiline: true });
    const sigPreimage = introContactSigPreimage({
      deploymentId,
      epoch,
      hid: normHid,
      role: senderRole,
      name: cleanName,
      contact: cleanDetail,
      note: cleanNote,
    });
    return verifyEd25519StrictBytes(
      hexToBytes(normSender),
      sigPreimage,
      hexToBytes(senderSig.toLowerCase()),
    );
  } catch {
    return false;
  }
}

/**
 * Stage 1 (Deposit): pads and encrypts a real-contact packet to a fixed 2048-byte plaintext
 * under the depositor's private handshake key `K` (NOT yet wrapped to the peer).
 * A cancelled deposit cannot be decrypted even if the Coordinator colludes with the peer.
 */
export async function sealIntroContact({
  deploymentId,
  epoch,
  hid,
  role,
  contact,
  personaSeed,
  depositKey = null,
  nonce = null,
  randomBytesFn = randomBytes,
}) {
  assertRole(role);
  const normHid = normalizePkHex(hid, 'hid');
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }
  const keyBytes = depositKey ?? generateIntroDepositKey(randomBytesFn);
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) {
    throw new Error('Expected 32-byte intro depositKey');
  }
  const name = cleanText(contact?.name ?? '', 'Display name', { min: 1, max: MAX_INTRO_NAME_LEN });
  const detail = cleanText(contact?.contact ?? '', 'Contact details', { min: 1, max: MAX_INTRO_CONTACT_LEN });
  const note = cleanText(contact?.note ?? '', 'Note', { min: 0, max: MAX_INTRO_NOTE_LEN, multiline: true });

  const sigPreimage = introContactSigPreimage({
    deploymentId,
    epoch,
    hid: normHid,
    role,
    name,
    contact: detail,
    note,
  });
  const senderSig = bytesToHex(ed25519.sign(sigPreimage, personaSeed));
  const envelopeJson = utf8ToBytes(JSON.stringify({
    v: 2,
    name,
    contact: detail,
    note,
    senderSig,
  }));
  if (envelopeJson.length > INTRO_PADDED_PLAINTEXT_BYTES) {
    throw new Error('Contact packet exceeds padded plaintext size');
  }
  // Pad with ASCII spaces (valid whitespace ignored by JSON.parse) so every packet is identically sized.
  const padded = new Uint8Array(INTRO_PADDED_PLAINTEXT_BYTES).fill(0x20);
  padded.set(envelopeJson, 0);

  const iv = nonce ?? randomBytes(GCM_IV_LEN);
  const aesKey = await globalThis.crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const aad = introAad({ deploymentId, epoch, hid: normHid, role });
  const sealed = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    padded,
  ));

  const ciphertext = new Uint8Array(iv.length + sealed.length);
  ciphertext.set(iv, 0);
  ciphertext.set(sealed, iv.length);
  const packageHash = digest(ciphertext);
  return {
    ciphertext,
    packageHash,
    depositKey: keyBytes,
    contact: { name, contact: detail, note },
  };
}

/**
 * Stage 2 (Accept): wraps the depositor's 32-byte deposit key `K` to the peer's post-quantum
 * X-Wing public key, producing a fixed 1180-byte `keyWrap` bound to `(deploymentId, epoch, hid, role)`.
 */
export async function wrapIntroDepositKey({
  depositKey,
  recipientKemPub,
  deploymentId,
  epoch,
  hid,
  role,
  nonce = null,
  coins = null,
}) {
  assertRole(role);
  const normHid = normalizePkHex(hid, 'hid');
  if (!(depositKey instanceof Uint8Array) || depositKey.length !== 32) {
    throw new Error('Expected 32-byte depositKey');
  }
  if (!(recipientKemPub instanceof Uint8Array) || recipientKemPub.length !== 1216) {
    throw new Error('Expected 1216-byte X-Wing recipient public key');
  }
  const encap = coins
    ? xwing.encapsulate(recipientKemPub, coins)
    : xwing.encapsulate(recipientKemPub);
  const iv = nonce ?? randomBytes(GCM_IV_LEN);
  const wrapAesRaw = introKeyWrapKdf(encap.sharedSecret, { deploymentId, epoch, hid: normHid, role });
  const wrapAesKey = await globalThis.crypto.subtle.importKey('raw', wrapAesRaw, 'AES-GCM', false, ['encrypt']);
  const wrapAad = introKeyWrapAad({ deploymentId, epoch, hid: normHid, role });
  const wrapped = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: wrapAad },
    wrapAesKey,
    depositKey,
  ));
  const keyWrap = new Uint8Array(encap.cipherText.length + iv.length + wrapped.length);
  keyWrap.set(encap.cipherText, 0);
  keyWrap.set(iv, encap.cipherText.length);
  keyWrap.set(wrapped, encap.cipherText.length + iv.length);
  return {
    keyWrap,
    keyWrapHash: digest(keyWrap),
  };
}

/**
 * Verifies the SHA-256 package hash committed during Accept, decapsulates the peer's Accept `keyWrap`
 * via X-Wing to recover `K`, decrypts the padded deposit ciphertext with strict context AAD, and
 * verifies the peer's strict Ed25519 contact signature.
 */
export async function openAndVerifyIntroContact({
  ciphertextHex,
  keyWrapHex,
  expectedPackageHash,
  recipientSecretKey,
  senderPkHex,
  deploymentId,
  epoch,
  hid,
  senderRole,
}) {
  assertRole(senderRole);
  const normHid = normalizePkHex(hid, 'hid');
  const normSender = normalizePkHex(senderPkHex, 'senderPkHex');
  const expectedHash = normalizePkHex(expectedPackageHash, 'expectedPackageHash');
  if (typeof ciphertextHex !== 'string' || !/^[0-9a-f]+$/u.test(ciphertextHex.toLowerCase()) || ciphertextHex.length % 2 !== 0) {
    return { ok: false, reason: IntroRejectReason.InvalidHex };
  }
  const bytes = hexToBytes(ciphertextHex.toLowerCase());
  if (bytes.length > MAX_INTRO_CIPHERTEXT_BYTES) {
    return { ok: false, reason: IntroRejectReason.TooLarge };
  }
  // Check the pinned Accept commitment hash BEFORE length or key-wrap checks so a truncated
  // ciphertext or altered package from the Coordinator classifies as HashMismatch (ServerTamper)
  // rather than an ambiguous failure.
  if (digest(bytes) !== expectedHash) {
    return { ok: false, reason: IntroRejectReason.HashMismatch };
  }
  if (bytes.length < MIN_INTRO_CIPHERTEXT_BYTES) {
    return { ok: false, reason: IntroRejectReason.TooShort };
  }
  if (typeof keyWrapHex !== 'string' || !/^[0-9a-f]+$/u.test(keyWrapHex.toLowerCase()) || keyWrapHex.length % 2 !== 0) {
    return { ok: false, reason: IntroRejectReason.InvalidKeyWrap };
  }
  const wrapBytes = hexToBytes(keyWrapHex.toLowerCase());
  if (wrapBytes.length !== INTRO_KEY_WRAP_BYTES) {
    return { ok: false, reason: IntroRejectReason.InvalidKeyWrap };
  }

  let depositKey;
  try {
    const kemCt = wrapBytes.slice(0, XWING_CT_LEN);
    const wrapIv = wrapBytes.slice(XWING_CT_LEN, XWING_CT_LEN + GCM_IV_LEN);
    const wrapCt = wrapBytes.slice(XWING_CT_LEN + GCM_IV_LEN);
    const sharedSecret = xwing.decapsulate(kemCt, recipientSecretKey);
    const wrapAesRaw = introKeyWrapKdf(sharedSecret, { deploymentId, epoch, hid: normHid, role: senderRole });
    const wrapAesKey = await globalThis.crypto.subtle.importKey('raw', wrapAesRaw, 'AES-GCM', false, ['decrypt']);
    const wrapAad = introKeyWrapAad({ deploymentId, epoch, hid: normHid, role: senderRole });
    depositKey = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: wrapIv, additionalData: wrapAad },
      wrapAesKey,
      wrapCt,
    ));
    if (depositKey.length !== 32) {
      return { ok: false, reason: IntroRejectReason.DecryptFailed };
    }
  } catch {
    return { ok: false, reason: IntroRejectReason.DecryptFailed };
  }

  let plaintext;
  try {
    const iv = bytes.slice(0, GCM_IV_LEN);
    const gcmCt = bytes.slice(GCM_IV_LEN);
    const aesKey = await globalThis.crypto.subtle.importKey('raw', depositKey, 'AES-GCM', false, ['decrypt']);
    const aad = introAad({ deploymentId, epoch, hid: normHid, role: senderRole });
    plaintext = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      aesKey,
      gcmCt,
    ));
  } catch {
    return { ok: false, reason: IntroRejectReason.DecryptFailed };
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  } catch {
    return { ok: false, reason: IntroRejectReason.BadPayload };
  }
  if (
    !parsed
    || typeof parsed !== 'object'
    || Array.isArray(parsed)
    || parsed.v !== 2
    || typeof parsed.senderSig !== 'string'
    || !HEX_64B_RE.test(parsed.senderSig.toLowerCase())
  ) {
    return { ok: false, reason: IntroRejectReason.BadPayload };
  }

  let name;
  let detail;
  let note;
  try {
    name = cleanText(parsed.name, 'Display name', { min: 1, max: MAX_INTRO_NAME_LEN });
    detail = cleanText(parsed.contact, 'Contact details', { min: 1, max: MAX_INTRO_CONTACT_LEN });
    note = cleanText(parsed.note ?? '', 'Note', { min: 0, max: MAX_INTRO_NOTE_LEN, multiline: true });
  } catch {
    return { ok: false, reason: IntroRejectReason.BadPayload };
  }

  const sigPreimage = introContactSigPreimage({
    deploymentId,
    epoch,
    hid: normHid,
    role: senderRole,
    name,
    contact: detail,
    note,
  });
  let sigOk = false;
  try {
    sigOk = verifyEd25519StrictBytes(hexToBytes(normSender), sigPreimage, hexToBytes(parsed.senderSig.toLowerCase()));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: IntroRejectReason.InvalidSenderSig };
  }

  return {
    ok: true,
    contact: {
      name,
      contact: detail,
      note,
      senderSig: parsed.senderSig.toLowerCase(),
      senderRole,
    },
  };
}

/**
 * Pure UI view projection for the 4-stage double-opt-in escrowed contact exchange.
 */
export function deriveIntroView({ status = null, role, savedContact = null }) {
  assertRole(role);
  const isReq = role === IntroRole.Requester;
  const ownDeposited = Boolean(isReq ? status?.has_req_deposit : status?.has_resp_deposit);
  const peerDeposited = Boolean(isReq ? status?.has_resp_deposit : status?.has_req_deposit);
  const ownAccepted = Boolean(isReq ? status?.req_accepted : status?.resp_accepted);
  const peerAccepted = Boolean(isReq ? status?.resp_accepted : status?.req_accepted);
  const committed = Boolean(status?.committed || savedContact);
  const ownAcked = Boolean(isReq ? status?.req_acked : status?.resp_acked);
  const peerAcked = Boolean(isReq ? status?.resp_acked : status?.req_acked);
  const peerCiphertextHex = (status?.committed && !ownAcked)
    ? (isReq ? (status.resp_ciphertext ?? null) : (status.req_ciphertext ?? null))
    : null;
  const peerKeyWrapHex = (status?.committed && !ownAcked)
    ? (isReq ? (status.resp_key_wrap ?? null) : (status.req_key_wrap ?? null))
    : null;
  const ownPkgHash = isReq ? (status?.req_pkg_hash ?? null) : (status?.resp_pkg_hash ?? null);
  const peerPkgHash = isReq ? (status?.resp_pkg_hash ?? null) : (status?.req_pkg_hash ?? null);

  let phase = IntroPhase.Idle;
  if (committed) {
    phase = IntroPhase.Committed;
  } else if (ownDeposited && peerDeposited) {
    phase = ownAccepted ? IntroPhase.WaitingPeerAccept : IntroPhase.ReadyToAccept;
  } else if (ownDeposited) {
    phase = IntroPhase.WaitingPeerDeposit;
  } else if (peerDeposited) {
    phase = IntroPhase.PeerDeposited;
  }

  const stages = [
    { id: 'deposit_self', label: 'You sealed', done: ownDeposited || committed },
    { id: 'deposit_peer', label: 'Peer sealed', done: peerDeposited || committed },
    { id: 'accept_both', label: 'Both confirmed', done: committed },
    { id: 'revealed', label: 'Exchanged', done: Boolean(savedContact || (committed && ownAcked)) },
  ];
  const currentStageIndex = stages.findIndex(s => !s.done);

  return {
    phase,
    stages,
    currentStageIndex,
    hasActivity: ownDeposited || peerDeposited || committed,
    ownDeposited,
    peerDeposited,
    ownAccepted,
    peerAccepted,
    committed,
    ownAcked,
    peerAcked,
    canCancel: Boolean(status?.exists && !status?.committed && (ownDeposited || peerDeposited)),
    needsDecrypt: Boolean(status?.committed && peerCiphertextHex && peerKeyWrapHex && !savedContact),
    needsAckRetry: Boolean(savedContact && status?.exists && status?.committed && !ownAcked && status?.req_pkg_hash && status?.resp_pkg_hash),
    peerCiphertextHex,
    peerKeyWrapHex,
    ownPkgHash,
    peerPkgHash,
    reqPkgHash: status?.req_pkg_hash ?? null,
    respPkgHash: status?.resp_pkg_hash ?? null,
    revealedContact: savedContact ?? null,
  };
}
