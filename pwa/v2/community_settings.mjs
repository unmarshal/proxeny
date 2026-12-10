// Pure core for encrypted, hybrid-admin-signed community settings (MOTD, member guide,
// and posting policy). Zero DOM, storage, clock, or network access.

import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { canonical } from '../../sdk/v2/types.mjs';
import { signHybridValue, verifyHybridValue } from '../../sdk/v2/wire.mjs';
import { deriveBoardContentKey } from './board.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const BAD_SINGLELINE_RE = /[\x00-\x1f\x7f]/u;
const BAD_MULTILINE_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u;

export const MAX_MOTD_LEN = 600;
export const MAX_GUIDE_TITLE_LEN = 80;
export const MAX_GUIDE_BODY_LEN = 16000;

export const PostingPolicy = Object.freeze({
  HandleRequired: 'handle_required',
  AllowAnonymous: 'allow_anonymous',
});

export const CommunitySettingsOp = Object.freeze({
  SetCopy: 'set_community_copy',
  SetPostingPolicy: 'set_posting_policy',
});

export const SettingsRejectReason = Object.freeze({
  MalformedEnvelope: 'malformed_envelope',
  DecryptFailed: 'decrypt_failed',
  InvalidPayload: 'invalid_payload',
  UnknownAdminSigner: 'unknown_admin_signer',
  InvalidAdminSig: 'invalid_admin_sig',
});

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function cleanSettingText(raw, label, maxLen, { allowMultiline = false } = {}) {
  if (typeof raw !== 'string') {
    throw new Error(`Invalid ${label}`);
  }
  const normalized = raw.replace(/\r\n?/gu, '\n').trim();
  if (normalized.length > maxLen) {
    throw new Error(`${label} must be at most ${maxLen} characters`);
  }
  const bad = allowMultiline ? BAD_MULTILINE_RE : BAD_SINGLELINE_RE;
  if (bad.test(normalized)) {
    throw new Error(`${label} contains disallowed control characters`);
  }
  return normalized;
}

function normalizeSettingsFields(op, rawFields) {
  if (!rawFields || typeof rawFields !== 'object' || Array.isArray(rawFields)) {
    throw new Error('Community settings fields must be an object');
  }
  switch (op) {
    case CommunitySettingsOp.SetCopy: {
      const allowed = new Set(['motd', 'guideTitle', 'guideBody']);
      for (const key of Object.keys(rawFields)) {
        if (!allowed.has(key)) throw new Error(`Unknown SetCopy field: ${key}`);
      }
      const motd = cleanSettingText(rawFields.motd ?? '', 'MOTD', MAX_MOTD_LEN, { allowMultiline: true });
      const rawTitle = cleanSettingText(rawFields.guideTitle ?? 'Community guide', 'Guide title', MAX_GUIDE_TITLE_LEN);
      const guideTitle = rawTitle || 'Community guide';
      const guideBody = cleanSettingText(rawFields.guideBody ?? '', 'Guide body', MAX_GUIDE_BODY_LEN, { allowMultiline: true });
      return { guideBody, guideTitle, motd };
    }
    case CommunitySettingsOp.SetPostingPolicy: {
      const allowed = new Set(['postingPolicy']);
      for (const key of Object.keys(rawFields)) {
        if (!allowed.has(key)) throw new Error(`Unknown SetPostingPolicy field: ${key}`);
      }
      const policy = rawFields.postingPolicy;
      if (policy !== PostingPolicy.HandleRequired && policy !== PostingPolicy.AllowAnonymous) {
        throw new Error(`Invalid posting policy: ${String(policy)}`);
      }
      return { postingPolicy: policy };
    }
    default:
      throw new Error(`Unsupported community settings op: ${String(op)}`);
  }
}

function settingsAad({ deploymentId, epoch, objectId }) {
  return canonical([
    'proxeny-settings-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
  ]);
}

function settingsSigValue({ deploymentId, epoch, op, objectId, updatedAtMs, signerIndex, fields }) {
  return [
    'proxeny-settings-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    op,
    objectId.toLowerCase(),
    String(updatedAtMs),
    String(signerIndex),
    fields,
  ];
}

/**
 * Signs (hybrid Ed25519 + ML-DSA-65) and AES-256-GCM encrypts an admin community settings
 * update (`SetCopy` or `SetPostingPolicy`) under the epoch's `K_board`.
 */
export async function sealCommunitySetting({
  boardKey,
  deploymentId,
  epoch,
  objectId,
  op,
  fields,
  adminActor,
  updatedAtMs,
  nonce = null,
  coins = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  if (typeof objectId !== 'string' || !HEX_32B_RE.test(objectId.toLowerCase())) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  if (!adminActor || !Number.isInteger(adminActor.index) || adminActor.index < 0) {
    throw new Error('Expected valid adminActor with non-negative index');
  }
  if (!Number.isSafeInteger(updatedAtMs) || updatedAtMs <= 0) {
    throw new Error('Expected positive integer updatedAtMs');
  }

  const normalizedObjectId = objectId.toLowerCase();
  const normalizedFields = normalizeSettingsFields(op, fields);
  const sigValue = settingsSigValue({
    deploymentId,
    epoch,
    op,
    objectId: normalizedObjectId,
    updatedAtMs,
    signerIndex: adminActor.index,
    fields: normalizedFields,
  });
  const sigCoins = coins ?? randomBytesFn(32);
  const adminSig = signHybridValue(adminActor, sigValue, sigCoins);

  const envelope = {
    v: 1,
    op,
    fields: normalizedFields,
    updatedAtMs,
    signerIndex: adminActor.index,
    adminSig,
  };

  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
  const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const aad = settingsAad({ deploymentId, epoch, objectId: normalizedObjectId });
  const ciphertext = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));
  return concatBytes(iv, ciphertext);
}

/**
 * Decrypts and strictly verifies an admin-signed encrypted community settings item from the
 * `board` content feed. Fails closed on AEAD mismatch, schema violation, unknown admin seat,
 * or failure of EITHER hybrid signature half (Ed25519 or ML-DSA-65).
 */
export async function openAndVerifyCommunitySetting({
  rawItem,
  boardKey,
  deploymentId,
  epoch,
  protocolState,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object') {
    return { ok: false, reason: SettingsRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId)) {
    return { ok: false, reason: SettingsRejectReason.MalformedEnvelope };
  }
  if (typeof rawItem.ciphertext !== 'string' || rawItem.ciphertext.length < 56 || rawItem.ciphertext.length % 2 !== 0) {
    return { ok: false, reason: SettingsRejectReason.MalformedEnvelope };
  }

  let cipherBytes;
  try {
    cipherBytes = hexToBytes(rawItem.ciphertext);
  } catch {
    return { ok: false, reason: SettingsRejectReason.MalformedEnvelope };
  }
  if (cipherBytes.length < 28) {
    return { ok: false, reason: SettingsRejectReason.MalformedEnvelope };
  }

  let envelope;
  try {
    const iv = cipherBytes.slice(0, 12);
    const ct = cipherBytes.slice(12);
    const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
    const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['decrypt']);
    const aad = settingsAad({ deploymentId, epoch, objectId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: SettingsRejectReason.DecryptFailed };
  }

  if (
    !envelope
    || typeof envelope !== 'object'
    || envelope.v !== 1
    || typeof envelope.op !== 'string'
    || !Number.isSafeInteger(envelope.updatedAtMs)
    || envelope.updatedAtMs <= 0
    || !Number.isInteger(envelope.signerIndex)
    || envelope.signerIndex < 0
    || !envelope.adminSig
    || typeof envelope.adminSig !== 'object'
  ) {
    return { ok: false, reason: SettingsRejectReason.InvalidPayload };
  }

  let fields;
  try {
    fields = normalizeSettingsFields(envelope.op, envelope.fields);
  } catch {
    return { ok: false, reason: SettingsRejectReason.InvalidPayload };
  }

  const members = protocolState?.adminSet?.members;
  if (!Array.isArray(members) || envelope.signerIndex >= members.length) {
    return { ok: false, reason: SettingsRejectReason.UnknownAdminSigner };
  }
  const signer = members[envelope.signerIndex];
  if (!signer?.signing?.ed25519 || !signer?.signing?.mldsa65) {
    return { ok: false, reason: SettingsRejectReason.UnknownAdminSigner };
  }

  const sigValue = settingsSigValue({
    deploymentId,
    epoch,
    op: envelope.op,
    objectId,
    updatedAtMs: envelope.updatedAtMs,
    signerIndex: envelope.signerIndex,
    fields,
  });
  const sigOk = verifyHybridValue(signer.signing, sigValue, envelope.adminSig);
  if (!sigOk) {
    return { ok: false, reason: SettingsRejectReason.InvalidAdminSig };
  }

  return {
    ok: true,
    item: {
      objectId,
      epoch: String(BigInt(epoch)),
      createdAt,
      updatedAtMs: envelope.updatedAtMs,
      signerIndex: envelope.signerIndex,
      op: envelope.op,
      fields,
    },
  };
}

export function defaultCommunitySettings(config = null) {
  return {
    motd: typeof config?.motd === 'string' ? config.motd.trim() : '',
    guideTitle: 'Community guide',
    guideBody: typeof config?.member_guide === 'string' ? config.member_guide.trim() : '',
    postingPolicy: PostingPolicy.HandleRequired,
    copyUpdatedAtMs: 0,
    policyUpdatedAtMs: 0,
    hasDynamicCopy: false,
    hasDynamicPolicy: false,
  };
}

/**
 * Pure deterministic projection of effective community settings from static `community.json`
 * defaults overlaid by verified admin-signed encrypted settings items across epochs.
 */
export function projectCommunitySettings({ items = [], config = null } = {}) {
  const state = defaultCommunitySettings(config);
  const sorted = [...items].sort((a, b) => {
    const epA = BigInt(a.epoch ?? 0);
    const epB = BigInt(b.epoch ?? 0);
    if (epA !== epB) return epA < epB ? -1 : 1;
    if ((a.createdAt ?? 0) !== (b.createdAt ?? 0)) return (a.createdAt ?? 0) - (b.createdAt ?? 0);
    if ((a.updatedAtMs ?? 0) !== (b.updatedAtMs ?? 0)) return (a.updatedAtMs ?? 0) - (b.updatedAtMs ?? 0);
    return String(a.objectId ?? '').localeCompare(String(b.objectId ?? ''));
  });

  for (const item of sorted) {
    switch (item.op) {
      case CommunitySettingsOp.SetCopy:
        state.motd = item.fields.motd;
        state.guideTitle = item.fields.guideTitle;
        state.guideBody = item.fields.guideBody;
        state.copyUpdatedAtMs = item.updatedAtMs;
        state.hasDynamicCopy = true;
        break;
      case CommunitySettingsOp.SetPostingPolicy:
        state.postingPolicy = item.fields.postingPolicy;
        state.policyUpdatedAtMs = item.updatedAtMs;
        state.hasDynamicPolicy = true;
        break;
      default:
        break;
    }
  }
  return state;
}
