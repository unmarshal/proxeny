import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveHkdf, digest as sha256Hex } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import { BoardRejectReason, MAX_CONTENT_CIPHERTEXT_BYTES, XWING_CIPHERTEXT_BYTES, XWING_PUBKEY_BYTES } from './board.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { isModeratedAuthor } from './unread.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;

export const MAX_DM_BODY_LEN = 4000;
const WRAP_SLOT_BYTES = XWING_CIPHERTEXT_BYTES + 12 + 48; // 1180 bytes per recipient slot
const MIN_DM_ENVELOPE_BYTES = WRAP_SLOT_BYTES * 2 + 12 + 16;

export const DmOp = Object.freeze({
  Message: 'message',
  DeleteMessage: 'delete_message',
});

export const DmEnvelopeVersion = Object.freeze({
  LegacyDeterministic: 1,
  OpaqueTarget: 2,
});

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Generates an unlinkable, fresh random 32-byte hex `target_hash` for a single
 * `v2_mailbox` direct message so stored mailbox rows and passive readers learn
 * neither the recipient nor which messages belong to the same conversation
 * (submitting sender `claim_seq` remains visible to the Coordinator on write).
 */
export function generateDmTargetHash(randomBytesFn = defaultRandomBytes) {
  const bytes = randomBytesFn(32);
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
    throw new Error('Expected 32 random bytes for DM target_hash');
  }
  return bytesToHex(bytes);
}

/**
 * Computes the deterministic local 32-byte conversation thread hash for a two-member
 * conversation within `(deploymentId, epoch)`. Order-independent between the two
 * persona public keys. Computed locally after X-Wing decryption on v2 DMs (never sent
 * on the wire for new messages).
 */
export function deriveDmThreadHash(deploymentId, epoch, pkHexA, pkHexB) {
  const a = String(pkHexA).toLowerCase();
  const b = String(pkHexB).toLowerCase();
  if (!HEX_32B_RE.test(a) || !HEX_32B_RE.test(b)) {
    throw new Error('Expected 32-byte hex persona public keys for DM thread hash');
  }
  const pair = a <= b ? [a, b] : [b, a];
  return sha256Hex(canonical(['proxeny-dm-thread-v2', deploymentId, String(BigInt(epoch)), pair[0], pair[1]]));
}

function dmAad({ deploymentId, epoch, objectId, targetHash }) {
  return canonical([
    'proxeny-dm-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    targetHash.toLowerCase(),
  ]);
}

function dmAuthorSigPreimage({
  deploymentId,
  epoch,
  objectId,
  targetHash,
  senderClaimSeq,
  recipientClaimSeq,
  op,
  body,
  targetMessageId,
}) {
  return canonical([
    'proxeny-dm-author-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    targetHash.toLowerCase(),
    String(senderClaimSeq),
    String(recipientClaimSeq),
    op,
    body ?? '',
    targetMessageId ?? '',
  ]);
}

async function wrapMsgKeyForSlot({
  kemPub,
  msgKey,
  role,
  deploymentId,
  epoch,
  objectId,
  targetHash,
  subtle,
  randomBytesFn,
}) {
  if (!(kemPub instanceof Uint8Array) || kemPub.length !== XWING_PUBKEY_BYTES) {
    throw new Error('Expected 1216-byte X-Wing public key');
  }
  const { cipherText: xwingCt, sharedSecret } = xwing.encapsulate(kemPub);
  const wrapKey = deriveHkdf(
    sharedSecret,
    ['proxeny-dm-wrap-v2', deploymentId, String(BigInt(epoch)), objectId.toLowerCase(), targetHash.toLowerCase(), role],
    32,
  );
  const iv = randomBytesFn(12);
  const aesKey = await subtle.importKey('raw', wrapKey, 'AES-GCM', false, ['encrypt']);
  const aad = canonical(['proxeny-dm-wrap-aad-v2', deploymentId, String(BigInt(epoch)), objectId.toLowerCase(), targetHash.toLowerCase(), role]);
  const wrapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msgKey));
  return concatBytes(xwingCt, iv, wrapped);
}

async function tryUnwrapMsgKeyFromSlot({
  slotBytes,
  kemSecretKey,
  role,
  deploymentId,
  epoch,
  objectId,
  targetHash,
  subtle,
}) {
  try {
    const xwingCt = slotBytes.slice(0, XWING_CIPHERTEXT_BYTES);
    const iv = slotBytes.slice(XWING_CIPHERTEXT_BYTES, XWING_CIPHERTEXT_BYTES + 12);
    const ct = slotBytes.slice(XWING_CIPHERTEXT_BYTES + 12);
    const sharedSecret = xwing.decapsulate(xwingCt, kemSecretKey);
    const wrapKey = deriveHkdf(
      sharedSecret,
      ['proxeny-dm-wrap-v2', deploymentId, String(BigInt(epoch)), objectId.toLowerCase(), targetHash.toLowerCase(), role],
      32,
    );
    const aesKey = await subtle.importKey('raw', wrapKey, 'AES-GCM', false, ['decrypt']);
    const aad = canonical(['proxeny-dm-wrap-aad-v2', deploymentId, String(BigInt(epoch)), objectId.toLowerCase(), targetHash.toLowerCase(), role]);
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    return pt.length === 32 ? pt : null;
  } catch {
    return null;
  }
}

/**
 * Dual-recipient post-quantum X-Wing (`ml_kem768_x25519`) encrypted direct message
 * (readable by BOTH recipient and sender across restored devices, opaque to everyone else).
 *
 * Defaults to `DmEnvelopeVersion.OpaqueTarget` (`v: 2`), binding an explicit fresh random
 * 32-byte `targetHash` into the key-wrap KDF/AAD, payload AEAD AAD, and Ed25519 author
 * signature so stored rows reveal neither the recipient nor thread clustering.
 */
export async function sealDirectMessage({
  recipientKemPub,
  senderKemPub,
  deploymentId,
  epoch,
  objectId,
  targetHash = null,
  threadHash = null,
  version = DmEnvelopeVersion.OpaqueTarget,
  op = DmOp.Message,
  body = '',
  targetMessageId = null,
  senderClaimSeq,
  recipientClaimSeq,
  personaSeed,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (version !== DmEnvelopeVersion.LegacyDeterministic && version !== DmEnvelopeVersion.OpaqueTarget) {
    throw new Error(`Unsupported DM envelope version: ${String(version)}`);
  }
  if (typeof objectId !== 'string' || !HEX_32B_RE.test(objectId.toLowerCase())) {
    throw new Error('objectId must be 32-byte hex');
  }
  const wireTargetHash = version === DmEnvelopeVersion.LegacyDeterministic
    ? (targetHash ?? threadHash)
    : targetHash;
  if (typeof wireTargetHash !== 'string' || !HEX_32B_RE.test(wireTargetHash.toLowerCase())) {
    throw new Error('targetHash must be 32-byte hex');
  }
  const sClaim = String(senderClaimSeq);
  const rClaim = String(recipientClaimSeq);
  if (!DECIMAL_RE.test(sClaim) || !DECIMAL_RE.test(rClaim)) {
    throw new Error('Claim sequences must be canonical decimal strings');
  }
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }

  let cleanBody = '';
  let cleanTarget = null;
  if (op === DmOp.Message) {
    cleanBody = typeof body === 'string' ? body.trim() : '';
    if (cleanBody.length < 1 || cleanBody.length > MAX_DM_BODY_LEN) {
      throw new Error(`Direct message must be 1–${MAX_DM_BODY_LEN} characters`);
    }
  } else if (op === DmOp.DeleteMessage) {
    cleanTarget = typeof targetMessageId === 'string' ? targetMessageId.toLowerCase() : '';
    if (!HEX_32B_RE.test(cleanTarget)) {
      throw new Error('Delete targetMessageId must be 32-byte hex');
    }
  } else {
    throw new Error(`Unsupported DM op: ${String(op)}`);
  }

  const sigPreimage = dmAuthorSigPreimage({
    deploymentId,
    epoch,
    objectId,
    targetHash: wireTargetHash,
    senderClaimSeq: sClaim,
    recipientClaimSeq: rClaim,
    op,
    body: cleanBody,
    targetMessageId: cleanTarget,
  });
  const sig = ed25519.sign(sigPreimage, personaSeed);

  const envelope = {
    v: version,
    op,
    body: cleanBody,
    targetMessageId: cleanTarget,
    senderClaimSeq: sClaim,
    recipientClaimSeq: rClaim,
    senderSig: bytesToHex(sig),
  };

  const msgKey = randomBytesFn(32);
  const [recipientSlot, senderSlot] = await Promise.all([
    wrapMsgKeyForSlot({
      kemPub: recipientKemPub,
      msgKey,
      role: 'r',
      deploymentId,
      epoch,
      objectId,
      targetHash: wireTargetHash,
      subtle,
      randomBytesFn,
    }),
    wrapMsgKeyForSlot({
      kemPub: senderKemPub,
      msgKey,
      role: 's',
      deploymentId,
      epoch,
      objectId,
      targetHash: wireTargetHash,
      subtle,
      randomBytesFn,
    }),
  ]);

  const iv = randomBytesFn(12);
  const aesKey = await subtle.importKey('raw', msgKey, 'AES-GCM', false, ['encrypt']);
  const aad = dmAad({ deploymentId, epoch, objectId, targetHash: wireTargetHash });
  const encrypted = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));

  const out = concatBytes(recipientSlot, senderSlot, iv, encrypted);
  if (out.length > MAX_CONTENT_CIPHERTEXT_BYTES) {
    throw new Error('Direct message exceeds the maximum encrypted wire size (try shortening multi-byte text)');
  }
  return out;
}

/**
 * Attempts to decapsulate (as either recipient or sender), decrypt, and strictly verify
 * a `v2_mailbox` direct message. Fails closed on wrong recipient, AAD mismatch, threadHash
 * spoofing, or forged sender Ed25519 signature.
 */
export async function openAndVerifyDirectMessage({
  rawItem,
  viewerKemSecretKey,
  deploymentId,
  epoch,
  protocolState,
  resolvedHandles = null,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object' || !(viewerKemSecretKey instanceof Uint8Array)) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const wireTargetHash = typeof rawItem.target_hash === 'string' ? rawItem.target_hash.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId) || !HEX_32B_RE.test(wireTargetHash)) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  if (typeof rawItem.ciphertext !== 'string' || rawItem.ciphertext.length % 2 !== 0) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }

  let rawBytes;
  try {
    rawBytes = hexToBytes(rawItem.ciphertext);
  } catch {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  if (rawBytes.length < MIN_DM_ENVELOPE_BYTES) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }

  const recipientSlot = rawBytes.slice(0, WRAP_SLOT_BYTES);
  const senderSlot = rawBytes.slice(WRAP_SLOT_BYTES, WRAP_SLOT_BYTES * 2);
  const iv = rawBytes.slice(WRAP_SLOT_BYTES * 2, WRAP_SLOT_BYTES * 2 + 12);
  const ct = rawBytes.slice(WRAP_SLOT_BYTES * 2 + 12);

  let msgKey = await tryUnwrapMsgKeyFromSlot({
    slotBytes: recipientSlot,
    kemSecretKey: viewerKemSecretKey,
    role: 'r',
    deploymentId,
    epoch,
    objectId,
    targetHash: wireTargetHash,
    subtle,
  });
  if (!msgKey) {
    msgKey = await tryUnwrapMsgKeyFromSlot({
      slotBytes: senderSlot,
      kemSecretKey: viewerKemSecretKey,
      role: 's',
      deploymentId,
      epoch,
      objectId,
      targetHash: wireTargetHash,
      subtle,
    });
  }
  if (!msgKey) {
    return { ok: false, reason: BoardRejectReason.DecryptFailed };
  }

  let envelope;
  try {
    const aesKey = await subtle.importKey('raw', msgKey, 'AES-GCM', false, ['decrypt']);
    const aad = dmAad({ deploymentId, epoch, objectId, targetHash: wireTargetHash });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: BoardRejectReason.DecryptFailed };
  }

  const validVersion = envelope?.v === DmEnvelopeVersion.LegacyDeterministic
    || envelope?.v === DmEnvelopeVersion.OpaqueTarget;
  if (
    !envelope
    || typeof envelope !== 'object'
    || !validVersion
    || (envelope.op !== DmOp.Message && envelope.op !== DmOp.DeleteMessage)
    || typeof envelope.senderClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.senderClaimSeq)
    || typeof envelope.recipientClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.recipientClaimSeq)
    || typeof envelope.senderSig !== 'string'
    || !HEX_64B_RE.test(envelope.senderSig)
  ) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  if (envelope.op === DmOp.Message) {
    if (typeof envelope.body !== 'string' || envelope.body.trim().length < 1 || envelope.body.length > MAX_DM_BODY_LEN) {
      return { ok: false, reason: BoardRejectReason.InvalidPayload };
    }
  } else if (typeof envelope.targetMessageId !== 'string' || !HEX_32B_RE.test(envelope.targetMessageId)) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);
  const claims = protocolState?.claims instanceof Map ? protocolState.claims : null;
  const senderClaim = claims?.get(BigInt(envelope.senderClaimSeq)) ?? null;
  const recipientClaim = claims?.get(BigInt(envelope.recipientClaimSeq)) ?? null;
  if (
    !senderClaim
    || !recipientClaim
    || BigInt(senderClaim.epoch) !== ep
    || BigInt(recipientClaim.epoch) !== ep
    || Number(senderClaim.slot) !== PersonaSlot.Primary
    || Number(recipientClaim.slot) !== PersonaSlot.Primary
    || typeof senderClaim.pk !== 'string'
    || typeof recipientClaim.pk !== 'string'
  ) {
    return { ok: false, reason: BoardRejectReason.UnknownAuthorClaim };
  }

  const senderPkHex = senderClaim.pk.toLowerCase();
  if (isModeratedAuthor({ protocolState, personaPkHex: senderPkHex })) {
    return { ok: false, reason: BoardRejectReason.AuthorModerated };
  }
  const recipientPkHex = recipientClaim.pk.toLowerCase();

  // Compute canonical local threadHash from verified claims.
  // Legacy v1 requires wire target_hash === canonical threadHash; v2 requires an opaque wire target_hash != canonical threadHash.
  const canonicalThreadHash = deriveDmThreadHash(deploymentId, ep, senderPkHex, recipientPkHex);
  if (envelope.v === DmEnvelopeVersion.LegacyDeterministic && canonicalThreadHash !== wireTargetHash) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }
  if (envelope.v === DmEnvelopeVersion.OpaqueTarget && canonicalThreadHash === wireTargetHash) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const sigPreimage = dmAuthorSigPreimage({
    deploymentId,
    epoch: ep,
    objectId,
    targetHash: wireTargetHash,
    senderClaimSeq: envelope.senderClaimSeq,
    recipientClaimSeq: envelope.recipientClaimSeq,
    op: envelope.op,
    body: envelope.body ?? '',
    targetMessageId: envelope.targetMessageId ?? null,
  });
  let sigOk = false;
  try {
    sigOk = verifyEd25519StrictBytes(hexToBytes(senderPkHex), sigPreimage, hexToBytes(envelope.senderSig));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };
  }

  const senderOwned = findOwnedHandle({ resolvedHandles, personaPkHex: senderPkHex });
  const recipientOwned = findOwnedHandle({ resolvedHandles, personaPkHex: recipientPkHex });

  return {
    ok: true,
    item: {
      objectId,
      threadHash: canonicalThreadHash,
      wireTargetHash,
      createdAt,
      op: envelope.op,
      body: envelope.body ?? '',
      targetMessageId: envelope.targetMessageId ?? null,
      senderClaimSeq: envelope.senderClaimSeq,
      recipientClaimSeq: envelope.recipientClaimSeq,
      senderPkHex,
      recipientPkHex,
      senderHandle: senderOwned?.handle ?? null,
      recipientHandle: recipientOwned?.handle ?? null,
    },
  };
}

/**
 * Pure DM conversation projection: groups verified messages by peer, enforces sender-only
 * message deletion, and splits active vs. set-aside conversations.
 */
export function projectDmConversations({
  items = [],
  viewerPkHex,
  ignoredPks = new Set(),
  showIgnored = false,
}) {
  const viewer = String(viewerPkHex ?? '').toLowerCase();
  const ignored = ignoredPks instanceof Set ? ignoredPks : new Set(ignoredPks ?? []);
  const dmOpRank = op => (op === DmOp.Message ? 0 : 1);
  // Coordinator timestamps are quantized to 60s buckets, so messages must precede same-minute deletes.
  const sorted = [...items].sort((a, b) => (
    (dmOpRank(a.op) - dmOpRank(b.op))
    || (a.createdAt - b.createdAt)
    || a.objectId.localeCompare(b.objectId)
  ));

  const threadsByPeer = new Map();

  for (const item of sorted) {
    if (item.senderPkHex !== viewer && item.recipientPkHex !== viewer) continue;
    const isOwn = item.senderPkHex === viewer;
    const peerPkHex = isOwn ? item.recipientPkHex : item.senderPkHex;
    const peerClaimSeq = isOwn ? item.recipientClaimSeq : item.senderClaimSeq;
    const peerHandle = isOwn ? item.recipientHandle : item.senderHandle;

    let conv = threadsByPeer.get(peerPkHex);
    if (!conv) {
      conv = {
        peerPkHex,
        peerClaimSeq,
        peerHandle,
        threadHash: item.threadHash,
        ignored: ignored.has(peerPkHex),
        messagesById: new Map(),
      };
      threadsByPeer.set(peerPkHex, conv);
    } else if (!conv.peerHandle && peerHandle) {
      conv.peerHandle = peerHandle;
    }

    if (item.op === DmOp.Message) {
      if (conv.messagesById.has(item.objectId)) continue;
      conv.messagesById.set(item.objectId, {
        objectId: item.objectId,
        createdAt: item.createdAt,
        body: item.body,
        senderPkHex: item.senderPkHex,
        senderHandle: item.senderHandle,
        isOwn,
        deleted: false,
      });
    } else if (item.op === DmOp.DeleteMessage) {
      const target = conv.messagesById.get(item.targetMessageId);
      if (!target) continue;
      if (target.senderPkHex !== item.senderPkHex) continue;
      target.deleted = true;
    }
  }

  const all = [];
  for (const conv of threadsByPeer.values()) {
    const messages = [...conv.messagesById.values()];
    const visibleMessages = messages.filter(m => !m.deleted);
    const lastMessage = visibleMessages.at(-1) ?? messages.at(-1) ?? null;
    all.push({
      peerPkHex: conv.peerPkHex,
      peerClaimSeq: conv.peerClaimSeq,
      peerHandle: conv.peerHandle,
      threadHash: conv.threadHash,
      ignored: conv.ignored,
      messages,
      lastCreatedAt: lastMessage?.createdAt ?? 0,
      lastPreview: lastMessage ? (lastMessage.deleted ? '[deleted]' : lastMessage.body) : '',
      incomingCount: visibleMessages.filter(m => !m.isOwn).length,
    });
  }

  all.sort((a, b) => (b.lastCreatedAt - a.lastCreatedAt) || a.peerPkHex.localeCompare(b.peerPkHex));
  const ignoredCount = all.filter(c => c.ignored).length;
  const visible = showIgnored ? all : all.filter(c => !c.ignored);
  return { conversations: visible, allConversations: all, ignoredCount };
}
