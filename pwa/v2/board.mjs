import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveHkdf } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { decodeBase64, encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { isModeratedAuthor, isObjectHiddenByModeration } from './unread.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;
const URL_RE = /\bhttps?:\/\/[^\s<>"']+/iu;

export const MAX_SUBJECT_LEN = 140;
export const MAX_BODY_LEN = 8000;
export const MAX_CATEGORY_LEN = 48;
export const MAX_COMMENT_DEPTH = 6;
// Hex-encoded ciphertext + JSON/proof overhead must stay safely under Coordinator STANDARD_BODY_CAP_BYTES (32 KiB).
export const MAX_CONTENT_CIPHERTEXT_BYTES = 14_000;

export const PostingPolicy = Object.freeze({
  HandleRequired: 'handle_required',
  AllowAnonymous: 'allow_anonymous',
});

export const SubmissionRoute = Object.freeze({
  Named: 'named',
  Anonymous: 'anonymous',
});

export const BoardContentKind = Object.freeze({
  Board: 'board',
  Comments: 'comments',
  Responses: 'responses',
});

export const XWING_CIPHERTEXT_BYTES = 1120;
export const XWING_PUBKEY_BYTES = 1216;

export const BoardOp = Object.freeze({
  CreatePost: 'create_post',
  EditPost: 'edit_post',
  DeletePost: 'delete_post',
  CreateComment: 'create_comment',
  EditComment: 'edit_comment',
  DeleteComment: 'delete_comment',
});

export const AttributionMode = Object.freeze({
  Handle: 'handle',
  Anonymous: 'anonymous',
});

/**
 * Pure display label for any board post, comment, or private reply.
 * Always masks handle and key fingerprint when `item.attribution === AttributionMode.Anonymous`.
 */
export function formatBoardAuthorLabel(item) {
  if (item?.attribution === AttributionMode.Anonymous) return 'Anonymous';
  if (item?.authorHandle) return `@${item.authorHandle}`;
  if (item?.senderHandle) return `@${item.senderHandle}`;
  const pk = item?.authorPkHex ?? item?.senderPkHex ?? '';
  return `key:${pk.slice(0, 8)}`;
}

export const BoardVisibility = Object.freeze({
  Visible: 'visible',
  HiddenByMod: 'hidden_by_mod',
  DeletedByAuthor: 'deleted_by_author',
  MutedByViewer: 'muted_by_viewer',
});

export const BoardRejectReason = Object.freeze({
  MalformedEnvelope: 'malformed_envelope',
  DecryptFailed: 'decrypt_failed',
  InvalidPayload: 'invalid_payload',
  UnknownAuthorClaim: 'unknown_author_claim',
  AuthorModerated: 'author_moderated',
  AnonymousDisallowed: 'anonymous_disallowed',
  AnonymousRouteRequired: 'anonymous_route_required',
  InvalidAuthorSig: 'invalid_author_sig',
});

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function hasDisallowedLink(text, linkPolicy = 'plain') {
  if (linkPolicy !== 'disallow') return false;
  return typeof text === 'string' && URL_RE.test(text);
}

export function deriveBoardContentKey(boardKey, deploymentId, epoch) {
  if (!(boardKey instanceof Uint8Array) || boardKey.length !== 32) {
    throw new Error('Expected 32-byte boardKey');
  }
  return deriveHkdf(boardKey, ['proxeny-board-content-key-v2', deploymentId, String(BigInt(epoch))], 32);
}

/**
 * Derives a per-object unlinkable ephemeral Ed25519 keypair from `(entropy, deploymentId, epoch, objectId)`
 * for anonymous post/listing edit/delete ownership and anonymous reply signatures.
 * Never exposes or reuses the member's primary `persona_pk` or `claimSeq`.
 */
export function deriveAnonEditKeypair({ entropy, deploymentId, epoch, objectId }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  const normId = typeof objectId === 'string' ? objectId.toLowerCase() : '';
  if (!HEX_32B_RE.test(normId)) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  const seed = deriveHkdf(
    entropy,
    ['proxeny-anon-edit-ed25519-v2', deploymentId, String(BigInt(epoch)), normId],
    32,
  );
  const publicKey = ed25519.getPublicKey(seed);
  return {
    seed,
    publicKey,
    publicKeyHex: bytesToHex(publicKey).toLowerCase(),
  };
}

/**
 * Derives a per-object unlinkable ephemeral X-Wing (ML-KEM-768 + X25519) keypair so an
 * anonymous post/listing author can receive encrypted private replies without exposing `kemPubE`.
 */
export function deriveAnonReplyKemKeypair({ entropy, deploymentId, epoch, objectId }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  const normId = typeof objectId === 'string' ? objectId.toLowerCase() : '';
  if (!HEX_32B_RE.test(normId)) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  const seed = deriveHkdf(
    entropy,
    ['proxeny-anon-reply-xwing-v2', deploymentId, String(BigInt(epoch)), normId],
    32,
  );
  const { publicKey, secretKey } = xwing.keygen(seed);
  return { publicKey, secretKey, publicKeyB64: encodeBase64(publicKey) };
}

function boardAad({ deploymentId, epoch, kind, objectId, targetHash }) {
  return canonical([
    'proxeny-board-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    kind,
    objectId.toLowerCase(),
    targetHash ? targetHash.toLowerCase() : '',
  ]);
}

function boardAuthorSigPreimage({ deploymentId, epoch, kind, objectId, targetHash, authorClaimSeq, op, fields }) {
  return canonical([
    'proxeny-board-author-v2',
    deploymentId,
    String(BigInt(epoch)),
    kind,
    objectId.toLowerCase(),
    targetHash ? targetHash.toLowerCase() : '',
    String(authorClaimSeq),
    op,
    fields,
  ]);
}

function boardAnonSigPreimage({ deploymentId, epoch, kind, objectId, targetHash, anonEditPkHex, anonKemPubB64, op, fields }) {
  return canonical([
    'proxeny-board-anon-v2',
    deploymentId,
    String(BigInt(epoch)),
    kind,
    objectId.toLowerCase(),
    targetHash ? targetHash.toLowerCase() : '',
    anonEditPkHex.toLowerCase(),
    anonKemPubB64 ?? '',
    op,
    fields,
  ]);
}

function normalizeAndValidateOpFields(kind, op, rawFields) {
  if (!rawFields || typeof rawFields !== 'object' || Array.isArray(rawFields)) {
    throw new Error('Board payload fields must be an object');
  }
  if (kind === BoardContentKind.Board) {
    if (op === BoardOp.CreatePost) {
      const subject = typeof rawFields.subject === 'string' ? rawFields.subject.trim() : '';
      const body = typeof rawFields.body === 'string' ? rawFields.body.trim() : '';
      const category = typeof rawFields.category === 'string' ? rawFields.category.trim() : 'General';
      if (subject.length < 1 || subject.length > MAX_SUBJECT_LEN) {
        throw new Error(`Subject must be 1–${MAX_SUBJECT_LEN} characters`);
      }
      if (body.length < 1 || body.length > MAX_BODY_LEN) {
        throw new Error(`Body must be 1–${MAX_BODY_LEN} characters`);
      }
      if (category.length < 1 || category.length > MAX_CATEGORY_LEN) {
        throw new Error(`Category must be 1–${MAX_CATEGORY_LEN} characters`);
      }
      if (rawFields.attribution === AttributionMode.Anonymous) {
        return { attribution: AttributionMode.Anonymous, body, category, subject };
      }
      return { body, category, subject };
    }
    if (op === BoardOp.EditPost) {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      const subject = typeof rawFields.subject === 'string' ? rawFields.subject.trim() : '';
      const body = typeof rawFields.body === 'string' ? rawFields.body.trim() : '';
      const category = typeof rawFields.category === 'string' ? rawFields.category.trim() : 'General';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Edit targetObjectId must be 32-byte hex');
      }
      if (subject.length < 1 || subject.length > MAX_SUBJECT_LEN) {
        throw new Error(`Subject must be 1–${MAX_SUBJECT_LEN} characters`);
      }
      if (body.length < 1 || body.length > MAX_BODY_LEN) {
        throw new Error(`Body must be 1–${MAX_BODY_LEN} characters`);
      }
      if (category.length < 1 || category.length > MAX_CATEGORY_LEN) {
        throw new Error(`Category must be 1–${MAX_CATEGORY_LEN} characters`);
      }
      return { body, category, subject, targetObjectId };
    }
    if (op === BoardOp.DeletePost) {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Delete targetObjectId must be 32-byte hex');
      }
      return { targetObjectId };
    }
    throw new Error(`Unsupported board op: ${String(op)}`);
  }

  if (kind === BoardContentKind.Comments) {
    if (op === BoardOp.CreateComment) {
      const body = typeof rawFields.body === 'string' ? rawFields.body.trim() : '';
      const parentCommentId = rawFields.parentCommentId == null
        ? null
        : (typeof rawFields.parentCommentId === 'string' ? rawFields.parentCommentId.toLowerCase() : '');
      if (body.length < 1 || body.length > MAX_BODY_LEN) {
        throw new Error(`Reply body must be 1–${MAX_BODY_LEN} characters`);
      }
      if (parentCommentId !== null && !HEX_32B_RE.test(parentCommentId)) {
        throw new Error('parentCommentId must be null or 32-byte hex');
      }
      return { body, parentCommentId };
    }
    if (op === BoardOp.EditComment) {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      const body = typeof rawFields.body === 'string' ? rawFields.body.trim() : '';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Edit comment targetObjectId must be 32-byte hex');
      }
      if (body.length < 1 || body.length > MAX_BODY_LEN) {
        throw new Error(`Reply body must be 1–${MAX_BODY_LEN} characters`);
      }
      return { body, targetObjectId };
    }
    if (op === BoardOp.DeleteComment) {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Delete comment targetObjectId must be 32-byte hex');
      }
      return { targetObjectId };
    }
    throw new Error(`Unsupported comment op: ${String(op)}`);
  }

  throw new Error(`Unsupported board content kind: ${String(kind)}`);
}

/**
 * Signs and AES-256-GCM encrypts a board post, comment, edit, or delete envelope under
 * the epoch's board key with context-bound AAD and Ed25519 author signature.
 */
export async function sealBoardPayload({
  boardKey,
  deploymentId,
  epoch,
  kind,
  objectId,
  targetHash = null,
  op,
  fields,
  authorClaimSeq = null,
  personaSeed = null,
  anonEditSeed = null,
  anonKemPub = null,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (typeof objectId !== 'string' || !HEX_32B_RE.test(objectId.toLowerCase())) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  const normalizedTarget = targetHash == null ? null : String(targetHash).toLowerCase();
  if (normalizedTarget !== null && !HEX_32B_RE.test(normalizedTarget)) {
    throw new Error('targetHash must be null or 32-byte lowercase hex');
  }

  const normalizedFields = normalizeAndValidateOpFields(kind, op, fields);
  let envelope;

  if (anonEditSeed != null) {
    if (!(anonEditSeed instanceof Uint8Array) || anonEditSeed.length !== 32) {
      throw new Error('Expected 32-byte anonEditSeed');
    }
    let anonKemPubB64 = null;
    if (op === BoardOp.CreatePost) {
      if (!(anonKemPub instanceof Uint8Array) || anonKemPub.length !== XWING_PUBKEY_BYTES) {
        throw new Error('Anonymous CreatePost requires 1216-byte ephemeral X-Wing anonKemPub');
      }
      anonKemPubB64 = encodeBase64(anonKemPub);
    }
    const anonEditPkHex = bytesToHex(ed25519.getPublicKey(anonEditSeed)).toLowerCase();
    const sigPreimage = boardAnonSigPreimage({
      deploymentId,
      epoch,
      kind,
      objectId,
      targetHash: normalizedTarget,
      anonEditPkHex,
      anonKemPubB64,
      op,
      fields: normalizedFields,
    });
    const sig = ed25519.sign(sigPreimage, anonEditSeed);
    // Ephemeral anonymous envelope intentionally omits authorClaimSeq and primary persona_pk.
    envelope = {
      v: 2,
      authorMode: 'anon_ephemeral',
      op,
      fields: normalizedFields,
      anonEditPk: anonEditPkHex,
      ...(anonKemPubB64 ? { anonKemPub: anonKemPubB64 } : {}),
      anonSig: bytesToHex(sig),
    };
  } else {
    const claimSeqStr = String(authorClaimSeq);
    if (!DECIMAL_RE.test(claimSeqStr)) {
      throw new Error('authorClaimSeq must be a canonical decimal string');
    }
    if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
      throw new Error('Expected 32-byte personaSeed');
    }
    const sigPreimage = boardAuthorSigPreimage({
      deploymentId,
      epoch,
      kind,
      objectId,
      targetHash: normalizedTarget,
      authorClaimSeq: claimSeqStr,
      op,
      fields: normalizedFields,
    });
    const sig = ed25519.sign(sigPreimage, personaSeed);
    envelope = {
      v: 1,
      op,
      fields: normalizedFields,
      authorClaimSeq: claimSeqStr,
      authorSig: bytesToHex(sig),
    };
  }

  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
  const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const aad = boardAad({ deploymentId, epoch, kind, objectId, targetHash: normalizedTarget });
  const ciphertext = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));
  const out = concatBytes(iv, ciphertext);
  if (out.length > MAX_CONTENT_CIPHERTEXT_BYTES) {
    throw new Error('Post or reply exceeds the maximum encrypted wire size (try shortening multi-byte text)');
  }
  return out;
}

export const AuthorModerationPolicy = Object.freeze({
  DropModerated: 'drop_moderated',
  IncludeForStewardAudit: 'include_for_steward_audit',
});

/**
 * Decrypts and strictly verifies a single Coordinator content item (`board` or `comments`).
 * Fails closed on any AEAD, schema, claim-standing, or Ed25519 author signature violation.
 */
export async function openAndVerifyBoardItem({
  rawItem,
  kind,
  boardKey,
  deploymentId,
  epoch,
  protocolState,
  hiddenObjects = null,
  resolvedHandles = null,
  authorModerationPolicy = AuthorModerationPolicy.DropModerated,
  postingPolicy = PostingPolicy.HandleRequired,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object') {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const targetHash = rawItem.target_hash == null
    ? null
    : (typeof rawItem.target_hash === 'string' ? rawItem.target_hash.toLowerCase() : '');
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId)) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  if (targetHash !== null && !HEX_32B_RE.test(targetHash)) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  if (typeof rawItem.ciphertext !== 'string' || rawItem.ciphertext.length < 56 || rawItem.ciphertext.length % 2 !== 0) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }

  let cipherBytes;
  try {
    cipherBytes = hexToBytes(rawItem.ciphertext);
  } catch {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  if (cipherBytes.length < 28) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }

  let envelope;
  try {
    const iv = cipherBytes.slice(0, 12);
    const ct = cipherBytes.slice(12);
    const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
    const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['decrypt']);
    const aad = boardAad({ deploymentId, epoch, kind, objectId, targetHash });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: BoardRejectReason.DecryptFailed };
  }

  if (!envelope || typeof envelope !== 'object' || typeof envelope.op !== 'string') {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  let fields;
  try {
    fields = normalizeAndValidateOpFields(kind, envelope.op, envelope.fields);
  } catch {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);

  // Ephemeral anonymous envelope (v2): zero claimSeq, zero primary persona_pk.
  // Comments are strictly named (reject v2 on Comments to prevent null-authorPk edit/delete takeover).
  // Fail closed unless the Coordinator tagged the row as arriving on the budgeted /anonymous route.
  if (envelope.v === 2 && envelope.authorMode === 'anon_ephemeral') {
    if (kind !== BoardContentKind.Board) {
      return { ok: false, reason: BoardRejectReason.InvalidPayload };
    }
    if (postingPolicy === PostingPolicy.HandleRequired) {
      return { ok: false, reason: BoardRejectReason.AnonymousDisallowed };
    }
    // Coordinator-asserted route guard: reject anon_ephemeral rows tagged with a non-anonymous
    // route (blocks a malicious member under an honest Coordinator from bypassing the /anonymous
    // slot budget via the named route, while keeping unlabeled pre-upgrade NULL rows readable).
    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {
      return { ok: false, reason: BoardRejectReason.AnonymousRouteRequired };
    }
    const anonEditPkHex = typeof envelope.anonEditPk === 'string' ? envelope.anonEditPk.toLowerCase() : '';
    const anonSigHex = typeof envelope.anonSig === 'string' ? envelope.anonSig.toLowerCase() : '';
    if (!HEX_32B_RE.test(anonEditPkHex) || !HEX_64B_RE.test(anonSigHex)) {
      return { ok: false, reason: BoardRejectReason.InvalidPayload };
    }
    let anonKemPubB64 = null;
    if (envelope.op === BoardOp.CreatePost) {
      if (typeof envelope.anonKemPub !== 'string') {
        return { ok: false, reason: BoardRejectReason.InvalidPayload };
      }
      let kemBytes;
      try {
        kemBytes = decodeBase64(envelope.anonKemPub);
      } catch {
        return { ok: false, reason: BoardRejectReason.InvalidPayload };
      }
      if (!(kemBytes instanceof Uint8Array) || kemBytes.length !== XWING_PUBKEY_BYTES) {
        return { ok: false, reason: BoardRejectReason.InvalidPayload };
      }
      anonKemPubB64 = envelope.anonKemPub;
    } else if (envelope.anonKemPub !== undefined) {
      return { ok: false, reason: BoardRejectReason.InvalidPayload };
    }
    const sigPreimage = boardAnonSigPreimage({
      deploymentId,
      epoch: ep,
      kind,
      objectId,
      targetHash,
      anonEditPkHex,
      anonKemPubB64,
      op: envelope.op,
      fields,
    });
    let anonSigOk = false;
    try {
      anonSigOk = verifyEd25519StrictBytes(hexToBytes(anonEditPkHex), sigPreimage, hexToBytes(anonSigHex));
    } catch {
      anonSigOk = false;
    }
    if (!anonSigOk) {
      return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };
    }
    const modHidden = isObjectHiddenByModeration({
      protocolState,
      hiddenObjects,
      epoch,
      objectKind: kind === BoardContentKind.Comments ? 'Comment' : 'Post',
      objectId,
    });
    return {
      ok: true,
      item: {
        objectId,
        targetHash,
        createdAt,
        modHidden,
        op: envelope.op,
        fields,
        attribution: AttributionMode.Anonymous,
        authorClaimSeq: null,
        authorPkHex: null,
        authorHandle: null,
        anonEditPkHex,
        anonKemPub: anonKemPubB64,
      },
    };
  }

  if (
    envelope.v !== 1
    || typeof envelope.authorClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.authorClaimSeq)
    || typeof envelope.authorSig !== 'string'
    || !HEX_64B_RE.test(envelope.authorSig)
  ) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const claim = protocolState?.claims instanceof Map
    ? protocolState.claims.get(BigInt(envelope.authorClaimSeq))
    : null;
  if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
    return { ok: false, reason: BoardRejectReason.UnknownAuthorClaim };
  }

  const authorPkHex = claim.pk.toLowerCase();
  if (
    authorModerationPolicy !== AuthorModerationPolicy.IncludeForStewardAudit
    && isModeratedAuthor({ protocolState, personaPkHex: authorPkHex })
  ) {
    return { ok: false, reason: BoardRejectReason.AuthorModerated };
  }
  const sigPreimage = boardAuthorSigPreimage({
    deploymentId,
    epoch: ep,
    kind,
    objectId,
    targetHash,
    authorClaimSeq: envelope.authorClaimSeq,
    op: envelope.op,
    fields,
  });
  let sigOk = false;
  try {
    sigOk = verifyEd25519StrictBytes(hexToBytes(authorPkHex), sigPreimage, hexToBytes(envelope.authorSig));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };
  }

  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: authorPkHex });
  const attribution = fields.attribution === AttributionMode.Anonymous
    ? AttributionMode.Anonymous
    : AttributionMode.Handle;
  if (attribution === AttributionMode.Anonymous && postingPolicy === PostingPolicy.HandleRequired) {
    return { ok: false, reason: BoardRejectReason.AnonymousDisallowed };
  }
  const modHidden = isObjectHiddenByModeration({
    protocolState,
    hiddenObjects,
    epoch,
    objectKind: kind === BoardContentKind.Comments ? 'Comment' : 'Post',
    objectId,
  });
  return {
    ok: true,
    item: {
      objectId,
      targetHash,
      createdAt,
      modHidden,
      op: envelope.op,
      fields,
      attribution,
      authorClaimSeq: envelope.authorClaimSeq,
      authorPkHex,
      authorHandle: owned?.handle ?? null,
      anonEditPkHex: null,
      anonKemPub: null,
    },
  };
}

/**
 * Pure threaded board projection from verified post and comment operations.
 * Enforces author-only edit/delete authorization, moderator HideObject visibility,
 * local mute filtering, depth-bounded reply trees, and category filtering.
 */
export function projectBoardThreads({
  postItems = [],
  commentItems = [],
  mutedPks = new Set(),
  categoryFilter = null,
}) {
  const muted = mutedPks instanceof Set ? mutedPks : new Set(mutedPks ?? []);
  const postOpRank = op => {
    if (op === BoardOp.CreatePost) return 0;
    if (op === BoardOp.EditPost) return 1;
    return 2;
  };
  const commentOpRank = op => {
    if (op === BoardOp.CreateComment) return 0;
    if (op === BoardOp.EditComment) return 1;
    return 2;
  };
  // Coordinator timestamps are quantized to 60s buckets, so Creates must precede Edits and Deletes.
  const sortedPosts = [...postItems].sort((a, b) => (
    (postOpRank(a.op) - postOpRank(b.op))
    || (a.createdAt - b.createdAt)
    || a.objectId.localeCompare(b.objectId)
  ));
  const sortedComments = [...commentItems].sort((a, b) => (
    (commentOpRank(a.op) - commentOpRank(b.op))
    || (a.createdAt - b.createdAt)
    || ((a.fields?.parentCommentId ? 1 : 0) - (b.fields?.parentCommentId ? 1 : 0))
    || a.objectId.localeCompare(b.objectId)
  ));

  const postsById = new Map();
  for (const item of sortedPosts) {
    if (item.op === BoardOp.CreatePost) {
      if (postsById.has(item.objectId)) continue;
      postsById.set(item.objectId, {
        objectId: item.objectId,
        subject: item.fields.subject,
        body: item.fields.body,
        category: item.fields.category,
        attribution: (item.attribution === AttributionMode.Anonymous || item.fields.attribution === AttributionMode.Anonymous)
          ? AttributionMode.Anonymous
          : AttributionMode.Handle,
        authorClaimSeq: item.authorClaimSeq ?? null,
        authorPkHex: item.authorPkHex ?? null,
        authorHandle: item.authorHandle ?? null,
        anonEditPkHex: item.anonEditPkHex ?? null,
        anonKemPub: item.anonKemPub ?? null,
        createdAt: item.createdAt,
        editedAt: null,
        deleted: false,
        modHidden: item.modHidden,
        commentsById: new Map(),
      });
    } else if (item.op === BoardOp.EditPost) {
      const target = postsById.get(item.fields.targetObjectId);
      if (!target || target.deleted) continue;
      const authorized = target.anonEditPkHex
        ? Boolean(item.anonEditPkHex && item.anonEditPkHex === target.anonEditPkHex)
        : Boolean(item.authorPkHex && item.authorPkHex === target.authorPkHex);
      if (!authorized) continue;
      target.subject = item.fields.subject;
      target.body = item.fields.body;
      target.category = item.fields.category;
      target.editedAt = item.createdAt;
    } else if (item.op === BoardOp.DeletePost) {
      const target = postsById.get(item.fields.targetObjectId);
      if (!target) continue;
      const authorized = target.anonEditPkHex
        ? Boolean(item.anonEditPkHex && item.anonEditPkHex === target.anonEditPkHex)
        : Boolean(item.authorPkHex && item.authorPkHex === target.authorPkHex);
      if (!authorized) continue;
      target.deleted = true;
    }
  }

  for (const item of sortedComments) {
    const post = item.targetHash ? postsById.get(item.targetHash) : null;
    if (!post) continue;
    if (item.op === BoardOp.CreateComment) {
      if (post.commentsById.has(item.objectId)) continue;
      const parentId = item.fields.parentCommentId && post.commentsById.has(item.fields.parentCommentId)
        ? item.fields.parentCommentId
        : null;
      post.commentsById.set(item.objectId, {
        objectId: item.objectId,
        postId: post.objectId,
        parentCommentId: parentId,
        body: item.fields.body,
        authorClaimSeq: item.authorClaimSeq,
        authorPkHex: item.authorPkHex,
        authorHandle: item.authorHandle,
        createdAt: item.createdAt,
        editedAt: null,
        deleted: false,
        modHidden: item.modHidden,
      });
    } else if (item.op === BoardOp.EditComment) {
      const target = post.commentsById.get(item.fields.targetObjectId);
      if (!target || target.deleted) continue;
      if (!target.authorPkHex || !item.authorPkHex || target.authorPkHex !== item.authorPkHex) continue;
      target.body = item.fields.body;
      target.editedAt = item.createdAt;
    } else if (item.op === BoardOp.DeleteComment) {
      const target = post.commentsById.get(item.fields.targetObjectId);
      if (!target) continue;
      if (!target.authorPkHex || !item.authorPkHex || target.authorPkHex !== item.authorPkHex) continue;
      target.deleted = true;
    }
  }

  function resolveVisibility(entry) {
    if (entry.modHidden) return BoardVisibility.HiddenByMod;
    if (entry.deleted) return BoardVisibility.DeletedByAuthor;
    if (muted.has(entry.authorPkHex)) return BoardVisibility.MutedByViewer;
    return BoardVisibility.Visible;
  }

  function flattenComments(commentsById) {
    const childrenByParent = new Map();
    for (const comment of commentsById.values()) {
      const key = comment.parentCommentId ?? '__root__';
      const list = childrenByParent.get(key) ?? [];
      list.push(comment);
      childrenByParent.set(key, list);
    }
    const flat = [];
    const visit = (parentKey, depth) => {
      const kids = childrenByParent.get(parentKey) ?? [];
      for (const kid of kids) {
        const visibility = resolveVisibility(kid);
        const childList = childrenByParent.get(kid.objectId) ?? [];
        flat.push({
          ...kid,
          depth: Math.min(depth, MAX_COMMENT_DEPTH),
          visibility,
          hasReplies: childList.length > 0,
        });
        visit(kid.objectId, depth + 1);
      }
    };
    visit('__root__', 0);
    return flat;
  }

  const threads = [];
  for (const post of postsById.values()) {
    const visibility = resolveVisibility(post);
    const comments = flattenComments(post.commentsById);
    const visibleReplyCount = comments.filter(c => c.visibility === BoardVisibility.Visible).length;
    if (categoryFilter && post.category !== categoryFilter) continue;
    threads.push({
      objectId: post.objectId,
      subject: post.subject,
      body: post.body,
      category: post.category,
      attribution: post.attribution,
      authorClaimSeq: post.authorClaimSeq,
      authorPkHex: post.authorPkHex,
      authorHandle: post.authorHandle,
      anonEditPkHex: post.anonEditPkHex,
      anonKemPub: post.anonKemPub,
      createdAt: post.createdAt,
      editedAt: post.editedAt,
      visibility,
      comments,
      visibleReplyCount,
    });
  }

  // Newest posts first (ties broken deterministically by objectId).
  threads.sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
  return threads;
}

/**
 * Pure outline keyboard cursor index helper matching v1's j/k/gg/G navigation.
 */
export function nextOutlineIndex(length, current, move) {
  if (!Number.isSafeInteger(length) || length <= 0) return -1;
  switch (move) {
    case 'first':
      return 0;
    case 'last':
      return length - 1;
    case 'down':
      return current < 0 ? 0 : Math.min(length - 1, current + 1);
    case 'up':
      return current < 0 ? length - 1 : Math.max(0, current - 1);
    default:
      return current;
  }
}

function privateReplyAad({ deploymentId, epoch, objectId, postObjectId }) {
  return canonical([
    'proxeny-private-reply-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    postObjectId.toLowerCase(),
  ]);
}

function privateReplyAuthorSigPreimage({
  deploymentId,
  epoch,
  objectId,
  postObjectId,
  senderClaimSeq,
  body,
  attribution = AttributionMode.Handle,
}) {
  const parts = [
    'proxeny-private-reply-author-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    postObjectId.toLowerCase(),
    String(senderClaimSeq),
    body,
  ];
  if (attribution === AttributionMode.Anonymous) {
    parts.push(AttributionMode.Anonymous);
  }
  return canonical(parts);
}

function privateReplyAnonSigPreimage({
  deploymentId,
  epoch,
  objectId,
  postObjectId,
  anonSenderPkHex,
  body,
}) {
  return canonical([
    'proxeny-private-reply-anon-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    postObjectId.toLowerCase(),
    anonSenderPkHex.toLowerCase(),
    body,
  ]);
}

/**
 * Post-quantum (X-Wing: ML-KEM-768 + X25519) end-to-end encrypted private reply to a post author.
 * Supports primary persona signing OR unlinkable ephemeral anonymous signing (`anonSenderSeed`).
 */
export async function sealPrivateReply({
  recipientKemPub,
  deploymentId,
  epoch,
  objectId,
  postObjectId,
  body,
  attribution = AttributionMode.Handle,
  senderClaimSeq = null,
  personaSeed = null,
  anonSenderSeed = null,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (!(recipientKemPub instanceof Uint8Array) || recipientKemPub.length !== XWING_PUBKEY_BYTES) {
    throw new Error('Expected 1216-byte X-Wing recipient KEM public key');
  }
  if (typeof objectId !== 'string' || !HEX_32B_RE.test(objectId.toLowerCase())) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  if (typeof postObjectId !== 'string' || !HEX_32B_RE.test(postObjectId.toLowerCase())) {
    throw new Error('postObjectId must be 32-byte lowercase hex');
  }
  const trimmedBody = typeof body === 'string' ? body.trim() : '';
  if (trimmedBody.length < 1 || trimmedBody.length > MAX_BODY_LEN) {
    throw new Error(`Private reply must be 1–${MAX_BODY_LEN} characters`);
  }

  let envelope;
  if (anonSenderSeed != null) {
    if (!(anonSenderSeed instanceof Uint8Array) || anonSenderSeed.length !== 32) {
      throw new Error('Expected 32-byte anonSenderSeed');
    }
    const anonSenderPkHex = bytesToHex(ed25519.getPublicKey(anonSenderSeed)).toLowerCase();
    const sigPreimage = privateReplyAnonSigPreimage({
      deploymentId,
      epoch,
      objectId,
      postObjectId,
      anonSenderPkHex,
      body: trimmedBody,
    });
    const sig = ed25519.sign(sigPreimage, anonSenderSeed);
    // Ephemeral anonymous reply omits senderClaimSeq and primary persona_pk.
    envelope = {
      v: 2,
      senderMode: 'anon_ephemeral',
      body: trimmedBody,
      anonSenderPk: anonSenderPkHex,
      anonSig: bytesToHex(sig),
    };
  } else {
    const claimSeqStr = String(senderClaimSeq);
    if (!DECIMAL_RE.test(claimSeqStr)) {
      throw new Error('senderClaimSeq must be a canonical decimal string');
    }
    if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
      throw new Error('Expected 32-byte personaSeed');
    }
    const normAttr = attribution === AttributionMode.Anonymous
      ? AttributionMode.Anonymous
      : AttributionMode.Handle;

    const sigPreimage = privateReplyAuthorSigPreimage({
      deploymentId,
      epoch,
      objectId,
      postObjectId,
      senderClaimSeq: claimSeqStr,
      body: trimmedBody,
      attribution: normAttr,
    });
    const sig = ed25519.sign(sigPreimage, personaSeed);

    envelope = {
      v: 1,
      body: trimmedBody,
      ...(normAttr === AttributionMode.Anonymous ? { attribution: AttributionMode.Anonymous } : {}),
      senderClaimSeq: claimSeqStr,
      senderSig: bytesToHex(sig),
    };
  }

  const { cipherText: xwingCt, sharedSecret } = xwing.encapsulate(recipientKemPub);
  const symKey = deriveHkdf(
    sharedSecret,
    ['proxeny-private-reply-key-v2', deploymentId, String(BigInt(epoch)), objectId.toLowerCase(), postObjectId.toLowerCase()],
    32,
  );
  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const aesKey = await subtle.importKey('raw', symKey, 'AES-GCM', false, ['encrypt']);
  const aad = privateReplyAad({ deploymentId, epoch, objectId, postObjectId });
  const encrypted = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));
  return concatBytes(xwingCt, iv, encrypted);
}

/**
 * Attempts to decapsulate, decrypt, and verify an X-Wing private reply addressed to the viewer.
 * Fails closed cleanly on wrong recipient, tampered ciphertext, AAD transplant, or forged sender sig.
 */
export async function openAndVerifyPrivateReply({
  rawItem,
  recipientSecretKey,
  deploymentId,
  epoch,
  protocolState,
  resolvedHandles = null,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object' || !(recipientSecretKey instanceof Uint8Array)) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const postObjectId = typeof rawItem.target_hash === 'string' ? rawItem.target_hash.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId) || !HEX_32B_RE.test(postObjectId)) {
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
  if (rawBytes.length < XWING_CIPHERTEXT_BYTES + 12 + 16) {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }

  let envelope;
  try {
    const xwingCt = rawBytes.slice(0, XWING_CIPHERTEXT_BYTES);
    const iv = rawBytes.slice(XWING_CIPHERTEXT_BYTES, XWING_CIPHERTEXT_BYTES + 12);
    const ct = rawBytes.slice(XWING_CIPHERTEXT_BYTES + 12);
    const sharedSecret = xwing.decapsulate(xwingCt, recipientSecretKey);
    const symKey = deriveHkdf(
      sharedSecret,
      ['proxeny-private-reply-key-v2', deploymentId, String(BigInt(epoch)), objectId, postObjectId],
      32,
    );
    const aesKey = await subtle.importKey('raw', symKey, 'AES-GCM', false, ['decrypt']);
    const aad = privateReplyAad({ deploymentId, epoch, objectId, postObjectId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: BoardRejectReason.DecryptFailed };
  }

  if (
    !envelope
    || typeof envelope !== 'object'
    || typeof envelope.body !== 'string'
    || envelope.body.trim().length < 1
    || envelope.body.length > MAX_BODY_LEN
  ) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);

  // Ephemeral anonymous private reply (v2): zero senderClaimSeq, zero primary persona_pk.
  if (envelope.v === 2 && envelope.senderMode === 'anon_ephemeral') {
    const anonSenderPkHex = typeof envelope.anonSenderPk === 'string' ? envelope.anonSenderPk.toLowerCase() : '';
    const anonSigHex = typeof envelope.anonSig === 'string' ? envelope.anonSig.toLowerCase() : '';
    if (!HEX_32B_RE.test(anonSenderPkHex) || !HEX_64B_RE.test(anonSigHex)) {
      return { ok: false, reason: BoardRejectReason.InvalidPayload };
    }
    const sigPreimage = privateReplyAnonSigPreimage({
      deploymentId,
      epoch: ep,
      objectId,
      postObjectId,
      anonSenderPkHex,
      body: envelope.body,
    });
    let anonSigOk = false;
    try {
      anonSigOk = verifyEd25519StrictBytes(hexToBytes(anonSenderPkHex), sigPreimage, hexToBytes(anonSigHex));
    } catch {
      anonSigOk = false;
    }
    if (!anonSigOk) {
      return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };
    }
    return {
      ok: true,
      reply: {
        objectId,
        postObjectId,
        createdAt,
        body: envelope.body,
        attribution: AttributionMode.Anonymous,
        senderClaimSeq: null,
        senderPkHex: null,
        senderHandle: null,
        anonSenderPkHex,
      },
    };
  }

  if (
    envelope.v !== 1
    || typeof envelope.senderClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.senderClaimSeq)
    || typeof envelope.senderSig !== 'string'
    || !HEX_64B_RE.test(envelope.senderSig)
  ) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }
  const claim = protocolState?.claims instanceof Map
    ? protocolState.claims.get(BigInt(envelope.senderClaimSeq))
    : null;
  if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
    return { ok: false, reason: BoardRejectReason.UnknownAuthorClaim };
  }
  if (isModeratedAuthor({ protocolState, personaPkHex: claim.pk.toLowerCase() })) {
    return { ok: false, reason: BoardRejectReason.AuthorModerated };
  }

  const senderPkHex = claim.pk.toLowerCase();
  const replyAttr = envelope.attribution === AttributionMode.Anonymous
    ? AttributionMode.Anonymous
    : AttributionMode.Handle;
  const sigPreimage = privateReplyAuthorSigPreimage({
    deploymentId,
    epoch: ep,
    objectId,
    postObjectId,
    senderClaimSeq: envelope.senderClaimSeq,
    body: envelope.body,
    attribution: replyAttr,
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

  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: senderPkHex });
  return {
    ok: true,
    reply: {
      objectId,
      postObjectId,
      createdAt,
      body: envelope.body,
      attribution: replyAttr,
      senderClaimSeq: envelope.senderClaimSeq,
      senderPkHex,
      senderHandle: owned?.handle ?? null,
    },
  };
}
