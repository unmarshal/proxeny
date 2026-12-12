import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { deriveHkdf } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import { AuthorModerationPolicy, BoardRejectReason, deriveBoardContentKey } from './board.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { isModeratedAuthor, isObjectHiddenByModeration } from './unread.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;

export const MIN_POLL_OPTIONS = 2;
export const MAX_POLL_OPTIONS = 12;
export const MAX_POLL_QUESTION_LEN = 240;
export const MAX_POLL_OPTION_LEN = 120;
export const MAX_BALLOT_CIPHERTEXT_BYTES = 256;
export const BALLOT_PADDED_PLAINTEXT_BYTES = 32;

export const PollStatus = Object.freeze({
  Open: 'open',
  Sealed: 'sealed',
  HiddenByMod: 'hidden_by_mod',
});

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function pollAad({ deploymentId, epoch, pollId }) {
  return canonical(['proxeny-poll-aead-v2', deploymentId, String(BigInt(epoch)), pollId.toLowerCase()]);
}

function pollAuthorSigPreimage({ deploymentId, epoch, pollId, authorClaimSeq, question, options }) {
  return canonical([
    'proxeny-poll-author-v2',
    deploymentId,
    String(BigInt(epoch)),
    pollId.toLowerCase(),
    String(authorClaimSeq),
    question,
    options,
  ]);
}

function derivePollVoteKey(boardKey, deploymentId, epoch, pollId) {
  if (!(boardKey instanceof Uint8Array) || boardKey.length !== 32) {
    throw new Error('Expected 32-byte boardKey');
  }
  return deriveHkdf(
    boardKey,
    ['proxeny-poll-vote-key-v2', deploymentId, String(BigInt(epoch)), pollId.toLowerCase()],
    32,
  );
}

function pollBallotAad({ deploymentId, epoch, pollId }) {
  return canonical(['proxeny-poll-ballot-aead-v2', deploymentId, String(BigInt(epoch)), pollId.toLowerCase()]);
}

export function normalizePollDefinition({ question, options }) {
  const cleanQuestion = typeof question === 'string' ? question.trim() : '';
  if (cleanQuestion.length < 1 || cleanQuestion.length > MAX_POLL_QUESTION_LEN) {
    throw new Error(`Poll question must be 1–${MAX_POLL_QUESTION_LEN} characters`);
  }
  if (!Array.isArray(options)) {
    throw new Error('Poll options must be a list');
  }
  const cleanOptions = options
    .map(opt => (typeof opt === 'string' ? opt.trim() : ''))
    .filter(opt => opt.length > 0);
  if (cleanOptions.length < MIN_POLL_OPTIONS || cleanOptions.length > MAX_POLL_OPTIONS) {
    throw new Error(`Polls must have between ${MIN_POLL_OPTIONS} and ${MAX_POLL_OPTIONS} options`);
  }
  for (const opt of cleanOptions) {
    if (opt.length > MAX_POLL_OPTION_LEN) {
      throw new Error(`Each poll option must be at most ${MAX_POLL_OPTION_LEN} characters`);
    }
  }
  return { question: cleanQuestion, options: cleanOptions };
}

/**
 * Signs and AES-256-GCM encrypts a poll definition under the term's board key.
 */
export async function sealPollPayload({
  boardKey,
  deploymentId,
  epoch,
  pollId,
  question,
  options,
  authorClaimSeq,
  personaSeed,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (typeof pollId !== 'string' || !HEX_32B_RE.test(pollId.toLowerCase())) {
    throw new Error('pollId must be 32-byte lowercase hex');
  }
  const claimSeqStr = String(authorClaimSeq);
  if (!DECIMAL_RE.test(claimSeqStr)) {
    throw new Error('authorClaimSeq must be a canonical decimal string');
  }
  if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
    throw new Error('Expected 32-byte personaSeed');
  }

  const normalized = normalizePollDefinition({ question, options });
  const sigPreimage = pollAuthorSigPreimage({
    deploymentId,
    epoch,
    pollId,
    authorClaimSeq: claimSeqStr,
    question: normalized.question,
    options: normalized.options,
  });
  const sig = ed25519.sign(sigPreimage, personaSeed);

  const envelope = {
    v: 1,
    question: normalized.question,
    options: normalized.options,
    authorClaimSeq: claimSeqStr,
    authorSig: bytesToHex(sig),
  };

  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
  const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const aad = pollAad({ deploymentId, epoch, pollId });
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));
  return concatBytes(iv, ct);
}

/**
 * Decrypts and strictly verifies a Coordinator poll content item (`kind: 'polls'`).
 */
export async function openAndVerifyPollItem({
  rawItem,
  boardKey,
  deploymentId,
  epoch,
  protocolState,
  resolvedHandles = null,
  authorModerationPolicy = AuthorModerationPolicy.DropModerated,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object') {
    return { ok: false, reason: BoardRejectReason.MalformedEnvelope };
  }
  const pollId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  // Derive moderator visibility strictly from verified HideObject/UnhideObject leaves.
  const modHidden = isObjectHiddenByModeration({
    protocolState,
    epoch,
    objectKind: 'Poll',
    objectId: pollId,
  });
  if (!HEX_32B_RE.test(pollId)) {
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
    const aad = pollAad({ deploymentId, epoch, pollId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: BoardRejectReason.DecryptFailed };
  }

  if (
    !envelope
    || typeof envelope !== 'object'
    || envelope.v !== 1
    || typeof envelope.authorClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.authorClaimSeq)
    || typeof envelope.authorSig !== 'string'
    || !HEX_64B_RE.test(envelope.authorSig)
  ) {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  let normalized;
  try {
    normalized = normalizePollDefinition({ question: envelope.question, options: envelope.options });
  } catch {
    return { ok: false, reason: BoardRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);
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
  const sigPreimage = pollAuthorSigPreimage({
    deploymentId,
    epoch: ep,
    pollId,
    authorClaimSeq: envelope.authorClaimSeq,
    question: normalized.question,
    options: normalized.options,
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
  return {
    ok: true,
    poll: {
      pollId,
      createdAt,
      modHidden,
      question: normalized.question,
      options: normalized.options,
      authorClaimSeq: envelope.authorClaimSeq,
      authorPkHex,
      authorHandle: owned?.handle ?? null,
    },
  };
}

/**
 * Encrypts an anonymous ballot choice index (`0 <= choiceIndex < optionCount`) under the
 * poll-specific symmetric key derived from `boardKey`. Output is strictly <= 256 bytes.
 */
export async function sealPollBallot({
  boardKey,
  deploymentId,
  epoch,
  pollId,
  choiceIndex,
  optionCount,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (typeof pollId !== 'string' || !HEX_32B_RE.test(pollId.toLowerCase())) {
    throw new Error('pollId must be 32-byte lowercase hex');
  }
  if (!Number.isSafeInteger(optionCount) || optionCount < MIN_POLL_OPTIONS || optionCount > MAX_POLL_OPTIONS) {
    throw new Error('Invalid poll option count');
  }
  if (!Number.isSafeInteger(choiceIndex) || choiceIndex < 0 || choiceIndex >= optionCount) {
    throw new Error('Invalid poll choice index');
  }

  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const voteKey = derivePollVoteKey(boardKey, deploymentId, epoch, pollId);
  const aesKey = await subtle.importKey('raw', voteKey, 'AES-GCM', false, ['encrypt']);
  const aad = pollBallotAad({ deploymentId, epoch, pollId });
  // Space-pad ballot JSON to fixed 32 bytes so options 0..9 and 10..11 produce identical ciphertext lengths.
  const ballotJson = utf8ToBytes(JSON.stringify({ c: choiceIndex }));
  if (ballotJson.length > BALLOT_PADDED_PLAINTEXT_BYTES) {
    throw new Error('Ballot payload exceeds fixed padded plaintext size');
  }
  const paddedBallot = new Uint8Array(BALLOT_PADDED_PLAINTEXT_BYTES).fill(0x20);
  paddedBallot.set(ballotJson, 0);
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    paddedBallot,
  ));
  const out = concatBytes(iv, ct);
  if (out.length > MAX_BALLOT_CIPHERTEXT_BYTES) {
    throw new Error('Ballot ciphertext exceeds protocol maximum');
  }
  return out;
}

/**
 * Decrypts and validates a single encrypted ballot choice for `(deploymentId, epoch, pollId)`.
 */
export async function openPollBallot({
  encryptedChoice,
  boardKey,
  deploymentId,
  epoch,
  pollId,
  optionCount,
  subtle = globalThis.crypto?.subtle,
}) {
  let rawBytes;
  if (encryptedChoice instanceof Uint8Array) {
    rawBytes = encryptedChoice;
  } else if (typeof encryptedChoice === 'string') {
    try {
      rawBytes = decodeBase64(encryptedChoice);
    } catch {
      return { ok: false, choiceIndex: null };
    }
  } else {
    return { ok: false, choiceIndex: null };
  }
  if (rawBytes.length < 28 || rawBytes.length > MAX_BALLOT_CIPHERTEXT_BYTES) {
    return { ok: false, choiceIndex: null };
  }
  try {
    const iv = rawBytes.slice(0, 12);
    const ct = rawBytes.slice(12);
    const voteKey = derivePollVoteKey(boardKey, deploymentId, epoch, pollId);
    const aesKey = await subtle.importKey('raw', voteKey, 'AES-GCM', false, ['decrypt']);
    const aad = pollBallotAad({ deploymentId, epoch, pollId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    const parsed = JSON.parse(new TextDecoder().decode(pt));
    if (
      !parsed
      || typeof parsed !== 'object'
      || !Number.isSafeInteger(parsed.c)
      || parsed.c < 0
      || parsed.c >= optionCount
    ) {
      return { ok: false, choiceIndex: null };
    }
    return { ok: true, choiceIndex: parsed.c };
  } catch {
    return { ok: false, choiceIndex: null };
  }
}

/**
 * Decrypts and tallies all verified ballots from a WASM-authenticated `PollSeal` record.
 */
export async function tallySealedPoll({
  poll,
  sealedVotes,
  boardKey,
  deploymentId,
  epoch,
  subtle = globalThis.crypto?.subtle,
}) {
  const counts = new Array(poll.options.length).fill(0);
  let totalValid = 0;
  let ignoredCount = 0;
  const list = Array.isArray(sealedVotes) ? sealedVotes : [];
  for (const vote of list) {
    const opened = await openPollBallot({
      encryptedChoice: vote?.encrypted_choice,
      boardKey,
      deploymentId,
      epoch,
      pollId: poll.pollId,
      optionCount: poll.options.length,
      subtle,
    });
    if (opened.ok) {
      counts[opened.choiceIndex] += 1;
      totalValid += 1;
    } else {
      ignoredCount += 1;
    }
  }
  return { totalValid, counts, ignoredCount };
}
