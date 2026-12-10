import { ed25519 } from '@noble/curves/ed25519.js';
import { pow } from '@noble/curves/abstract/modular.js';
import { bytesToNumberBE } from '@noble/curves/utils.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { poseidon2, poseidon3, poseidon4, poseidon5 } from 'poseidon-lite';
import { isValidV2Ed25519PubKey } from './ed25519.mjs';
import { decodeBase64, encodeBase64 } from './tlog.mjs';
import { isWasmCoreInitialized, wasmDerivePersonaSeed } from './wasm.mjs';
import {
  AdmitKind,
  AuthorityGovKind,
  ModerationKind,
  normalizeHandle,
  BN254_R,
  PersonaSlot,
  bytes,
  canonical,
  deployment,
  discriminant,
  epoch,
  field,
  unsigned,
} from './types.mjs';

export { BN254_R, canonical };

export const TAG_DIR_ID = 1n;
export const TAG_TERM_SK = 2n;
export const TAG_BAN_TAG = 3n;
export const TAG_LINK_TAG = 4n;
export const TAG_CLAIM_NULLIFIER = 5n;
export const DEPLOYMENT_PREFIX = 'proxeny-deployment-v2';

const hkdfSaltBytes = sha256(utf8ToBytes('introducer/hkdf/v1'));
export const HKDF_SALT = hkdfSaltBytes.slice();

const BASE8 = [
  5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  16950150798460657717958625567821834550301663161624707787222815936182638968203n,
  1n,
];

// --- Digests & HKDF Key Hierarchy ---

export function digest(data) {
  return bytesToHex(sha256(bytes(data)));
}

export function hashValue(value) {
  return digest(canonical(value));
}

export function deriveHkdf(ikm, info, length) {
  return hkdf(sha256, bytes(ikm), hkdfSaltBytes, canonical(info), length);
}

function epochInfo(domain, deploymentId, epochNum) {
  return [domain, deployment(deploymentId), String(epoch(epochNum))];
}

function reduceFieldOrder(data) {
  return bytesToNumberBE(data) % BN254_R;
}

function inviteCode(code) {
  if (typeof code !== 'string' || code.length !== 32 || /[^0-9a-f]/u.test(code)) {
    throw new RangeError('Invalid invite code');
  }
  return code;
}

export function deriveInviteCodeHash(d, code) {
  const hash = hashValue(['proxeny-invite-v2', deployment(d), inviteCode(code)]);
  if (hash === '0'.repeat(64)) throw new RangeError('Zero invite code hash');
  return hash;
}

export function deriveInviteWrapKey(d, eMint, code) {
  return deriveHkdf(utf8ToBytes(inviteCode(code)), epochInfo('proxeny-invite-wrap-v2', d, eMint), 32);
}

export function deriveBearerClaimSeed(d, code) {
  return deriveHkdf(utf8ToBytes(inviteCode(code)), ['proxeny-bearer-claim-key-v2', d], 32);
}

export function bearerCertPreimage(d, codeHashHex, bearerPkHex, eMint, validEpochs) {
  return preimage(
    'proxeny-bearer-admit-v2',
    d,
    String(AdmitKind.BearerInvite),
    digestHex(typeof codeHashHex === 'string' ? hexToBytes(codeHashHex) : codeHashHex),
    digestHex(typeof bearerPkHex === 'string' ? hexToBytes(bearerPkHex) : bearerPkHex),
    String(epoch(eMint)),
    seqStr(validEpochs),
  );
}

export function bearerClaimSigPreimage(d, codeHashHex, directoryId, eMint, validEpochs) {
  return preimage(
    'proxeny-bearer-claim-sig-v2',
    d,
    digestHex(typeof codeHashHex === 'string' ? hexToBytes(codeHashHex) : codeHashHex),
    scalarStr(directoryId),
    String(epoch(eMint)),
    seqStr(validEpochs),
  );
}

export function inviteWrapAad(d, eMint, codeHash) {
  return canonical([...epochInfo('proxeny-invite-wrap-aad-v2', d, eMint), digestHex(codeHash)]);
}

export function deriveRootSecretS(entropy, deploymentId) {
  const okm = deriveHkdf(bytes(entropy, 16), ['proxeny-zk-root-v2', deployment(deploymentId)], 64);
  return reduceFieldOrder(okm);
}

export function deriveEpochKemSeed(entropy, deploymentId, epochNum) {
  return deriveHkdf(bytes(entropy, 16), epochInfo('proxeny-epoch-kem-v2', deploymentId, epochNum), 32);
}

export function deriveWrapOwnerSeed(entropy, deploymentId, epochNum) {
  return deriveHkdf(bytes(entropy, 16), epochInfo('proxeny-wrap-owner-v2', deploymentId, epochNum), 32);
}

export function derivePersonaSeed(entropy, deploymentId, epochNum, slot) {
  const slotNum = Number(slot);
  if (slotNum !== 0 && slotNum !== 1) {
    throw new Error('Persona slot must be 0 or 1');
  }
  const ent = bytes(entropy, 16);
  const dep = deployment(deploymentId);
  const ep = epoch(epochNum);
  if (isWasmCoreInitialized()) {
    return wasmDerivePersonaSeed(ent, dep, ep, slotNum);
  }
  return deriveHkdf(
    ent,
    [...epochInfo('proxeny-persona-seed-v2', dep, ep), String(slotNum)],
    32,
  );
}

export function deriveAdminKemSeed(entropy, deploymentId) {
  return deriveHkdf(bytes(entropy, 16), ['proxeny-admin-kem-v2', deployment(deploymentId)], 32);
}

export function deriveEpochKemKeypair(entropy, deploymentId, epochNum) {
  return ml_kem768_x25519.keygen(deriveEpochKemSeed(entropy, deploymentId, epochNum));
}

export function deriveAdminKemKeypair(entropy, deploymentId) {
  return ml_kem768_x25519.keygen(deriveAdminKemSeed(entropy, deploymentId));
}

export function deriveWrapOwnerKeypair(entropy, deploymentId, epochNum) {
  const secretKey = deriveWrapOwnerSeed(entropy, deploymentId, epochNum);
  return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}

// --- Epoch Read Tokens & Back-Chain Key Wrapping ---

export function deriveReadToken(boardKey, deploymentId, epochNum) {
  return hmac(
    sha256,
    bytes(boardKey, 32),
    canonical(epochInfo('proxeny-read-token-v2', deploymentId, epochNum)),
  );
}

export function readTokenHash(token) {
  return digest(bytes(token, 32));
}

export function derivePersonaLogKey(boardKey, deploymentId, epochNum) {
  return deriveHkdf(
    bytes(boardKey, 32),
    epochInfo('proxeny-persona-log-v2', deploymentId, epochNum),
    32,
  );
}

export function deriveBackchainWrapKey(boardKey, deploymentId, epochNum) {
  return deriveHkdf(
    bytes(boardKey, 32),
    epochInfo('proxeny-backchain-v2', deploymentId, epochNum),
    32,
  );
}

function wrapParams(deploymentId, epochNum, nonce) {
  const current = epoch(epochNum);
  if (current < 2n) {
    throw new RangeError('The first epoch has no previous board key');
  }
  return {
    name: 'AES-GCM',
    iv: Uint8Array.from(bytes(nonce, 12)),
    tagLength: 128,
    additionalData: canonical([
      'proxeny-backchain-aad-v2',
      deployment(deploymentId),
      String(current),
      String(current - 1n),
    ]),
  };
}

// The caller must supply a 12-byte nonce unique under this wrapping key.
export async function sealPrevKeyWrap(wrapKey, prevBoardKey, deploymentId, epochNum, nonce) {
  const params = wrapParams(deploymentId, epochNum, nonce);
  const plaintext = Uint8Array.from(bytes(prevBoardKey, 32));
  const key = await crypto.subtle.importKey('raw', bytes(wrapKey, 32), 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt(params, key, plaintext));
  return concatBytes(params.iv, sealed);
}

export async function openPrevKeyWrap(wrapKey, wrapped, deploymentId, epochNum) {
  const wire = Uint8Array.from(bytes(wrapped, 60));
  const params = wrapParams(deploymentId, epochNum, wire.subarray(0, 12));
  const key = await crypto.subtle.importKey('raw', bytes(wrapKey, 32), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt(params, key, wire.subarray(12)));
}

// --- BN254 Field Values, Poseidon & BabyJubjub ---

export function deploymentHash(deploymentId) {
  return reduceFieldOrder(sha512(canonical([DEPLOYMENT_PREFIX, deployment(deploymentId)])));
}

// Use pre-canonicalized RFC 8785 ASCII literal so importing sdk/v2 in browsers never invokes WASM at module load time.
export const BAN_SENTINEL = reduceFieldOrder(sha512(utf8ToBytes('["proxeny-empty-ban-slot-v2"]')));

export function banSentinel() {
  return BAN_SENTINEL;
}

export function deriveDirectoryId(dHash, s) {
  return poseidon3([TAG_DIR_ID, field(dHash), field(s)]);
}

export function deriveEpochSecretScalar(dHash, s, epochNum) {
  // Mask to low 250 bits matching Num2Bits_strict + Bits2Num(250) in Circom.
  return poseidon4([TAG_TERM_SK, field(dHash), field(s), epoch(epochNum)]) & ((1n << 250n) - 1n);
}

function modFr(value) {
  return ((value % BN254_R) + BN254_R) % BN254_R;
}

function addEdwardsProjective([x1, y1, z1], [x2, y2, z2]) {
  // Complete projective twisted-Edwards addition so one field inversion suffices at the end.
  const zz = modFr(z1 * z2);
  const xx = modFr(x1 * x2);
  const yy = modFr(y1 * y2);
  const dxy = modFr(168696n * xx * yy);
  const minus = modFr(zz * zz - dxy);
  const plus = modFr(zz * zz + dxy);
  return [
    modFr(zz * minus * (x1 * y2 + y1 * x2)),
    modFr(zz * plus * (yy - 168700n * xx)),
    modFr(minus * plus),
  ];
}

export function babyPbk(sk) {
  const scalar = field(sk);
  let point = [0n, 1n, 1n];
  // Fixed 254-bit schedule; note JavaScript BigInt itself provides no hardware timing guarantee.
  for (let bit = 253n; bit >= 0n; bit--) {
    const doubled = addEdwardsProjective(point, point);
    const incremented = addEdwardsProjective(doubled, BASE8);
    const mask = -((scalar >> bit) & 1n);
    point = doubled.map((coord, idx) => coord ^ ((coord ^ incremented[idx]) & mask));
  }
  const invZ = pow(point[2], BN254_R - 2n, BN254_R);
  return [modFr(point[0] * invZ), modFr(point[1] * invZ)];
}

export function deriveEpochCommitment(dHash, s, epochNum) {
  const sk = deriveEpochSecretScalar(dHash, s, epochNum);
  return [sk, poseidon2(babyPbk(sk))];
}

export function semaphoreScalarAdapter(dHash, s, epochNum) {
  const [secretScalar, commitment] = deriveEpochCommitment(dHash, s, epochNum);
  return { secretScalar, commitment };
}

export function derivePersonaTag(dHash, s, tagNonce) {
  return poseidon4([TAG_BAN_TAG, field(dHash), field(s), field(tagNonce)]);
}

export function deriveLinkTag(dHash, s, linkNonce) {
  return poseidon4([TAG_LINK_TAG, field(dHash), field(s), field(linkNonce)]);
}

export function randomLinkNonce(random32Bytes) {
  return 1n + (bytesToNumberBE(bytes(random32Bytes, 32)) % (BN254_R - 1n));
}

export function deriveClaimNullifier(dHash, s, epochNum, slot) {
  return poseidon5([
    TAG_CLAIM_NULLIFIER,
    field(dHash),
    field(s),
    epoch(epochNum),
    discriminant(PersonaSlot, slot),
  ]);
}

export function kemPubField(slot, kemPubBytes = null, wrapOwnerPkBytes = null) {
  const validatedSlot = discriminant(PersonaSlot, slot);
  if (validatedSlot === PersonaSlot.Secondary) {
    if (kemPubBytes != null || wrapOwnerPkBytes != null) {
      throw new Error('Secondary slot cannot carry wrap keys');
    }
    return 0n;
  }
  const kemB64 = encodeBase64(bytes(kemPubBytes, 1216));
  if (!isValidV2Ed25519PubKey(wrapOwnerPkBytes)) {
    throw new Error('Invalid wrap owner Ed25519 public key');
  }
  return reduceFieldOrder(sha256(canonical(['proxeny-wrap-target-v2', kemB64, bytesToHex(wrapOwnerPkBytes)])));
}

export function personaPkField(personaPk) {
  if (!isValidV2Ed25519PubKey(personaPk)) {
    throw new Error('Invalid persona Ed25519 public key');
  }
  return reduceFieldOrder(sha256(personaPk));
}

export function qrSas6Digit(deploymentId, directoryId, handoffKemPubBytes, adminNonceBytes) {
  const payload = preimage(
    'proxeny-sas-v2',
    deploymentId,
    scalarStr(directoryId),
    encodeBase64(bytes(handoffKemPubBytes, 1216)),
    bytesToHex(bytes(adminNonceBytes, 16)),
  );
  const hash = sha256(canonical(payload));
  return Number(bytesToNumberBE(hash.subarray(0, 4)) % 1_000_000n);
}

// --- Frozen Ban List Digest & Tombstone Chunk Packing ---

function banPair(entry) {
  if (!Array.isArray(entry)) {
    throw new TypeError('Ban entry must be a pair array');
  }
  if (entry.length !== 2) {
    throw new RangeError('Ban entry must contain tag_nonce and banned_tag');
  }
  return [field(entry[0]), field(entry[1])];
}

function banPairs(entries) {
  if (!Array.isArray(entries)) {
    throw new TypeError('Expected a ban list array');
  }
  return Array.from(entries, banPair);
}

export function banListDigest(entries) {
  return hashValue(banPairs(entries).map(entry => entry.map(String)));
}

export function packBanChunks(entries) {
  const pairs = banPairs(entries);
  const buildChunk = (offset, size) =>
    Array.from({ length: size }, (_, idx) => pairs[offset + idx] ?? [0n, BAN_SENTINEL]);
  const primary = buildChunk(0, 16);
  const overflow = [];
  for (let offset = 16; offset < pairs.length; offset += 32) {
    overflow.push(buildChunk(offset, 32));
  }
  return [primary, overflow];
}

// --- Canonical Signature Preimage Builders ---

function scalarStr(value) {
  return String(field(value));
}

function digestHex(value) {
  return bytesToHex(bytes(value, 32));
}

function seqStr(value) {
  return String(unsigned(value));
}

function countStr(value) {
  return String(unsigned(value, 0xffffffffn));
}

function preimage(domain, deploymentId, ...fields) {
  if (fields.some(value => typeof value !== 'string')) {
    throw new TypeError('Expected string preimage fields');
  }
  return [domain, deployment(deploymentId), ...fields];
}

export function admissionCertPreimage(
  deploymentId,
  admitKind,
  codeHashOrZero,
  directoryId,
  eMint,
  validEpochs,
) {
  return preimage(
    'proxeny-admit-v2',
    deploymentId,
    String(discriminant(AdmitKind, admitKind)),
    digestHex(codeHashOrZero),
    scalarStr(directoryId),
    String(epoch(eMint)),
    seqStr(validEpochs),
  );
}

export function personaClaimSigPreimage(
  deploymentId,
  epochNum,
  slot,
  linkTagL,
  nullifier,
  personaTag,
  tagNonce,
  personaPkFieldScalar,
  kemPubFieldScalar,
  merkleRootE,
) {
  return preimage(
    'proxeny-persona-claim-v2',
    deploymentId,
    String(epoch(epochNum)),
    String(discriminant(PersonaSlot, slot)),
    scalarStr(linkTagL),
    scalarStr(nullifier),
    scalarStr(personaTag),
    scalarStr(tagNonce),
    scalarStr(personaPkFieldScalar),
    scalarStr(kemPubFieldScalar),
    scalarStr(merkleRootE),
  );
}

export function personaNameSigPreimage(
  deploymentId,
  personaPkHash,
  claimSeq,
  claimEpoch,
  ciphertextDigest,
) {
  return preimage(
    'proxeny-persona-name-v2',
    deploymentId,
    digestHex(personaPkHash),
    seqStr(claimSeq),
    String(epoch(claimEpoch)),
    digestHex(ciphertextDigest),
  );
}

export function modAcceptSigPreimage(deploymentId, personaPkHash, modSigningPksDigest) {
  return preimage(
    'proxeny-mod-accept-v2',
    deploymentId,
    digestHex(personaPkHash),
    digestHex(modSigningPksDigest),
  );
}

export function enrollmentSealSigPreimage(
  deploymentId,
  logSeq,
  epochNum,
  batchCount,
  batchDigest,
  merkleRootE,
) {
  return preimage(
    'proxeny-enrollment-seal-v2',
    deploymentId,
    seqStr(logSeq),
    String(epoch(epochNum)),
    countStr(batchCount),
    digestHex(batchDigest),
    scalarStr(merkleRootE),
  );
}

export function gatewayConfigSigPreimage(
  deploymentId,
  logSeq,
  keyId,
  hpkeConfigDigest,
  validFromSeq,
) {
  return preimage(
    'proxeny-gateway-config-v2',
    deploymentId,
    seqStr(logSeq),
    bytesToHex(bytes(keyId, 8)),
    digestHex(hpkeConfigDigest),
    seqStr(validFromSeq),
  );
}

export function pollSealSigPreimage(
  deploymentId,
  logSeq,
  pollId,
  epochNum,
  voteCount,
  sortedVotesDigest,
) {
  return preimage(
    'proxeny-poll-seal-v2',
    deploymentId,
    seqStr(logSeq),
    digestHex(pollId),
    String(epoch(epochNum)),
    countStr(voteCount),
    digestHex(sortedVotesDigest),
  );
}

export function epochActivateSigPreimage(deploymentId, logSeq, epochNum) {
  return preimage('proxeny-epoch-activate-v2', deploymentId, seqStr(logSeq), String(epoch(epochNum)));
}

export function personaNameAad(d, e, claimSeq, personaPkHash) {
  return canonical([...epochInfo('proxeny-persona-name-aad-v2', d, e), seqStr(claimSeq), digestHex(personaPkHash)]);
}

// The caller supplies a nonce unique under this persona log key.
export async function sealPersonaName(personaLogKey, rawHandle, d, e, claimSeq, personaPkHash, nonce) {
  const plaintext = utf8ToBytes(normalizeHandle(rawHandle));
  const iv = Uint8Array.from(bytes(nonce, 12));
  const additionalData = personaNameAad(d, e, claimSeq, personaPkHash);
  const key = await crypto.subtle.importKey('raw', bytes(personaLogKey, 32), 'AES-GCM', false, ['encrypt']);
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, plaintext);
  return concatBytes(iv, new Uint8Array(sealed));
}

export async function openPersonaName(personaLogKey, rawCiphertext, expectedDigest, d, e, claimSeq, personaPkHash) {
  const wire = Uint8Array.from(bytes(rawCiphertext));
  if (digest(wire) !== digestHex(expectedDigest)) throw new Error('PersonaName ciphertext digest mismatch');
  if (wire.length < 28) return { status: 'undecryptable' };
  const additionalData = personaNameAad(d, e, claimSeq, personaPkHash);
  const key = await crypto.subtle.importKey('raw', bytes(personaLogKey, 32), 'AES-GCM', false, ['decrypt']);
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: wire.subarray(0, 12), additionalData }, key, wire.subarray(12));
  } catch (error) {
    if (error.name !== 'OperationError') throw error;
    return { status: 'undecryptable' };
  }
  try {
    // Preserve a leading BOM for the ASCII handle parser, as Rust from_utf8 does.
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext);
    return { status: 'valid', handle: normalizeHandle(text) };
  } catch {
    return { status: 'invalid_handle' };
  }
}

export function authorityGovSigPreimage(d, kind, authSeq, expectedAuthSeq, payloadDigest) {
  return preimage('proxeny-gov-v2', d, String(discriminant(AuthorityGovKind, kind)),
    seqStr(authSeq), seqStr(expectedAuthSeq), digestHex(payloadDigest));
}

export function moderationSigPreimage(d, e, kind, role, payloadDigest, nonce) {
  if (role !== 'admin' && role !== 'bound_moderator') throw new RangeError('Invalid moderation role');
  return [...epochInfo('proxeny-moderation-v2', d, e), String(discriminant(ModerationKind, kind)),
    role, digestHex(payloadDigest), bytesToHex(bytes(nonce, 16))];
}

export function banCertPreimage(d, e, targetClaimSeq, targetTag, targetPersonaPkHash, banSlot) {
  return [...epochInfo('proxeny-ban-v2', d, e), seqStr(targetClaimSeq), scalarStr(targetTag),
    digestHex(targetPersonaPkHash), seqStr(banSlot)];
}

export function recoveryProposeSigPreimage(d, currentAuthSeq, nonce, proposedAdminSetDigest, proposedAtSecs) {
  return preimage('proxeny-recovery-propose-v2', d, seqStr(currentAuthSeq), bytesToHex(bytes(nonce, 16)),
    digestHex(proposedAdminSetDigest), seqStr(proposedAtSecs));
}

export function adminWrapBatchSigPreimage(d, e, authSeq, batchNonce, recordsDigest) {
  return [...epochInfo('proxeny-admin-wrap-batch-v2', d, e), seqStr(authSeq), bytesToHex(bytes(batchNonce, 16)),
    digestHex(recordsDigest)];
}

function signalDecimal(value) {
  return bytesToNumberBE(sha256(canonical(value))).toString();
}

export function wrapBatchScopeDecimal(d, e, batchSlot) {
  return signalDecimal([...epochInfo('proxeny-wrap-batch-v2', d, e), String(unsigned(batchSlot, 15n))]);
}

export function wrapBatchMessageDecimal(d, e, recordsDigest) {
  return signalDecimal([...epochInfo('proxeny-wrap-batch-msg-v2', d, e), digestHex(recordsDigest)]);
}

export function keyWrapAad(d, e, claimSeq, kemPubField) {
  return canonical([...epochInfo('proxeny-key-wrap-aad-v2', d, e), seqStr(claimSeq), scalarStr(kemPubField)]);
}

export function adminKeyWrapAad(d, e, memberIndex, adminKemPub) {
  const pub = typeof adminKemPub === 'string' ? decodeBase64(adminKemPub) : adminKemPub;
  return canonical([...epochInfo('proxeny-admin-key-wrap-aad-v2', d, e), String(unsigned(memberIndex, 65535n)),
    encodeBase64(bytes(pub, 1216))]);
}

export function wrapDeleteSigPreimage(d, e, claimSeq, kemPubField, wrapDigest) {
  return [...epochInfo('proxeny-wrap-delete-v2', d, e), seqStr(claimSeq), scalarStr(kemPubField), digestHex(wrapDigest)];
}

export function epochKeyCommitE(d, e, boardKeyE) {
  return hashValue([...epochInfo('proxeny-epoch-key-commit-v2', d, e), digestHex(boardKeyE)]);
}

export function epochAuditNoteDigest(typeHeadsPre, rBaseRoot, nextOpenDeadlineSecs, mode) {
  if (mode !== 'normal' && mode !== 'emergency') throw new RangeError('Invalid epoch mode');
  if (!Array.isArray(typeHeadsPre) || typeHeadsPre.length !== 10) throw new RangeError('Expected ten type heads');
  const heads = Array.from(typeHeadsPre, h => [seqStr(h.count), seqStr(h.lastSeq), digestHex(h.chainHash)]);
  return hashValue(['proxeny-epoch-audit-v2', heads, scalarStr(rBaseRoot), seqStr(nextOpenDeadlineSecs), mode]);
}

export function migrationOriginPreimage(governanceValue, newOrigin) {
  if (typeof newOrigin !== 'string') throw new TypeError('Expected origin string');
  return ['proxeny-checkpoint-origin-v2', governanceValue, newOrigin];
}

export function pollVoteStatement(d, e, pollIdBytes, encryptedChoiceBytes) {
  const poll = digestHex(pollIdBytes);
  const message = signalDecimal([...epochInfo('proxeny-vote-msg-v2', d, e), poll, encodeBase64(encryptedChoiceBytes)]);
  const scope = signalDecimal([...epochInfo('proxeny-poll-v2', d, e), poll]);
  return [message, scope];
}
