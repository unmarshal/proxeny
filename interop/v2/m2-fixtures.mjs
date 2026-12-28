// Public deterministic inputs shared by the generator and JS conformance checks.
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import * as v from '../../sdk/v2/index.mjs';
import { inputs as i } from './fixtures.mjs';

const mldsa65PublicKey = seed => bytesToHex(ml_dsa65.keygen(seed).publicKey);

const { deployment: d, epoch: e } = i;
const nonce = hexToBytes(i.adminNonce);
const claimSeq = 4;
export const pollId = new Uint8Array(32).fill(0x16);
export const canonicalObject = { z: 'last', items: [{ z: 2, a: 1 }, 'first', { nested: { b: 3, a: 4 } }], a: false };
export const canonicalNonBmpObject = { '\u{10000}': { '2': 2, '10': 10 }, '\u{E000}': 1 };
export const handles = {
  valid: ['owner', 'alice-42', '  Bob-1 ', '\tBOB\f', 'a'.repeat(24)].map(raw => ({ raw, handle: v.normalizeHandle(raw) })),
  invalid: ['@owner', 'a--b', '-alice', 'alice-', '\ufeffowner', 'owner\u200b', '\u043ewner',
    '\u212Aey', 'ab', 'a'.repeat(25), '\vowner', 'owner\u2028', null, 42],
};

export function proposedAdminSet(k) {
  return {
    members: [{ signing: { ed25519: bytesToHex(k.personaPk), mldsa65: mldsa65PublicKey(hexToBytes(i.personaSeed)) },
      admin_kem_pub: k.adminKemPub }],
    threshold_m: '1', admin_notes_key_version: '2', admin_notes_key_hash: v.digest(Uint8Array.of(2)),
  };
}

export async function personaNameFixture(k) {
  const pkHash = hexToBytes(v.digest(k.personaPk));
  const key = k.personaLogKey;
  const aad = v.personaNameAad(d, e, claimSeq, pkHash);
  const iv = hexToBytes(i.nonce);
  const raw = '  Bob-1 ';
  const ciphertext = await v.sealPersonaName(key, raw, d, e, claimSeq, pkHash, iv);
  // A correctly authenticated BOM-prefixed name cannot be produced by the typed sealer.
  const invalidIv = new Uint8Array(12).fill(6);
  const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const invalid = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: invalidIv, additionalData: aad },
    aes, new TextEncoder().encode('\ufeffowner'));
  const invalidCiphertext = concatBytes(invalidIv, new Uint8Array(invalid));
  return { key, raw, handle: v.normalizeHandle(raw), aad, ciphertext, digest: v.digest(ciphertext),
    invalidCiphertext, invalidDigest: v.digest(invalidCiphertext), wrongKey: hexToBytes(i.previousKey),
    mismatchedDigest: new Uint8Array(32) };
}

export function inviteFixture() {
  const code = '000102030405060708090a0b0c0d0e0f';
  const hash = v.deriveInviteCodeHash(d, code);
  return { code, hash, wrapKey: v.deriveInviteWrapKey(d, e, code), aad: v.inviteWrapAad(d, e, hexToBytes(hash)) };
}

export function powFixtures(k) {
  return Object.fromEntries([
    ['proofGate', v.PowScope.ProofSubmit, { hour_bucket: '2', link_tag_l: String(k.claim0L) }, 7200],
    ['wrapsFetch', v.PowScope.WrapsFetch, { minute_bucket: '5', client_nonce: i.adminNonce }, 300],
    ['blobFetch', v.PowScope.BlobFetch, { minute_bucket: '5', client_nonce: i.adminNonce }, 300],
  ].map(([name, scope, target, nowSecs]) => {
    const submission = v.solvePow({ deployment_id: d, epoch: String(e), scope, target, bits: '18' });
    const verified = v.verifyPowSubmission(submission, d, e, scope, 18, nowSecs);
    return [name, { submission, nowSecs, workHash: v.powWorkHash(submission), powId: v.powId(submission),
      expiresAtSecs: verified.expires_at_secs }];
  }));
}

export async function wrapRecord(k) {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(v.decodeBase64(k.kemPub), new Uint8Array(64).fill(7));
  const iv = hexToBytes(i.nonce);
  const key = await crypto.subtle.importKey('raw', sharedSecret, 'AES-GCM', false, ['encrypt']);
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: v.keyWrapAad(d, e, claimSeq, k.kemPubField) },
    key, hexToBytes(i.boardKey));
  return { epoch: String(e), claim_seq: String(claimSeq), kem_pub_field: String(k.kemPubField), wrapper_role: 'member',
    xwing_ct: v.encodeBase64(cipherText), aead_nonce: bytesToHex(iv), wrapped_board_key: bytesToHex(new Uint8Array(sealed)) };
}

export function tailChunk(bans, proof) {
  return { chunk_index: '1', entries: bans[2].chunks[1][0].map(pair => pair.map(String)), proof };
}

export function blobFixtures(k, bans, gates, claimTail, pollSeal, wrapBatch) {
  const join = { commitment_c: String(k.commitment), r_root: String(k.directoryRoot), link_tag_l: String(k.joinL),
    ban_list_digest: bans[2].digest, proof: gates[0].compact, ban_chunks: [tailChunk(bans, gates[3].compact)] };
  const s = gates[1].publicSignals;
  const claim = {
    claim_gate_inputs: {
      d_hash: s[0], epoch: s[1], slot: s[2], merkle_root_e: s[3], tag_nonce: s[4], persona_tag: s[5],
      persona_pk_field: s[6], kem_pub_field: s[7], nullifier: s[8], link_tag_l: s[9],
      packed_tag_nonce: s.slice(10, 26), banned_tag: s.slice(26),
    },
    kem_pub_e: k.kemPub, wrap_owner_pk_e: bytesToHex(k.ownerPk),
    proof: gates[1].compact, ban_chunks: [tailChunk(bans, claimTail)],
  };
  const values = {
    authorityGovRecord: { nonce: i.adminNonce, expected_auth_seq: '11', payload: { kind: 'SetCheckpointKey',
      new_coord_checkpoint_pk: bytesToHex(k.ownerPk), audited_prefix_size: '4',
      audited_prefix_root: v.hashValue(['audit-prefix']), migration_reason: 'Host migration' } },
    moderationPayload: { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: v.hashValue(['post', '2']), reason: 'Duplicate post' },
    enrollmentSeal: [join], voteRecord: pollSeal[0], pollSeal, personaClaimProof: claim, wrapRecord: wrapBatch.records[0], wrapBatch,
  };
  return Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value, digest: v.hashValue(value) }]));
}

export function m2Preimages(k, heads, blobs, adminSet) {
  const gov = v.authorityGovSigPreimage(d, v.AuthorityGovKind.SetCheckpointKey, 12, 11, hexToBytes(blobs.authorityGovRecord.digest));
  const recordsDigest = hexToBytes(v.hashValue(blobs.wrapBatch.value.records));
  const vote = blobs.voteRecord.value;
  return {
    gov,
    moderation: v.moderationSigPreimage(d, e, v.ModerationKind.HideObject, 'bound_moderator', hexToBytes(blobs.moderationPayload.digest), nonce),
    banCert: v.banCertPreimage(d, e, claimSeq, k.tag, hexToBytes(v.digest(k.personaPk)), 3),
    recoveryPropose: v.recoveryProposeSigPreimage(d, 11, nonce, hexToBytes(v.hashValue(adminSet)), 1800000000),
    adminWrapBatch: v.adminWrapBatchSigPreimage(d, e, 12, nonce, recordsDigest),
    wrapBatchScope: String(v.wrapBatchScopeScalar(d, e, 15)), wrapBatchMessage: String(v.wrapBatchMessageScalar(d, e, recordsDigest)),
    keyWrapAad: v.keyWrapAad(d, e, claimSeq, k.kemPubField),
    adminKeyWrapAad: v.adminKeyWrapAad(d, e, 0, k.adminKemPub),
    wrapDelete: v.wrapDeleteSigPreimage(d, e, claimSeq, k.kemPubField, hexToBytes(blobs.wrapRecord.digest)),
    epochKeyCommit: v.epochKeyCommitE(d, e, hexToBytes(i.boardKey)),
    epochAuditNote: v.epochAuditNoteDigest(heads, k.directoryRoot, 1800003600, 'emergency'),
    migrationOrigin: v.migrationOriginPreimage(gov, 'next.example'),
    pollVoteStatement: v.pollVoteStatement(d, e, hexToBytes(vote.poll_id), v.decodeBase64(vote.encrypted_choice)),
  };
}
