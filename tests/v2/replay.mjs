import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { Group } from '@semaphore-protocol/group';
import * as v from '../../sdk/v2/index.mjs';
import { activate, admin, alarm, apply, boardKey, coord, d, e, entry, fill, genesis, governance,
  inputs, nonceAt, open, policy, sign, signingKeys, vectors } from './fixtures.mjs';

const A = v.AuditAlarmKind;
const proofs = JSON.parse(await readFile(process.env.PROXENY_REPLAY_FIXTURE ??
  new URL('../../crates/proxeny-coordinator/src/v2/service/tests/proofs.json', import.meta.url)));
const initial = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
const opened = apply(initial, open(initial));
const live = apply(opened, activate(opened));
const primary = vectors.blobDigests.personaClaimProof.value;
const persona = v.wireHex(inputs.personaSeed);
const standard = vectors.blobDigests.enrollmentSeal.value[0];

function extraJoin({ c, r, l, proof, chunk }) {
  return { ...standard, commitment_c: c, r_root: r, link_tag_l: l, proof,
    ban_chunks: [{ ...standard.ban_chunks[0], proof: chunk }] };
}
function seal(state, join) {
  const members = [...state.epochRecord(e).enrollmentMembers, BigInt(join.commitment_c)];
  // A second submission of the same member fails before its proposed root is applied.
  const merkleRootE = new Group([...new Set(members)]).root;
  const item = entry(state, 'EnrollmentSeal', { epoch: e, batchCount: 1, merkleRootE }, { batchDigest: [join] });
  item.leaf.coordSig = sign(coord, v.enrollmentSealSigPreimage(d, state.treeSize, e, 1, item.leaf.batchDigest, merkleRootE));
  return item;
}
const joins = proofs.extra.map(extraJoin);
joins.splice(3, 0, standard);
const seals = [live];
for (const join of joins) {
  const prev = seals.at(-1);
  seals.push(apply(prev, seal(prev, join)));
}
const enrolled = seals.at(-1);

function claim(state, proof = primary, seed = persona, inputs = proof.claim_gate_inputs) {
  const i = inputs;
  return entry(state, 'PersonaClaim', { epoch: e, slot: Number(i.slot), personaPk: ed25519.getPublicKey(seed),
    tagNonce: BigInt(i.tag_nonce), personaTag: BigInt(i.persona_tag), kemPubField: BigInt(i.kem_pub_field),
    nullifier: BigInt(i.nullifier), linkTagL: BigInt(i.link_tag_l), merkleRootE: BigInt(i.merkle_root_e),
    personaSig: sign(seed, v.personaClaimSigPreimage(d, e, Number(i.slot), BigInt(i.link_tag_l), BigInt(i.nullifier),
      BigInt(i.persona_tag), BigInt(i.tag_nonce), BigInt(i.persona_pk_field), BigInt(i.kem_pub_field), BigInt(i.merkle_root_e))) },
  { claimProofDigest: proof });
}
const claimed = apply(enrolled, claim(enrolled));
const claimSeq = enrolled.treeSize;
function name(state, raw, seq = claimSeq, seed = persona) {
  const pk = ed25519.getPublicKey(seed);
  return entry(state, 'PersonaName', { claimSeq: seq, claimEpoch: e, personaPk: pk,
    personaSig: sign(seed, v.personaNameSigPreimage(d, v.wireHex(v.digest(pk)), seq, e, v.wireHex(v.digest(raw)))) },
  { ciphertextDigest: raw });
}
function reject(state, item, expected) {
  assert.throws(() => apply(state, item), typeof expected === 'string' ? { message: expected } : expected);
}
test('Groth16 rejects a well-formed proof for a different statement in each gate', () => {
  reject(live, seal(live, { ...joins[0], proof: standard.proof }), alarm(A.InvalidEnrollmentSeal));
  reject(enrolled, claim(enrolled, { ...primary, proof: standard.proof }), 'Invalid persona claim proof');
});
test('coordinator leaf signatures and exact compromise alarms', () => {
  const next = apply(live, open(live));
  const closed = apply(next, activate(next));
  const poll = entry(closed, 'PollSeal', { epoch: e, pollId: fill(32, 1), voteCount: 0 }, { sortedVotesDigest: [] });
  poll.leaf.coordSig = sign(coord, v.pollSealSigPreimage(d, closed.treeSize, poll.leaf.pollId, e, 0, poll.leaf.sortedVotesDigest));
  assert.equal(apply(closed, poll).sealedPolls.size, 1);
  for (const [state, item, kind] of [[opened, activate(opened), A.InvalidEpochActivate],
    [live, seal(live, joins[0]), A.InvalidEnrollmentSeal], [closed, poll, A.InvalidPollSeal]]) {
    item.leaf.coordSig[0] ^= 1;
    reject(state, item, alarm(kind));
  }
});
test('persona claim and name signatures', () => {
  for (const [state, item] of [[enrolled, claim(enrolled)], [claimed, name(claimed, fill(32, 1))]]) {
    item.leaf.personaSig[0] ^= 1;
    reject(state, item, 'Invalid Ed25519 signature');
  }
});
test('hybrid quorum requires each half independently, including during replay', () => {
  for (const [half, message] of [['mldsa65', 'Invalid ML-DSA-65 signature'], ['ed25519', 'Invalid Ed25519 signature']]) {
    const item = policy(initial);
    const value = v.authorityGovSigPreimage(d, item.leaf.kind, 1n, 0n, item.leaf.payloadDigest);
    const sig = item.companions.aux_json[1].signatures[0].signature;
    assert.equal(v.verifyHybridValue(admin.public, value, sig), true);
    sig[half] = (sig[half].startsWith('00') ? '01' : '00') + sig[half].slice(2);
    assert.equal(v.verifyHybridValue(admin.public, value, sig), false);
    reject(initial, item, message);
  }
});
test('one otherwise valid signer cannot satisfy a two-admin quorum', () => {
  const second = { signing: signingKeys(2).public, admin_kem_pub: v.encodeBase64(fill(1216, 2)) };
  const state = v.V2ClientState.fromGenesis({ ...genesis, admin_set: { ...genesis.admin_set,
    members: [...genesis.admin_set.members, second], threshold_m: '2' } });
  reject(state, policy(state), 'Insufficient admin signatures');
});
test('governance nonce and expected authority sequence', () => {
  const next = apply(initial, policy(initial));
  const payload = { kind: 'SetPolicy', ...next.policy };
  reject(next, governance(next, payload, { nonce: nonceAt(initial) }), 'Repeated governance nonce');
  reject(next, governance(next, payload, { expected: 0n }), 'Stale governance action');
});
test('enrollment link and claim nullifier uniqueness', () => {
  reject(enrolled, seal(enrolled, standard), alarm(A.InvalidEnrollmentSeal));
  const duplicate = vectors.extraProofs.claim0DuplicateNullifier;
  const proof = { ...primary, proof: duplicate.compact, ban_chunks: duplicate.ban_chunks,
    claim_gate_inputs: { ...primary.claim_gate_inputs, link_tag_l: duplicate.publicSignals[9] } };
  assert.equal(apply(enrolled, claim(enrolled, proof)).claims.size, 1);
  reject(claimed, claim(claimed, proof), 'Repeated claim nullifier');
});
for (const [field, expectedMsg] of [
  ['slot', 'Invalid wrap target keys for persona slot'],
  ['kem_pub_field', 'Claim wrap target mismatch'],
  ['persona_pk_field', 'Claim public inputs mismatch'],
]) {
  test('claim binds ' + field, () => {
    const proof = structuredClone(primary);
    proof.claim_gate_inputs[field] = String(BigInt(proof.claim_gate_inputs[field]) + 1n);
    reject(enrolled, claim(enrolled, proof, persona, primary.claim_gate_inputs), expectedMsg);
  });
}
test('claim rejects the immediately expired seal root', () => {
  const roots = enrolled.epochRecord(e).sealRoots;
  assert.equal(roots.length, 5);
  const item = claim(enrolled);
  item.leaf.merkleRootE = roots.at(-4);
  reject(enrolled, item, 'Claim outside seal window');
});
test('name length boundaries and repeated naming', () => {
  for (const size of [27, 257]) reject(claimed, name(claimed, fill(size, 1)), 'Invalid PersonaName ciphertext length');
  for (const size of [28, 256]) {
    const raw = fill(size, 1);
    const named = apply(claimed, name(claimed, raw));
    reject(named, name(named, raw), 'Persona already named');
  }
});
test('replay requires authenticated bytes, contiguous sequence and correct per-class heads', () => {
  const item = policy(initial);
  const raw = v.encodeStateLeaf(item.leaf);
  assert.throws(() => initial.applyLeaf({ ...item.leaf, nonce: fill(16, 9) }, raw, item.companions),
    { message: 'Leaf differs from authenticated bytes' });
  reject(opened, item, alarm(A.TypeHeadsStepMismatch));
  // Same size and class count, different authenticated predecessor.
  const other = apply(initial, item);
  reject(opened, policy(other), alarm(A.TypeHeadsStepMismatch));
});
test('OpenEpoch binds the signed audit root and frozen bans to replay', () => {
  reject(initial, open(initial, { audit_checkpoint_root: '01'.repeat(32) }), alarm(A.AuditCheckpointMismatch));
  reject(initial, open(initial, { ban_entries: [], ban_list_digest: v.banListDigest([]) }), 'Frozen bans do not match log');
});
function admission(state, id, seed = admin.secret.ed25519) {
  const code = fill(32, 0);
  const kind = v.AdmitKind.DirectQr;
  const cert = { admit_kind: String(kind), code_hash_or_zero: hex(code), directory_id_hash: String(id),
    e_mint: String(e), valid_epochs: '1', admin_pk: admin.public.ed25519,
    admin_sig: hex(sign(seed, v.admissionCertPreimage(d, kind, code, id, e, 1))) };
  return entry(state, 'Admission', { admitKind: kind, directoryId: id }, { certDigest: cert });
}
test('admission requires a valid certificate and a fresh nonzero directory ID', () => {
  reject(live, admission(live, 77n, coord), 'Invalid Ed25519 signature');
  const admitted = apply(live, admission(live, 77n));
  reject(admitted, admission(admitted, 77n), 'Invalid or repeated directory ID');
  reject(live, admission(live, 0n), 'Invalid or repeated directory ID');
});
function moderation(state, action, signer, role) {
  const nonce = nonceAt(state);
  const kind = v.ModerationKind[action.kind];
  const item = entry(state, 'Moderation', { epoch: e, kind, nonce }, { payloadDigest: action });
  const msg = v.moderationSigPreimage(d, e, kind, role, item.leaf.payloadDigest, nonce);
  const signature = v.signHybridValue(signer.secret, msg);
  item.companions.aux_json = role === 'admin' ? ['admin', { signer_index: '0', signature }]
    : ['moderator', signer.public.ed25519, signature];
  return item;
}
test('the ban certificate has its own Ed25519 authorization', () => {
  const target = claimed.claims.get(claimSeq);
  const action = { kind: 'BanHandleTag', epoch: String(e), target_claim_log_seq: String(claimSeq), target_tag: String(target.tag),
    target_persona_pk_hash: target.pkHash, reason: 'fixture', ban_cert_sig: '00'.repeat(64) };
  reject(claimed, moderation(claimed, action, admin, 'admin'), 'Invalid Ed25519 signature');
});
test('a bound moderator exhausts the per-epoch hide cap', () => {
  const moderator = signingKeys(12);
  const pk = ed25519.getPublicKey(persona);
  const pkHash = v.wireHex(v.digest(pk));
  const msg = v.modAcceptSigPreimage(d, pkHash, v.wireHex(v.hashValue(moderator.public)));
  const accept = entry(claimed, 'ModAccept', { personaPkHash: pkHash, personaSig: sign(persona, msg) },
    { modSigningPksDigest: moderator.public, modSigsDigest: v.signHybridValue(moderator.secret, msg) }, hex(pk));
  const bound = apply(claimed, accept);
  const appointed = apply(bound, governance(bound, { kind: 'SetModeratorRoster', moderators: [moderator.public.ed25519] }));
  const action = { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: '11'.repeat(32), reason: 'fixture' };
  const used = apply(appointed, moderation(appointed, action, moderator, 'bound_moderator'));
  reject(used, moderation(used, { ...action, object_id: '22'.repeat(32) }, moderator, 'bound_moderator'), 'Moderation cap exceeded');
});
test('pinned verification keys and content-addressed companion bytes', () => {
  assert.throws(() => v.V2ClientState.fromGenesis({ ...genesis, verifying_key_digests: Array(3).fill('00'.repeat(32)) }, vectors.vkeys),
    { message: 'Zero verifying key digest' });
  assert.throws(() => v.V2ClientState.fromGenesis({ ...genesis, verifying_key_digests: Array(3).fill('ff'.repeat(32)) }, vectors.vkeys),
    { message: 'Verifying keys differ from genesis pins' });
  const item = policy(initial);
  item.companions.blobs.set(hex(item.leaf.payloadDigest), v.canonical(null));
  reject(initial, item, 'Payload digest mismatch');
});
test('two authenticated claimants publish @alice, first name wins and substituted name blobs fail', async () => {
  const secondSeed = fill(32, 13);
  const second = structuredClone(primary);
  const other = proofs.competitor;
  for (const [i, k] of ['tag_nonce', 'persona_tag', 'nullifier', 'link_tag_l', 'persona_pk_field'].entries()) {
    second.claim_gate_inputs[k] = other.inputs[i];
  }
  second.proof = other.proof;
  second.ban_chunks[0].proof = other.chunk;
  const competitorSeq = claimed.treeSize;
  let state = apply(claimed, claim(claimed, second, secondSeed));
  const blobs = new Map();
  for (const [seq, seed] of [[claimSeq, persona], [competitorSeq, secondSeed]]) {
    const raw = await v.sealPersonaName(v.derivePersonaLogKey(boardKey, d, e), 'alice', d, e, seq,
      v.wireHex(v.digest(ed25519.getPublicKey(seed))), fill(12, Number(seq)));
    blobs.set(state.treeSize, raw);
    state = apply(state, name(state, raw, seq, seed));
  }
  const result = await state.resolveHandles(e, boardKey, blobs);
  assert.deepEqual([...result.byNameLeaf.values()].map(o => o.handle), ['alice', 'alice']);
  assert.equal(result.owners.get('alice').ownerClaimSeq, claimSeq);
  assert.deepEqual(result.owners.get('alice').personaPk, ed25519.getPublicKey(persona));
  blobs.set([...blobs.keys()][0], fill(32, 1));
  await assert.rejects(state.resolveHandles(e, boardKey, blobs), { message: 'PersonaName ciphertext digest mismatch' });
});
test('missing verification keys surface as a caller Error rather than V2AuditAlarm', () => {
  const s0 = v.V2ClientState.fromGenesis(genesis);
  const s1 = apply(s0, open(s0));
  const sLive = apply(s1, activate(s1));
  const sealLeaf = seal(sLive, joins[0]);
  assert.throws(
    () => sLive.applyLeaf(sealLeaf.leaf, v.encodeStateLeaf(sealLeaf.leaf), { blobs: sealLeaf.companions.blobs }),
    err => err instanceof Error && !(err instanceof v.V2AuditAlarm) && err.message === 'Missing pinned verification keys',
  );
});
