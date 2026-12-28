import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import { curves, groth16 } from 'snarkjs';
import * as v from '../../sdk/v2/index.mjs';
import { inputs as i, hierarchy, banCases, gateInputs, compactProof, preimages, leafBodies, jsonText } from './fixtures.mjs';

import { canonicalObject, canonicalNonBmpObject, handles, proposedAdminSet, personaNameFixture, inviteFixture, powFixtures, pollId,
  wrapRecord, tailChunk, blobFixtures, m2Preimages } from './m2-fixtures.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const build = path.join(root, 'circuits/build');
const keys = hierarchy(i);
const bans = banCases(keys.dHash);

async function proveFixtures() {
  const curve = await curves.getCurveFromName('bn128');
  const original = curve.Fr.random;
  let draw = 0;
  // snarkjs takes two blinders per proof from its cached curve. Scope fixed
  // blinders to this standalone generator and its public test witnesses.
  curve.Fr.random = () => curve.Fr.e(BigInt('0x' + v.hashValue(['v2-golden-fixture', ++draw])));
  try {
    const gates = [];
    const vkeys = {};
    async function proveGate(name, input) {
      const wasm = path.join(build, name + '_js', name + '.wasm');
      const { proof, publicSignals } = await groth16.fullProve(input, wasm, path.join(build, name + '.zkey'));
      vkeys[name] ??= JSON.parse(await readFile(path.join(build, name + '_vkey.json'), 'utf8'));
      assert(await groth16.verify(vkeys[name], publicSignals, proof));
      return { name, proof, publicSignals, compact: compactProof(proof) };
    }
    const inputs = gateInputs(i, keys, bans);
    for (const [name, input] of inputs) gates.push(await proveGate(name, input));
    const memberTree = new LeanIMT((a, b) => poseidon2([a, b]), keys.commitmentMembers.map(BigInt));
    async function proveMembership(rootSecret, message, scope) {
      const [skE, commitment] = v.deriveEpochCommitment(keys.dHash, rootSecret, i.epoch);
      const leafIndex = keys.commitmentMembers.findIndex(m => BigInt(m) === commitment);
      assert(leafIndex >= 0, 'Member commitment not in enrollment tree');
      const merkle = memberTree.generateProof(leafIndex);
      const siblings = [...merkle.siblings];
      while (siblings.length < 16) siblings.push(0n);
      const scopeScalar = BigInt(scope);
      const nullifierScalar = v.deriveMemberNullifier(scopeScalar, skE);
      const proved = await proveGate('member_gate', {
        merkle_tree_root: memberTree.root,
        nullifier: nullifierScalar,
        message: BigInt(message),
        scope: scopeScalar,
        sk_e: skE,
        depth: BigInt(merkle.siblings.length),
        index: BigInt(merkle.index),
        siblings,
      });
      return {
        merkleTreeRoot: proved.publicSignals[0],
        nullifier: proved.publicSignals[1],
        message: proved.publicSignals[2],
        scope: proved.publicSignals[3],
        proof: proved.compact,
        rawProof: proved.proof,
        publicSignals: proved.publicSignals,
      };
    }
    const memberGate = await proveMembership(keys.rootS, 1234567n, 7654321n);
    const vkeyDigests = Object.fromEntries(
      Object.entries(vkeys).map(([name, vk]) => [name, v.hashValue(vk)]),
    );

    // Keep the original blinder draw order. Both primary claims need their own
    // overflow proof because the frozen list has 17 entries and binds L.
    const linkNonce = BigInt(i.claim0LinkNonce) + 1n;
    const L = v.deriveLinkTag(keys.dHash, keys.rootS, linkNonce);
    const duplicate = await proveGate('claim_gate', { ...inputs[1][1], link_nonce: linkNonce, L });
    const proveTail = (link_nonce, L) => proveGate('ban_chunk_gate', { ...inputs[3][1], link_nonce, L });
    const duplicateTail = await proveTail(linkNonce, L);
    const claimTail = await proveTail(BigInt(i.claim0LinkNonce), keys.claim0L);
    const extraProofs = { claim0DuplicateNullifier: { ...duplicate, linkNonce,
      ban_chunks: [tailChunk(bans, duplicateTail.compact)] } };

    const pollSeal = [];
    for (const [rootSecret, choice] of [[keys.rootS, Uint8Array.of(1, 255)], [BigInt(i.otherSecrets[0]), Uint8Array.of(2, 254)]]) {
      const statement = v.pollVoteStatement(i.deployment, i.epoch, pollId, choice);
      const proof = await proveMembership(rootSecret, ...statement);
      pollSeal.push({ poll_id: bytesToHex(pollId), epoch: String(i.epoch), merkle_root_e_p: proof.merkleTreeRoot,
        nullifier: proof.nullifier, encrypted_choice: v.encodeBase64(choice), member_proof: proof.proof });
    }
    pollSeal.sort((a, b) => BigInt(a.nullifier) < BigInt(b.nullifier) ? -1 : 1);
    const records = [await wrapRecord(keys)];
    const message = v.wrapBatchMessageScalar(i.deployment, i.epoch, hexToBytes(v.hashValue(records)));
    const scope = v.wrapBatchScopeScalar(i.deployment, i.epoch, 15);
    const wrap = await proveMembership(keys.rootS, message, scope);
    const wrapBatch = { epoch: String(i.epoch), records, auth: { mode: 'Member', batch_slot: '15',
      merkle_root_e: wrap.merkleTreeRoot, nullifier: wrap.nullifier, member_proof: wrap.proof } };
    const blobDigests = blobFixtures(keys, bans, gates, claimTail.compact, pollSeal, wrapBatch);
    assert.equal(draw, 22, 'Every proof must use the fixture blinders');
    return { gates, vkeys, vkeyDigests, memberGate, extraProofs, blobDigests };
  } finally {
    curve.Fr.random = original;
    await curve.terminate();
  }
}

function mutateWire(wire, offset, replacement) {
  const bytes = Uint8Array.from(wire);
  bytes.set(replacement, offset);
  return bytesToHex(bytes);
}

function buildRejectFixtures(leaves, noteText, vkeys, gates) {
  const bodyStart = 1 + v.LEAF_HEADER_BYTES;
  const g2Gen = [
    [
      '10857046999023057135944570762232829481370756359578518086990519993285655852781',
      '11559732032986387107991004021392285783925812861821192530917403151452391805634',
    ],
    [
      '8495653923123431417604973247489272438418190587263600148770280649306958101930',
      '4082367875863433681332203403145435568316851327593401208105741076214120093531',
    ],
    ['1', '0'],
  ];
  const [, sigPart] = noteText.split('\n\n');
  const firstSigLine = sigPart.split('\n')[0];
  return {
    leaves: [
      { name: 'unknown_class', wire: mutateWire(leaves[0].wire, 0, [10]) },
      { name: 'empty_head_nonzero_last_seq', wire: mutateWire(leaves[0].wire, 17, new Uint8Array(8)) },
      { name: 'empty_head_nonzero_chain_hash', wire: mutateWire(leaves[0].wire, 25, [1]) },
      { name: 'nonzero_head_max_last_seq', wire: mutateWire(leaves[1].wire, 17, new Uint8Array(8).fill(0xff)) },
      { name: 'nonzero_head_last_seq_eq_log_seq', wire: mutateWire(leaves[1].wire, 17, [0, 0, 0, 0, 0, 0, 0, 1]) },
      { name: 'head_counts_sum_mismatch', wire: mutateWire(leaves[1].wire, 9, [0, 0, 0, 0, 0, 0, 0, 2]) },
      { name: 'unknown_gov_kind', wire: mutateWire(leaves[0].wire, bodyStart + 8, [14]) },
      { name: 'zero_epoch', wire: mutateWire(leaves[1].wire, bodyStart, new Uint8Array(8)) },
      { name: 'unreduced_scalar', wire: mutateWire(leaves[2].wire, bodyStart + 1, hexToBytes(v.BN254_R.toString(16))) },
      { name: 'small_order_persona_pk', wire: mutateWire(leaves[4].wire, bodyStart + 9, new Uint8Array(32)) },
    ],
    notes: [
      { name: 'del_char_in_note', text: noteText.replace('interop', '\x7finterop') },
      { name: 'empty_note_body', text: '\n\n' + sigPart },
      { name: 'duplicate_signer_line', text: noteText + firstSigLine + '\n' },
    ],
    groth16: {
      degenerateVkeys: [
        { name: 'delta_eq_gamma', vkey: { ...vkeys.join_gate, vk_delta_2: vkeys.join_gate.vk_gamma_2 } },
        { name: 'delta_eq_generator', vkey: { ...vkeys.join_gate, vk_delta_2: g2Gen } },
      ],
      forgedProof: {
        gate: 'join_gate',
        proof: {
          pi_a: vkeys.join_gate.vk_alpha_1,
          pi_b: vkeys.join_gate.vk_beta_2,
          pi_c: ['1', '2', '1'],
          protocol: 'groth16',
          curve: 'bn128',
        },
        publicSignals: gates[0].publicSignals,
      },
    },
  };
}

const { gates, vkeys, vkeyDigests, memberGate, extraProofs, blobDigests } = await proveFixtures();
const pre = preimages(i, keys);
let heads = v.TypeHead.genesisArray();
const leaves = leafBodies(i, keys, pre, gates[1].compact).map((fields, index) => {
  const leaf = { class: index, header: new v.LeafHeader(index, heads), ...fields };
  heads = v.stepTypeHeads(heads, leaf);
  const wire = v.encodeStateLeaf(leaf);
  assert.equal(wire.length, [546, 546, 554, 629, 818, 633, 649, 601, 629, 561][index]);
  return { class: index, wire, hash: v.stateLeafHash(leaf) };
});

const hashes = leaves.map(l => l.hash);
const roots = Array.from({ length: 11 }, (_, n) => v.rfc6962MerkleRoot(hashes.slice(0, n)));
const inclusion = hashes.map((_, idx) => v.proveInclusion(hashes, idx));
const consistency = [[0, 0], [0, 10], [1, 4], [2, 5], [4, 10], [7, 10], [10, 10]].map(([old, size]) => ({
  old,
  size,
  proof: v.proveConsistency(hashes.slice(0, size), old),
}));
const body = new v.CheckpointBody(i.deployment, 10, roots[10]);
const timestamp = '1800000000';
const timestamp2 = '1800000005';
const signatures = [
  v.signCheckpointEd25519(body.origin, hexToBytes(i.coordinatorSeed), body),
  v.signCosignatureV1('witness.example', hexToBytes(i.witnessSeed), BigInt(timestamp), body),
  v.signCosignatureV1('witness2.example', hexToBytes(i.witness2Seed), BigInt(timestamp2), body),
];
const note = { body: body.formatBody(), signatures };
const noteText = v.formatSignedNote(note);
const tiles = [[0, '0', null], [1, '1234', 255], [63, '18446744073709551615', 1]].map(([level, index, width]) => ({
  level,
  index,
  width,
  path: v.tilePath(level, BigInt(index), width),
}));
const prevKeyWrap = await v.sealPrevKeyWrap(keys.backchainKey, hexToBytes(i.previousKey), i.deployment, i.epoch, hexToBytes(i.nonce));
const reject = buildRejectFixtures(leaves, noteText, vkeys, gates);
const adminSet = proposedAdminSet(keys);
const vectors = jsonText({
  inputs: i,
  speccheck: v.SPECCHECK_VECTORS,
  keys,
  prev_key_wrap: prevKeyWrap,
  bans,
  preimages: pre,
  leaves,
  finalHeads: heads,
  roots,
  inclusion,
  consistency,
  checkpoint: { ...note, timestamps: [timestamp, timestamp2], text: noteText },
  tiles,
  memberGate,
  gates,
  vkeys,
  vkeyDigests,
  reject,
  canonicalObject, canonicalObjectDigest: v.hashValue(canonicalObject),
  canonicalNonBmpObject, canonicalNonBmpDigest: v.hashValue(canonicalNonBmpObject), handles,
  personaNameAead: await personaNameFixture(keys), invite: inviteFixture(), pow: powFixtures(keys),
  proposedAdminSet: adminSet,
  m2Preimages: m2Preimages(keys, heads, blobDigests, adminSet),
  blobDigests, extraProofs,
});
// Publish the complete fixture in one rename, including on concurrent runs.
const temporary = new URL('./vectors-' + randomUUID() + '.tmp', import.meta.url);
try {
  await writeFile(temporary, vectors, { flag: 'wx' });
  await rename(temporary, new URL('./vectors.json', import.meta.url));
} finally {
  await rm(temporary, { force: true });
}
