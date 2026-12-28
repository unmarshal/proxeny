import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import { curves, groth16 } from 'snarkjs';
import * as v from '../../sdk/v2/index.mjs';
import { inputs as i, hierarchy, banCases, compactProof } from './fixtures.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const build = path.join(root, 'circuits/build');
const d = i.deployment;
const e = BigInt(i.epoch);
const keys = hierarchy(i);
const bans = banCases(keys.dHash);
const [headBans, [tailBans]] = bans[2].chunks;

const leanImt = members => new LeanIMT((a, b) => poseidon2([a, b]), members.map(BigInt));
const padProof = proof => {
  const siblings = [...proof.siblings];
  while (siblings.length < 16) siblings.push(0n);
  return { depth: BigInt(proof.siblings.length), index: BigInt(proof.index), siblings };
};
const packColumns = chunk => ({
  packed_tag_nonce: chunk.map(p => p[0]),
  banned_tag: chunk.map(p => p[1]),
});

const dirTree = leanImt(keys.directoryMembers);
const commTree = leanImt(keys.commitmentMembers);
const vkeys = {};

async function proveGate(name, input) {
  const wasm = path.join(build, name + '_js', name + '.wasm');
  const { proof, publicSignals } = await groth16.fullProve(input, wasm, path.join(build, name + '.zkey'));
  vkeys[name] ??= JSON.parse(await readFile(path.join(build, name + '_vkey.json'), 'utf8'));
  assert(await groth16.verify(vkeys[name], publicSignals, proof), `failed to verify ${name}`);
  return { proof, publicSignals, compact: compactProof(proof) };
}

async function proveMember(rootSecret, epochNum, message, scope) {
  const [skE, commitment] = v.deriveEpochCommitment(keys.dHash, rootSecret, epochNum);
  const idx = keys.commitmentMembers.findIndex(m => BigInt(m) === commitment);
  assert(idx >= 0, 'member not in commitmentMembers');
  const pathObj = padProof(commTree.generateProof(idx));
  const scopeScalar = BigInt(scope);
  const nullifier = v.deriveMemberNullifier(scopeScalar, skE);
  const proved = await proveGate('member_gate', {
    merkle_tree_root: commTree.root,
    nullifier,
    message: BigInt(message),
    scope: scopeScalar,
    sk_e: skE,
    depth: pathObj.depth,
    index: pathObj.index,
    siblings: pathObj.siblings,
  });
  return { nullifier: String(nullifier), proof: proved.compact };
}

async function proveJoin(rootSecret, epochNum, dirIdx, linkNonce) {
  const [, commitment] = v.deriveEpochCommitment(keys.dHash, rootSecret, epochNum);
  const L = v.deriveLinkTag(keys.dHash, rootSecret, linkNonce);
  const rProof = padProof(dirTree.generateProof(dirIdx));
  const join = await proveGate('join_gate', {
    D_hash: keys.dHash,
    e: epochNum,
    R_e: dirTree.root,
    C_e: commitment,
    L,
    ...packColumns(headBans),
    s: rootSecret,
    link_nonce: linkNonce,
    r_depth: rProof.depth,
    r_index: rProof.index,
    r_siblings: rProof.siblings,
  });
  const chunk = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L,
    ...packColumns(tailBans),
    s: rootSecret,
    link_nonce: linkNonce,
  });
  return { c: String(commitment), l: String(L), r: String(dirTree.root), proof: join.compact, chunk: chunk.compact };
}

const curve = await curves.getCurveFromName('bn128');
const original = curve.Fr.random;
let draw = 0;
curve.Fr.random = () => curve.Fr.e(BigInt('0x' + v.hashValue(['v2-service-proofs', ++draw])));

try {
  // 1. Extra joins for otherSecrets[0..4] at directory indices [0, 1, 2, 4]
  const extraIndices = [0, 1, 2, 4];
  const extra = [];
  for (let idx = 0; idx < i.otherSecrets.length; idx++) {
    const sec = BigInt(i.otherSecrets[idx]);
    extra.push(await proveJoin(sec, e, extraIndices[idx], BigInt(5000 + idx)));
  }

  // 2. Member wrap batch proof (claim_seq = 8, batch_slot = 0)
  const wrapRec = {
    epoch: String(e),
    claim_seq: '8',
    kem_pub_field: String(keys.kemPubField),
    wrapper_role: 'member',
    xwing_ct: v.encodeBase64(new Uint8Array(1120)),
    aead_nonce: '00'.repeat(12),
    wrapped_board_key: '00'.repeat(48),
  };
  const wrapMsg = v.wrapBatchMessageScalar(d, e, hexToBytes(v.hashValue([wrapRec])));
  const wrapScope = v.wrapBatchScopeScalar(d, e, 0);
  const wrap = await proveMember(keys.rootS, e, wrapMsg, wrapScope);

  // 3. Content proofs for all 5 kinds
  const contentSpecs = [
    ['post', '0b'.repeat(32), null],
    ['comment', '0c'.repeat(32), '0b'.repeat(32)],
    ['response', '0d'.repeat(32), '0b'.repeat(32)],
    ['mailbox', '0e'.repeat(32), '0f'.repeat(32)],
    ['poll', '16'.repeat(32), null],
  ];
  const ctDigest = v.digest(new Uint8Array(32).fill(7));
  const content = {};
  for (const [tag, id, target] of contentSpecs) {
    const scope = v.signalScalar(['proxeny-content-scope-v2', d, String(e), tag, id]);
    const nullifier = v.deriveMemberNullifier(scope, keys.secretScalar);
    const msg = v.signalScalar([
      'proxeny-content-v2', d, String(e), tag, id, target, ctDigest, '8', String(commTree.root), String(nullifier),
    ]);
    const proved = await proveMember(keys.rootS, e, msg, scope);
    assert.equal(proved.nullifier, String(nullifier));
    content[tag] = { id, target, nullifier: proved.nullifier, proof: proved.proof };
  }

  // 4. Competitor primary claim (otherSecrets[0] = 1001n, seed = [13; 32], tag_nonce = 990)
  const compSec = BigInt(i.otherSecrets[0]);
  const compTagNonce = 990n;
  const compTag = v.derivePersonaTag(keys.dHash, compSec, compTagNonce);
  const compNullifier = v.deriveClaimNullifier(keys.dHash, compSec, e, 0);
  const compLinkNonce = 991n;
  const compL = v.deriveLinkTag(keys.dHash, compSec, compLinkNonce);
  const compPk = ed25519.getPublicKey(new Uint8Array(32).fill(13));
  const compPkField = v.personaPkField(compPk);
  const compCProof = padProof(commTree.generateProof(0));
  const compClaim = await proveGate('claim_gate', {
    D_hash: keys.dHash,
    e,
    slot: 0,
    merkle_root_e: commTree.root,
    tag_nonce: compTagNonce,
    persona_tag: compTag,
    persona_pk_field: compPkField,
    kem_pub_field: keys.kemPubField,
    nullifier: compNullifier,
    L: compL,
    ...packColumns(headBans),
    s: compSec,
    link_nonce: compLinkNonce,
    c_depth: compCProof.depth,
    c_index: compCProof.index,
    c_siblings: compCProof.siblings,
  });
  const compChunk = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L: compL,
    ...packColumns(tailBans),
    s: compSec,
    link_nonce: compLinkNonce,
  });
  const competitor = {
    inputs: [
      String(compTagNonce),
      String(compTag),
      String(compNullifier),
      String(compL),
      String(compPkField),
    ],
    proof: compClaim.compact,
    chunk: compChunk.compact,
  };

  // 5. Next-epoch joins (epoch 43, member keys.rootS at index 3)
  const nextEpoch = e + 1n;
  const nextJoinShared = await proveJoin(keys.rootS, nextEpoch, keys.directoryTargetIndex, BigInt(i.joinLinkNonce));
  const nextClaimShared = await proveJoin(keys.rootS, nextEpoch, keys.directoryTargetIndex, BigInt(i.claim0LinkNonce));
  const nextFresh = await proveJoin(keys.rootS, nextEpoch, keys.directoryTargetIndex, 9999999n);
  const next_joins = {
    join: { commitment_c: nextJoinShared.c, proof: nextJoinShared.proof },
    claim: { commitment_c: nextClaimShared.c, proof: nextClaimShared.proof },
    fresh: { commitment_c: nextFresh.c, link_tag_l: nextFresh.l, proof: nextFresh.proof, chunk: nextFresh.chunk },
  };

  // 6. Secondary bans (slot 1 in epoch 42, member keys.rootS, claim1LinkNonce)
  const secCProof = padProof(commTree.generateProof(keys.commitmentTargetIndex));
  const secLinkNonce = BigInt(i.claim1LinkNonce);
  const secChunk = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L: keys.claim1L,
    ...packColumns(tailBans),
    s: keys.rootS,
    link_nonce: secLinkNonce,
  });
  async function proveSecondary(tagNonce, seedByte) {
    const pkField = v.personaPkField(ed25519.getPublicKey(new Uint8Array(32).fill(seedByte)));
    const tag = v.derivePersonaTag(keys.dHash, keys.rootS, tagNonce);
    const proved = await proveGate('claim_gate', {
      D_hash: keys.dHash,
      e,
      slot: 1,
      merkle_root_e: commTree.root,
      tag_nonce: tagNonce,
      persona_tag: tag,
      persona_pk_field: pkField,
      kem_pub_field: 0n,
      nullifier: keys.nullifiers[1],
      L: keys.claim1L,
      ...packColumns(headBans),
      s: keys.rootS,
      link_nonce: secLinkNonce,
      c_depth: secCProof.depth,
      c_index: secCProof.index,
      c_siblings: secCProof.siblings,
    });
    return { tag_nonce: String(tagNonce), persona_tag: String(tag), persona_pk_field: String(pkField), proof: proved.compact };
  }
  const secondary_bans = {
    chunk: secChunk.compact,
    persona: await proveSecondary(892n, 0x33),
    entry: await proveSecondary(BigInt(i.tagNonce), 13),
  };

  // 7. Intro deposit proof (primary 0x33 depositing to peer competitor 13, claim_seq = 8)
  const pk33Hex = bytesToHex(keys.personaPk).toLowerCase();
  const pk13Hex = bytesToHex(compPk).toLowerCase();
  const [reqPkHex, respPkHex] = pk33Hex < pk13Hex ? [pk33Hex, pk13Hex] : [pk13Hex, pk33Hex];
  const introRole = pk33Hex === reqPkHex ? 'requester' : 'responder';
  const introCt = new Uint8Array(64).fill(0xab);
  const introPkgHash = v.digest(introCt);
  const introHid = v.hashValue(['proxeny-intro-hid-v2', d, String(e), reqPkHex, respPkHex]);
  const introScope = v.signalScalar(['proxeny-intro-scope-v2', d, String(e), introHid, introRole, introPkgHash]);
  const introNullifier = v.deriveMemberNullifier(introScope, keys.secretScalar);
  const introMsg = v.signalScalar([
    'proxeny-intro-deposit-v2', d, String(e), introHid, introRole, reqPkHex, respPkHex,
    introPkgHash, '8', String(commTree.root), String(introNullifier),
  ]);
  const introProved = await proveMember(keys.rootS, e, introMsg, introScope);
  assert.equal(introProved.nullifier, String(introNullifier));
  const intro_deposit = {
    hid: introHid,
    role: introRole,
    req_pk: reqPkHex,
    resp_pk: respPkHex,
    ciphertext: bytesToHex(introCt),
    nullifier: introProved.nullifier,
    proof: introProved.proof,
  };

  const outPath = path.join(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json');
  await writeFile(outPath, JSON.stringify({ extra, wrap, content, competitor, next_joins, secondary_bans, intro_deposit }, null, 2) + '\n');
  console.log('Generated', outPath);
} finally {
  curve.Fr.random = original;
  await curve.terminate();
}
