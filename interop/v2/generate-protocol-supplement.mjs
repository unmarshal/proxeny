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
const bans17 = bans[2].entries;
const bans18 = [...bans17, [BigInt(i.tagNonce), keys.tag]];
const [headBans, [tail17]] = v.packBanChunks(bans17);
const [, [tail18]] = v.packBanChunks(bans18);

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

const vkeys = {};
async function proveGate(name, input) {
  const wasm = path.join(build, name + '_js', name + '.wasm');
  const { proof, publicSignals } = await groth16.fullProve(input, wasm, path.join(build, name + '.zkey'));
  vkeys[name] ??= JSON.parse(await readFile(path.join(build, name + '_vkey.json'), 'utf8'));
  assert(await groth16.verify(vkeys[name], publicSignals, proof), `failed ${name}`);
  return { proof, publicSignals, compact: compactProof(proof) };
}

const commTree = leanImt(keys.commitmentMembers);
async function proveMember(rootSecret, epochNum, message, scope) {
  const [skE, commitment] = v.deriveEpochCommitment(keys.dHash, rootSecret, epochNum);
  const idx = keys.commitmentMembers.findIndex(m => BigInt(m) === commitment);
  assert(idx >= 0);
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

const curve = await curves.getCurveFromName('bn128');
const original = curve.Fr.random;
let draw = 0;
curve.Fr.random = () => curve.Fr.e(BigInt('0x' + v.hashValue(['v2-protocol-supplement', ++draw])));

try {
  // 1. extra[0..7]: secrets 1001..1007
  const extra = [];
  const dirList = [...keys.directoryMembers];
  const baseIndices = [0, 1, 2, 4];
  for (let idx = 0; idx < 7; idx++) {
    const sec = BigInt(1001 + idx);
    const id = v.deriveDirectoryId(keys.dHash, sec);
    let dirIdx;
    if (idx < 4) {
      dirIdx = baseIndices[idx];
    } else {
      dirList.push(id);
      dirIdx = dirList.length - 1;
    }
    const tree = leanImt(dirList);
    const rProof = padProof(tree.generateProof(dirIdx));
    const linkNonce = BigInt(10000 + dirIdx);
    const L = v.deriveLinkTag(keys.dHash, sec, linkNonce);
    const [, comm] = v.deriveEpochCommitment(keys.dHash, sec, e);
    const join = await proveGate('join_gate', {
      D_hash: keys.dHash,
      e,
      R_e: tree.root,
      C_e: comm,
      L,
      ...packColumns(headBans),
      s: sec,
      link_nonce: linkNonce,
      r_depth: rProof.depth,
      r_index: rProof.index,
      r_siblings: rProof.siblings,
    });
    const chunk = await proveGate('ban_chunk_gate', {
      D_hash: keys.dHash,
      L,
      ...packColumns(tail17),
      s: sec,
      link_nonce: linkNonce,
    });
    extra.push({
      id: String(id),
      c: String(comm),
      l: String(L),
      r: String(tree.root),
      proof: join.compact,
      chunk: chunk.compact,
    });
  }

  // 2. bannedMember (keys.rootS in epoch 43 + joinLinkedClaim in epoch 42)
  const dirTree5 = leanImt(keys.directoryMembers);
  const rProof3 = padProof(dirTree5.generateProof(keys.directoryTargetIndex));
  const [, comm43] = v.deriveEpochCommitment(keys.dHash, keys.rootS, 43n);
  const entropy = hexToBytes(i.entropy);
  const kem43 = v.deriveEpochKemKeypair(entropy, d, 43n);
  const owner43 = v.deriveWrapOwnerKeypair(entropy, d, 43n);
  const kemField43 = v.kemPubField(v.PersonaSlot.Primary, kem43.publicKey, owner43.publicKey);
  const nullifier43 = v.deriveClaimNullifier(keys.dHash, keys.rootS, 43n, 0);
  const bmJoin = await proveGate('join_gate', {
    D_hash: keys.dHash,
    e: 43n,
    R_e: dirTree5.root,
    C_e: comm43,
    L: keys.claim1L,
    ...packColumns(headBans),
    s: keys.rootS,
    link_nonce: BigInt(i.claim1LinkNonce),
    r_depth: rProof3.depth,
    r_index: rProof3.index,
    r_siblings: rProof3.siblings,
  });
  const dupNonce = BigInt(i.claim0LinkNonce) + 1n;
  const dupL = v.deriveLinkTag(keys.dHash, keys.rootS, dupNonce);
  const oneTree43 = padProof(leanImt([comm43]).generateProof(0));
  const bmClaim = await proveGate('claim_gate', {
    D_hash: keys.dHash,
    e: 43n,
    slot: 0,
    merkle_root_e: comm43,
    tag_nonce: BigInt(i.tagNonce),
    persona_tag: keys.tag,
    persona_pk_field: keys.personaPkField,
    kem_pub_field: kemField43,
    nullifier: nullifier43,
    L: dupL,
    ...packColumns(headBans),
    s: keys.rootS,
    link_nonce: dupNonce,
    c_depth: oneTree43.depth,
    c_index: oneTree43.index,
    c_siblings: oneTree43.siblings,
  });
  const cProof3 = padProof(commTree.generateProof(keys.commitmentTargetIndex));
  const bmJoinLinked = await proveGate('claim_gate', {
    D_hash: keys.dHash,
    e,
    slot: 0,
    merkle_root_e: commTree.root,
    tag_nonce: BigInt(i.tagNonce),
    persona_tag: keys.tag,
    persona_pk_field: keys.personaPkField,
    kem_pub_field: keys.kemPubField,
    nullifier: keys.nullifiers[0],
    L: keys.joinL,
    ...packColumns(headBans),
    s: keys.rootS,
    link_nonce: BigInt(i.joinLinkNonce),
    c_depth: cProof3.depth,
    c_index: cProof3.index,
    c_siblings: cProof3.siblings,
  });
  const bannedMember = {
    commitment: String(comm43),
    nullifier: String(nullifier43),
    kemPub: v.encodeBase64(kem43.publicKey),
    ownerPk: bytesToHex(owner43.publicKey),
    kemField: String(kemField43),
    join: bmJoin.compact,
    claim: bmClaim.compact,
    joinLinkedClaim: bmJoinLinked.compact,
  };

  // 3. epoch43 + firstSealClaim (s = 1001, dir index 0)
  const s1001 = 1001n;
  const [, comm1001_43] = v.deriveEpochCommitment(keys.dHash, s1001, 43n);
  const joinL43 = v.deriveLinkTag(keys.dHash, s1001, 43001n);
  const claimL43 = v.deriveLinkTag(keys.dHash, s1001, 43002n);
  const tag1001 = v.derivePersonaTag(keys.dHash, s1001, BigInt(i.tagNonce));
  const null1001_43 = v.deriveClaimNullifier(keys.dHash, s1001, 43n, 1);
  const null1001_42 = v.deriveClaimNullifier(keys.dHash, s1001, 42n, 1);
  const rProof0 = padProof(dirTree5.generateProof(0));
  const oneProof0 = padProof(leanImt([comm1001_43]).generateProof(0));
  const ep43Join = await proveGate('join_gate', {
    D_hash: keys.dHash,
    e: 43n,
    R_e: dirTree5.root,
    C_e: comm1001_43,
    L: joinL43,
    ...packColumns(headBans),
    s: s1001,
    link_nonce: 43001n,
    r_depth: rProof0.depth,
    r_index: rProof0.index,
    r_siblings: rProof0.siblings,
  });
  const ep43JoinTail = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L: joinL43,
    ...packColumns(tail18),
    s: s1001,
    link_nonce: 43001n,
  });
  const ep43Claim = await proveGate('claim_gate', {
    D_hash: keys.dHash,
    e: 43n,
    slot: 1,
    merkle_root_e: comm1001_43,
    tag_nonce: BigInt(i.tagNonce),
    persona_tag: tag1001,
    persona_pk_field: keys.personaPkField,
    kem_pub_field: 0n,
    nullifier: null1001_43,
    L: claimL43,
    ...packColumns(headBans),
    s: s1001,
    link_nonce: 43002n,
    c_depth: oneProof0.depth,
    c_index: oneProof0.index,
    c_siblings: oneProof0.siblings,
  });
  const ep43OldTail = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L: claimL43,
    ...packColumns(tail17),
    s: s1001,
    link_nonce: 43002n,
  });
  const ep43NewTail = await proveGate('ban_chunk_gate', {
    D_hash: keys.dHash,
    L: claimL43,
    ...packColumns(tail18),
    s: s1001,
    link_nonce: 43002n,
  });
  const firstSealProof = await proveGate('claim_gate', {
    D_hash: keys.dHash,
    e: 42n,
    slot: 1,
    merkle_root_e: BigInt(extra[0].c),
    tag_nonce: BigInt(i.tagNonce),
    persona_tag: tag1001,
    persona_pk_field: keys.personaPkField,
    kem_pub_field: 0n,
    nullifier: null1001_42,
    L: claimL43,
    ...packColumns(headBans),
    s: s1001,
    link_nonce: 43002n,
    c_depth: oneProof0.depth,
    c_index: oneProof0.index,
    c_siblings: oneProof0.siblings,
  });
  const firstSealClaim = {
    nullifier: String(null1001_42),
    proof: firstSealProof.compact,
  };
  const epoch43 = {
    commitment: String(comm1001_43),
    joinL: String(joinL43),
    claimL: String(claimL43),
    tag: String(tag1001),
    nullifier: String(null1001_43),
    join: ep43Join.compact,
    joinTail: ep43JoinTail.compact,
    claim: ep43Claim.compact,
    oldTail: ep43OldTail.compact,
    newTail: ep43NewTail.compact,
  };

  // 4. claimChunks[0..2]
  const claimChunks = [
    (await proveGate('ban_chunk_gate', {
      D_hash: keys.dHash,
      L: keys.claim0L,
      ...packColumns(tail17),
      s: keys.rootS,
      link_nonce: BigInt(i.claim0LinkNonce),
    })).compact,
    (await proveGate('ban_chunk_gate', {
      D_hash: keys.dHash,
      L: keys.claim1L,
      ...packColumns(tail17),
      s: keys.rootS,
      link_nonce: BigInt(i.claim1LinkNonce),
    })).compact,
  ];

  // 5. wrap + vote + competitor
  const serviceProofs = JSON.parse(
    await readFile(path.join(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json'), 'utf8'),
  );
  const pollId = new Uint8Array(32).fill(0x16);
  const [voteMsg, voteScope] = v.pollVoteStatement(d, e, pollId, Uint8Array.of(1));
  const vote = await proveMember(keys.rootS, e, voteMsg, voteScope);

  const supplement = {
    extra,
    bannedMember,
    firstSealClaim,
    epoch43,
    claimChunks,
    wrap: serviceProofs.wrap,
    vote,
    competitor: serviceProofs.competitor,
  };
  const outIdx = process.argv.indexOf('--out');
  const json = JSON.stringify(supplement, null, 2) + '\n';
  if (outIdx >= 0 && process.argv[outIdx + 1]) {
    const outPath = path.resolve(process.argv[outIdx + 1]);
    await writeFile(outPath, json);
    console.log('Generated', outPath);
  } else {
    process.stdout.write(json);
  }
} finally {
  curve.Fr.random = original;
  await curve.terminate();
}
