import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { mock } from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToNumberLE, numberToBytesLE } from '@noble/curves/utils.js';
import { hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { verifyProof } from '@semaphore-protocol/proof';
import { Base8, mulPointEscalar } from '@zk-kit/baby-jubjub';
import { curves, groth16 } from 'snarkjs';
import * as v from '../../sdk/v2/index.mjs';
import { inputs, hierarchy, banCases, compactProof, preimages, leafBodies, jsonText } from './fixtures.mjs';

import { canonicalObject, canonicalNonBmpObject, handles, proposedAdminSet, personaNameFixture, m2Preimages, wrapRecord, tailChunk } from './m2-fixtures.mjs';

const f = JSON.parse(await readFile(new URL('./vectors.json', import.meta.url), 'utf8'));
const i = f.inputs;
const eq = (actual, expected) => assert.deepEqual(JSON.parse(jsonText(actual)), expected);
const flip = data => {
  const result = data.slice();
  result[0] ^= 1;
  return result;
};

assert.deepEqual(i, inputs);
assert.equal(f.speccheck.length, 13);
assert.deepEqual(f.speccheck, v.SPECCHECK_VECTORS);
const ED25519_P = (1n << 255n) - 19n;

for (const test of f.speccheck) {
  const args = [test.pubKey, test.msg, test.sig].map(hexToBytes);
  assert.equal(v.verifyEd25519StrictBytes(...args), test.expected, test.name);
  assert.equal(await v.verifyEd25519StrictAsync(...args), test.expected, test.name);
  if (test.name.startsWith('mixed_order_')) {
    const [pub, msg, sig] = args;
    assert(v.isValidV2Ed25519PubKey(pub));
    assert(!ed25519.Point.fromBytes(pub).isTorsionFree());
    assert(!ed25519.Point.fromBytes(sig.slice(0, 32)).isTorsionFree());
    assert(ed25519.verify(sig, msg, pub, { zip215: false }), 'Both mixed-order fixtures satisfy the cofactored equation');
  }
  if (test.name.startsWith('noncanonical_prime_')) {
    const encoded = hexToBytes(test.name.includes('_a_') ? test.pubKey : test.sig.slice(0, 64));
    const y = bytesToNumberLE(encoded) & ((1n << 255n) - 1n);
    assert(y >= ED25519_P);
    const reduced = numberToBytesLE(y - ED25519_P, 32);
    assert(!ed25519.Point.fromBytes(reduced).isSmallOrder());
  }
}

const webcryptoSpeccheck = await v.probeWebCryptoSpeccheck();
console.log('WebCrypto Ed25519 speccheck', webcryptoSpeccheck);
assert.equal(webcryptoSpeccheck.passed, true);
assert.deepEqual(webcryptoSpeccheck.mismatches, []);

// Exercise fallback even on a machine whose native verifier passes the probe.
const permissive = mock.method(crypto.subtle, 'verify', async () => true);
try {
  const fallback = await import('../../sdk/v2/ed25519.mjs?fallback-test');
  const first = fallback.probeWebCryptoSpeccheck();
  assert.equal(first, fallback.probeWebCryptoSpeccheck());
  assert.equal((await first).passed, false);
  const calls = permissive.mock.callCount();
  for (const test of f.speccheck) {
    assert.equal(await fallback.verifyEd25519StrictAsync(...[test.pubKey, test.msg, test.sig].map(hexToBytes)), test.expected);
  }
  assert.equal(permissive.mock.callCount(), calls);
} finally {
  permissive.mock.restore();
}
assert.equal(await v.verifyEd25519StrictAsync(null, new Uint8Array(), new Uint8Array(64)), false);

{
  const { code, hash, wrapKey, aad } = f.invite;
  assert.equal(v.deriveInviteCodeHash(i.deployment, code), hash);
  eq(v.deriveInviteWrapKey(i.deployment, i.epoch, code), wrapKey);
  assert.deepEqual(v.inviteWrapAad(i.deployment, i.epoch, hexToBytes(hash)), hexToBytes(aad));
  for (const invalid of [code.toUpperCase(), code.slice(1)]) {
    assert.throws(() => v.deriveInviteCodeHash(i.deployment, invalid));
    assert.throws(() => v.deriveInviteWrapKey(i.deployment, i.epoch, invalid));
  }
}

const k = hierarchy(i);
eq(k, f.keys);
assert.notEqual(k.joinL, k.claim0L);
assert.notEqual(k.joinL, k.claim1L);
assert.notEqual(k.claim0L, k.claim1L);
const nonceA = v.randomLinkNonce(new Uint8Array(32));
assert(nonceA === 1n);

for (const sk of [0n, 1n, (1n << 250n) - 1n, k.secretScalar, v.BN254_R - 1n]) {
  assert.deepEqual(v.babyPbk(sk), mulPointEscalar(Base8, sk));
}
const wrap = hexToBytes(f.prev_key_wrap);
const previous = hexToBytes(i.previousKey);
eq(await v.sealPrevKeyWrap(k.backchainKey, previous, i.deployment, i.epoch, hexToBytes(i.nonce)), f.prev_key_wrap);
assert.deepEqual(await v.openPrevKeyWrap(k.backchainKey, wrap, i.deployment, i.epoch), previous);
await assert.rejects(v.openPrevKeyWrap(k.backchainKey, wrap, i.deployment, i.epoch + 1));
await assert.rejects(v.openPrevKeyWrap(k.backchainKey, wrap, 'other', i.epoch));
await assert.rejects(v.openPrevKeyWrap(k.backchainKey, flip(wrap), i.deployment, i.epoch));

const bans = banCases(k.dHash);
eq(bans, f.bans);
const pre = preimages(i, k);
eq(pre, f.preimages);
const coordinator = ed25519.getPublicKey(hexToBytes(i.coordinatorSeed));
for (const [name, { value, sig }] of Object.entries(pre)) {
  const pub = ['claim', 'name', 'modAccept'].includes(name) ? k.personaPk : coordinator;
  assert(v.verifyEd25519StrictValue(pub, value, sig));
  assert(!v.verifyEd25519StrictValue(pub, [...value, ''], sig));
}

const bodies = leafBodies(i, k, pre, f.gates[1].compact);
assert.equal(f.leaves.length, 10);
let heads = v.TypeHead.genesisArray();
const leaves = f.leaves.map(({ class: kind, wire, hash }, n) => {
  assert.equal(kind, n);
  const leaf = { class: kind, header: new v.LeafHeader(n, heads), ...bodies[n] };
  eq(v.encodeStateLeaf(leaf), wire);
  const decoded = v.decodeStateLeaf(hexToBytes(wire));
  eq(v.encodeStateLeaf(decoded), wire);
  eq(v.stateLeafHash(decoded), hash);
  assert.throws(() => v.decodeStateLeaf(hexToBytes(wire).slice(1)));
  heads = v.stepTypeHeads(heads, decoded);
  return decoded;
});
eq(heads, f.finalHeads);
leaves.slice(1).forEach((leaf, j) => assert(v.verifyAdjacentStep(leaves[j], leaf)));
const broken = v.decodeStateLeaf(hexToBytes(f.leaves[1].wire));
broken.header.typeHeadsPre[0].chainHash[0] ^= 1;
assert(!v.verifyAdjacentStep(leaves[0], broken));

for (const badLeaf of f.reject.leaves) {
  assert.throws(() => v.decodeStateLeaf(hexToBytes(badLeaf.wire)), `Expected leaf reject: ${badLeaf.name}`);
}

const hashes = leaves.map(v.stateLeafHash);
const roots = f.roots.map(hexToBytes);
assert.equal(roots.length, 11);
assert.deepEqual(v.rfc6962MerkleRoot([]), v.EMPTY_TREE_ROOT);
assert(!v.verifyConsistency(0, new Uint8Array(32), 10, roots[10], []));
roots.forEach((root, n) => assert.deepEqual(v.rfc6962MerkleRoot(hashes.slice(0, n)), root));

assert.equal(f.inclusion.length, 10);
f.inclusion.forEach((path, n) => {
  eq(v.proveInclusion(hashes, n), path);
  const proof = path.map(hexToBytes);
  assert(v.verifyInclusion(hashes[n], n, 10, roots[10], proof));
  proof[0] = flip(proof[0]);
  assert(!v.verifyInclusion(hashes[n], n, 10, roots[10], proof));
});
for (const { old, size, proof } of f.consistency) {
  eq(v.proveConsistency(hashes.slice(0, size), old), proof);
  const path = proof.map(hexToBytes);
  assert(v.verifyConsistency(old, roots[old], size, roots[size], path));
  if (path.length) path[0] = flip(path[0]);
  else path.push(roots[0]);
  assert(!v.verifyConsistency(old, roots[old], size, roots[size], path));
}

const c = f.checkpoint;
const note = v.parseSignedNote(c.text);
eq(note.signatures, c.signatures);
assert.equal(note.body, c.body);
assert.equal(v.formatSignedNote(note), c.text);
const body = v.CheckpointBody.parseBody(note.body);
assert.deepEqual(body, new v.CheckpointBody(i.deployment, 10, roots[10]));
const witness = ed25519.getPublicKey(hexToBytes(i.witnessSeed));
const witness2 = ed25519.getPublicKey(hexToBytes(i.witness2Seed));
const [logLine, witnessLine, witness2Line] = note.signatures;
eq(v.signCheckpointEd25519(body.origin, hexToBytes(i.coordinatorSeed), body), c.signatures[0]);
eq(v.signCosignatureV1('witness.example', hexToBytes(i.witnessSeed), BigInt(c.timestamps[0]), body), c.signatures[1]);
eq(v.signCosignatureV1('witness2.example', hexToBytes(i.witness2Seed), BigInt(c.timestamps[1]), body), c.signatures[2]);
assert(v.verifyCheckpointEd25519(body.origin, coordinator, body, logLine));
assert.equal(v.verifyCosignatureV1('witness.example', witness, body, witnessLine), BigInt(c.timestamps[0]));
assert.equal(v.verifyCosignatureV1('witness2.example', witness2, body, witness2Line), BigInt(c.timestamps[1]));

const verified = v.verifyWitnessedCheckpoint({
  note,
  expectedOrigin: i.deployment,
  coordPk: coordinator,
  witnesses: [
    { name: 'witness.example', pubKey: witness },
    { name: 'witness2.example', pubKey: witness2 },
  ],
  thresholdK: 2,
});
assert.equal(verified.cosignatures.length, 2);
assert.throws(() =>
  v.verifyWitnessedCheckpoint({
    note,
    expectedOrigin: i.deployment,
    coordPk: coordinator,
    witnesses: [
      { name: 'witness.example', pubKey: witness },
      { name: 'witness2.example', pubKey: witness2 },
    ],
    thresholdK: 3,
  }),
);
assert.throws(() =>
  v.verifyWitnessedCheckpoint({
    note,
    expectedOrigin: i.deployment,
    coordPk: coordinator,
    witnesses: [
      { name: 'witness.example', pubKey: witness },
      { name: 'witness-alias.example', pubKey: witness },
    ],
    thresholdK: 1,
  }),
);

const changed = new v.CheckpointBody(body.origin, 9, roots[9]);
assert(!v.verifyCheckpointEd25519(body.origin, coordinator, changed, logLine));
assert.equal(v.verifyCosignatureV1('witness.example', witness, body, { ...witnessLine, signature: flip(witnessLine.signature) }), null);
for (const t of f.tiles) assert.equal(v.tilePath(t.level, BigInt(t.index), t.width), t.path);
for (const text of ['AA', 'AA==\n', 'AB==', 'AAF=', '====', '_w==']) assert.throws(() => v.decodeBase64(text));
for (const badNote of f.reject.notes) {
  assert.throws(() => v.parseSignedNote(badNote.text), `Expected note reject: ${badNote.name}`);
}
assert.throws(() => v.CheckpointBody.parseBody('a\x7fb\n0\n' + v.encodeBase64(v.EMPTY_TREE_ROOT) + '\n'));

eq(canonicalObject, f.canonicalObject);
assert.equal(v.hashValue(f.canonicalObject), f.canonicalObjectDigest);
const canonicalText = obj => new TextDecoder().decode(v.canonical(obj));
assert.equal(canonicalText(f.canonicalObject), '{"a":false,"items":[{"a":1,"z":2},"first",{"nested":{"a":4,"b":3}}],"z":"last"}');
eq(canonicalNonBmpObject, f.canonicalNonBmpObject);
assert.deepEqual(v.canonical(f.canonicalNonBmpObject), utf8ToBytes('{"\u{E000}":1,"\u{10000}":{"10":10,"2":2}}'));
assert.equal(v.hashValue(f.canonicalNonBmpObject), f.canonicalNonBmpDigest);
eq(handles, f.handles);
for (const { raw, handle } of f.handles.valid) {
  assert(v.isValidHandle(raw));
  assert.equal(v.normalizeHandle(raw), handle);
}
for (const raw of f.handles.invalid) {
  assert(!v.isValidHandle(raw));
  assert.throws(() => v.normalizeHandle(raw));
}

const name = f.personaNameAead;
eq(await personaNameFixture(k), name);
const pkHash = hexToBytes(v.digest(k.personaPk));
const openName = (ciphertext, digest, key = name.key, seq = 4) =>
  v.openPersonaName(hexToBytes(key), hexToBytes(ciphertext), hexToBytes(digest), i.deployment, i.epoch, seq, pkHash);
eq(await openName(name.ciphertext, name.digest), { status: 'valid', handle: name.handle });
await assert.rejects(openName(name.invalidCiphertext, name.mismatchedDigest, name.wrongKey), /digest mismatch/);
eq(await openName(name.ciphertext, name.digest, name.wrongKey), { status: 'undecryptable' });
eq(await openName(name.ciphertext, name.digest, name.key, 5), { status: 'undecryptable' });
eq(await openName(name.invalidCiphertext, name.invalidDigest), { status: 'invalid_handle' });
eq(await openName('', v.digest(new Uint8Array())), { status: 'undecryptable' });

assert.deepEqual([v.MIN_POW_BITS, v.MAX_POW_BITS, v.PROOF_BUCKET_SECS, v.WRAP_BUCKET_SECS,
  v.STANDARD_BODY_CAP_BYTES, v.WRAPS_BODY_CAP_BYTES], [18, 24, 3600, 60, 32768, 1048576]);
assert.equal(v.countLeadingZeroBits(new Uint8Array(32)), 256);
assert.deepEqual(Object.keys(f.pow), ['proofGate', 'wrapsFetch', 'blobFetch']);
assert.equal(f.pow.blobFetch.submission.scope, v.PowScope.BlobFetch);
for (const { submission, nowSecs, expiresAtSecs, workHash, powId } of Object.values(f.pow)) {
  const verify = (s, now, bits = 18) => v.verifyPowSubmission(s, i.deployment, i.epoch, submission.scope, bits, now);
  const expiry = BigInt(expiresAtSecs);
  const hash = v.powWorkHash(submission);
  eq(hash, workHash);
  assert(v.countLeadingZeroBits(hash) >= 18);
  assert.equal(v.powId(submission), powId);
  for (const now of [nowSecs, expiry - 1n]) {
    eq(verify(submission, now), { pow_id: powId, scope: submission.scope, bits: 18, expires_at_secs: expiresAtSecs });
  }
  assert.throws(() => verify(submission, nowSecs - 1), /Future/);
  assert.throws(() => verify(submission, expiry), /Expired/);
  for (const bits of [17, 19, 25]) assert.throws(() => verify(submission, nowSecs, bits));
  const previous = { ...submission, solution_nonce: String(BigInt(submission.solution_nonce) - 1n) };
  assert.throws(() => verify(previous, nowSecs), /Insufficient/);
  eq(v.solvePow(previous), submission);
  assert.throws(() => verify({ ...submission, bits: '018' }, nowSecs));
  assert.throws(() => verify({ ...submission, target: { ...submission.target, ignored: 0 } }, nowSecs));
  assert.throws(() => verify({ ...submission, deployment_id: 'other' }, nowSecs), { message: 'PoW deployment mismatch' });
  assert.throws(() => verify({ ...submission, epoch: '43' }, nowSecs), { message: 'PoW epoch mismatch' });
  assert.throws(() => verify({ ...submission, scope: v.PowScope.ReadFetch }, nowSecs), { message: 'PoW scope mismatch' });
}
{
  const { submission, nowSecs } = f.pow.proofGate;
  const verify = work => v.verifyPowSubmission(work, i.deployment, i.epoch, submission.scope, 18, nowSecs);
  const short = { ...submission, solution_nonce: '413424' };
  assert.equal(v.countLeadingZeroBits(v.powWorkHash(short)), Number(short.bits) - 1);
  assert.throws(() => verify(short), { message: 'Insufficient PoW' });
  assert.throws(() => verify({ ...submission, target: f.pow.wrapsFetch.submission.target }), { message: 'PoW target mismatch' });
}

const blobs = f.blobDigests;
for (const { value, digest } of Object.values(blobs)) assert.equal(v.hashValue(value), digest);
eq(blobs.pollSeal.value[0], blobs.voteRecord.value);
assert.equal(blobs.pollSeal.value.length, 2);
assert(BigInt(blobs.pollSeal.value[0].nullifier) < BigInt(blobs.pollSeal.value[1].nullifier));
eq(blobs.wrapRecord.value, blobs.wrapBatch.value.records[0]);
eq(await wrapRecord(k), blobs.wrapRecord.value);
eq(proposedAdminSet(k), f.proposedAdminSet);
eq(m2Preimages(k, heads, blobs, f.proposedAdminSet), f.m2Preimages);
eq(v.adminKeyWrapAad(i.deployment, i.epoch, 0, v.decodeBase64(k.adminKemPub)), f.m2Preimages.adminKeyWrapAad);
assert.throws(() => v.wrapBatchScopeDecimal(i.deployment, i.epoch, 16));

// Convert compact snarkjs Fq2 components back to Solidity calldata order.
function membershipProof(compact, root, nullifier, [message, scope]) {
  const coords = compact.match(/.{64}/gu).map(n => BigInt('0x' + n).toString());
  return { merkleTreeDepth: 16, merkleTreeRoot: root, nullifier, message, scope,
    points: [0, 1, 3, 2, 5, 4, 6, 7].map(j => coords[j]) };
}

const curve = await curves.getCurveFromName('bn128');
try {
  assert.equal(f.semaphore.merkleTreeRoot, String(k.commitmentRoot));
  assert.equal(f.semaphore.merkleTreeDepth, 16);
  assert(await verifyProof(f.semaphore));
  assert(!await verifyProof({ ...f.semaphore, message: '9' }));
  const names = ['join_gate', 'claim_gate', 'claim_gate', 'ban_chunk_gate'];
  assert.deepEqual(f.gates.map(g => g.name), names);
  for (const [name, vk] of Object.entries(f.vkeys)) {
    assert.equal(v.hashValue(vk), f.vkeyDigests[name]);
    assert.notEqual(JSON.stringify(vk.vk_delta_2), JSON.stringify(vk.vk_gamma_2));
  }
  for (const [j, gate] of f.gates.entries()) {
    const vk = f.vkeys[gate.name];
    const slot = j - 1;
    let prefix;
    let chunk = bans[2].chunks[0];
    switch (gate.name) {
      case 'join_gate':
        prefix = [k.dHash, i.epoch, k.directoryRoot, k.commitment, k.joinL];
        break;
      case 'claim_gate':
        prefix = [
          k.dHash, i.epoch, slot, k.commitmentRoot, i.tagNonce, k.tag, k.personaPkField,
          slot === 0 ? k.kemPubField : 0n, k.nullifiers[slot], slot === 0 ? k.claim0L : k.claim1L,
        ];
        break;
      case 'ban_chunk_gate':
        prefix = [k.dHash, k.joinL];
        chunk = bans[2].chunks[1][0];
        break;
    }
    const signals = [...prefix, ...chunk.map(p => p[0]), ...chunk.map(p => p[1])].map(String);
    assert.deepEqual(signals, gate.publicSignals);
    assert.equal(gate.compact.length, 512);
    assert.equal(compactProof(gate.proof), gate.compact);
    assert(await groth16.verify(vk, signals, gate.proof));
    const changedSignal = [...signals];
    const index = gate.name === 'claim_gate' ? 7 : 1;
    changedSignal[index] = String(BigInt(changedSignal[index]) + 1n);
    assert(!await groth16.verify(vk, changedSignal, gate.proof));
    const otherC = f.gates[(j + 1) % names.length].proof.pi_c;
    assert(!await groth16.verify(vk, signals, { ...gate.proof, pi_c: otherC }));
  }
  const duplicate = f.extraProofs.claim0DuplicateNullifier;
  const freshL = String(v.deriveLinkTag(k.dHash, k.rootS, BigInt(duplicate.linkNonce)));
  assert(![k.claim0L, k.claim1L, k.joinL].map(String).includes(freshL));
  const expected = [...f.gates[1].publicSignals];
  expected[9] = freshL;
  eq(duplicate.publicSignals, expected);
  assert.equal(duplicate.name, 'claim_gate');
  assert.equal(compactProof(duplicate.proof), duplicate.compact);
  assert(await groth16.verify(f.vkeys.claim_gate, expected, duplicate.proof));

  const claim = blobs.personaClaimProof.value;
  const join = blobs.enrollmentSeal.value[0];
  eq(join.ban_chunks, [tailChunk(bans, f.gates[3].compact)]);
  assert.equal(join.proof, f.gates[0].compact);
  assert.equal(claim.proof, f.gates[1].compact);
  for (const [chunks, L] of [[duplicate.ban_chunks, freshL], [claim.ban_chunks, String(k.claim0L)]]) {
    eq(chunks, [tailChunk(bans, chunks[0].proof)]);
    const signals = [...f.gates[3].publicSignals];
    signals[1] = L;
    const [ax, ay, bx, bx1, by, by1, cx, cy] = chunks[0].proof.match(/.{64}/gu).map(n => BigInt('0x' + n).toString());
    assert(await groth16.verify(f.vkeys.ban_chunk_gate, signals,
      { pi_a: [ax, ay, '1'], pi_b: [[bx, bx1], [by, by1], ['1', '0']], pi_c: [cx, cy, '1'], protocol: 'groth16', curve: 'bn128' }));
  }
  for (const vote of blobs.pollSeal.value) {
    const statement = v.pollVoteStatement(i.deployment, i.epoch, hexToBytes(vote.poll_id), v.decodeBase64(vote.encrypted_choice));
    assert(await verifyProof(membershipProof(vote.semaphore_proof, vote.merkle_root_e_p, vote.nullifier, statement)));
  }
  const auth = blobs.wrapBatch.value.auth;
  assert(await verifyProof(membershipProof(auth.semaphore_proof, auth.merkle_root_e, auth.nullifier,
    [f.m2Preimages.wrapBatchMessage, f.m2Preimages.wrapBatchScope])));

  const forged = f.reject.groth16.forgedProof;
  assert.equal(await groth16.verify(f.vkeys[forged.gate], forged.publicSignals, forged.proof), false);
} finally {
  await curve.terminate();
}
await import('./check-wire.mjs');
console.log('v2 interop passed');
