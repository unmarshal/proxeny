import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { groth16, zKey } from 'snarkjs';
import * as v from '../../sdk/v2/index.mjs';
import { unpackCompactProof } from '../../interop/v2/fixtures.mjs';
import { d, e, inputs, keys, vectors } from './fixtures.mjs';

after(v.terminateProver);
const entropy = v.wireHex(inputs.entropy);
const memberOpts = { deploymentId: d, epoch: e, entropy, enrollmentMembers: keys.commitmentMembers,
  message: '1234567', scope: '7654321' };
const name = 'member_gate';
const pins = v.DEFAULT_ARTIFACT_MANIFEST[name];
const descriptors = { wasm: { sha256: pins.wasm }, zkey: { sha256: pins.zkey } };
const prove = overrides => v.proveMemberGate({ ...memberOpts, artifacts: { [name]: { ...descriptors, ...overrides } } });
const skipLocalCircuits = process.env.PROXENY_SKIP_LOCAL_CIRCUITS === '1' && 'local circuits excluded';

test('custom artifact source requires a digest before proving', async () => {
  await assert.rejects(prove({ zkey: { source: new Uint8Array() } }), { message: 'Missing pinned artifact sha256 digest' });
});
test('non-default artifact digest is rejected even when matching substitute bytes', async () => {
  const dummy = Uint8Array.from([1, 2, 3, 4]);
  const dummyDigest = v.digest(dummy);
  assert.notEqual(dummyDigest, pins.zkey);
  await assert.rejects(
    prove({ zkey: { source: dummy, sha256: dummyDigest } }),
    { message: 'Artifact digest differs from pinned SDK manifest' },
  );
});
test('tampered artifact bytes fail pinned manifest sha256 verification without local circuits', async () => {
  const tampered = Uint8Array.from([9, 8, 7, 6]);
  assert.notEqual(v.digest(tampered), pins.zkey);
  await assert.rejects(
    prove({
      wasm: { source: tampered, sha256: pins.wasm },
      zkey: { source: tampered, sha256: pins.zkey },
    }),
    { message: 'Artifact digest mismatch' },
  );
});
test('a different zkey byte stream with the same exported verification key fails its pin', {
  skip: skipLocalCircuits,
}, async () => {
  const circuitDir = process.env.PROXENY_V2_CIRCUITS ?? 'circuits/build';
  const original = await readFile(join(circuitDir, name + '.zkey'));
  // Trailing bytes leave all the verification-key sections intact. Both streams stay in memory.
  const substitute = Buffer.concat([original, Buffer.from([1])]);
  const trusted = await zKey.exportVerificationKey(original);
  assert.equal(v.hashValue(await zKey.exportVerificationKey(substitute)), v.hashValue(trusted));
  assert.equal(v.digest(original), pins.zkey);
  assert.notEqual(v.digest(substitute), pins.zkey);
  await assert.rejects(prove({ zkey: { source: substitute, sha256: pins.zkey } }), { message: 'Artifact digest mismatch' });
});
test('digest-only descriptors resolve both default member_gate artifacts and produce a verifiable proof', {
  skip: skipLocalCircuits,
}, async () => {
  const result = await prove({});
  assert.equal(result.nullifier, vectors.memberGate.nullifier);
  assert.equal(result.merkleTreeRoot, keys.commitmentRoot);
  assert.equal(
    await groth16.verify(
      vectors.vkeys.member_gate,
      [result.merkleTreeRoot, result.nullifier, result.message, result.scope],
      unpackCompactProof(result.proof),
    ),
    true,
  );
});
test('two ban overflow chunks reuse each verified artifact and verify against their own public inputs', {
  skip: skipLocalCircuits,
}, async () => {
  const reads = new Map();
  const circuitDir = process.env.PROXENY_V2_CIRCUITS ?? 'circuits/build';
  const paths = { wasm: 'ban_chunk_gate_js/ban_chunk_gate.wasm', zkey: 'ban_chunk_gate.zkey' };
  const chunkDescriptors = Object.fromEntries(Object.entries(paths).map(([kind, source]) =>
    [kind, { source: 'https://fixture.invalid/' + source, sha256: v.DEFAULT_ARTIFACT_MANIFEST.ban_chunk_gate[kind] }]));
  const banEntries = vectors.bans[3].entries.slice(0, 49).map(pair => pair.map(BigInt));
  const proof = await v.proveJoinGate({ deploymentId: d, epoch: e, entropy, admissionLeafHash: BigInt(keys.directoryId),
    admissionTreeLeaves: keys.directoryMembers, linkNonce: BigInt(inputs.joinLinkNonce), banEntries, artifacts: {
      ban_chunk_gate: chunkDescriptors, async fetch(path) {
        // Explicit HTTP sources below exercise the browser fetch hook. Other
        // circuits use the default local source, including a configured directory.
        const file = String(path).replace('https://fixture.invalid/', '');
        reads.set(file, (reads.get(file) ?? 0) + 1);
        return new Response(await readFile(Object.values(paths).includes(file) ? join(circuitDir, file) : path));
      },
    } });
  assert.deepEqual(proof.ban_chunks.map(c => c.chunk_index), ['1', '2']);
  for (const file of Object.values(paths)) assert.equal(reads.get(file), 1);
  const [, chunks] = v.packBanChunks(banEntries);
  for (const [i, chunk] of proof.ban_chunks.entries()) {
    assert.deepEqual(chunk.entries, chunks[i].map(pair => pair.map(String)));
    const signals = [keys.dHash, proof.link_tag_l, ...chunk.entries.map(pair => pair[0]), ...chunk.entries.map(pair => pair[1])];
    assert.equal(await groth16.verify(vectors.vkeys.ban_chunk_gate, signals, unpackCompactProof(chunk.proof)), true);
  }
});
