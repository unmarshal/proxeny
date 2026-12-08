import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { groth16, zKey } from 'snarkjs';
import { verifyProof } from '@semaphore-protocol/proof';
import * as v from '../../sdk/v2/index.mjs';
import { d, e, inputs, keys, vectors } from './fixtures.mjs';

after(v.terminateProver);
const entropy = v.wireHex(inputs.entropy);
const semaphore = { deploymentId: d, epoch: e, entropy, enrollmentMembers: keys.commitmentMembers,
  message: '1234567', scope: '7654321' };
const name = 'semaphore-16';
const pins = v.DEFAULT_ARTIFACT_MANIFEST[name];
const descriptors = { wasm: { sha256: pins.wasm }, zkey: { sha256: pins.zkey } };
const prove = overrides => v.proveSemaphoreMember({ ...semaphore, artifacts: { [name]: { ...descriptors, ...overrides } } });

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
test('a different zkey byte stream with the same exported verification key fails its pin', async () => {
  const original = await readFile(join(process.env.PROXENY_ZK_ARTIFACTS ?? 'pwa/artifacts', name + '.zkey'));
  // Trailing bytes leave all the verification-key sections intact. Both streams stay in memory.
  const substitute = Buffer.concat([original, Buffer.from([1])]);
  const trusted = await zKey.exportVerificationKey(original);
  assert.equal(v.hashValue(await zKey.exportVerificationKey(substitute)), v.hashValue(trusted));
  assert.equal(v.digest(original), pins.zkey);
  assert.notEqual(v.digest(substitute), pins.zkey);
  await assert.rejects(prove({ zkey: { source: substitute, sha256: pins.zkey } }), { message: 'Artifact digest mismatch' });
});
test('digest-only descriptors resolve both default Semaphore artifacts and produce a verifiable proof', async () => {
  const result = await prove({});
  assert.equal(result.nullifier, vectors.semaphore.nullifier);
  assert.equal(result.merkleTreeRoot, keys.commitmentRoot);
  assert.equal(await verifyProof(result), true);
});
test('two ban overflow chunks reuse each verified artifact and verify against their own public inputs', {
  skip: process.env.PROXENY_SKIP_LOCAL_CIRCUITS === '1' && 'local circuits excluded',
}, async () => {
  const reads = new Map();
  const circuitDir = process.env.PROXENY_V2_CIRCUITS ?? 'circuits/build';
  const paths = { wasm: 'ban_chunk_gate_js/ban_chunk_gate.wasm', zkey: 'ban_chunk_gate.zkey' };
  const descriptors = Object.fromEntries(Object.entries(paths).map(([kind, source]) =>
    [kind, { source: 'https://fixture.invalid/' + source, sha256: v.DEFAULT_ARTIFACT_MANIFEST.ban_chunk_gate[kind] }]));
  const banEntries = vectors.bans[3].entries.slice(0, 49).map(pair => pair.map(BigInt));
  const proof = await v.proveJoinGate({ deploymentId: d, epoch: e, entropy, admissionLeafHash: BigInt(keys.directoryId),
    admissionTreeLeaves: keys.directoryMembers, linkNonce: BigInt(inputs.joinLinkNonce), banEntries, artifacts: {
      ban_chunk_gate: descriptors, async fetch(path) {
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
    const [ax, ay, bx, bx1, by, by1, cx, cy] = chunk.proof.match(/.{64}/gu).map(n => BigInt('0x' + n).toString());
    assert.equal(await groth16.verify(vectors.vkeys.ban_chunk_gate, signals, { protocol: 'groth16', curve: 'bn128',
      pi_a: [ax, ay, '1'], pi_b: [[bx, bx1], [by, by1], ['1', '0']], pi_c: [cx, cy, '1'] }), true);
  }
});
