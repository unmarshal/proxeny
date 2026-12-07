// Regenerate from the repository root with the existing public interop proving artifacts.
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { Group } from '@semaphore-protocol/group';
import { generateProof, unpackGroth16Proof } from '@semaphore-protocol/proof';
import { poseidon2 } from 'poseidon-lite';
import { keccak256, toBeHex } from 'ethers';
import { inputs, hierarchy, compactProof } from '../../../../interop/v2/fixtures.mjs';
import { hashValue, semaphoreScalarAdapter } from '../../../../sdk/v2/index.mjs';

const keys = hierarchy(inputs);
const group = new Group(keys.commitmentMembers);
const signal = value => BigInt('0x' + hashValue(value)).toString();
const artifacts = { wasm: 'pwa/artifacts/semaphore-16.wasm', zkey: 'pwa/artifacts/semaphore-16.zkey' };
async function submission(kind, index, size, seq) {
  const id = index.toString(16).padStart(64, '0');
  const scope = signal(['proxeny-content-scope-v2', inputs.deployment, '42', kind, id]);
  const member = semaphoreScalarAdapter(keys.dHash, seq === 8 ? keys.rootS : 1001n, 42);
  const scopeHash = BigInt(keccak256(toBeHex(BigInt(scope), 32))) >> 8n;
  const nullifier = String(poseidon2([scopeHash, member.secretScalar]));
  const ciphertextDigest = createHash('sha256').update(Buffer.alloc(size, 7)).digest('hex');
  const message = signal(['proxeny-content-v2', inputs.deployment, '42', kind, id, null,
    ciphertextDigest, String(seq), String(group.root), nullifier]);
  const proof = await generateProof(member, group, message, scope, 16, artifacts);
  if (proof.nullifier !== nullifier) throw Error('unexpected scope nullifier');
  return { id, size, nullifier, proof: compactProof(unpackGroth16Proof(proof.points)) };
}

const posts = [];
for (let i = 0; i < 552; i++) {
  posts.push(await submission('post', i + 1, i % 64 === 0 ? 3500 : 15500, 8));
}
const polls = [];
for (let i = 0; i < 10; i++) {
  polls.push(await submission('poll', i + 1, 32, i === 9 ? 9 : 8));
}
await writeFile('crates/proxeny-coordinator/tests/fixtures/v2-content.json',
  JSON.stringify({posts, polls}, null, 2) + '\n');
process.exit(0);
