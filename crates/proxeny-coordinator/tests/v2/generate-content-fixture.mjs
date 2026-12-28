// Regenerate from the repository root with the existing public interop proving artifacts.
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import { curves, groth16 } from 'snarkjs';
import { inputs, hierarchy, compactProof } from '../../../../interop/v2/fixtures.mjs';
import { deriveEpochCommitment, deriveMemberNullifier, signalScalar } from '../../../../sdk/v2/index.mjs';

const keys = hierarchy(inputs);
const tree = new LeanIMT((a, b) => poseidon2([a, b]), keys.commitmentMembers.map(BigInt));
const wasm = 'circuits/build/member_gate_js/member_gate.wasm';
const zkey = 'circuits/build/member_gate.zkey';

async function submission(kind, index, size, seq) {
  const id = index.toString(16).padStart(64, '0');
  const scope = signalScalar(['proxeny-content-scope-v2', inputs.deployment, '42', kind, id]);
  const rootSecret = seq === 8 ? keys.rootS : 1001n;
  const [skE, commitment] = deriveEpochCommitment(keys.dHash, rootSecret, 42);
  const leafIndex = keys.commitmentMembers.findIndex(m => BigInt(m) === commitment);
  const merkle = tree.generateProof(leafIndex);
  const siblings = [...merkle.siblings];
  while (siblings.length < 16) siblings.push(0n);
  const nullifier = deriveMemberNullifier(scope, skE);
  const ciphertextDigest = createHash('sha256').update(Buffer.alloc(size, 7)).digest('hex');
  const message = signalScalar([
    'proxeny-content-v2', inputs.deployment, '42', kind, id, null,
    ciphertextDigest, String(seq), String(tree.root), String(nullifier),
  ]);
  const { proof, publicSignals } = await groth16.fullProve(
    {
      merkle_tree_root: tree.root,
      nullifier,
      message,
      scope,
      sk_e: skE,
      depth: BigInt(merkle.siblings.length),
      index: BigInt(merkle.index),
      siblings,
    },
    wasm,
    zkey,
  );
  if (publicSignals[1] !== String(nullifier)) throw Error('unexpected scope nullifier');
  return { id, size, nullifier: String(nullifier), proof: compactProof(proof) };
}

const curve = await curves.getCurveFromName('bn128');
try {
  const posts = [];
  for (let i = 0; i < 552; i++) {
    posts.push(await submission('post', i + 1, i % 64 === 0 ? 3500 : 15500, 8));
  }
  const polls = [];
  for (let i = 0; i < 10; i++) {
    polls.push(await submission('poll', i + 1, 32, i === 9 ? 9 : 8));
  }
  await writeFile('crates/proxeny-coordinator/tests/fixtures/v2-content.json',
    JSON.stringify({ posts, polls }, null, 2) + '\n');
} finally {
  await curve.terminate();
}
process.exit(0);
