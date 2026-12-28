import assert from 'node:assert/strict';
import test from 'node:test';
import * as snarkjs from 'snarkjs';
import * as v from '../../sdk/v2/index.mjs';
import { d, e, inputs, keys, vectors } from './fixtures.mjs';

const entropy = v.wireHex(inputs.entropy);
const skipLocalCircuits = process.env.PROXENY_SKIP_LOCAL_CIRCUITS === '1';
const options = { entropy, deploymentId: d, epoch: e, enrollmentMembers: keys.commitmentMembers, scope: '7654321', message: '1234567' };
async function memberProofOrStub(opts) {
  if (!skipLocalCircuits) return v.proveMemberGate(opts);
  const scope = BigInt(opts.scope);
  const nullifier = String(v.deriveMemberNullifier(scope, BigInt(keys.secretScalar)));
  return {
    merkleTreeRoot: keys.commitmentRoot,
    nullifier,
    message: String(opts.message),
    scope: String(opts.scope),
    proof: vectors.memberGate.proof,
  };
}
for (const [idx, label] of [[0, 'merkle_tree_root'], [1, 'nullifier'], [2, 'message'], [3, 'scope']]) {
  test(`proveMemberGate checks public signal ${label} returned by snarkjs before emitting proof`, {
    skip: skipLocalCircuits && 'local circuits excluded',
  }, async t => {
    const realFullProve = snarkjs.groth16.fullProve;
    t.mock.module('snarkjs', {
      exports: {
        ...snarkjs,
        groth16: {
          ...snarkjs.groth16,
          async fullProve(...args) {
            const out = await realFullProve(...args);
            const bad = [...out.publicSignals];
            bad[idx] = '0';
            return { ...out, publicSignals: bad };
          },
        },
      },
    });
    const prover = await import('../../sdk/v2/prover.mjs?signal=' + label);
    try {
      await assert.rejects(prover.proveMemberGate(options), { message: 'Unexpected member_gate public signals' });
    } finally {
      await prover.terminateProver();
    }
  });
}
test('postContent checks each proof signal against the signed statement before posting', async t => {
  let corrupt;
  const state = { deploymentId: d, epochRecord: () => ({ enrollmentMembers: keys.commitmentMembers, sealRoots: [BigInt(keys.commitmentRoot)] }) };
  t.mock.module('../../sdk/v2/prover.mjs', { exports: { proveJoinGate: v.proveJoinGate, proveClaimGate: v.proveClaimGate,
    async proveMemberGate(opts) {
      const proof = await memberProofOrStub(opts);
      return corrupt === undefined ? proof : { ...proof, [corrupt]: '0' };
    } } });
  const { postContent } = await import('../../sdk/v2/client.mjs?content-signals');
  try {
    for (corrupt of ['merkleTreeRoot', 'nullifier']) {
      await assert.rejects(postContent('board', { state, epoch: e, entropy, claimSeq: 4n, objectId: '11'.repeat(32),
        personaSeed: v.wireHex(inputs.personaSeed), ciphertext: Uint8Array.of(1),
        transport: { postContent() { assert.fail('Posted a mismatched proof'); } } }), { message: 'Unexpected content proof signals' });
    }
    // A successful post must never use the private signing seed as its public ID.
    corrupt = undefined;
    let submitted;
    const { objectId } = await postContent('board', { state, epoch: e, entropy, claimSeq: 4n,
      personaSeed: v.wireHex(inputs.personaSeed), ciphertext: Uint8Array.of(1), credential: {},
      transport: { postContent(_kind, body) { submitted = body; } } });
    assert.equal(submitted.object_id, objectId);
    assert.notEqual(objectId, inputs.personaSeed);
  } finally {
    await v.terminateProver();
  }
});
test('postAnonymousContent enforces kind, target, privacy, and proof signal guards', async t => {
  let corrupt;
  const state = { deploymentId: d, epochRecord: () => ({ enrollmentMembers: keys.commitmentMembers, sealRoots: [BigInt(keys.commitmentRoot)] }) };
  t.mock.module('../../sdk/v2/prover.mjs', { exports: { proveJoinGate: v.proveJoinGate, proveClaimGate: v.proveClaimGate,
    async proveMemberGate(opts) {
      const proof = await memberProofOrStub(opts);
      return corrupt === undefined ? proof : { ...proof, [corrupt]: '0' };
    } } });
  const { postAnonymousContent } = await import('../../sdk/v2/client.mjs?anon-content-signals');
  try {
    for (const badKind of ['comments', 'mailbox', 'polls']) {
      await assert.rejects(
        postAnonymousContent(badKind, { state, epoch: e, entropy, ciphertext: Uint8Array.of(1), transport: {} }),
        { message: 'Anonymous content not supported for this kind' },
      );
    }
    await assert.rejects(
      postAnonymousContent('board', { state, epoch: e, entropy, claimSeq: 4n, ciphertext: Uint8Array.of(1), transport: {} }),
      { message: 'Anonymous content must not receive claimSeq or personaSeed' },
    );
    await assert.rejects(
      postAnonymousContent('board', { state, epoch: e, entropy, personaSeed: v.wireHex(inputs.personaSeed), ciphertext: Uint8Array.of(1), transport: {} }),
      { message: 'Anonymous content must not receive claimSeq or personaSeed' },
    );
    await assert.rejects(
      postAnonymousContent('board', { state, epoch: e, entropy, targetHash: 'aa'.repeat(32), ciphertext: Uint8Array.of(1), transport: {} }),
      { message: 'Unexpected content target' },
    );
    await assert.rejects(
      postAnonymousContent('responses', { state, epoch: e, entropy, targetHash: null, ciphertext: Uint8Array.of(1), transport: {} }),
      { message: 'Missing content target' },
    );
    for (corrupt of ['merkleTreeRoot', 'nullifier']) {
      await assert.rejects(
        postAnonymousContent('board', {
          state,
          epoch: e,
          entropy,
          objectId: '11'.repeat(32),
          ciphertext: Uint8Array.of(1),
          transport: { postAnonymousContent() { assert.fail('Posted a mismatched anonymous proof'); } },
        }),
        { message: 'Unexpected content proof signals' },
      );
    }
    corrupt = undefined;
    let submittedKind;
    let submittedBody;
    const { objectId, anonSlot } = await postAnonymousContent('board', {
      state,
      epoch: e,
      entropy,
      ciphertext: Uint8Array.of(9, 8, 7),
      anonSlot: 7,
      credential: {},
      transport: {
        postAnonymousContent(kind, body) {
          submittedKind = kind;
          submittedBody = body;
        },
      },
    });
    assert.equal(submittedKind, 'board');
    assert.equal(submittedBody.object_id, objectId);
    assert.equal(submittedBody.target_hash, null);
    assert.equal(submittedBody.anon_slot, '7');
    assert.equal(anonSlot, 7);
    assert.equal('claim_seq' in submittedBody, false);
    assert.equal('persona_sig' in submittedBody, false);

    // Out-of-range anonSlot MUST fail closed before proving.
    await assert.rejects(
      postAnonymousContent('board', { state, epoch: e, entropy, anonSlot: 64, ciphertext: Uint8Array.of(1), transport: {} }),
      /out of range|Expected|RangeError/u,
    );

    // Exhausting all 64 slots via usedSlots MUST throw the exact budget message before proving.
    const allSlots = Array.from({ length: 64 }, (_, i) => i);
    await assert.rejects(
      postAnonymousContent('board', { state, epoch: e, entropy, usedSlots: allSlots, ciphertext: Uint8Array.of(1), transport: {} }),
      { message: 'Anonymous write limit reached for this term' },
    );

    // HTTP 409 MUST fail closed after a single attempt (never re-prove the same objectId under a second slot)
    // and attach err.anonSlot so callers can persist the burned slot without linking writes.
    const usedExceptOne = Array.from({ length: 63 }, (_, i) => i); // Only slot 63 is free.
    let attemptCount = 0;
    let conflictErr = null;
    try {
      await postAnonymousContent('board', {
        state,
        epoch: e,
        entropy,
        usedSlots: usedExceptOne,
        ciphertext: Uint8Array.of(5, 4, 3),
        credential: {},
        transport: {
          postAnonymousContent(_kind, body) {
            attemptCount += 1;
            assert.equal(body.anon_slot, '63');
            throw Object.assign(new Error('Conflict'), { status: 409 });
          },
        },
      });
      assert.fail('Expected 409 conflict to propagate without automatic retry');
    } catch (err) {
      conflictErr = err;
    }
    assert.equal(attemptCount, 1, 'postAnonymousContent must NEVER automatically retry a 409 under another slot');
    assert.equal(conflictErr.status, 409);
    assert.equal(conflictErr.anonSlot, 63);

    // onBeforeSend runs AFTER proof generation and BEFORE network send, failing closed if persistence fails
    // (so neither prover errors burn slots nor unrecorded slots reach the Coordinator).
    let beforeSendCalls = 0;
    let transportCalls = 0;
    await assert.rejects(
      postAnonymousContent('board', {
        state,
        epoch: e,
        entropy,
        anonSlot: 12,
        ciphertext: Uint8Array.of(5, 4, 3),
        credential: {},
        onBeforeSend: async ({ anonSlot: s }) => {
          beforeSendCalls += 1;
          assert.equal(s, 12);
          throw new Error('Could not persist anonymous write slot (fenced).');
        },
        transport: {
          postAnonymousContent() {
            transportCalls += 1;
          },
        },
      }),
      { message: 'Could not persist anonymous write slot (fenced).' },
    );
    assert.equal(beforeSendCalls, 1);
    assert.equal(transportCalls, 0, 'Transport MUST NOT be called when onBeforeSend fails closed');
  } finally {
    await v.terminateProver();
  }
});
test('joinEpoch supplies a fresh proof link nonce for each enrollment', async t => {
  const nonces = [];
  t.mock.module('../../sdk/v2/prover.mjs', { exports: { proveMemberGate: v.proveMemberGate, proveClaimGate: v.proveClaimGate,
    async proveJoinGate({ linkNonce }) { nonces.push(linkNonce); return { link_tag_l: '1' }; } } });
  const { joinEpoch } = await import('../../sdk/v2/client.mjs?join-nonce');
  const state = { deploymentId: d, epochRecord: () => ({ admissionTreeLeaves: keys.directoryMembers, frozenBans: [] }) };
  let draw = 0;
  t.mock.method(crypto, 'getRandomValues', bytes => bytes.fill(++draw));
  for (let i = 0; i < 2; i++) await joinEpoch({ state, epoch: e, entropy, credential: {}, transport: { joinEpoch() {} } });
  assert.deepEqual(nonces, [1, 2].map(n => v.randomLinkNonce(new Uint8Array(32).fill(n))));
});
test('claimPersona derives a deterministic personaSeed by default and reuses the same key across retries (M17)', async t => {
  const seenAuthKeys = [];
  t.mock.module('../../sdk/v2/prover.mjs', {
    exports: {
      proveMemberGate: v.proveMemberGate,
      proveJoinGate: v.proveJoinGate,
      async proveClaimGate({ personaPkField }) {
        return {
          claim_gate_inputs: {
            link_tag_l: '11',
            nullifier: '22',
            persona_tag: '33',
            tag_nonce: '44',
            merkle_root_e: '55',
            persona_pk_field: String(personaPkField),
          },
        };
      },
    },
  });
  const { claimPersona } = await import('../../sdk/v2/client.mjs?deterministic-persona-seed');
  const state = {
    deploymentId: d,
    epochRecord: () => ({ enrollmentMembers: keys.commitmentMembers, frozenBans: [] }),
  };
  let draw = 0;
  t.mock.method(crypto, 'getRandomValues', bytes => bytes.fill(++draw));
  const results = [];
  for (let i = 0; i < 2; i++) {
    results.push(await claimPersona({
      state,
      epoch: e,
      slot: 0,
      entropy,
      credential: { kind: 'read-token', token: new Uint8Array(32) },
      transport: {
        async claimPersona(_ep, _body, _cred, auth) {
          seenAuthKeys.push(auth.key);
          return { log_seq: '10' };
        },
      },
    }));
  }
  const expectedSeed = v.derivePersonaSeed(entropy, d, e, 0);
  assert.deepEqual(results[0].personaSeed, expectedSeed);
  assert.deepEqual(results[1].personaSeed, expectedSeed);
  assert.deepEqual(results[0].personaPk, results[1].personaPk);
  assert.deepEqual(seenAuthKeys[0], seenAuthKeys[1]);
});
