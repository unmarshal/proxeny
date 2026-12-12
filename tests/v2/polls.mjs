import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { BoardRejectReason } from '../../pwa/v2/board.mjs';
import {
  MAX_BALLOT_CIPHERTEXT_BYTES,
  normalizePollDefinition,
  openAndVerifyPollItem,
  openPollBallot,
  sealPollBallot,
  sealPollPayload,
  tallySealedPoll,
} from '../../pwa/v2/polls.mjs';
import { normalizeVaultRecord } from '../../pwa/v2/vault.mjs';
import { boardKey, d, e, fill, inputs } from './fixtures.mjs';

function makeActor(seedByte, claimSeq, handle) {
  const seed = fill(32, seedByte);
  const pk = ed25519.getPublicKey(seed);
  return {
    seed,
    pk,
    pkHex: bytesToHex(pk),
    claimSeq: String(claimSeq),
    handle,
  };
}

test('poll encryption, author signature verification, anonymous ballot encryption, and verified PollSeal tally fail closed', async () => {
  const alice = makeActor(11, 10, 'alice');
  const bob = makeActor(22, 11, 'bob');
  const pollId = 'aa'.repeat(32);
  const otherPollId = 'bb'.repeat(32);

  const protocolState = {
    claims: new Map([
      [10n, { epoch: e, slot: 0, pk: alice.pkHex }],
      [11n, { epoch: e, slot: 0, pk: bob.pkHex }],
    ]),
  };
  const resolvedHandles = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 20n, ownerClaimSeq: 10n, personaPk: alice.pk }],
    ]),
  };

  // Option count validation fails closed.
  assert.throws(() => normalizePollDefinition({ question: 'One?', options: ['Only one'] }), /between 2 and 12/);
  assert.throws(() => normalizePollDefinition({ question: '   ', options: ['A', 'B'] }), /question must be/);

  const pollCt = await sealPollPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    question: 'When should we meet?',
    options: ['Tuesday', 'Wednesday', 'Thursday'],
    authorClaimSeq: alice.claimSeq,
    personaSeed: alice.seed,
  });
  const rawPoll = {
    object_id: pollId,
    target_hash: null,
    created_at: 1700001000,
    visibility: 'visible',
    ciphertext: bytesToHex(pollCt),
  };

  const opened = await openAndVerifyPollItem({
    rawItem: rawPoll,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(opened.ok, true);
  assert.equal(opened.poll.authorHandle, 'alice');
  assert.deepEqual(opened.poll.options, ['Tuesday', 'Wednesday', 'Thursday']);

  // Negative 1: Cross-poll AAD transplant fails closed.
  const wrongId = await openAndVerifyPollItem({
    rawItem: { ...rawPoll, object_id: otherPollId },
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongId.ok, false);
  assert.equal(wrongId.reason, BoardRejectReason.DecryptFailed);

  // Negative 2: Forged poll author signature (Bob signs under Alice's claimSeq) fails closed.
  const forgedPollCt = await sealPollPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    question: 'Fake poll',
    options: ['Yes', 'No'],
    authorClaimSeq: alice.claimSeq,
    personaSeed: bob.seed,
  });
  const forgedRes = await openAndVerifyPollItem({
    rawItem: { ...rawPoll, ciphertext: bytesToHex(forgedPollCt) },
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.reason, BoardRejectReason.InvalidAuthorSig);

  // Anonymous ballots: encrypt choice indices, verify <= 256B, reject cross-poll transplant and out-of-range choice.
  await assert.rejects(() => sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    choiceIndex: 3,
    optionCount: 3,
  }), /Invalid poll choice index/);

  const ballot0 = await sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    choiceIndex: 0,
    optionCount: 3,
  });
  const ballot2a = await sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    choiceIndex: 2,
    optionCount: 3,
  });
  const ballot2b = await sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    choiceIndex: 2,
    optionCount: 3,
  });
  const wrongPollBallot = await sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId: otherPollId,
    choiceIndex: 1,
    optionCount: 3,
  });
  assert.ok(ballot0.length <= MAX_BALLOT_CIPHERTEXT_BYTES);

  // Cross-poll ballot transplant MUST fail closed.
  const crossPollOpen = await openPollBallot({
    encryptedChoice: wrongPollBallot,
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    optionCount: 3,
  });
  assert.equal(crossPollOpen.ok, false);

  // Out-of-range choice (encoded for 4 options, opened against 3-option poll) MUST be rejected.
  const outOfRangeBallot = await sealPollBallot({
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    choiceIndex: 3,
    optionCount: 4,
  });
  const outOfRangeOpen = await openPollBallot({
    encryptedChoice: outOfRangeBallot,
    boardKey,
    deploymentId: d,
    epoch: e,
    pollId,
    optionCount: 3,
  });
  assert.equal(outOfRangeOpen.ok, false);

  // Tally verified PollSeal ballots (accepts both base64 strings from WASM JSON summary and Uint8Array).
  const tally = await tallySealedPoll({
    poll: opened.poll,
    sealedVotes: [
      { encrypted_choice: encodeBase64(ballot0) },
      { encrypted_choice: encodeBase64(ballot2a) },
      { encrypted_choice: encodeBase64(ballot2b) },
      { encrypted_choice: encodeBase64(wrongPollBallot) },
      { encrypted_choice: encodeBase64(outOfRangeBallot) },
      { encrypted_choice: 'not-valid-base64!!!' },
    ],
    boardKey,
    deploymentId: d,
    epoch: e,
  });
  assert.equal(tally.totalValid, 3);
  assert.deepEqual(tally.counts, [1, 0, 2]);
  assert.equal(tally.ignoredCount, 3);

  // Vault votedPolls validation.
  const vRec = normalizeVaultRecord({
    version: 1,
    entropyHex: inputs.entropy,
    votedPolls: { [pollId.toUpperCase()]: 2 },
  });
  assert.deepEqual(vRec.votedPolls, { [pollId]: 2 });
  assert.throws(() => normalizeVaultRecord({
    version: 1,
    entropyHex: inputs.entropy,
    votedPolls: { [pollId]: -1 },
  }), /Invalid vault votedPolls entry/);

  // Fixed-size ballot padding: option 0 (1 digit) and option 11 (2 digits) MUST produce identical ciphertext lengths!
  const b0 = await sealPollBallot({ boardKey, deploymentId: d, epoch: e, pollId, choiceIndex: 0, optionCount: 12 });
  const b11 = await sealPollBallot({ boardKey, deploymentId: d, epoch: e, pollId, choiceIndex: 11, optionCount: 12 });
  assert.equal(b0.length, b11.length, 'Padded ballots must hide option index digit count');
  assert.equal(b0.length, 12 + 32 + 16);
  assert.equal((await openPollBallot({ encryptedChoice: b11, boardKey, deploymentId: d, epoch: e, pollId, optionCount: 12 })).choiceIndex, 11);

  // Poll modHidden MUST be derived strictly from verified protocolState.moderationLog (ignoring rawItem.visibility)
  const pollServerLies = await openAndVerifyPollItem({
    rawItem: { ...rawPoll, visibility: 'hidden' },
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: { claims: protocolState.claims, moderationLog: new Map() },
    resolvedHandles,
  });
  assert.equal(pollServerLies.ok, true);
  assert.equal(pollServerLies.poll.modHidden, false);
  const pollLogHidden = await openAndVerifyPollItem({
    rawItem: { ...rawPoll, visibility: 'visible' },
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: {
      claims: protocolState.claims,
      moderationLog: new Map([
        [70n, { kind: 'HideObject', epoch: String(e), object_kind: 'Poll', object_id: pollId, reason: 'off-topic' }],
      ]),
    },
    resolvedHandles,
  });
  assert.equal(pollLogHidden.ok, true);
  assert.equal(pollLogHidden.poll.modHidden, true);
});
