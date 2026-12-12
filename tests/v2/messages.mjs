import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { BoardRejectReason } from '../../pwa/v2/board.mjs';
import {
  deriveDmThreadHash,
  DmOp,
  openAndVerifyDirectMessage,
  projectDmConversations,
  sealDirectMessage,
} from '../../pwa/v2/messages.mjs';
import { d, e, fill } from './fixtures.mjs';

function makeActor(seedByte, kemByte, claimSeq, handle) {
  const seed = fill(32, seedByte);
  const pk = ed25519.getPublicKey(seed);
  const kem = xwing.keygen(fill(32, kemByte));
  return {
    seed,
    pk,
    pkHex: bytesToHex(pk),
    kem,
    claimSeq: String(claimSeq),
    handle,
  };
}

test('dual-recipient X-Wing direct messages verify sender/recipient, reject eavesdroppers/forged deletes, and project conversations', async () => {
  const alice = makeActor(11, 41, 10, 'alice');
  const bob = makeActor(22, 42, 11, 'bob');
  const carol = makeActor(33, 43, 12, 'carol');

  const protocolState = {
    claims: new Map([
      [10n, { epoch: e, slot: 0, pk: alice.pkHex }],
      [11n, { epoch: e, slot: 0, pk: bob.pkHex }],
      [12n, { epoch: e, slot: 0, pk: carol.pkHex }],
    ]),
  };
  const resolvedHandles = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 20n, ownerClaimSeq: 10n, personaPk: alice.pk }],
      ['bob', { status: 'active', ownerNameSeq: 21n, ownerClaimSeq: 11n, personaPk: bob.pk }],
      ['carol', { status: 'active', ownerNameSeq: 22n, ownerClaimSeq: 12n, personaPk: carol.pk }],
    ]),
  };

  // Thread hash is order-independent between Alice and Bob.
  const threadAB = deriveDmThreadHash(d, e, alice.pkHex, bob.pkHex);
  assert.equal(threadAB, deriveDmThreadHash(d, e, bob.pkHex, alice.pkHex));
  assert.notEqual(threadAB, deriveDmThreadHash(d, e, alice.pkHex, carol.pkHex));

  const msgId1 = '11'.repeat(32);
  const ct1 = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: msgId1,
    threadHash: threadAB,
    op: DmOp.Message,
    body: 'Hey Bob, meet at 5pm?',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const raw1 = {
    object_id: msgId1,
    target_hash: threadAB,
    created_at: 1000,
    ciphertext: bytesToHex(ct1),
  };

  // Both recipient (Bob) AND sender (Alice, e.g. on restored device) decrypt and verify cleanly!
  const bobView = await openAndVerifyDirectMessage({
    rawItem: raw1,
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(bobView.ok, true);
  assert.equal(bobView.item.senderHandle, 'alice');
  assert.equal(bobView.item.recipientHandle, 'bob');
  assert.equal(bobView.item.body, 'Hey Bob, meet at 5pm?');

  const aliceView = await openAndVerifyDirectMessage({
    rawItem: raw1,
    viewerKemSecretKey: alice.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(aliceView.ok, true);
  assert.equal(aliceView.item.body, 'Hey Bob, meet at 5pm?');

  // Negative 1: Third-party eavesdropper Carol MUST fail closed with DecryptFailed.
  const carolView = await openAndVerifyDirectMessage({
    rawItem: raw1,
    viewerKemSecretKey: carol.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(carolView.ok, false);
  assert.equal(carolView.reason, BoardRejectReason.DecryptFailed);

  // Negative 2: Forged sender signature (Bob signs pretending to be Alice's claimSeq 10) MUST fail closed.
  const forgedSigCt = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: bob.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '22'.repeat(32),
    threadHash: threadAB,
    op: DmOp.Message,
    body: 'Spoofed from Alice',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: bob.seed,
  });
  const forgedSigRes = await openAndVerifyDirectMessage({
    rawItem: { object_id: '22'.repeat(32), target_hash: threadAB, created_at: 1010, ciphertext: bytesToHex(forgedSigCt) },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forgedSigRes.ok, false);
  assert.equal(forgedSigRes.reason, BoardRejectReason.InvalidAuthorSig);

  // Negative 3: Mismatched threadHash (envelope encrypted under wrong threadHash) MUST fail closed.
  const wrongThread = deriveDmThreadHash(d, e, alice.pkHex, carol.pkHex);
  const wrongThreadCt = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '33'.repeat(32),
    threadHash: wrongThread,
    op: DmOp.Message,
    body: 'Wrong thread binding',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const wrongThreadRes = await openAndVerifyDirectMessage({
    rawItem: { object_id: '33'.repeat(32), target_hash: wrongThread, created_at: 1020, ciphertext: bytesToHex(wrongThreadCt) },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongThreadRes.ok, false);
  assert.equal(wrongThreadRes.reason, BoardRejectReason.InvalidPayload);

  // Conversation projection: sender-only delete enforcement + set-aside filtering.
  const bobReply = {
    objectId: '44'.repeat(32),
    threadHash: threadAB,
    createdAt: 1030,
    op: DmOp.Message,
    body: 'Sounds good!',
    targetMessageId: null,
    senderClaimSeq: bob.claimSeq,
    recipientClaimSeq: alice.claimSeq,
    senderPkHex: bob.pkHex,
    recipientPkHex: alice.pkHex,
    senderHandle: 'bob',
    recipientHandle: 'alice',
  };
  // Bob tries to delete Alice's message -> MUST be ignored!
  const forgedDelete = {
    objectId: '55'.repeat(32),
    threadHash: threadAB,
    createdAt: 1040,
    op: DmOp.DeleteMessage,
    body: '',
    targetMessageId: msgId1,
    senderClaimSeq: bob.claimSeq,
    recipientClaimSeq: alice.claimSeq,
    senderPkHex: bob.pkHex,
    recipientPkHex: alice.pkHex,
    senderHandle: 'bob',
    recipientHandle: 'alice',
  };
  // Bob legitimately deletes his own reply.
  const ownDelete = {
    objectId: '66'.repeat(32),
    threadHash: threadAB,
    createdAt: 1050,
    op: DmOp.DeleteMessage,
    body: '',
    targetMessageId: bobReply.objectId,
    senderClaimSeq: bob.claimSeq,
    recipientClaimSeq: alice.claimSeq,
    senderPkHex: bob.pkHex,
    recipientPkHex: alice.pkHex,
    senderHandle: 'bob',
    recipientHandle: 'alice',
  };

  const projected = projectDmConversations({
    items: [aliceView.item, bobReply, forgedDelete, ownDelete],
    viewerPkHex: alice.pkHex,
  });
  assert.equal(projected.conversations.length, 1);
  assert.equal(projected.conversations[0].messages[0].deleted, false, 'Forged delete by peer must be ignored');
  assert.equal(projected.conversations[0].messages[1].deleted, true, 'Own delete must take effect');

  // Set-aside filtering hides ignored peer unless showIgnored === true.
  const hiddenIgnored = projectDmConversations({
    items: [aliceView.item],
    viewerPkHex: alice.pkHex,
    ignoredPks: new Set([bob.pkHex]),
    showIgnored: false,
  });
  assert.equal(hiddenIgnored.conversations.length, 0);
  assert.equal(hiddenIgnored.ignoredCount, 1);
  const shownIgnored = projectDmConversations({
    items: [aliceView.item],
    viewerPkHex: alice.pkHex,
    ignoredPks: new Set([bob.pkHex]),
    showIgnored: true,
  });
  assert.equal(shownIgnored.conversations.length, 1);
  assert.equal(shownIgnored.conversations[0].ignored, true);

  // Multi-byte UTF-8 DM exceeding 32 KiB wire cap MUST fail cleanly before POSTing!
  await assert.rejects(
    () => sealDirectMessage({
      recipientKemPub: bob.kem.publicKey,
      senderKemPub: alice.kem.publicKey,
      deploymentId: d,
      epoch: e,
      objectId: '77'.repeat(32),
      threadHash: threadAB,
      op: DmOp.Message,
      body: '世'.repeat(4000),
      senderClaimSeq: alice.claimSeq,
      recipientClaimSeq: bob.claimSeq,
      personaSeed: alice.seed,
    }),
    /maximum encrypted wire size/u,
  );
});
