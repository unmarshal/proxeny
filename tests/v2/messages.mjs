import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { BoardRejectReason } from '../../pwa/v2/board.mjs';
import {
  deriveDmThreadHash,
  DmEnvelopeVersion,
  DmOp,
  generateDmTargetHash,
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

  // Local thread hash is order-independent between Alice and Bob, while wire target_hash values are fresh random per DM.
  const threadAB = deriveDmThreadHash(d, e, alice.pkHex, bob.pkHex);
  assert.equal(threadAB, deriveDmThreadHash(d, e, bob.pkHex, alice.pkHex));
  assert.notEqual(threadAB, deriveDmThreadHash(d, e, alice.pkHex, carol.pkHex));

  const wireTarget1 = generateDmTargetHash();
  const wireTarget2 = generateDmTargetHash();
  assert.notEqual(wireTarget1, wireTarget2, 'Each v2 DM MUST use an independent random wire target_hash');
  assert.notEqual(wireTarget1, threadAB, 'v2 DM wire target_hash MUST NOT leak deterministic threadHash');

  const msgId1 = '11'.repeat(32);
  const ct1 = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: msgId1,
    targetHash: wireTarget1,
    op: DmOp.Message,
    body: 'Hey Bob, meet at 5pm?',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const raw1 = {
    object_id: msgId1,
    target_hash: wireTarget1,
    created_at: 1000,
    ciphertext: bytesToHex(ct1),
  };

  // Both recipient (Bob) AND sender (Alice, e.g. on restored device) decrypt and verify cleanly,
  // deriving the canonical local threadHash without leaking it on the wire!
  const bobView = await openAndVerifyDirectMessage({
    rawItem: raw1,
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(bobView.ok, true);
  assert.equal(bobView.item.threadHash, threadAB);
  assert.equal(bobView.item.wireTargetHash, wireTarget1);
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
  assert.equal(aliceView.item.threadHash, threadAB);
  assert.equal(aliceView.item.body, 'Hey Bob, meet at 5pm?');

  // A second DM from Bob with an unrelated random target_hash groups into the SAME local conversation!
  const msgId2 = '44'.repeat(32);
  const ct2 = await sealDirectMessage({
    recipientKemPub: alice.kem.publicKey,
    senderKemPub: bob.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: msgId2,
    targetHash: wireTarget2,
    op: DmOp.Message,
    body: 'Sounds good!',
    senderClaimSeq: bob.claimSeq,
    recipientClaimSeq: alice.claimSeq,
    personaSeed: bob.seed,
  });
  const bobReplyOpen = await openAndVerifyDirectMessage({
    rawItem: { object_id: msgId2, target_hash: wireTarget2, created_at: 1030, ciphertext: bytesToHex(ct2) },
    viewerKemSecretKey: alice.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(bobReplyOpen.ok, true);
  assert.equal(bobReplyOpen.item.threadHash, threadAB);
  assert.equal(bobReplyOpen.item.wireTargetHash, wireTarget2);

  // Negative 0: Tampering rawItem.target_hash on a v2 DM MUST fail closed (bound into wrap KDF/AAD & payload AAD).
  const tamperedTargetRes = await openAndVerifyDirectMessage({
    rawItem: { ...raw1, target_hash: wireTarget2 },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(tamperedTargetRes.ok, false);
  assert.equal(tamperedTargetRes.reason, BoardRejectReason.DecryptFailed);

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
    targetHash: wireTarget1,
    op: DmOp.Message,
    body: 'Spoofed from Alice',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: bob.seed,
  });
  const forgedSigRes = await openAndVerifyDirectMessage({
    rawItem: { object_id: '22'.repeat(32), target_hash: wireTarget1, created_at: 1010, ciphertext: bytesToHex(forgedSigCt) },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forgedSigRes.ok, false);
  assert.equal(forgedSigRes.reason, BoardRejectReason.InvalidAuthorSig);

  // Backward-compatibility + Negative 3: Legacy v1 DMs still decrypt when target_hash matches threadAB,
  // and MUST fail closed if sealed under the wrong threadHash.
  const legacyV1OkCt = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '30'.repeat(32),
    targetHash: threadAB,
    version: DmEnvelopeVersion.LegacyDeterministic,
    op: DmOp.Message,
    body: 'Legacy v1 hello',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const legacyV1Ok = await openAndVerifyDirectMessage({
    rawItem: { object_id: '30'.repeat(32), target_hash: threadAB, created_at: 990, ciphertext: bytesToHex(legacyV1OkCt) },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(legacyV1Ok.ok, true);
  assert.equal(legacyV1Ok.item.threadHash, threadAB);

  const wrongThread = deriveDmThreadHash(d, e, alice.pkHex, carol.pkHex);
  const wrongThreadCt = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '33'.repeat(32),
    targetHash: wrongThread,
    version: DmEnvelopeVersion.LegacyDeterministic,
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

  // Conversation projection: groups two random-target_hash v2 DMs into one thread,
  // enforces sender-only deletes, and filters set-aside conversations.
  const bobReply = bobReplyOpen.item;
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

  // Negative 4: v2 opaque DM MUST reject wireTargetHash === canonicalThreadHash AND reject omitting targetHash!
  await assert.rejects(
    () => sealDirectMessage({
      recipientKemPub: bob.kem.publicKey,
      senderKemPub: alice.kem.publicKey,
      deploymentId: d,
      epoch: e,
      objectId: '76'.repeat(32),
      threadHash: threadAB,
      op: DmOp.Message,
      body: 'Missing explicit targetHash on v2',
      senderClaimSeq: alice.claimSeq,
      recipientClaimSeq: bob.claimSeq,
      personaSeed: alice.seed,
    }),
    /targetHash must be 32-byte hex/u,
  );
  const leakedDeterministicV2Ct = await sealDirectMessage({
    recipientKemPub: bob.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '75'.repeat(32),
    targetHash: threadAB,
    op: DmOp.Message,
    body: 'Deterministic targetHash in v2 envelope',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const leakedV2Res = await openAndVerifyDirectMessage({
    rawItem: { object_id: '75'.repeat(32), target_hash: threadAB, created_at: 1025, ciphertext: bytesToHex(leakedDeterministicV2Ct) },
    viewerKemSecretKey: bob.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(leakedV2Res.ok, false);
  assert.equal(leakedV2Res.reason, BoardRejectReason.InvalidPayload);

  // Negative 5: Cross-recipient misfiling (Alice wraps recipientSlot to Carol while signing recipientClaimSeq=Bob)
  // MUST be discarded by projectDmConversations for Carol.
  const misfiledCt = await sealDirectMessage({
    recipientKemPub: carol.kem.publicKey,
    senderKemPub: alice.kem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: '74'.repeat(32),
    targetHash: wireTarget1,
    op: DmOp.Message,
    body: 'Misfiled to Carol',
    senderClaimSeq: alice.claimSeq,
    recipientClaimSeq: bob.claimSeq,
    personaSeed: alice.seed,
  });
  const carolOpenedMisfiled = await openAndVerifyDirectMessage({
    rawItem: { object_id: '74'.repeat(32), target_hash: wireTarget1, created_at: 1026, ciphertext: bytesToHex(misfiledCt) },
    viewerKemSecretKey: carol.kem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(carolOpenedMisfiled.ok, true);
  const carolProjected = projectDmConversations({
    items: [carolOpenedMisfiled.item],
    viewerPkHex: carol.pkHex,
  });
  assert.equal(carolProjected.conversations.length, 0, 'Cross-recipient misfiled DM must be dropped for non-party Carol');

  // Multi-byte UTF-8 DM exceeding 32 KiB wire cap MUST fail cleanly before POSTing!
  await assert.rejects(
    () => sealDirectMessage({
      recipientKemPub: bob.kem.publicKey,
      senderKemPub: alice.kem.publicKey,
      deploymentId: d,
      epoch: e,
      objectId: '77'.repeat(32),
      targetHash: wireTarget1,
      op: DmOp.Message,
      body: '世'.repeat(4000),
      senderClaimSeq: alice.claimSeq,
      recipientClaimSeq: bob.claimSeq,
      personaSeed: alice.seed,
    }),
    /maximum encrypted wire size/u,
  );
});
