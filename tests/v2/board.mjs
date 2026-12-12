import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import {
  assertLinksAllowed,
  cleanTrackingParamsInText,
  ComposerLinkStatus,
  findLinks,
  inspectComposerFields,
  LinkFlag,
  LinkPolicy,
  LinkSurface,
} from '../../sdk/v2/links.mjs';
import {
  BoardContentKind,
  BoardOp,
  BoardRejectReason,
  BoardVisibility,
  deriveAnonEditKeypair,
  deriveAnonReplyKemKeypair,
  hasDisallowedLink,
  nextOutlineIndex,
  openAndVerifyBoardItem,
  openAndVerifyPrivateReply,
  PostingPolicy,
  projectBoardThreads,
  sealBoardPayload,
  sealPrivateReply,
} from '../../pwa/v2/board.mjs';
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

test('board payload encryption, strict Ed25519 author verification, and AAD binding fail closed', async () => {
  const alice = makeActor(11, 10, 'alice');
  const bob = makeActor(22, 11, 'bob');
  const postId = 'aa'.repeat(32);

  const protocolState = {
    claims: new Map([
      [10n, { epoch: e, slot: 0, pk: alice.pkHex }],
      [11n, { epoch: e, slot: 0, pk: bob.pkHex }],
      [12n, { epoch: e + 1n, slot: 0, pk: bob.pkHex }],
    ]),
  };
  const resolvedHandles = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 20n, ownerClaimSeq: 10n, personaPk: alice.pk }],
      ['bob', { status: 'active', ownerNameSeq: 21n, ownerClaimSeq: 11n, personaPk: bob.pk }],
    ]),
  };

  const ctBytes = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Board,
    objectId: postId,
    targetHash: null,
    op: BoardOp.CreatePost,
    fields: { subject: 'Hello v2', body: 'Encrypted body text', category: 'General' },
    authorClaimSeq: alice.claimSeq,
    personaSeed: alice.seed,
  });

  const rawItem = {
    object_id: postId,
    target_hash: null,
    created_at: 1700000000,
    visibility: 'visible',
    ciphertext: bytesToHex(ctBytes),
  };

  // Valid roundtrip resolves verified @alice.
  const ok = await openAndVerifyBoardItem({
    rawItem,
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.item.authorHandle, 'alice');
  assert.equal(ok.item.fields.subject, 'Hello v2');
  assert.equal(ok.item.fields.body, 'Encrypted body text');

  // Negative 1: Cross-object AAD transplant MUST fail closed with DecryptFailed.
  const wrongObjectId = await openAndVerifyBoardItem({
    rawItem: { ...rawItem, object_id: 'bb'.repeat(32) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongObjectId.ok, false);
  assert.equal(wrongObjectId.reason, BoardRejectReason.DecryptFailed);

  // Negative 2: Cross-kind AAD transplant (Board -> Comments) MUST fail closed.
  const wrongKind = await openAndVerifyBoardItem({
    rawItem,
    kind: BoardContentKind.Comments,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongKind.ok, false);
  assert.equal(wrongKind.reason, BoardRejectReason.DecryptFailed);

  // Negative 3: Cross-epoch / wrong boardKey MUST fail closed.
  const wrongKey = await openAndVerifyBoardItem({
    rawItem,
    kind: BoardContentKind.Board,
    boardKey: fill(32, 99),
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.reason, BoardRejectReason.DecryptFailed);

  // Negative 4: Bob tries to impersonate Alice (sets authorClaimSeq = Alice's 10, signs with Bob's key!).
  const forgedSigCt = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Board,
    objectId: postId,
    targetHash: null,
    op: BoardOp.CreatePost,
    fields: { subject: 'Spoofed', body: 'Fake Alice post', category: 'General' },
    authorClaimSeq: alice.claimSeq,
    personaSeed: bob.seed,
  });
  const forgedRes = await openAndVerifyBoardItem({
    rawItem: { ...rawItem, ciphertext: bytesToHex(forgedSigCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.reason, BoardRejectReason.InvalidAuthorSig);

  // Negative 5: Unknown or wrong-epoch authorClaimSeq MUST fail closed with UnknownAuthorClaim.
  const wrongEpochCt = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Board,
    objectId: postId,
    targetHash: null,
    op: BoardOp.CreatePost,
    fields: { subject: 'Wrong epoch', body: 'Claim from another epoch', category: 'General' },
    authorClaimSeq: '12',
    personaSeed: bob.seed,
  });
  const wrongEpochRes = await openAndVerifyBoardItem({
    rawItem: { ...rawItem, ciphertext: bytesToHex(wrongEpochCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongEpochRes.ok, false);
  assert.equal(wrongEpochRes.reason, BoardRejectReason.UnknownAuthorClaim);

  // Negative 6: Link policy guardrail.
  assert.equal(hasDisallowedLink('Check https://example.com/foo', 'disallow'), true);
  assert.equal(hasDisallowedLink('Check https://example.com/foo', 'plain'), false);
  assert.equal(hasDisallowedLink('No links here', 'disallow'), false);

  // Vault mutedPks normalization & validation.
  const vRec = normalizeVaultRecord({
    version: 1,
    entropyHex: inputs.entropy,
    backedUp: true,
    boardKeys: {},
    handle: 'alice',
    handleClaimSeq: '10',
    mutedPks: [bob.pkHex.toUpperCase(), bob.pkHex],
  });
  assert.deepEqual(vRec.mutedPks, [bob.pkHex]);
  assert.throws(() => normalizeVaultRecord({
    version: 1,
    entropyHex: inputs.entropy,
    mutedPks: ['not-hex'],
  }), /Invalid vault mutedPks entry/);
});

test('projectBoardThreads enforces author-only edit/delete, nested replies, mod hide, local mute, and category filter', () => {
  const alice = makeActor(11, 10, 'alice');
  const bob = makeActor(22, 11, 'bob');
  const p1 = '11'.repeat(32);
  const p2 = '22'.repeat(32);
  const c1 = '33'.repeat(32);
  const c2 = '44'.repeat(32);
  const cOrphan = '55'.repeat(32);

  const postItems = [
    {
      objectId: p1,
      targetHash: null,
      createdAt: 100,
      modHidden: false,
      op: BoardOp.CreatePost,
      fields: { subject: 'First post', body: 'Original', category: 'General' },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
    // Bob attempts a forged EditPost AFTER Alice's edit and a forged DeletePost -> BOTH MUST be ignored!
    {
      objectId: 'a1'.repeat(32),
      targetHash: null,
      createdAt: 125,
      modHidden: false,
      op: BoardOp.EditPost,
      fields: { targetObjectId: p1, subject: 'Hacked', body: 'Hacked', category: 'General' },
      authorClaimSeq: bob.claimSeq,
      authorPkHex: bob.pkHex,
      authorHandle: 'bob',
    },
    {
      objectId: 'a2'.repeat(32),
      targetHash: null,
      createdAt: 115,
      modHidden: false,
      op: BoardOp.DeletePost,
      fields: { targetObjectId: p1 },
      authorClaimSeq: bob.claimSeq,
      authorPkHex: bob.pkHex,
      authorHandle: 'bob',
    },
    // Alice legitimately edits her own post.
    {
      objectId: 'a3'.repeat(32),
      targetHash: null,
      createdAt: 120,
      modHidden: false,
      op: BoardOp.EditPost,
      fields: { targetObjectId: p1, subject: 'First post (edited)', body: 'Updated body', category: 'Announcements' },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
    // Bob creates a second post that is moderator-hidden.
    {
      objectId: p2,
      targetHash: null,
      createdAt: 130,
      modHidden: true,
      op: BoardOp.CreatePost,
      fields: { subject: 'Hidden post', body: 'Hidden body', category: 'General' },
      authorClaimSeq: bob.claimSeq,
      authorPkHex: bob.pkHex,
      authorHandle: 'bob',
    },
  ];

  const commentItems = [
    {
      objectId: c1,
      targetHash: p1,
      createdAt: 140,
      modHidden: false,
      op: BoardOp.CreateComment,
      fields: { body: 'Bob reply', parentCommentId: null },
      authorClaimSeq: bob.claimSeq,
      authorPkHex: bob.pkHex,
      authorHandle: 'bob',
    },
    // Alice tries a forged EditComment and DeleteComment on Bob's reply -> MUST be ignored!
    {
      objectId: 'b1'.repeat(32),
      targetHash: p1,
      createdAt: 145,
      modHidden: false,
      op: BoardOp.EditComment,
      fields: { targetObjectId: c1, body: 'Forged edit' },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
    {
      objectId: 'b2'.repeat(32),
      targetHash: p1,
      createdAt: 146,
      modHidden: false,
      op: BoardOp.DeleteComment,
      fields: { targetObjectId: c1 },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
    // Alice replies nested under Bob's comment.
    {
      objectId: c2,
      targetHash: p1,
      createdAt: 150,
      modHidden: false,
      op: BoardOp.CreateComment,
      fields: { body: 'Nested reply', parentCommentId: c1 },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
    // Orphan comment referencing non-existent post -> MUST be dropped.
    {
      objectId: cOrphan,
      targetHash: '99'.repeat(32),
      createdAt: 160,
      modHidden: false,
      op: BoardOp.CreateComment,
      fields: { body: 'Orphan', parentCommentId: null },
      authorClaimSeq: alice.claimSeq,
      authorPkHex: alice.pkHex,
      authorHandle: 'alice',
    },
  ];

  const threads = projectBoardThreads({ postItems, commentItems });
  assert.equal(threads.length, 2);
  // Newest post first: p2 (130), then p1 (100).
  assert.equal(threads[0].objectId, p2);
  assert.equal(threads[0].visibility, BoardVisibility.HiddenByMod);

  const thread1 = threads[1];
  assert.equal(thread1.objectId, p1);
  assert.equal(thread1.visibility, BoardVisibility.Visible);
  assert.equal(thread1.subject, 'First post (edited)');
  assert.equal(thread1.body, 'Updated body');
  assert.equal(thread1.category, 'Announcements');
  assert.equal(thread1.editedAt, 120);
  assert.equal(thread1.comments.length, 2);
  assert.equal(thread1.comments[0].objectId, c1);
  assert.equal(thread1.comments[0].body, 'Bob reply');
  assert.equal(thread1.comments[0].depth, 0);
  assert.equal(thread1.comments[1].objectId, c2);
  assert.equal(thread1.comments[1].depth, 1);

  // Local mute hides Bob's comment cleanly while preserving Alice's nested reply.
  const mutedThreads = projectBoardThreads({
    postItems,
    commentItems,
    mutedPks: new Set([bob.pkHex]),
    categoryFilter: 'Announcements',
  });
  assert.equal(mutedThreads.length, 1);
  assert.equal(mutedThreads[0].comments[0].visibility, BoardVisibility.MutedByViewer);
  assert.equal(mutedThreads[0].comments[1].visibility, BoardVisibility.Visible);
  assert.equal(mutedThreads[0].visibleReplyCount, 1);

  // Author self-delete works cleanly.
  const deletedThreads = projectBoardThreads({
    postItems: [
      ...postItems,
      {
        objectId: 'a4'.repeat(32),
        targetHash: null,
        createdAt: 170,
        modHidden: false,
        op: BoardOp.DeletePost,
        fields: { targetObjectId: p1 },
        authorClaimSeq: alice.claimSeq,
        authorPkHex: alice.pkHex,
        authorHandle: 'alice',
      },
    ],
    commentItems,
  });
  const deletedP1 = deletedThreads.find(t => t.objectId === p1);
  assert.equal(deletedP1.visibility, BoardVisibility.DeletedByAuthor);
});

test('X-Wing private replies, outline cursor navigation, and link privacy guardrail fail closed', async () => {
  const alice = makeActor(11, 10, 'alice');
  const bob = makeActor(22, 11, 'bob');
  const aliceKem = xwing.keygen(fill(32, 31));
  const bobKem = xwing.keygen(fill(32, 32));
  const postId = 'cc'.repeat(32);
  const replyId = 'dd'.repeat(32);

  const protocolState = {
    claims: new Map([
      [10n, { epoch: e, slot: 0, pk: alice.pkHex }],
      [11n, { epoch: e, slot: 0, pk: bob.pkHex }],
    ]),
  };
  const resolvedHandles = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 20n, ownerClaimSeq: 10n, personaPk: alice.pk }],
      ['bob', { status: 'active', ownerNameSeq: 21n, ownerClaimSeq: 11n, personaPk: bob.pk }],
    ]),
  };

  // Bob sends an X-Wing post-quantum encrypted private reply to Alice's post.
  const ct = await sealPrivateReply({
    recipientKemPub: aliceKem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: replyId,
    postObjectId: postId,
    body: 'Reach me at the community meetup',
    senderClaimSeq: bob.claimSeq,
    personaSeed: bob.seed,
  });
  const rawItem = {
    object_id: replyId,
    target_hash: postId,
    created_at: 1700000500,
    ciphertext: bytesToHex(ct),
  };

  // Alice decapsulates and verifies Bob's signature + handle.
  const opened = await openAndVerifyPrivateReply({
    rawItem,
    recipientSecretKey: aliceKem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(opened.ok, true);
  assert.equal(opened.reply.senderHandle, 'bob');
  assert.equal(opened.reply.body, 'Reach me at the community meetup');

  // Negative 1: Wrong recipient KEM key MUST fail closed with DecryptFailed.
  const wrongRecipient = await openAndVerifyPrivateReply({
    rawItem,
    recipientSecretKey: bobKem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongRecipient.ok, false);
  assert.equal(wrongRecipient.reason, BoardRejectReason.DecryptFailed);

  // Negative 2: Cross-post target_hash AAD transplant MUST fail closed with DecryptFailed.
  const wrongPost = await openAndVerifyPrivateReply({
    rawItem: { ...rawItem, target_hash: 'ee'.repeat(32) },
    recipientSecretKey: aliceKem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongPost.ok, false);
  assert.equal(wrongPost.reason, BoardRejectReason.DecryptFailed);

  // Negative 3: Forged sender signature (Bob claims to be Alice's claimSeq 10) MUST fail closed!
  const forgedCt = await sealPrivateReply({
    recipientKemPub: aliceKem.publicKey,
    deploymentId: d,
    epoch: e,
    objectId: replyId,
    postObjectId: postId,
    body: 'Spoofed sender',
    senderClaimSeq: alice.claimSeq,
    personaSeed: bob.seed,
  });
  const forged = await openAndVerifyPrivateReply({
    rawItem: { ...rawItem, ciphertext: bytesToHex(forgedCt) },
    recipientSecretKey: aliceKem.secretKey,
    deploymentId: d,
    epoch: e,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forged.ok, false);
  assert.equal(forged.reason, BoardRejectReason.InvalidAuthorSig);

  // Outline keyboard navigation index helper.
  assert.equal(nextOutlineIndex(0, -1, 'down'), -1);
  assert.equal(nextOutlineIndex(4, -1, 'down'), 0);
  assert.equal(nextOutlineIndex(4, 1, 'down'), 2);
  assert.equal(nextOutlineIndex(4, 3, 'down'), 3);
  assert.equal(nextOutlineIndex(4, -1, 'up'), 3);
  assert.equal(nextOutlineIndex(4, 0, 'up'), 0);
  assert.equal(nextOutlineIndex(4, 2, 'first'), 0);
  assert.equal(nextOutlineIndex(4, 0, 'last'), 3);

  // Link privacy guardrail: tracking params, identity hosts, shorteners, disallow, and ambiguous bare filenames.
  assert.equal(findLinks('Check README.md and main.rs').length, 0);
  const yt = 'Watch https://youtu.be/abc123?si=sharer_token&t=42&utm_source=ig';
  const inspected = inspectComposerFields({ fields: [yt], policy: LinkPolicy.Plain, surface: LinkSurface.Board });
  assert.equal(inspected.status, ComposerLinkStatus.Warn);
  assert.equal(inspected.removableParamCount, 2);
  assert.ok(inspected.flags.includes(LinkFlag.TrackingParams));
  const cleaned = cleanTrackingParamsInText(yt);
  assert.equal(cleaned.removedCount, 2);
  assert.equal(cleaned.text, 'Watch https://youtu.be/abc123?t=42');

  const gdoc = inspectComposerFields({
    fields: ['See https://docs.google.com/document/d/123?usp=sharing and bit.ly/xyz'],
    policy: LinkPolicy.Plain,
    surface: LinkSurface.Board,
  });
  assert.ok(gdoc.flags.includes(LinkFlag.IdentityLeakingHost));
  assert.ok(gdoc.flags.includes(LinkFlag.UrlShortener));

  const blocked = inspectComposerFields({
    fields: ['https://example.org/hello'],
    policy: LinkPolicy.Disallow,
    surface: LinkSurface.Board,
  });
  assert.equal(blocked.status, ComposerLinkStatus.Blocked);
  assert.throws(() => assertLinksAllowed({
    fields: ['https://example.org/hello'],
    policy: LinkPolicy.Disallow,
    surface: LinkSurface.Board,
  }), /Links are disabled/);
});

test('board security guards: anon comment rejection, verified HideObject modHidden, reader postingPolicy, and UTF-8 wire cap', async () => {
  const alice = makeActor(0x31, '10', 'alice');
  const claims = new Map([
    [10n, { epoch: e, slot: 0, pk: alice.pkHex }],
  ]);
  const postId = 'c1'.repeat(32);
  const commentId = 'c2'.repeat(32);
  const entropy = fill(16, 0x41);
  const anonEdit = deriveAnonEditKeypair({ entropy, deploymentId: d, epoch: e, objectId: postId });
  const anonKem = deriveAnonReplyKemKeypair({ entropy, deploymentId: d, epoch: e, objectId: postId });

  // 1. Anonymous (v2) comment envelopes MUST be rejected by openAndVerifyBoardItem
  const anonCommentEdit = deriveAnonEditKeypair({ entropy, deploymentId: d, epoch: e, objectId: commentId });
  const anonCommentCt = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Comments,
    objectId: commentId,
    targetHash: postId,
    op: BoardOp.CreateComment,
    fields: { body: 'Spoofed anonymous comment', parentCommentId: null },
    anonEditSeed: anonCommentEdit.seed,
  });
  const openedAnonComment = await openAndVerifyBoardItem({
    rawItem: { object_id: commentId, target_hash: postId, created_at: 100, ciphertext: bytesToHex(anonCommentCt) },
    kind: BoardContentKind.Comments,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: { claims },
  });
  assert.equal(openedAnonComment.ok, false);
  assert.equal(openedAnonComment.reason, BoardRejectReason.InvalidPayload);

  // 2. projectBoardThreads MUST ignore null-author EditComment/DeleteComment even on a synthetic null-author comment
  const projectedNull = projectBoardThreads({
    postItems: [{
      objectId: postId, targetHash: null, createdAt: 100, modHidden: false,
      op: BoardOp.CreatePost, fields: { subject: 'S', body: 'B', category: 'General' },
      authorClaimSeq: alice.claimSeq, authorPkHex: alice.pkHex, authorHandle: 'alice',
    }],
    commentItems: [
      {
        objectId: commentId, targetHash: postId, createdAt: 101, modHidden: false,
        op: BoardOp.CreateComment, fields: { body: 'Original', parentCommentId: null },
        authorClaimSeq: null, authorPkHex: null, authorHandle: null,
      },
      {
        objectId: 'c3'.repeat(32), targetHash: postId, createdAt: 102, modHidden: false,
        op: BoardOp.EditComment, fields: { targetObjectId: commentId, body: 'Hijacked' },
        authorClaimSeq: null, authorPkHex: null, authorHandle: null,
      },
      {
        objectId: 'c4'.repeat(32), targetHash: postId, createdAt: 103, modHidden: false,
        op: BoardOp.DeleteComment, fields: { targetObjectId: commentId },
        authorClaimSeq: null, authorPkHex: null, authorHandle: null,
      },
    ],
  });
  assert.equal(projectedNull[0].comments[0].body, 'Original');
  assert.equal(projectedNull[0].comments[0].visibility, BoardVisibility.Visible);

  // 3. modHidden MUST come strictly from verified protocolState.moderationLog (ignoring rawItem.visibility lies)
  const namedPostCt = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Board,
    objectId: postId,
    op: BoardOp.CreatePost,
    fields: { subject: 'Normal post', body: 'Hello', category: 'General' },
    authorClaimSeq: alice.claimSeq,
    personaSeed: alice.seed,
  });
  const serverLiesHidden = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, target_hash: null, created_at: 100, visibility: 'hidden', ciphertext: bytesToHex(namedPostCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: { claims, moderationLog: new Map() },
  });
  assert.equal(serverLiesHidden.ok, true);
  assert.equal(serverLiesHidden.item.modHidden, false, 'Must ignore unverified Coordinator visibility=hidden lie');

  const logHidden = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, target_hash: null, created_at: 100, visibility: 'visible', ciphertext: bytesToHex(namedPostCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: {
      claims,
      moderationLog: new Map([
        [50n, { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: postId, reason: 'spam' }],
      ]),
    },
  });
  assert.equal(logHidden.ok, true);
  assert.equal(logHidden.item.modHidden, true, 'Must enforce verified HideObject even when Coordinator claims visible');

  const logUnhidden = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, target_hash: null, created_at: 100, visibility: 'hidden', ciphertext: bytesToHex(namedPostCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: {
      claims,
      moderationLog: new Map([
        [50n, { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: postId, reason: 'spam' }],
        [51n, { kind: 'UnhideObject', epoch: String(e), object_kind: 'Post', object_id: postId, reason: 'restored' }],
      ]),
    },
  });
  assert.equal(logUnhidden.ok, true);
  assert.equal(logUnhidden.item.modHidden, false, 'Subsequent UnhideObject must clear modHidden');

  // 4. Reader-side PostingPolicy.HandleRequired MUST reject ephemeral anonymous posts
  const anonPostCt = await sealBoardPayload({
    boardKey,
    deploymentId: d,
    epoch: e,
    kind: BoardContentKind.Board,
    objectId: postId,
    op: BoardOp.CreatePost,
    fields: { subject: 'Anon post', body: 'Anonymous body', category: 'General', attribution: 'anonymous' },
    anonEditSeed: anonEdit.seed,
    anonKemPub: anonKem.publicKey,
  });
  const blockedByPolicy = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, target_hash: null, created_at: 100, ciphertext: bytesToHex(anonPostCt) },
    kind: BoardContentKind.Board,
    boardKey,
    deploymentId: d,
    epoch: e,
    protocolState: { claims },
    postingPolicy: PostingPolicy.HandleRequired,
  });
  assert.equal(blockedByPolicy.ok, false);
  assert.equal(blockedByPolicy.reason, BoardRejectReason.AnonymousDisallowed);

  // 5. Multi-byte UTF-8 body exceeding 32 KiB wire cap MUST fail cleanly before POSTing
  await assert.rejects(
    () => sealBoardPayload({
      boardKey,
      deploymentId: d,
      epoch: e,
      kind: BoardContentKind.Board,
      objectId: postId,
      op: BoardOp.CreatePost,
      fields: { subject: 'Big UTF-8', body: '世'.repeat(5000), category: 'General' },
      authorClaimSeq: alice.claimSeq,
      personaSeed: alice.seed,
    }),
    /maximum encrypted wire size/u,
  );
});
