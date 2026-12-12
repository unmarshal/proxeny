import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import {
  buildMemberStandingGovernancePayload,
  deriveAdminSigningKeypairs,
  formatV2InviteUrlsTxt,
  MemberStandingOp,
} from '../../pwa/v2/admin.mjs';
import {
  AttributionMode,
  BoardContentKind,
  BoardOp,
  BoardRejectReason,
  deriveAnonEditKeypair,
  deriveAnonReplyKemKeypair,
  deriveBoardContentKey,
  formatBoardAuthorLabel,
  openAndVerifyBoardItem,
  openAndVerifyPrivateReply,
  projectBoardThreads,
  sealBoardPayload,
  sealPrivateReply,
  SubmissionRoute,
} from '../../pwa/v2/board.mjs';
import {
  CommunitySettingsOp,
  openAndVerifyCommunitySetting,
  PostingPolicy,
  projectCommunitySettings,
  sealCommunitySetting,
  SettingsRejectReason,
} from '../../pwa/v2/community_settings.mjs';
import {
  Availability,
  ExperienceBand,
  filterJobCards,
  formatRevealPacket,
  JobCardKind,
  JobsOp,
  JobsRejectReason,
  JobStatus,
  JobVisibility,
  openAndVerifyJobListing,
  openAndVerifyJobReply,
  parseJobPayload,
  parseRevealPacket,
  projectJobListings,
  sealJobListing,
  sealJobReply,
  WorkType,
} from '../../pwa/v2/jobs.mjs';
import { listServerMutedPersonas } from '../../pwa/v2/unread.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';

const DEPLOYMENT = 'settings-jobs-test-v2';
const BOARD_KEY = new Uint8Array(32).fill(0x5a);
const WRONG_BOARD_KEY = new Uint8Array(32).fill(0x9b);

function makeAdminSetup() {
  const adminEntropy = new Uint8Array(16).fill(0x11);
  const adminKeys = deriveAdminSigningKeypairs(adminEntropy, DEPLOYMENT);
  const adminActor = {
    index: 0,
    ed25519: adminKeys.ed25519Seed,
    mldsa65: adminKeys.mldsa65SecretKey,
  };
  const adminSet = {
    threshold_m: '1',
    members: [{
      signing: {
        ed25519: adminKeys.ed25519PkHex,
        mldsa65: adminKeys.mldsa65PkHex,
      },
    }],
  };
  return { adminActor, adminSet, adminKeys };
}

function makePersonaSetup(seedByte, claimSeq, epoch = 1n, handle = 'alice') {
  const seed = new Uint8Array(32).fill(seedByte);
  const pk = ed25519.getPublicKey(seed);
  const pkHex = bytesToHex(pk).toLowerCase();
  const kem = xwing.keygen(new Uint8Array(32).fill(seedByte + 0x20));
  const claims = new Map([
    [BigInt(claimSeq), { epoch: BigInt(epoch), slot: PersonaSlot.Primary, pk: pkHex }],
  ]);
  const resolvedHandles = {
    owners: new Map([[handle, { personaPk: pk }]]),
  };
  return { seed, pk, pkHex, kem, claims, resolvedHandles };
}

test('community_settings: hybrid Ed25519 + ML-DSA-65 encryption, projection, clear MOTD, and negative guards', async () => {
  const { adminActor, adminSet } = makeAdminSetup();
  const protocolState = { adminSet };
  const objectId1 = '11'.repeat(32);
  const objectId2 = '22'.repeat(32);
  const objectId3 = '33'.repeat(32);

  // 1. Seal & open SetCopy
  const ct1 = await sealCommunitySetting({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: objectId1,
    op: CommunitySettingsOp.SetCopy,
    fields: {
      motd: 'Town hall Thursday 7pm.',
      guideTitle: 'House rules',
      guideBody: '## Norms\n\n- Be kind\n- Keep discussions private',
    },
    adminActor,
    updatedAtMs: 1_700_000_000_000,
    nonce: new Uint8Array(12).fill(1),
    coins: new Uint8Array(32).fill(2),
  });
  const opened1 = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(ct1) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(opened1.ok, true);
  assert.equal(opened1.item.fields.motd, 'Town hall Thursday 7pm.');
  assert.equal(opened1.item.fields.guideTitle, 'House rules');

  // 2. Domain separation: cannot decrypt as a board post or job listing
  const asBoard = await openAndVerifyBoardItem({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(ct1) },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: { claims: new Map() },
  });
  assert.equal(asBoard.ok, false);
  assert.equal(asBoard.reason, BoardRejectReason.DecryptFailed);

  const asJob = await openAndVerifyJobListing({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(ct1) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: { claims: new Map() },
  });
  assert.equal(asJob.ok, false);
  assert.equal(asJob.reason, JobsRejectReason.DecryptFailed);

  // 3. Cross-objectId AAD transplant MUST fail closed
  const transplanted = await openAndVerifyCommunitySetting({
    rawItem: { object_id: 'ff'.repeat(32), created_at: 100, ciphertext: bytesToHex(ct1) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(transplanted.ok, false);
  assert.equal(transplanted.reason, SettingsRejectReason.DecryptFailed);

  // 4. Wrong boardKey MUST fail closed
  const wrongKey = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(ct1) },
    boardKey: WRONG_BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.reason, SettingsRejectReason.DecryptFailed);

  // 5. Corrupt ONLY Ed25519 half OR ONLY ML-DSA-65 half inside ciphertext -> InvalidAdminSig
  const contentKey = deriveBoardContentKey(BOARD_KEY, DEPLOYMENT, 1n);
  const aesKey = await crypto.subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const aad = canonical(['proxeny-settings-aead-v2', DEPLOYMENT, '1', objectId1]);
  const ptJson = JSON.parse(new TextDecoder().decode(new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ct1.slice(0, 12), additionalData: aad }, aesKey, ct1.slice(12)),
  )));

  // Corrupt Ed25519 half only
  const badEdEnv = structuredClone(ptJson);
  badEdEnv.adminSig.ed25519 = (badEdEnv.adminSig.ed25519.startsWith('00') ? 'ff' : '00') + badEdEnv.adminSig.ed25519.slice(2);
  const badEdCt = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ct1.slice(0, 12), additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(badEdEnv)),
  ));
  const resBadEd = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(new Uint8Array([...ct1.slice(0, 12), ...badEdCt])) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(resBadEd.ok, false);
  assert.equal(resBadEd.reason, SettingsRejectReason.InvalidAdminSig);

  // Corrupt ML-DSA-65 half only
  const badPqEnv = structuredClone(ptJson);
  badPqEnv.adminSig.mldsa65 = (badPqEnv.adminSig.mldsa65.startsWith('00') ? 'ff' : '00') + badPqEnv.adminSig.mldsa65.slice(2);
  const badPqCt = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ct1.slice(0, 12), additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(badPqEnv)),
  ));
  const resBadPq = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(new Uint8Array([...ct1.slice(0, 12), ...badPqCt])) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(resBadPq.ok, false);
  assert.equal(resBadPq.reason, SettingsRejectReason.InvalidAdminSig);

  // Tamper with signed fields while preserving original adminSig -> InvalidAdminSig
  const tamperedFieldsEnv = structuredClone(ptJson);
  tamperedFieldsEnv.fields.motd = 'Forged MOTD by non-admin member!';
  const tamperedFieldsCt = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ct1.slice(0, 12), additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(tamperedFieldsEnv)),
  ));
  const resTamperedFields = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(new Uint8Array([...ct1.slice(0, 12), ...tamperedFieldsCt])) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(resTamperedFields.ok, false);
  assert.equal(resTamperedFields.reason, SettingsRejectReason.InvalidAdminSig);

  // 6. Unknown admin signerIndex -> UnknownAdminSigner
  const resUnknownAdmin = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId1, created_at: 100, ciphertext: bytesToHex(ct1) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: { adminSet: { threshold_m: '1', members: [] } },
  });
  assert.equal(resUnknownAdmin.ok, false);
  assert.equal(resUnknownAdmin.reason, SettingsRejectReason.UnknownAdminSigner);

  // 7. Seal SetPostingPolicy + explicit clear-MOTD in epoch 2 -> projects cleanly across epochs
  const ct2 = await sealCommunitySetting({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: objectId2,
    op: CommunitySettingsOp.SetPostingPolicy,
    fields: { postingPolicy: PostingPolicy.AllowAnonymous },
    adminActor,
    updatedAtMs: 1_700_000_001_000,
    nonce: new Uint8Array(12).fill(3),
    coins: new Uint8Array(32).fill(4),
  });
  const opened2 = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId2, created_at: 105, ciphertext: bytesToHex(ct2) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
  });
  assert.equal(opened2.ok, true);

  const ct3 = await sealCommunitySetting({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 2n,
    objectId: objectId3,
    op: CommunitySettingsOp.SetCopy,
    fields: { motd: '', guideTitle: 'Updated Guide', guideBody: 'New body' },
    adminActor,
    updatedAtMs: 1_700_000_002_000,
    nonce: new Uint8Array(12).fill(5),
    coins: new Uint8Array(32).fill(6),
  });
  const opened3 = await openAndVerifyCommunitySetting({
    rawItem: { object_id: objectId3, created_at: 50, ciphertext: bytesToHex(ct3) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 2n,
    protocolState,
  });
  assert.equal(opened3.ok, true);

  const projected = projectCommunitySettings({
    items: [opened3.item, opened1.item, opened2.item],
    config: { motd: 'Static fallback MOTD', member_guide: 'Static fallback guide' },
  });
  assert.equal(projected.motd, '', 'Dynamic empty MOTD in epoch 2 clears static config.motd');
  assert.equal(projected.guideTitle, 'Updated Guide');
  assert.equal(projected.guideBody, 'New body');
  assert.equal(projected.postingPolicy, PostingPolicy.AllowAnonymous);

  // Coordinator createdAt rollback resistance: an older admin-signed updatedAtMs with a
  // Coordinator-inflated createdAt MUST NOT overwrite a newer admin-signed updatedAtMs!
  const rollbackProjected = projectCommunitySettings({
    items: [
      { ...opened1.item, createdAt: 9_999_999_999, updatedAtMs: 1_700_000_000_000 },
      { ...opened3.item, epoch: '1', createdAt: 1, updatedAtMs: 1_700_000_005_000 },
    ],
    config: { motd: 'Static fallback' },
  });
  assert.equal(rollbackProjected.guideTitle, 'Updated Guide', 'Admin-signed updatedAtMs must beat Coordinator createdAt');

  // 8. Input validation guards
  await assert.rejects(
    () => sealCommunitySetting({
      boardKey: BOARD_KEY,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      objectId: objectId1,
      op: CommunitySettingsOp.SetCopy,
      fields: { motd: 'bad\x00motd', guideTitle: 'ok', guideBody: '' },
      adminActor,
      updatedAtMs: 1_700_000_000_000,
    }),
    /control characters/u,
  );
  await assert.rejects(
    () => sealCommunitySetting({
      boardKey: BOARD_KEY,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      objectId: objectId1,
      op: CommunitySettingsOp.SetPostingPolicy,
      fields: { postingPolicy: 'wide_open' },
      adminActor,
      updatedAtMs: 1_700_000_000_000,
    }),
    /Invalid posting policy/u,
  );
});

test('jobs: schema guards, listing auth, X-Wing replies, reveal packets, filters, and domain separation', async () => {
  const alice = makePersonaSetup(0x31, 10n, 1n, 'alice');
  const bob = makePersonaSetup(0x41, 11n, 1n, 'bob');
  const claims = new Map([...alice.claims, ...bob.claims]);
  const protocolState = { claims };
  const resolvedHandles = {
    owners: new Map([...alice.resolvedHandles.owners, ...bob.resolvedHandles.owners]),
  };

  // Schema negative guards
  assert.throws(() => parseJobPayload({
    v: 1,
    kind: JobCardKind.Role,
    track: 'Policy',
    experience: ExperienceBand.Senior,
    work_type: WorkType.FullTime,
    location: 'DC',
    skills: 'policy',
    availability: Availability.Active,
  }), /Roles cannot specify candidate availability/u);

  assert.throws(() => parseJobPayload({
    v: 1,
    kind: JobCardKind.Talent,
    track: 'Legal',
    experience: ExperienceBand.Mid,
    work_type: WorkType.Contract,
    location: 'Remote',
    skills: 'litigation',
    availability: Availability.Open,
    compensation: '$200k',
  }), /Talent cards cannot set compensation/u);

  assert.throws(() => parseJobPayload({
    v: 1,
    kind: JobCardKind.Role,
    track: 'Policy',
    experience: ExperienceBand.Mid,
    work_type: WorkType.FullTime,
    location: 'DC',
    skills: 'policy',
    status: JobStatus.Paused,
  }), /Invalid role status/u);

  // Reveal packet round-trip
  const packet = formatRevealPacket({ name: 'Bob Builder', contact: 'bob@example.org', resume: '10 yrs data' });
  const parsedPacket = parseRevealPacket(packet);
  assert.equal(parsedPacket.structured, true);
  assert.equal(parsedPacket.name, 'Bob Builder');
  assert.equal(parsedPacket.contact, 'bob@example.org');
  assert.equal(parsedPacket.resume, '10 yrs data');

  // Create Role listing by Alice
  const roleId = 'aa'.repeat(32);
  const roleCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: roleId,
    op: JobsOp.CreateListing,
    fields: {
      title: 'Senior Counsel',
      body: 'Lead policy counsel role.',
      job: {
        v: 1,
        kind: JobCardKind.Role,
        track: 'Legal',
        experience: ExperienceBand.Senior,
        work_type: WorkType.FullTime,
        location: 'Washington, DC',
        skills: 'legal, oversight, drafting',
        status: JobStatus.Open,
        compensation: '$150k',
      },
    },
    authorClaimSeq: '10',
    personaSeed: alice.seed,
    nonce: new Uint8Array(12).fill(7),
  });

  const openedRole = await openAndVerifyJobListing({
    rawItem: { object_id: roleId, created_at: 200, ciphertext: bytesToHex(roleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedRole.ok, true);
  assert.equal(openedRole.item.authorHandle, 'alice');

  // Cross-objectId transplant MUST fail closed
  const badRoleAad = await openAndVerifyJobListing({
    rawItem: { object_id: 'bb'.repeat(32), created_at: 200, ciphertext: bytesToHex(roleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(badRoleAad.ok, false);
  assert.equal(badRoleAad.reason, JobsRejectReason.DecryptFailed);

  // Wrong-epoch claim MUST fail closed
  const wrongEpochRole = await openAndVerifyJobListing({
    rawItem: { object_id: roleId, created_at: 200, ciphertext: bytesToHex(roleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 2n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongEpochRole.ok, false);

  // Forged signature MUST fail closed -> InvalidAuthorSig
  const forgedRoleCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: roleId,
    op: JobsOp.CreateListing,
    fields: openedRole.item.fields,
    authorClaimSeq: '10',
    personaSeed: bob.seed, // Bob tries to impersonate Alice's claimSeq 10!
    nonce: new Uint8Array(12).fill(8),
  });
  const forgedRes = await openAndVerifyJobListing({
    rawItem: { object_id: roleId, created_at: 201, ciphertext: bytesToHex(forgedRoleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.reason, JobsRejectReason.InvalidAuthorSig);

  // Bob attempts to edit & delete Alice's listing -> MUST be ignored by projection
  const bobEditId = 'cc'.repeat(32);
  const bobEditCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: bobEditId,
    op: JobsOp.EditListing,
    fields: {
      targetObjectId: roleId,
      title: 'Hijacked Title',
      body: 'Hijacked',
      job: { ...openedRole.item.fields.job, status: JobStatus.Filled },
    },
    authorClaimSeq: '11',
    personaSeed: bob.seed,
  });
  const bobEdit = await openAndVerifyJobListing({
    rawItem: { object_id: bobEditId, created_at: 210, ciphertext: bytesToHex(bobEditCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(bobEdit.ok, true);

  const bobDelId = 'dd'.repeat(32);
  const bobDelCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: bobDelId,
    op: JobsOp.DeleteListing,
    fields: { targetObjectId: roleId },
    authorClaimSeq: '11',
    personaSeed: bob.seed,
  });
  const bobDel = await openAndVerifyJobListing({
    rawItem: { object_id: bobDelId, created_at: 215, ciphertext: bytesToHex(bobDelCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(bobDel.ok, true);

  const projected = projectJobListings({ items: [openedRole.item, bobEdit.item, bobDel.item] });
  assert.equal(projected.length, 1);
  assert.equal(projected[0].title, 'Senior Counsel', 'Non-author edit/delete must be rejected');

  // Job modHidden MUST derive strictly from verified protocolState.moderationLog (ignoring rawItem.visibility)
  const jobLiesHidden = await openAndVerifyJobListing({
    rawItem: { object_id: roleId, created_at: 200, visibility: 'hidden', ciphertext: bytesToHex(roleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: { claims, moderationLog: new Map() },
    resolvedHandles,
  });
  assert.equal(jobLiesHidden.ok, true);
  assert.equal(jobLiesHidden.item.modHidden, false);
  const jobLogHidden = await openAndVerifyJobListing({
    rawItem: { object_id: roleId, created_at: 200, visibility: 'visible', ciphertext: bytesToHex(roleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: {
      claims,
      moderationLog: new Map([
        [80n, { kind: 'HideObject', epoch: '1', object_kind: 'Post', object_id: roleId, reason: 'policy' }],
      ]),
    },
    resolvedHandles,
  });
  assert.equal(jobLogHidden.ok, true);
  assert.equal(jobLogHidden.item.modHidden, true);

  // Reader-side PostingPolicy.HandleRequired MUST reject anonymous job listings!
  const anonRoleId = 'f8'.repeat(32);
  const anonRoleCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: anonRoleId,
    op: JobsOp.CreateListing,
    fields: {
      title: 'Anonymous role',
      body: 'Confidential search.',
      attribution: 'anonymous',
      job: {
        v: 1, kind: JobCardKind.Role, track: 'Legal', experience: ExperienceBand.Senior,
        work_type: WorkType.FullTime, location: 'Remote', skills: ['privacy'], status: JobStatus.Open,
      },
    },
    authorClaimSeq: '10',
    personaSeed: alice.seed,
  });
  const blockedAnonRole = await openAndVerifyJobListing({
    rawItem: { object_id: anonRoleId, created_at: 205, ciphertext: bytesToHex(anonRoleCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.HandleRequired,
  });
  assert.equal(blockedAnonRole.ok, false);
  assert.equal(blockedAnonRole.reason, JobsRejectReason.AnonymousDisallowed);

  // Filtering
  assert.equal(filterJobCards(projected, { kind: JobCardKind.Role, track: 'Legal', query: 'oversight' }).length, 1);
  assert.equal(filterJobCards(projected, { kind: JobCardKind.Role, track: 'Comms' }).length, 0);
  assert.equal(filterJobCards(projected, { kind: JobCardKind.Talent }).length, 0);

  // Alice marks role filled -> excluded by ActiveOnly, shown by IncludeClosed
  const aliceEditId = 'ee'.repeat(32);
  const aliceEditCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: aliceEditId,
    op: JobsOp.EditListing,
    fields: {
      targetObjectId: roleId,
      title: 'Senior Counsel (Filled)',
      body: 'Role filled.',
      job: { ...openedRole.item.fields.job, status: JobStatus.Filled },
    },
    authorClaimSeq: '10',
    personaSeed: alice.seed,
  });
  const aliceEdit = await openAndVerifyJobListing({
    rawItem: { object_id: aliceEditId, created_at: 220, ciphertext: bytesToHex(aliceEditCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  const projectedFilled = projectJobListings({ items: [openedRole.item, aliceEdit.item] });
  assert.equal(filterJobCards(projectedFilled, { kind: JobCardKind.Role, visibility: JobVisibility.ActiveOnly }).length, 0);
  assert.equal(filterJobCards(projectedFilled, { kind: JobCardKind.Role, visibility: JobVisibility.IncludeClosed }).length, 1);

  // X-Wing Job Reply from Bob to Alice + outer boardKey AEAD + postingPolicy + wire-size cap + domain separation
  const replyId = 'ab'.repeat(32);
  const replyCt = await sealJobReply({
    boardKey: BOARD_KEY,
    recipientKemPub: alice.kem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: replyId,
    listingObjectId: roleId,
    body: 'Very interested in this counsel role!',
    reveal: packet,
    attribution: 'anonymous',
    senderClaimSeq: '11',
    personaSeed: bob.seed,
    nonce: new Uint8Array(12).fill(9),
  });
  // Fail-closed default postingPolicy (HandleRequired) MUST reject anonymous job replies!
  const blockedAnonReply = await openAndVerifyJobReply({
    rawItem: { object_id: replyId, target_hash: roleId, created_at: 230, ciphertext: bytesToHex(replyCt) },
    boardKey: BOARD_KEY,
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(blockedAnonReply.ok, false);
  assert.equal(blockedAnonReply.reason, JobsRejectReason.AnonymousDisallowed);

  const openedReply = await openAndVerifyJobReply({
    rawItem: { object_id: replyId, target_hash: roleId, created_at: 230, ciphertext: bytesToHex(replyCt) },
    boardKey: BOARD_KEY,
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(openedReply.ok, true);
  assert.equal(openedReply.reply.attribution, 'anonymous');
  assert.equal(openedReply.reply.parsedReveal.contact, 'bob@example.org');

  // Coordinator fabrication guard: reply sealed under wrong boardKey MUST fail closed!
  const wrongBoardReply = await openAndVerifyJobReply({
    rawItem: { object_id: replyId, target_hash: roleId, created_at: 230, ciphertext: bytesToHex(replyCt) },
    boardKey: new Uint8Array(32).fill(0x99),
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(wrongBoardReply.ok, false);
  assert.equal(wrongBoardReply.reason, JobsRejectReason.DecryptFailed);

  // Wrong recipient key -> DecryptFailed
  const wrongRecipient = await openAndVerifyJobReply({
    rawItem: { object_id: replyId, target_hash: roleId, created_at: 230, ciphertext: bytesToHex(replyCt) },
    boardKey: BOARD_KEY,
    recipientSecretKey: bob.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(wrongRecipient.ok, false);
  assert.equal(wrongRecipient.reason, JobsRejectReason.DecryptFailed);

  // Wire-size pre-check on sealJobReply (multi-byte UTF-8 body + reveal exceeding 14,000 B)
  await assert.rejects(
    () => sealJobReply({
      boardKey: BOARD_KEY,
      recipientKemPub: alice.kem.publicKey,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      objectId: 'ac'.repeat(32),
      listingObjectId: roleId,
      body: '世'.repeat(4000),
      reveal: '世'.repeat(1500),
      senderClaimSeq: '11',
      personaSeed: bob.seed,
    }),
    /maximum encrypted wire size/u,
  );

  // Domain separation: job reply MUST NOT open as board private reply
  const asBoardReply = await openAndVerifyPrivateReply({
    rawItem: { object_id: replyId, target_hash: roleId, created_at: 230, ciphertext: bytesToHex(replyCt) },
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asBoardReply.ok, false);
  assert.equal(asBoardReply.reason, BoardRejectReason.DecryptFailed);
});

test('board anonymous attribution, listServerMutedPersonas, and MemberStanding governance payload guards', async () => {
  const alice = makePersonaSetup(0x51, 20n, 1n, 'alice');
  const bob = makePersonaSetup(0x61, 21n, 1n, 'bob');
  const claims = new Map([...alice.claims, ...bob.claims]);
  const protocolState = { claims };
  const resolvedHandles = {
    owners: new Map([...alice.resolvedHandles.owners, ...bob.resolvedHandles.owners]),
  };

  // Anonymous board post round-trip
  const postId = '44'.repeat(32);
  const postCt = await sealBoardPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    kind: BoardContentKind.Board,
    objectId: postId,
    op: BoardOp.CreatePost,
    fields: { subject: 'Quiet feedback', category: 'General', body: 'Anonymous body', attribution: AttributionMode.Anonymous },
    authorClaimSeq: '20',
    personaSeed: alice.seed,
  });
  // Fail-closed default postingPolicy rejects named anonymous-attributed board post when omitted!
  const blockedNamedAnonPost = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, created_at: 300, ciphertext: bytesToHex(postCt) },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(blockedNamedAnonPost.ok, false);
  assert.equal(blockedNamedAnonPost.reason, BoardRejectReason.AnonymousDisallowed);

  const openedPost = await openAndVerifyBoardItem({
    rawItem: { object_id: postId, created_at: 300, ciphertext: bytesToHex(postCt) },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(openedPost.ok, true);
  const threads = projectBoardThreads({ postItems: [openedPost.item], commentItems: [] });
  assert.equal(threads[0].attribution, AttributionMode.Anonymous);
  assert.equal(formatBoardAuthorLabel(threads[0]), 'Anonymous', 'Anonymous post label must never leak authorHandle');
  assert.equal(
    formatBoardAuthorLabel({ authorHandle: 'alice', authorPkHex: alice.pkHex, attribution: AttributionMode.Handle }),
    '@alice',
  );

  // Anonymous private reply round-trip
  const prId = '55'.repeat(32);
  const prCt = await sealPrivateReply({
    recipientKemPub: alice.kem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: prId,
    postObjectId: postId,
    body: 'Quiet reply',
    attribution: AttributionMode.Anonymous,
    senderClaimSeq: '21',
    personaSeed: bob.seed,
  });
  const openedPr = await openAndVerifyPrivateReply({
    rawItem: { object_id: prId, target_hash: postId, created_at: 310, ciphertext: bytesToHex(prCt) },
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedPr.ok, true);
  assert.equal(openedPr.reply.attribution, AttributionMode.Anonymous);

  // listServerMutedPersonas replays MutePersona / UnmutePersona in ascending log_seq order
  const mutedList = listServerMutedPersonas({
    protocolState: {
      claims,
      moderationLog: new Map([
        [3n, { kind: 'UnmutePersona', epoch: '1', target_persona_pk: alice.pkHex, target_claim_log_seq: '20', reason: 'ok' }],
        [1n, { kind: 'MutePersona', epoch: '1', target_persona_pk: alice.pkHex, target_claim_log_seq: '20', reason: 'spam' }],
        [2n, { kind: 'MutePersona', epoch: '1', target_persona_pk: bob.pkHex, target_claim_log_seq: '21', reason: 'off-topic' }],
      ]),
    },
    resolvedHandles,
    epoch: 1n,
  });
  assert.equal(mutedList.length, 1);
  assert.equal(mutedList[0].personaPkHex, bob.pkHex);
  assert.equal(mutedList[0].handle, 'bob');
  assert.equal(mutedList[0].reason, 'off-topic');

  // MemberStanding governance payload builder + negative guards
  const revoke = buildMemberStandingGovernancePayload({
    directoryId: '123456789',
    effectiveEpoch: 2n,
    op: MemberStandingOp.Revoke,
    reason: 'left community',
  });
  assert.deepEqual(revoke, {
    kind: 'RevokeMember',
    target_directory_id_hash: '123456789',
    effective_epoch: '2',
    reason: 'left community',
  });
  const restore = buildMemberStandingGovernancePayload({
    directoryId: '123456789',
    effectiveEpoch: 2n,
    op: MemberStandingOp.Restore,
  });
  assert.equal(restore.kind, 'UnrevokeMember');

  assert.throws(() => buildMemberStandingGovernancePayload({
    directoryId: '0',
    effectiveEpoch: 2n,
    op: MemberStandingOp.Revoke,
  }), /positive canonical decimal/u);
  assert.throws(() => buildMemberStandingGovernancePayload({
    directoryId: '123',
    effectiveEpoch: 0n,
    op: MemberStandingOp.Revoke,
  }), /positive integer/u);
  assert.throws(() => buildMemberStandingGovernancePayload({
    directoryId: '123',
    effectiveEpoch: 2n,
    op: 'invalid_op',
  }), /Unknown MemberStandingOp/u);
  assert.throws(() => buildMemberStandingGovernancePayload({
    directoryId: '123',
    effectiveEpoch: 2n,
    op: MemberStandingOp.Revoke,
    reason: 'bad\nreason',
  }), /Invalid governance reason/u);

  // formatV2InviteUrlsTxt
  assert.equal(
    formatV2InviteUrlsTxt([{ url: 'https://c.example/#invite=a' }, { url: 'https://c.example/#invite=b' }]),
    'https://c.example/#invite=a\nhttps://c.example/#invite=b\n',
  );
});

test('onboarding_ui: refresh() awaits ensureVault and inspects saved passphrase/passkey envelopes on boot', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../../pwa/v2/onboarding_ui.mjs', import.meta.url), 'utf8');
  const refreshDecls = [...src.matchAll(/^\s+(?:async\s+)?refresh\s*\(/gmu)];
  assert.equal(refreshDecls.length, 1, 'onboarding_ui controller must expose exactly one async refresh() method');
  assert.match(refreshDecls[0][0], /async\s+refresh\s*\(/u);

  const { mountOnboardingController } = await import('../../pwa/v2/onboarding_ui.mjs');
  let inspectedPasskey = 0;
  let inspectedPassphrase = 0;
  const ctrl = mountOnboardingController({
    rootEl: null,
    membershipRootEl: null,
    handleEl: null,
    getRuntime: () => ({
      config: { deploymentId: DEPLOYMENT, genesisHash: '11'.repeat(32), anchor: { origin: 'https://c.example' } },
      session: {
        getState: () => null,
        readPasskeyEnvelope: async () => { inspectedPasskey += 1; return null; },
        savePasskeyEnvelope: async () => 'saved',
        readPassphraseEnvelope: async () => { inspectedPassphrase += 1; return null; },
        savePassphraseEnvelope: async () => 'saved',
      },
    }),
  });
  await ctrl.refresh();
  assert.equal(inspectedPasskey, 1, 'boot refresh() must inspect saved passkey envelope');
  assert.equal(inspectedPassphrase, 1, 'boot refresh() must inspect saved passphrase envelope');
  ctrl.dispose();
});

test('ephemeral anonymous posts, listings, and replies leak zero claimSeq/persona_pk, are unlinkable, and enforce ownership', async () => {
  const aliceEntropy = new Uint8Array(16).fill(0x71);
  const bobEntropy = new Uint8Array(16).fill(0x72);
  const alice = makePersonaSetup(0x71, 30n, 1n, 'alice');
  const bob = makePersonaSetup(0x72, 31n, 1n, 'bob');
  const claims = new Map([...alice.claims, ...bob.claims]);
  const protocolState = { claims };
  const resolvedHandles = {
    owners: new Map([...alice.resolvedHandles.owners, ...bob.resolvedHandles.owners]),
  };

  // 1. Two anonymous posts by Alice have completely distinct, unlinkable ephemeral keys
  const postId1 = '71'.repeat(32);
  const postId2 = '72'.repeat(32);
  const edit1 = deriveAnonEditKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: postId1 });
  const kem1 = deriveAnonReplyKemKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: postId1 });
  const edit2 = deriveAnonEditKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: postId2 });
  const kem2 = deriveAnonReplyKemKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: postId2 });
  assert.notEqual(edit1.publicKeyHex, edit2.publicKeyHex, 'Ephemeral Ed25519 keys must be unlinkable across posts');
  assert.notEqual(kem1.publicKeyB64, kem2.publicKeyB64, 'Ephemeral X-Wing keys must be unlinkable across posts');
  assert.notEqual(edit1.publicKeyHex, alice.pkHex, 'Ephemeral Ed25519 key must differ from primary persona_pk');

  const post1Ct = await sealBoardPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    kind: BoardContentKind.Board,
    objectId: postId1,
    op: BoardOp.CreatePost,
    fields: { subject: 'Truly anon', category: 'General', body: 'Zero identity leak' },
    anonEditSeed: edit1.seed,
    anonKemPub: kem1.publicKey,
    nonce: new Uint8Array(12).fill(0x12),
  });

  // 2. Directly decrypt raw ciphertext with K_board and verify ZERO identifying fields exist
  const contentKey = deriveBoardContentKey(BOARD_KEY, DEPLOYMENT, 1n);
  const aesKey = await crypto.subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const post1Aad = canonical(['proxeny-board-aead-v2', DEPLOYMENT, '1', BoardContentKind.Board, postId1, '']);
  const post1RawText = new TextDecoder().decode(new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: post1Ct.slice(0, 12), additionalData: post1Aad }, aesKey, post1Ct.slice(12)),
  ));
  const post1Plain = JSON.parse(post1RawText);
  assert.equal(post1Plain.v, 2);
  assert.equal(post1Plain.authorMode, 'anon_ephemeral');
  assert.equal('authorClaimSeq' in post1Plain, false, 'Anonymous post ciphertext must NOT contain authorClaimSeq');
  assert.equal('authorSig' in post1Plain, false);
  assert.equal(post1RawText.includes(alice.pkHex), false, 'Anonymous post ciphertext must NOT contain primary persona_pk');
  assert.equal(post1RawText.includes('alice'), false, 'Anonymous post ciphertext must NOT contain @handle');

  // 3. Open & verify anonymous post + route guard + legacy NULL compatibility + forged anonSig rejection
  // Submitting an anon_ephemeral post on the named route (or unknown non-anonymous route) MUST fail closed!
  for (const badRoute of [SubmissionRoute.Named, 'other']) {
    const wrongRoutePost = await openAndVerifyBoardItem({
      rawItem: { object_id: postId1, created_at: 400, ciphertext: bytesToHex(post1Ct), submission_route: badRoute },
      kind: BoardContentKind.Board,
      boardKey: BOARD_KEY,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      protocolState,
      resolvedHandles,
      postingPolicy: PostingPolicy.AllowAnonymous,
    });
    assert.equal(wrongRoutePost.ok, false);
    assert.equal(wrongRoutePost.reason, BoardRejectReason.AnonymousRouteRequired);
  }
  // Unlabeled pre-upgrade legacy rows (submission_route: null / omitted) MUST remain readable.
  const legacyNullRoutePost = await openAndVerifyBoardItem({
    rawItem: { object_id: postId1, created_at: 400, ciphertext: bytesToHex(post1Ct), submission_route: null },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(legacyNullRoutePost.ok, true);

  const openedPost1 = await openAndVerifyBoardItem({
    rawItem: { object_id: postId1, created_at: 400, ciphertext: bytesToHex(post1Ct), submission_route: SubmissionRoute.Anonymous },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(openedPost1.ok, true);
  assert.equal(openedPost1.item.attribution, AttributionMode.Anonymous);
  assert.equal(openedPost1.item.authorClaimSeq, null);
  assert.equal(openedPost1.item.authorPkHex, null);
  assert.equal(openedPost1.item.authorHandle, null);
  assert.equal(openedPost1.item.anonEditPkHex, edit1.publicKeyHex);
  assert.equal(openedPost1.item.anonKemPub, kem1.publicKeyB64);

  const forgedPostPlain = structuredClone(post1Plain);
  forgedPostPlain.anonSig = (forgedPostPlain.anonSig.startsWith('00') ? 'ff' : '00') + forgedPostPlain.anonSig.slice(2);
  const forgedPostCt = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: post1Ct.slice(0, 12), additionalData: post1Aad },
    aesKey,
    utf8ToBytes(JSON.stringify(forgedPostPlain)),
  ));
  const forgedPostRes = await openAndVerifyBoardItem({
    rawItem: { object_id: postId1, created_at: 400, ciphertext: bytesToHex(new Uint8Array([...post1Ct.slice(0, 12), ...forgedPostCt])), submission_route: SubmissionRoute.Anonymous },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(forgedPostRes.ok, false);
  assert.equal(forgedPostRes.reason, BoardRejectReason.InvalidAuthorSig);

  // 4. Bob tries to edit Alice's anonymous post (with his ephemeral key AND his primary key) -> MUST be rejected!
  const bobAnonEditKey = deriveAnonEditKeypair({ entropy: bobEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: postId1 });
  const bobEditId = '73'.repeat(32);
  const bobEditCt = await sealBoardPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    kind: BoardContentKind.Board,
    objectId: bobEditId,
    op: BoardOp.EditPost,
    fields: { targetObjectId: postId1, subject: 'Hijacked', category: 'General', body: 'Bob edit' },
    anonEditSeed: bobAnonEditKey.seed,
  });
  const bobEditOpened = await openAndVerifyBoardItem({
    rawItem: { object_id: bobEditId, created_at: 410, ciphertext: bytesToHex(bobEditCt), submission_route: SubmissionRoute.Anonymous },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(bobEditOpened.ok, true);

  // Alice edits her own anonymous post with edit1.seed -> ACCEPTED!
  const aliceEditId = '74'.repeat(32);
  const aliceEditCt = await sealBoardPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    kind: BoardContentKind.Board,
    objectId: aliceEditId,
    op: BoardOp.EditPost,
    fields: { targetObjectId: postId1, subject: 'Truly anon (edited)', category: 'General', body: 'Updated by author' },
    anonEditSeed: edit1.seed,
  });
  const aliceEditOpened = await openAndVerifyBoardItem({
    rawItem: { object_id: aliceEditId, created_at: 420, ciphertext: bytesToHex(aliceEditCt), submission_route: SubmissionRoute.Anonymous },
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(aliceEditOpened.ok, true);

  const projectedAfterBobOnly = projectBoardThreads({ postItems: [openedPost1.item, bobEditOpened.item], commentItems: [] });
  assert.equal(projectedAfterBobOnly[0].subject, 'Truly anon', 'Bob ephemeral edit must not modify Alice anonymous post');

  const projectedAfterAlice = projectBoardThreads({
    postItems: [openedPost1.item, bobEditOpened.item, aliceEditOpened.item],
    commentItems: [],
  });
  assert.equal(projectedAfterAlice[0].subject, 'Truly anon (edited)');

  // 5. Bob sends an ephemeral anonymous private reply to Alice's anonymous post (via kem1.publicKey)
  const prId = '75'.repeat(32);
  const bobReplySender = deriveAnonEditKeypair({ entropy: bobEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: prId });
  const prCt = await sealPrivateReply({
    recipientKemPub: kem1.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: prId,
    postObjectId: postId1,
    body: 'Mutual anonymous reply!',
    anonSenderSeed: bobReplySender.seed,
  });
  // Alice decapsulates with kem1.secretKey -> succeeds with ZERO senderClaimSeq / senderPkHex
  const openedPr = await openAndVerifyPrivateReply({
    rawItem: { object_id: prId, target_hash: postId1, created_at: 430, ciphertext: bytesToHex(prCt) },
    recipientSecretKey: kem1.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedPr.ok, true);
  assert.equal(openedPr.reply.attribution, AttributionMode.Anonymous);
  assert.equal(openedPr.reply.senderClaimSeq, null);
  assert.equal(openedPr.reply.senderPkHex, null);
  assert.equal(openedPr.reply.senderHandle, null);
  assert.equal(openedPr.reply.body, 'Mutual anonymous reply!');

  // Bob (or Alice's primary epoch KEM key) CANNOT decapsulate kem1 reply
  const wrongKemRes = await openAndVerifyPrivateReply({
    rawItem: { object_id: prId, target_hash: postId1, created_at: 430, ciphertext: bytesToHex(prCt) },
    recipientSecretKey: alice.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongKemRes.ok, false);
  assert.equal(wrongKemRes.reason, BoardRejectReason.DecryptFailed);

  // 6. Ephemeral anonymous Jobs listing + non-author edit rejection + ephemeral anonymous Job reply
  const jobId = '76'.repeat(32);
  const jobEdit = deriveAnonEditKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: jobId });
  const jobKem = deriveAnonReplyKemKeypair({ entropy: aliceEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: jobId });
  const jobCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: jobId,
    op: JobsOp.CreateListing,
    fields: {
      title: 'Anonymous Policy Profile',
      body: 'Looking quietly.',
      attribution: 'anonymous',
      job: {
        v: 1,
        kind: JobCardKind.Talent,
        track: 'Policy',
        experience: ExperienceBand.Senior,
        work_type: WorkType.FullTime,
        location: 'Remote',
        skills: 'policy, strategy',
        status: JobStatus.Open,
        availability: Availability.Open,
      },
    },
    anonEditSeed: jobEdit.seed,
    anonKemPub: jobKem.publicKey,
  });
  // Ephemeral anonymous job listing MUST be rejected under default HandleRequired posting policy!
  const blockedAnonJob = await openAndVerifyJobListing({
    rawItem: { object_id: jobId, created_at: 440, ciphertext: bytesToHex(jobCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(blockedAnonJob.ok, false);
  assert.equal(blockedAnonJob.reason, JobsRejectReason.AnonymousDisallowed);

  // Ephemeral anonymous job listing on the named route MUST fail closed with AnonymousRouteRequired!
  const wrongRouteJob = await openAndVerifyJobListing({
    rawItem: { object_id: jobId, created_at: 440, ciphertext: bytesToHex(jobCt), submission_route: SubmissionRoute.Named },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(wrongRouteJob.ok, false);
  assert.equal(wrongRouteJob.reason, JobsRejectReason.AnonymousRouteRequired);

  const openedJob = await openAndVerifyJobListing({
    rawItem: { object_id: jobId, created_at: 440, ciphertext: bytesToHex(jobCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(openedJob.ok, true);
  assert.equal(openedJob.item.authorClaimSeq, null);
  assert.equal(openedJob.item.authorPkHex, null);
  assert.equal(openedJob.item.anonEditPkHex, jobEdit.publicKeyHex);

  const bobJobEditKey = deriveAnonEditKeypair({ entropy: bobEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: jobId });
  const bobJobEditId = '77'.repeat(32);
  const bobJobEditCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: bobJobEditId,
    op: JobsOp.EditListing,
    fields: {
      targetObjectId: jobId,
      title: 'Hijacked Profile',
      body: 'Bad',
      job: openedJob.item.fields.job,
    },
    anonEditSeed: bobJobEditKey.seed,
  });
  const bobJobEdit = await openAndVerifyJobListing({
    rawItem: { object_id: bobJobEditId, created_at: 445, ciphertext: bytesToHex(bobJobEditCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  const projectedJobs = projectJobListings({ items: [openedJob.item, bobJobEdit.item] });
  assert.equal(projectedJobs.length, 1);
  assert.equal(projectedJobs[0].title, 'Anonymous Policy Profile');

  const jobReplyId = '78'.repeat(32);
  const bobJobReplySender = deriveAnonEditKeypair({ entropy: bobEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: jobReplyId });
  const jobReplyCt = await sealJobReply({
    boardKey: BOARD_KEY,
    recipientKemPub: jobKem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: jobReplyId,
    listingObjectId: jobId,
    body: 'Interested confidentially.',
    anonSenderSeed: bobJobReplySender.seed,
  });
  // Ephemeral anonymous job reply MUST also be rejected under HandleRequired!
  const blockedAnonJobReply = await openAndVerifyJobReply({
    rawItem: { object_id: jobReplyId, target_hash: jobId, created_at: 450, ciphertext: bytesToHex(jobReplyCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    recipientSecretKey: jobKem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.HandleRequired,
  });
  assert.equal(blockedAnonJobReply.ok, false);
  assert.equal(blockedAnonJobReply.reason, JobsRejectReason.AnonymousDisallowed);

  // Ephemeral anonymous job reply on the named route MUST fail closed with AnonymousRouteRequired!
  const wrongRouteJobReply = await openAndVerifyJobReply({
    rawItem: { object_id: jobReplyId, target_hash: jobId, created_at: 450, ciphertext: bytesToHex(jobReplyCt), submission_route: SubmissionRoute.Named },
    boardKey: BOARD_KEY,
    recipientSecretKey: jobKem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(wrongRouteJobReply.ok, false);
  assert.equal(wrongRouteJobReply.reason, JobsRejectReason.AnonymousRouteRequired);

  const openedJobReply = await openAndVerifyJobReply({
    rawItem: { object_id: jobReplyId, target_hash: jobId, created_at: 450, ciphertext: bytesToHex(jobReplyCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    recipientSecretKey: jobKem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(openedJobReply.ok, true);
  assert.equal(openedJobReply.reply.attribution, 'anonymous');
  assert.equal(openedJobReply.reply.senderClaimSeq, null);
  assert.equal(openedJobReply.reply.senderPkHex, null);

  // Legacy (pre-outer-layer) private replies: named Ed25519-verified replies remain readable,
  // while unwrapped anon_ephemeral replies MUST still fail closed (defeating Coordinator fabrication).
  const { deriveHkdf } = await import('../../sdk/v2/crypto.mjs');
  const legacyNamedId = '7a'.repeat(32);
  const legacyAnonId = '7b'.repeat(32);
  const buildLegacyReplyCt = async (replyId, payloadObj) => {
    const { cipherText: xwingCt, sharedSecret } = xwing.encapsulate(jobKem.publicKey);
    const replyKey = deriveHkdf(sharedSecret, ['proxeny-jobs-reply-aead-v2', DEPLOYMENT, '1', jobId], 32);
    const aesKey = await crypto.subtle.importKey('raw', replyKey, 'AES-GCM', false, ['encrypt']);
    const iv = new Uint8Array(12).fill(0x55);
    const aad = canonical(['proxeny-jobs-reply-v2', DEPLOYMENT, '1', replyId, jobId]);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, utf8ToBytes(JSON.stringify(payloadObj))));
    return new Uint8Array([...xwingCt, ...iv, ...ct]);
  };
  const legacyNamedSig = bytesToHex(ed25519.sign(
    canonical(['proxeny-jobs-reply-sig-v2', DEPLOYMENT, '1', legacyNamedId, jobId, '31', 'Legacy named reply', '', 'handle']),
    bob.seed,
  ));
  const legacyNamedCt = await buildLegacyReplyCt(legacyNamedId, {
    v: 1,
    body: 'Legacy named reply',
    reveal: '',
    attribution: 'handle',
    senderClaimSeq: '31',
    senderSig: legacyNamedSig,
  });
  const openedLegacyNamed = await openAndVerifyJobReply({
    rawItem: { object_id: legacyNamedId, target_hash: jobId, created_at: 451, ciphertext: bytesToHex(legacyNamedCt), submission_route: SubmissionRoute.Named },
    boardKey: BOARD_KEY,
    recipientSecretKey: jobKem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.HandleRequired,
  });
  assert.equal(openedLegacyNamed.ok, true);
  assert.equal(openedLegacyNamed.reply.body, 'Legacy named reply');
  assert.equal(openedLegacyNamed.reply.senderHandle, 'bob');

  const legacyAnonSender = deriveAnonEditKeypair({ entropy: bobEntropy, deploymentId: DEPLOYMENT, epoch: 1n, objectId: legacyAnonId });
  const legacyAnonSig = bytesToHex(ed25519.sign(
    canonical(['proxeny-jobs-reply-anon-sig-v2', DEPLOYMENT, '1', legacyAnonId, jobId, legacyAnonSender.publicKeyHex, 'Forged unwrapped anon reply', '']),
    legacyAnonSender.seed,
  ));
  const legacyAnonCt = await buildLegacyReplyCt(legacyAnonId, {
    v: 2,
    senderMode: 'anon_ephemeral',
    body: 'Forged unwrapped anon reply',
    reveal: '',
    anonSenderPk: legacyAnonSender.publicKeyHex,
    anonSig: legacyAnonSig,
  });
  const blockedLegacyAnon = await openAndVerifyJobReply({
    rawItem: { object_id: legacyAnonId, target_hash: jobId, created_at: 452, ciphertext: bytesToHex(legacyAnonCt), submission_route: SubmissionRoute.Anonymous },
    boardKey: BOARD_KEY,
    recipientSecretKey: jobKem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    postingPolicy: PostingPolicy.AllowAnonymous,
  });
  assert.equal(blockedLegacyAnon.ok, false);
  assert.equal(blockedLegacyAnon.reason, JobsRejectReason.DecryptFailed);

  // sealJobListing UTF-8 wire-size cap guard (<= 4000 UTF-16 chars + anonKemPub exceeds 14,000 B encrypted wire cap)
  await assert.rejects(
    () => sealJobListing({
      boardKey: BOARD_KEY,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      objectId: '79'.repeat(32),
      op: JobsOp.CreateListing,
      fields: {
        title: 'Oversized listing',
        body: '世'.repeat(4000),
        job: openedJob.item.fields.job,
      },
      anonEditSeed: jobEdit.seed,
      anonKemPub: jobKem.publicKey,
    }),
    /maximum encrypted wire size/u,
  );
});

test('walkthrough regressions: 60s-quantized same-minute edits/deletes, renderGuideBlocks emptyText, and zero inline styles (CSP)', async () => {
  const { readdirSync, readFileSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const { renderGuideBlocks } = await import('../../pwa/v2/guide.mjs');
  const { DmOp, projectDmConversations } = await import('../../pwa/v2/messages.mjs');

  // 1. renderGuideBlocks accepts a string 3rd argument (emptyText) without crashing on doc.createElement
  const fakeNodes = [];
  const fakeContainer = { replaceChildren(...nodes) { fakeNodes.splice(0, fakeNodes.length, ...nodes); } };
  const fakeDoc = {
    createElement(tag) {
      return { tag, className: '', textContent: '', children: [], appendChild(c) { this.children.push(c); } };
    },
  };
  renderGuideBlocks(fakeContainer, [], 'No member guide published yet.', fakeDoc);
  assert.equal(fakeNodes.length, 1);
  assert.equal(fakeNodes[0].textContent, 'No member guide published yet.');

  // 2. Same-60s-bucket EditPost with smaller objectId ('00...') MUST still update CreatePost ('ff...')
  const alice = makePersonaSetup(0x81, 40n, 1n, 'alice');
  const bob = makePersonaSetup(0x82, 41n, 1n, 'bob');
  const sameMinute = 1_700_000_040;
  const createId = 'ff'.repeat(32);
  const editId = '00'.repeat(32);
  const threads = projectBoardThreads({
    postItems: [
      {
        objectId: editId,
        createdAt: sameMinute,
        modHidden: false,
        op: BoardOp.EditPost,
        fields: { targetObjectId: createId, subject: 'Updated same-minute', category: 'General', body: 'Edited body' },
        authorPkHex: alice.pkHex,
        anonEditPkHex: null,
      },
      {
        objectId: createId,
        createdAt: sameMinute,
        modHidden: false,
        op: BoardOp.CreatePost,
        fields: { subject: 'Original', category: 'General', body: 'Original body' },
        authorPkHex: alice.pkHex,
        authorClaimSeq: '40',
        authorHandle: 'alice',
        anonEditPkHex: null,
      },
    ],
    commentItems: [],
  });
  assert.equal(threads.length, 1);
  assert.equal(threads[0].body, 'Edited body', 'Same-60s edit with smaller objectId must still apply');

  // 3. Same-60s-bucket DeleteMessage with smaller objectId ('00...') MUST still delete Message ('ff...')
  const { conversations: dmActive } = projectDmConversations({
    viewerPkHex: alice.pkHex,
    items: [
      {
        objectId: editId,
        createdAt: sameMinute,
        op: DmOp.DeleteMessage,
        targetMessageId: createId,
        threadHash: 'aa'.repeat(32),
        senderPkHex: alice.pkHex,
        recipientPkHex: bob.pkHex,
      },
      {
        objectId: createId,
        createdAt: sameMinute,
        op: DmOp.Message,
        body: 'Delete me in same minute',
        threadHash: 'aa'.repeat(32),
        senderPkHex: alice.pkHex,
        recipientPkHex: bob.pkHex,
        senderHandle: 'alice',
        recipientHandle: 'bob',
      },
    ],
  });
  assert.equal(dmActive[0].messages[0].deleted, true, 'Same-60s DM delete with smaller objectId must apply');

  // 4. CSP guard: zero inline `style:` attributes or `.style.` mutations in pwa/v2/*.mjs & pwa/browser.mjs
  const v2Dir = fileURLToPath(new URL('../../pwa/v2/', import.meta.url));
  for (const name of readdirSync(v2Dir)) {
    if (!name.endsWith('.mjs')) continue;
    const src = readFileSync(new URL(`../../pwa/v2/${name}`, import.meta.url), 'utf8');
    assert.equal(/\bstyle\s*:/u.test(src), false, `pwa/v2/${name} must not emit inline style attributes under style-src 'self' CSP`);
    assert.equal(/\.style\./u.test(src), false, `pwa/v2/${name} must not mutate .style.* under style-src 'self' CSP`);
  }
  const browserSrc = readFileSync(new URL('../../pwa/browser.mjs', import.meta.url), 'utf8');
  assert.equal(/\bstyle\s*:|setAttribute\(['"]style['"]|\.style\.width/u.test(browserSrc), false, 'pwa/browser.mjs must not set inline style attributes under style-src \'self\' CSP');

  // 5. Multi-member progress isolation & Term 2 rollover separation regressions
  const { deriveOnboardingView, OnboardingStep } = await import('../../pwa/v2/onboarding.mjs');
  const { deriveMemberIdentity } = await import('../../pwa/v2/vault.mjs');
  const { SessionGate } = await import('../../pwa/v2/alarm.mjs');
  const { JoinStatus } = await import('../../pwa/v2/rollover.mjs');

  const entA = new Uint8Array(16).fill(0x11);
  const entB = new Uint8Array(16).fill(0x22);
  const idA1 = deriveMemberIdentity({ entropy: entA, deploymentId: DEPLOYMENT, epoch: 1n, initialEpoch: 1n });
  const idB1 = deriveMemberIdentity({ entropy: entB, deploymentId: DEPLOYMENT, epoch: 1n, initialEpoch: 1n });
  const readyPosture = { gate: SessionGate.Ready };

  // Member A already submitted joinEpoch for Term 1 (joinCommitment = idA1.epochCommitment).
  // Member B on the same browser MUST see ReadyToJoinEpoch (not AwaitEnrollmentSeal!).
  const stateTerm1 = {
    liveEpoch: 1n,
    latestEpoch: 1n,
    policy: { open_epoch_lead_secs_min: '0' },
    admissionRoster: () => [idA1.directoryId, idB1.directoryId],
    epochRecord: () => ({ enrollmentMembers: [] }),
    claims: new Map(),
    names: new Map(),
  };
  const progressWithAJoin = {
    joinedEpoch: '1',
    joinSessionId: 'open-1',
    joinStatus: JoinStatus.Confirmed,
    joinCommitment: idA1.epochCommitment,
    claimedSlots: {},
  };
  const viewA1 = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 1: bytesToHex(BOARD_KEY) } },
    protocolState: stateTerm1,
    progress: progressWithAJoin,
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-1',
  });
  assert.equal(viewA1.step, OnboardingStep.AwaitEnrollmentSeal, 'Member A who submitted join must wait for seal');

  const viewB1 = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entB), backedUp: true, boardKeys: { 1: bytesToHex(BOARD_KEY) } },
    protocolState: stateTerm1,
    progress: progressWithAJoin,
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-1',
  });
  assert.equal(viewB1.step, OnboardingStep.ReadyToJoinEpoch, 'Member B with different epochCommitment must NOT be trapped on AwaitEnrollmentSeal');

  // Returning Admin on Term 2 who already owns a persistent handle AND already holds Term 2's boardKeyHex:
  // MUST route to ClaimRolloverPersona (not ClaimHandle) AND flag rolloverSeparationBlocked + isZeroLeadEpoch!
  const idA2 = deriveMemberIdentity({ entropy: entA, deploymentId: DEPLOYMENT, epoch: 2n, initialEpoch: 1n });
  const stateTerm2Named = {
    liveEpoch: 2n,
    latestEpoch: 2n,
    policy: { open_epoch_lead_secs_min: '0' },
    admissionRoster: () => [idA2.directoryId],
    epochRecord: () => ({ enrollmentMembers: [idA2.epochCommitment] }),
    claims: new Map([[3n, { epoch: 1n, slot: 0, pk: idA1.personaPk0Hex }]]),
    names: new Map([[4n, { epoch: 1n, claimSeq: 3n }]]),
  };
  const viewA2Named = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 2: bytesToHex(BOARD_KEY) }, handle: 'admin-lead' },
    protocolState: stateTerm2Named,
    progress: {
      joinedEpoch: '2',
      joinSessionId: 'open-2',
      joinStatus: JoinStatus.Confirmed,
      joinCommitment: idA2.epochCommitment,
      claimedSlots: {},
    },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(viewA2Named.step, OnboardingStep.ClaimRolloverPersona, 'Named returning member on Term 2 must claim rollover pass without re-naming');
  assert.equal(viewA2Named.rolloverSeparationBlocked, true, 'Same-open join->claim on Term 2 must flag rolloverSeparationBlocked');
  assert.equal(viewA2Named.isZeroLeadEpoch, true, 'Zero-lead policy must surface isZeroLeadEpoch');

  // Unnamed member on Term 2 with boardKeyHex reaching ClaimHandle in the same app-open MUST ALSO flag rolloverSeparationBlocked
  const stateTerm2Unnamed = { ...stateTerm2Named, names: new Map() };
  const viewA2Unnamed = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 2: bytesToHex(BOARD_KEY) } },
    protocolState: stateTerm2Unnamed,
    progress: {
      joinedEpoch: '2',
      joinSessionId: 'open-2',
      joinStatus: JoinStatus.Confirmed,
      joinCommitment: idA2.epochCommitment,
      claimedSlots: {},
    },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(viewA2Unnamed.step, OnboardingStep.ClaimHandle);
  assert.equal(viewA2Unnamed.rolloverSeparationBlocked, true, 'Term 2 ClaimHandle in same app-open must flag rolloverSeparationBlocked');
  assert.equal(viewA2Unnamed.isZeroLeadEpoch, true);

  // 6. Shared-browser multi-member join/claim guards (preserve same-member duplicate rejections!)
  const { assertRolloverActionAllowed, ClaimSlotStatus, RolloverAction, RolloverMode } = await import('../../pwa/v2/rollover.mjs');
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Join,
      epoch: 1n,
      mode: RolloverMode.Day1Onboarding,
      progress: progressWithAJoin,
      sessionId: 'open-1',
      expectedJoinCommitment: idA1.epochCommitment,
    }),
    /Rollover join already recorded for target epoch/u,
  );
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Join,
    epoch: 1n,
    mode: RolloverMode.Day1Onboarding,
    progress: progressWithAJoin,
    sessionId: 'open-1',
    expectedJoinCommitment: idB1.epochCommitment,
  }));

  const progressWithAConfirmedClaim = {
    ...progressWithAJoin,
    claimedSlots: {
      '1:0': { status: ClaimSlotStatus.Confirmed, sessionId: 'open-1', personaPkHex: idA1.personaPk0Hex },
    },
  };
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Claim,
      epoch: 1n,
      slot: 0,
      mode: RolloverMode.Day1Onboarding,
      progress: progressWithAConfirmedClaim,
      sessionId: 'open-1',
      expectedPersonaPkHex: idA1.personaPk0Hex,
    }),
    /Slot 0 already claimed in epoch 1/u,
  );
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Claim,
    epoch: 1n,
    slot: 0,
    mode: RolloverMode.Day1Onboarding,
    progress: progressWithAConfirmedClaim,
    sessionId: 'open-1',
    expectedPersonaPkHex: idB1.personaPk0Hex,
  }));
  // Ambiguous Posting claim MUST still reject a different persona key (fail closed!)
  const progressWithAPostingClaim = {
    ...progressWithAJoin,
    claimedSlots: {
      '1:0': { status: ClaimSlotStatus.Posting, sessionId: 'open-1', personaPkHex: idA1.personaPk0Hex },
    },
  };
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Claim,
      epoch: 1n,
      slot: 0,
      mode: RolloverMode.Day1Onboarding,
      progress: progressWithAPostingClaim,
      sessionId: 'open-1',
      expectedPersonaPkHex: idB1.personaPk0Hex,
    }),
    /pending log reconciliation/u,
  );

  // 7. Browser Back/Forward hash navigation (navigation.mjs pure core + fail-closed guards)
  const { formatNavHash, NavRouteKind, parseNavHash, resolvePermittedTab } = await import('../../pwa/v2/navigation.mjs');
  const peerPk = 'ab'.repeat(32);
  assert.deepEqual(parseNavHash(''), { kind: NavRouteKind.Empty, tab: null, peerPk: null });
  assert.deepEqual(parseNavHash('#invite=eyJjb2RlIjoiYWEifQ'), { kind: NavRouteKind.Invite, tab: null, peerPk: null });
  assert.deepEqual(parseNavHash('#board'), { kind: NavRouteKind.Tab, tab: 'board', peerPk: null });
  assert.deepEqual(parseNavHash('#roles'), { kind: NavRouteKind.Tab, tab: 'jobs', peerPk: null });
  assert.deepEqual(parseNavHash(`#messages/${peerPk.toUpperCase()}`), { kind: NavRouteKind.Tab, tab: 'messages', peerPk });
  // Negative guards: malformed peer PK, extra path segments, unknown tab
  assert.equal(parseNavHash('#messages/not-a-hex-key').kind, NavRouteKind.Unknown);
  assert.equal(parseNavHash(`#messages/${peerPk}/extra`).kind, NavRouteKind.Unknown);
  assert.equal(parseNavHash('#evil-route').kind, NavRouteKind.Unknown);
  // Formatting & permission fail-closed checks
  assert.equal(formatNavHash({ tab: 'jobs' }), '#roles');
  assert.equal(formatNavHash({ tab: 'messages', peerPk }), `#messages/${peerPk}`);
  assert.equal(formatNavHash({ tab: 'messages', peerPk: 'bad' }), '#messages');
  assert.equal(resolvePermittedTab({ tab: 'admin', isAdmin: false, jobsEnabled: true }), 'board');
  assert.equal(resolvePermittedTab({ tab: 'jobs', isAdmin: true, jobsEnabled: false }), 'board');
  assert.equal(resolvePermittedTab({ tab: 'admin', isAdmin: true, jobsEnabled: false }), 'admin');

  // 8. Admin banned-handles projection & RevokeBan governance payload guards
  const { buildRevokeBanGovernancePayload, listActiveBannedHandles } = await import('../../pwa/v2/unread.mjs');
  const bannedPkHex = 'cd'.repeat(32);
  const bannedState = {
    globalBans: [
      [0n, 0n], // tombstoned (already revoked) slot 0 MUST be excluded
      [111n, 222n], // active ban slot 1
    ],
    claims: new Map([
      [9n, { epoch: 1n, slot: 0, pk: bannedPkHex, tagNonce: 111n, tag: 222n }],
    ]),
    moderationLog: new Map([
      [12n, { action: { kind: 'BanHandleTag', epoch: '1', target_claim_log_seq: '9', target_tag: '222', reason: 'spam' } }],
    ]),
  };
  const bannedHandles = listActiveBannedHandles({
    protocolState: bannedState,
    resolvedHandles: { owners: new Map([['troublemaker', { personaPk: hexToBytes(bannedPkHex), status: 'suspended' }]]) },
  });
  assert.equal(bannedHandles.length, 1, 'Tombstoned ban slots must not appear in active banned handles');
  assert.equal(bannedHandles[0].banId, '1');
  assert.equal(bannedHandles[0].handle, 'troublemaker');
  assert.equal(bannedHandles[0].claimSeq, '9');
  assert.equal(bannedHandles[0].epoch, '1');
  assert.equal(bannedHandles[0].reason, 'spam');

  assert.deepEqual(
    buildRevokeBanGovernancePayload({ targetBanId: '1', reason: 'appeal granted' }),
    { kind: 'RevokeBan', target_ban_id: '1', reason: 'appeal granted' },
  );
  assert.throws(() => buildRevokeBanGovernancePayload({ targetBanId: '-1' }), /non-negative integer/u);
  assert.throws(() => buildRevokeBanGovernancePayload({ targetBanId: 'abc' }), /non-negative integer/u);
  assert.throws(() => buildRevokeBanGovernancePayload({ targetBanId: '1', reason: 'bad\x00reason' }), /Invalid moderation reason/u);

  // 9. Next-epoch pending activation guard prevents duplicate OpenEpoch / Wrong epoch key commitment
  const { describeNextEpochStatus, NextEpochStatus } = await import('../../pwa/v2/admin.mjs');
  const pendingEpochInfo = describeNextEpochStatus({
    protocolState: {
      latestEpoch: 3n,
      epochRecord: e => (BigInt(e) === 3n ? { opensAtSecs: 1_700_000_100n } : null),
    },
    liveEpoch: 2n,
    nowSec: 1_700_000_055,
  });
  assert.equal(pendingEpochInfo.status, NextEpochStatus.PendingActivation);
  assert.equal(pendingEpochInfo.epoch, '3');
  assert.equal(pendingEpochInfo.remainingSecs, 45);

  const readyToOpenInfo = describeNextEpochStatus({
    protocolState: { latestEpoch: 2n, epochRecord: () => ({ opensAtSecs: 1_700_000_000n }) },
    liveEpoch: 2n,
    nowSec: 1_700_000_055,
  });
  assert.equal(readyToOpenInfo.status, NextEpochStatus.CanOpen);
  assert.equal(readyToOpenInfo.nextEpoch, '3');

  // 10. Local ban-list check routes banned member cleanly to BannedFromEpoch (no raw Circom assert)
  const { deploymentHash, derivePersonaTag } = await import('../../sdk/v2/crypto.mjs');
  const idB3 = deriveMemberIdentity({ entropy: entB, deploymentId: DEPLOYMENT, epoch: 3n, initialEpoch: 1n });
  const banNonce = 777n;
  const banTag = derivePersonaTag(deploymentHash(DEPLOYMENT), idB3.rootS, banNonce);
  const stateTerm3Banned = {
    liveEpoch: 3n,
    latestEpoch: 3n,
    policy: { open_epoch_lead_secs_min: '0' },
    admissionRoster: () => [idB3.directoryId],
    epochRecord: () => ({ enrollmentMembers: [], frozenBans: [[banNonce, banTag]] }),
    claims: new Map(),
    names: new Map(),
  };
  const viewB3Banned = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entB), backedUp: true, boardKeys: {} },
    protocolState: stateTerm3Banned,
    progress: null,
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-3',
  });
  assert.equal(viewB3Banned.step, OnboardingStep.BannedFromEpoch, 'Banned member must see BannedFromEpoch before Circom prover');
  // Tombstoned ban ([0n, banTag]) MUST NOT mark member banned
  const stateTerm3Revoked = {
    ...stateTerm3Banned,
    epochRecord: () => ({ enrollmentMembers: [], frozenBans: [[0n, banTag]] }),
  };
  const viewB3Revoked = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entB), backedUp: true, boardKeys: {} },
    protocolState: stateTerm3Revoked,
    progress: null,
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-3',
  });
  assert.equal(viewB3Revoked.step, OnboardingStep.ReadyToJoinEpoch, 'Revoked/tombstoned ban must not block enrollment');

  // 11. Term-rollover handle rotation: KeepExisting vs RotateFresh + cross-term 12-word restore recovery
  const { deriveRolloverPersonaKeypair, RolloverHandleChoice } = await import('../../pwa/v2/vault.mjs');
  const { deriveWrapOwnerKeypair } = await import('../../sdk/v2/crypto.mjs');

  const idRot1 = deriveMemberIdentity({ entropy: entA, deploymentId: DEPLOYMENT, epoch: 1n, initialEpoch: 1n });
  const idRot2Initial = deriveMemberIdentity({ entropy: entA, deploymentId: DEPLOYMENT, epoch: 2n, initialEpoch: 1n });
  // Cannot rotate on Term 1 (initial epoch) or with an invalid choice
  assert.throws(
    () => deriveRolloverPersonaKeypair({
      entropy: entA,
      deploymentId: DEPLOYMENT,
      targetEpoch: 1n,
      choice: RolloverHandleChoice.RotateFresh,
      currentIdentity: idRot1,
    }),
    /Cannot rotate to a fresh handle during initial term onboarding/u,
  );
  assert.throws(
    () => deriveRolloverPersonaKeypair({
      entropy: entA,
      deploymentId: DEPLOYMENT,
      targetEpoch: 2n,
      choice: 'bogus',
      currentIdentity: idRot2Initial,
    }),
    /Invalid RolloverHandleChoice/u,
  );
  // KeepExisting reuses Term 1's persistent persona key; RotateFresh produces an unlinkable Term 2 key
  const kept = deriveRolloverPersonaKeypair({
    entropy: entA,
    deploymentId: DEPLOYMENT,
    targetEpoch: 2n,
    choice: RolloverHandleChoice.KeepExisting,
    currentIdentity: idRot2Initial,
  });
  assert.equal(kept.personaPkHex, idRot1.personaPk0Hex);
  const rotated = deriveRolloverPersonaKeypair({
    entropy: entA,
    deploymentId: DEPLOYMENT,
    targetEpoch: 2n,
    choice: RolloverHandleChoice.RotateFresh,
    currentIdentity: idRot2Initial,
  });
  assert.notEqual(rotated.personaPkHex, idRot1.personaPk0Hex, 'Rotated Term 2 persona key must be distinct/unlinkable');

  // Once rotated claim lands in Term 2, 12-word restore in Term 2 AND rollover to Term 3 automatically adopt it!
  const wrapOwner2Hex = bytesToHex(deriveWrapOwnerKeypair(entA, DEPLOYMENT, 2n).publicKey).toLowerCase();
  const stateAfterRotate2 = {
    liveEpoch: 2n,
    latestEpoch: 2n,
    policy: { open_epoch_lead_secs_min: '0' },
    admissionRoster: () => [idRot1.directoryId],
    epochRecord: () => ({ enrollmentMembers: [idRot2Initial.epochCommitment], frozenBans: [] }),
    claims: new Map([
      [3n, { epoch: 1n, slot: 0, pk: idRot1.personaPk0Hex, wrapOwnerPkE: bytesToHex(deriveWrapOwnerKeypair(entA, DEPLOYMENT, 1n).publicKey).toLowerCase() }],
      [15n, { epoch: 2n, slot: 0, pk: rotated.personaPkHex, wrapOwnerPkE: wrapOwner2Hex }],
    ]),
    names: new Map([[4n, { epoch: 1n, claimSeq: 3n }]]),
  };
  // In Term 2 after rotated claim (unnamed so far), deriveOnboardingView routes straight to NameHandle!
  const viewAfterRotate2 = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 2: bytesToHex(BOARD_KEY) } },
    protocolState: stateAfterRotate2,
    progress: null,
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(viewAfterRotate2.step, OnboardingStep.NameHandle, 'Fresh rotated claim must prompt to pick new @handle');
  assert.equal(viewAfterRotate2.identity.personaPk0Hex, rotated.personaPkHex);

  // Rolling over to Term 3 (before Term 3 claim): deriveMemberIdentity carries forward Term 2's rotated key!
  const idCarry3 = deriveMemberIdentity({
    entropy: entA,
    deploymentId: DEPLOYMENT,
    epoch: 3n,
    initialEpoch: 1n,
    protocolState: stateAfterRotate2,
  });
  assert.equal(idCarry3.personaPk0Hex, rotated.personaPkHex, 'Term 3 rollover must automatically carry forward Term 2 rotated handle');

  // 12. Unwitnessed k=0 disclosure routes to telemetryNote rather than cluttering top banner slot
  const { formatV2PostureStatus } = await import('../../pwa/v2/runtime.mjs');
  const { UiBannerKind } = await import('../../pwa/v2/alarm.mjs');
  const readyUnwitnessed = formatV2PostureStatus({
    gate: SessionGate.Ready,
    banners: [{
      kind: UiBannerKind.WitnessUnwitnessedDisclosure,
      message: 'Unwitnessed static mode (k = 0): no external witness cosignatures protect against split-view equivocation.',
    }],
  });
  assert.equal(readyUnwitnessed.telemetryNote, 'Unwitnessed (k = 0)');
  assert.equal(readyUnwitnessed.bannerText, '');
  // Routine FirstTrustOrPinReset and SpecCheckFallback also stay out of #message on Ready
  const readyRoutineDiagnostics = formatV2PostureStatus({
    gate: SessionGate.Ready,
    banners: [
      { kind: UiBannerKind.WitnessUnwitnessedDisclosure, message: 'Unwitnessed static mode (k = 0)' },
      { kind: UiBannerKind.FirstTrustOrPinReset, message: 'No stored checkpoint pin found on this device' },
      { kind: UiBannerKind.SpecCheckFallback, message: 'Browser WebCrypto Ed25519 failed strict verification self-test' },
    ],
  });
  assert.equal(readyRoutineDiagnostics.bannerText, '');
  assert.ok(readyRoutineDiagnostics.telemetryNoteTitle.includes('No stored checkpoint pin'));
  // Actionable warnings (like StorageNotPersistent) and Compromise alarms MUST still surface in bannerText
  const readyStorageWarn = formatV2PostureStatus({
    gate: SessionGate.Ready,
    banners: [
      { kind: UiBannerKind.FirstTrustOrPinReset, message: 'No stored checkpoint pin' },
      { kind: UiBannerKind.StorageNotPersistent, message: 'Storage persistence denied' },
    ],
  });
  assert.equal(readyStorageWarn.bannerText, 'Storage persistence denied');
  // Compromise alarms MUST still surface prominently in bannerText
  const alarmWithUnwitnessed = formatV2PostureStatus({
    gate: SessionGate.HaltedCompromise,
    banners: [
      { kind: UiBannerKind.CompromiseAlarm, message: 'Fork detected' },
      { kind: UiBannerKind.WitnessUnwitnessedDisclosure, message: 'Unwitnessed static mode (k = 0)' },
    ],
  });
  assert.equal(alarmWithUnwitnessed.isError, true);
  assert.equal(alarmWithUnwitnessed.bannerText, 'Fork detected');

  // 13. Tab session never persists vault snapshots and refuses passkey/passphrase bypass
  const {
    parseTabSession,
    serializeTabSession,
    shouldAllowTabSession,
  } = await import('../../pwa/v2/unread.mjs');
  const genHash = 'de'.repeat(32);
  const entHex = '12'.repeat(16);
  const bkHex = 'ab'.repeat(32);
  const encodedSnap = serializeTabSession({
    entropyHex: entHex,
    genesisHash: genHash,
    snapshot: { boardKeys: { 1: bkHex }, handle: 'alice-v2' },
  });
  assert.equal(encodedSnap.includes(bkHex), false, 'Tab session must never serialize boardKeys into sessionStorage');
  const parsedSnap = parseTabSession(encodedSnap, genHash);
  assert.deepEqual(parsedSnap, { entropyHex: entHex, genesisHash: genHash });
  assert.equal(parseTabSession(encodedSnap, 'ff'.repeat(32)), null, 'Mismatched genesisHash must reject tab session');
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: true, hasSavedPassphrase: false }), false);
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: false, hasSavedPassphrase: true }), false);
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: false, hasSavedPassphrase: false }), true);

  // 13b. Defense-in-depth reader check drops content from server-muted or ban-suspended inner authors
  const mutedAuthor = makePersonaSetup(0x61, 51, 1n, 'muted-user');
  const recipientPeer = makePersonaSetup(0x62, 52, 1n, 'clean-peer');
  const baseClaims = new Map([
    [51n, { epoch: 1n, slot: PersonaSlot.Primary, pk: mutedAuthor.pkHex, tagNonce: 9n, tag: 999n }],
    [52n, { epoch: 1n, slot: PersonaSlot.Primary, pk: recipientPeer.pkHex, tagNonce: 10n, tag: 1000n }],
  ]);
  const stateWithMute = {
    claims: baseClaims,
    moderationLog: new Map([
      [1n, { kind: 'MutePersona', epoch: '1', target_persona_pk: mutedAuthor.pkHex }],
    ]),
  };
  const stateWithBan = {
    claims: baseClaims,
    globalBans: [[9n, 999n]],
  };
  const stateUnmuted = {
    claims: baseClaims,
    moderationLog: new Map([
      [1n, { kind: 'MutePersona', epoch: '1', target_persona_pk: mutedAuthor.pkHex }],
      [2n, { kind: 'UnmutePersona', epoch: '1', target_persona_pk: mutedAuthor.pkHex }],
    ]),
  };
  const postObjId = 'a1'.repeat(32);
  const postCt = await sealBoardPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    kind: BoardContentKind.Board,
    objectId: postObjId,
    op: BoardOp.CreatePost,
    fields: { subject: 'Sneaky post', body: 'Bypass attempt', category: 'General', attribution: AttributionMode.Handle },
    authorClaimSeq: 51n,
    personaSeed: mutedAuthor.seed,
  });
  const rawPost = { object_id: postObjId, target_hash: null, created_at: 120, ciphertext: bytesToHex(postCt) };
  const openedMutedPost = await openAndVerifyBoardItem({
    rawItem: rawPost,
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateWithMute,
  });
  assert.equal(openedMutedPost.ok, false);
  assert.equal(openedMutedPost.reason, BoardRejectReason.AuthorModerated);
  const openedBannedPost = await openAndVerifyBoardItem({
    rawItem: rawPost,
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateWithBan,
  });
  assert.equal(openedBannedPost.ok, false);
  assert.equal(openedBannedPost.reason, BoardRejectReason.AuthorModerated);
  const openedUnmutedPost = await openAndVerifyBoardItem({
    rawItem: rawPost,
    kind: BoardContentKind.Board,
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateUnmuted,
  });
  assert.equal(openedUnmutedPost.ok, true);

  const { openAndVerifyPollItem, sealPollPayload } = await import('../../pwa/v2/polls.mjs');
  const pollObjId = 'a2'.repeat(32);
  const pollCt = await sealPollPayload({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    pollId: pollObjId,
    question: 'Bypass poll?',
    options: ['Yes', 'No'],
    authorClaimSeq: 51n,
    personaSeed: mutedAuthor.seed,
  });
  const openedMutedPoll = await openAndVerifyPollItem({
    rawItem: { object_id: pollObjId, created_at: 120, ciphertext: bytesToHex(pollCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateWithMute,
  });
  assert.equal(openedMutedPoll.ok, false);
  assert.equal(openedMutedPoll.reason, BoardRejectReason.AuthorModerated);

  const { generateDmTargetHash, openAndVerifyDirectMessage, sealDirectMessage } = await import('../../pwa/v2/messages.mjs');
  const dmObjId = 'a3'.repeat(32);
  const dmTargetHash = generateDmTargetHash();
  const dmCt = await sealDirectMessage({
    recipientKemPub: recipientPeer.kem.publicKey,
    senderKemPub: mutedAuthor.kem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: dmObjId,
    targetHash: dmTargetHash,
    senderClaimSeq: 51n,
    recipientClaimSeq: 52n,
    personaSeed: mutedAuthor.seed,
    body: 'Sneaky DM',
  });
  const openedBannedDm = await openAndVerifyDirectMessage({
    rawItem: { object_id: dmObjId, target_hash: dmTargetHash, created_at: 120, ciphertext: bytesToHex(dmCt) },
    viewerKemSecretKey: recipientPeer.kem.secretKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateWithBan,
  });
  assert.equal(openedBannedDm.ok, false);
  assert.equal(openedBannedDm.reason, BoardRejectReason.AuthorModerated);

  const jobObjId = 'a4'.repeat(32);
  const jobCt = await sealJobListing({
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: jobObjId,
    op: JobsOp.CreateListing,
    fields: {
      title: 'Muted role',
      body: 'Should be dropped',
      attribution: 'handle',
      job: {
        kind: JobCardKind.Role,
        status: JobStatus.Open,
        track: 'Operations',
        experience: ExperienceBand.Mid,
        work_type: WorkType.FullTime,
        location: 'US',
        skills: ['ops'],
      },
    },
    authorClaimSeq: 51n,
    personaSeed: mutedAuthor.seed,
  });
  const openedMutedJob = await openAndVerifyJobListing({
    rawItem: { object_id: jobObjId, created_at: 120, ciphertext: bytesToHex(jobCt) },
    boardKey: BOARD_KEY,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: stateWithMute,
  });
  assert.equal(openedMutedJob.ok, false);
  assert.equal(openedMutedJob.reason, JobsRejectReason.AuthorModerated);

  // 14. Roles Hide/Unhide parity: projectJobListings retains modHidden for placeholder/Unhide,
  // while filterJobCards refuses to leak hidden metadata via search/filter queries.
  const hiddenJobId = 'ee'.repeat(32);
  const visibleJobId = 'dd'.repeat(32);
  const sampleJob = {
    kind: JobCardKind.Role,
    status: JobStatus.Open,
    track: 'Engineering / Software',
    experience: ExperienceBand.Mid,
    work_type: WorkType.Remote,
    location: 'US',
    compensation: '$150k',
    skills: ['rust', 'secret-keyword'],
  };
  const projectedWithHidden = projectJobListings({
    items: [
      {
        op: JobsOp.CreateListing,
        objectId: hiddenJobId,
        epoch: 1n,
        createdAt: 200,
        modHidden: true,
        attribution: 'handle',
        authorClaimSeq: '10',
        authorPkHex: 'aa'.repeat(32),
        authorHandle: 'alice',
        fields: { title: 'Hidden Secret Role', body: 'Classified details', job: sampleJob },
      },
      {
        op: JobsOp.CreateListing,
        objectId: visibleJobId,
        epoch: 1n,
        createdAt: 100,
        modHidden: false,
        attribution: 'handle',
        authorClaimSeq: '10',
        authorPkHex: 'aa'.repeat(32),
        authorHandle: 'alice',
        fields: { title: 'Public Role', body: 'Open to all', job: { ...sampleJob, skills: ['rust'] } },
      },
    ],
  });
  assert.equal(projectedWithHidden.length, 2, 'projectJobListings must retain modHidden listings for Unhide placeholder');
  assert.equal(projectedWithHidden.find(l => l.objectId === hiddenJobId)?.modHidden, true);
  // Unfiltered view includes hidden placeholder
  const unfilteredRoles = filterJobCards(projectedWithHidden, { kind: JobCardKind.Role });
  assert.equal(unfilteredRoles.length, 2);
  // Filtered or searched views MUST NOT match hidden listings (prevent oracle leak)
  assert.equal(
    filterJobCards(projectedWithHidden, { kind: JobCardKind.Role, query: 'secret-keyword' }).length,
    0,
    'Search query must not reveal modHidden listings',
  );
  assert.equal(
    filterJobCards(projectedWithHidden, { kind: JobCardKind.Role, track: 'Engineering / Software' }).length,
    1,
    'Track filter must exclude modHidden listings',
  );

  // 15. RotateFresh immediate pre-checkpoint transition to AwaitClaimConfirmation (+ fail-closed cross-account guard)
  const stateBeforeRotate2Checkpoint = {
    liveEpoch: 2n,
    latestEpoch: 2n,
    policy: { open_epoch_lead_secs_min: '0' },
    admissionRoster: () => [idRot1.directoryId],
    epochRecord: () => ({ enrollmentMembers: [idRot2Initial.epochCommitment], frozenBans: [] }),
    claims: new Map([
      [3n, { epoch: 1n, slot: 0, pk: idRot1.personaPk0Hex, wrapOwnerPkE: bytesToHex(deriveWrapOwnerKeypair(entA, DEPLOYMENT, 1n).publicKey).toLowerCase() }],
    ]),
    names: new Map([[4n, { epoch: 1n, claimSeq: 3n }]]),
  };
  const viewPendingRotate2 = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 2: bytesToHex(BOARD_KEY) } },
    protocolState: stateBeforeRotate2Checkpoint,
    progress: { claimedSlots: { '2:0': { status: 'confirmed', personaPkHex: rotated.personaPkHex } } },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(
    viewPendingRotate2.step,
    OnboardingStep.AwaitClaimConfirmation,
    'RotateFresh claim must immediately advance to AwaitClaimConfirmation before checkpoint seals',
  );
  // Negative guard: an unrelated third-party personaPkHex in claimedSlots MUST be ignored
  const viewWrongPkSlot = deriveOnboardingView({
    deploymentId: DEPLOYMENT,
    initialEpoch: 1n,
    vault: { entropyHex: bytesToHex(entA), backedUp: true, boardKeys: { 2: bytesToHex(BOARD_KEY) } },
    protocolState: stateBeforeRotate2Checkpoint,
    progress: { claimedSlots: { '2:0': { status: 'confirmed', personaPkHex: '99'.repeat(32) } } },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(
    viewWrongPkSlot.step,
    OnboardingStep.ClaimRolloverPersona,
    'Unrelated personaPkHex in claimedSlots must fail closed and stay on ClaimRolloverPersona',
  );
});
