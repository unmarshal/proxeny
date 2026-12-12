import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveAdminKemKeypair, deriveEpochKemKeypair, digest } from '../../sdk/v2/crypto.mjs';
import { encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import { deriveAdminSigningKeypairs, deriveModeratorSigningKeypairs } from '../../pwa/v2/admin.mjs';
import {
  deriveIntroHid,
  openAndVerifyIntroContact,
  resolveIntroRoleAndKeys,
  sealIntroContact,
  wrapIntroDepositKey,
} from '../../pwa/v2/intro.mjs';
import {
  buildVerifiedTargetsIndex,
  collectStewardRecipients,
  deriveReportsTargetHash,
  EvidenceVerification,
  openAndVerifyReportItem,
  projectAbuseReports,
  ReportAttribution,
  ReportReason,
  ReportRejectReason,
  ReportResolution,
  ReportTargetKind,
  sealAbuseReport,
  sealReportResolution,
  TargetVerification,
} from '../../pwa/v2/reports.mjs';

const DEPLOYMENT = 'abuse-reports-test-v2';
const BOARD_KEY = new Uint8Array(32).fill(0x5c);
const WRONG_BOARD_KEY = new Uint8Array(32).fill(0x9f);

function makeActor(seedByte, claimSeq, handle) {
  const entropy = new Uint8Array(16).fill(seedByte);
  const personaSeed = new Uint8Array(32).fill(seedByte);
  const pk = ed25519.getPublicKey(personaSeed);
  const pkHex = bytesToHex(pk).toLowerCase();
  const epochKem = deriveEpochKemKeypair(entropy, DEPLOYMENT, 1n);
  return { entropy, personaSeed, pk, pkHex, epochKem, claimSeq: BigInt(claimSeq), handle };
}

test('reports: multi-recipient X-Wing encryption, verified signed contact evidence, and fail-closed negative guards', async () => {
  const admin = makeActor(0x11, 10, 'alice-admin');
  const mod = makeActor(0x22, 11, 'mike-mod');
  const reporter = makeActor(0x33, 12, 'rachel-rep');
  const offender = makeActor(0x44, 13, 'oscar-bad');
  const bystander = makeActor(0x55, 14, 'carol-other');

  const adminSign = deriveAdminSigningKeypairs(admin.entropy, DEPLOYMENT);
  const adminKem = deriveAdminKemKeypair(admin.entropy, DEPLOYMENT);
  const modSign = deriveModeratorSigningKeypairs(mod.personaSeed, DEPLOYMENT);

  const protocolState = {
    adminSet: {
      threshold_m: '1',
      members: [{
        signing: {
          ed25519: adminSign.ed25519PkHex,
          mldsa65: adminSign.mldsa65PkHex,
        },
        admin_kem_pub: encodeBase64(adminKem.publicKey),
      }],
    },
    activeModerators: new Map([
      [modSign.ed25519PkHex, digest(hexToBytes(mod.pkHex))],
    ]),
    claims: new Map([
      [admin.claimSeq, { epoch: 1n, slot: PersonaSlot.Primary, pk: admin.pkHex, kemPubE: encodeBase64(admin.epochKem.publicKey) }],
      [mod.claimSeq, { epoch: 1n, slot: PersonaSlot.Primary, pk: mod.pkHex, kemPubE: encodeBase64(mod.epochKem.publicKey) }],
      [reporter.claimSeq, { epoch: 1n, slot: PersonaSlot.Primary, pk: reporter.pkHex, kemPubE: encodeBase64(reporter.epochKem.publicKey) }],
      [offender.claimSeq, { epoch: 1n, slot: PersonaSlot.Primary, pk: offender.pkHex, kemPubE: encodeBase64(offender.epochKem.publicKey) }],
      [bystander.claimSeq, { epoch: 1n, slot: PersonaSlot.Primary, pk: bystander.pkHex, kemPubE: encodeBase64(bystander.epochKem.publicKey) }],
    ]),
  };
  const resolvedHandles = {
    owners: new Map([
      [admin.handle, { personaPk: admin.pk }],
      [mod.handle, { personaPk: mod.pk }],
      [reporter.handle, { personaPk: reporter.pk }],
      [offender.handle, { personaPk: offender.pk }],
      [bystander.handle, { personaPk: bystander.pk }],
    ]),
  };

  // 1. collectStewardRecipients gathers BOTH Admin and active Moderator X-Wing keys
  const recipients = collectStewardRecipients({ protocolState, targetEpoch: 1n });
  assert.equal(recipients.length, 2);
  assert.ok(recipients.some(r => r.id === 'admin:0'));
  assert.ok(recipients.some(r => r.id === `mod:${mod.pkHex}`));

  // 2. Offender deposits fake contact details in mutual reveal; reporter opens & verifies signed packet
  const roleInfo = resolveIntroRoleAndKeys({ viewerPkHex: reporter.pkHex, peerPkHex: offender.pkHex });
  const hid = deriveIntroHid({ deploymentId: DEPLOYMENT, epoch: 1n, reqPkHex: roleInfo.reqPkHex, respPkHex: roleInfo.respPkHex });
  const sealedFake = await sealIntroContact({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid,
    role: roleInfo.peerRole,
    contact: { name: 'Fake Name', contact: 'lol-gotcha@invalid', note: 'troll' },
    personaSeed: offender.personaSeed,
  });
  const wrappedFake = await wrapIntroDepositKey({
    depositKey: sealedFake.depositKey,
    recipientKemPub: reporter.epochKem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid,
    role: roleInfo.peerRole,
  });
  const openedFake = await openAndVerifyIntroContact({
    ciphertextHex: bytesToHex(sealedFake.ciphertext),
    keyWrapHex: bytesToHex(wrappedFake.keyWrap),
    expectedPackageHash: sealedFake.packageHash,
    recipientSecretKey: reporter.epochKem.secretKey,
    senderPkHex: offender.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid,
    senderRole: roleInfo.peerRole,
  });
  assert.equal(openedFake.ok, true);
  assert.ok(openedFake.contact.senderSig);

  // 3. Reporter seals ContactReveal abuse report with offender's signed contact evidence
  const reportId = 'aa'.repeat(32);
  const targetHash = deriveReportsTargetHash(DEPLOYMENT, 1n);
  const reportCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: reportId,
    targetKind: ReportTargetKind.ContactReveal,
    targetId: hid,
    targetEpoch: 1n,
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.FakeContact,
    note: 'Deposited bogus contact info during mutual reveal.',
    contactEvidence: {
      hid,
      epoch: '1',
      senderRole: openedFake.contact.senderRole,
      senderPkHex: offender.pkHex,
      name: openedFake.contact.name,
      contact: openedFake.contact.contact,
      note: openedFake.contact.note,
      senderSig: openedFake.contact.senderSig,
    },
    reporterAttribution: ReportAttribution.Handle,
    reporterClaimSeq: String(reporter.claimSeq),
    reporterSeed: reporter.personaSeed,
  });
  const rawReport = {
    object_id: reportId,
    target_hash: targetHash,
    created_at: 120,
    ciphertext: bytesToHex(reportCt),
  };

  // Both Admin AND active Moderator can decrypt and independently verify the signed evidence!
  const adminKeys = [{ id: 'admin:0', secretKey: adminKem.secretKey }];
  const modKeys = [{ id: `mod:${mod.pkHex}`, secretKey: mod.epochKem.secretKey }];
  const bystanderKeys = [{ id: `mod:${bystander.pkHex}`, secretKey: bystander.epochKem.secretKey }];

  const asAdmin = await openAndVerifyReportItem({
    rawItem: rawReport,
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asAdmin.ok, true);
  assert.equal(asAdmin.item.evidenceStatus, EvidenceVerification.VerifiedSignedContact);
  assert.equal(asAdmin.item.targetVerification, TargetVerification.VerifiedContactEvidence);
  assert.equal(asAdmin.item.reporterHandle, 'rachel-rep');
  assert.equal(asAdmin.item.targetAuthorHandle, 'oscar-bad');
  assert.equal(asAdmin.item.targetAuthorClaimSeq, String(offender.claimSeq));
  assert.equal(asAdmin.item.contactEvidence.contact, 'lol-gotcha@invalid');

  const asMod = await openAndVerifyReportItem({
    rawItem: rawReport,
    boardKey: BOARD_KEY,
    stewardKeys: modKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asMod.ok, true);
  assert.equal(asMod.item.evidenceStatus, EvidenceVerification.VerifiedSignedContact);
  assert.equal(asMod.item.targetVerification, TargetVerification.VerifiedContactEvidence);

  // Guard 1: Non-steward cannot decrypt
  const asBystander = await openAndVerifyReportItem({
    rawItem: rawReport,
    boardKey: BOARD_KEY,
    stewardKeys: bystanderKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asBystander.ok, false);
  assert.equal(asBystander.reason, ReportRejectReason.DecryptFailed);

  // Guard 1b: Missing or wrong boardKey fails closed (prevents Coordinator from forging reports!)
  const wrongBoardKey = await openAndVerifyReportItem({
    rawItem: rawReport,
    boardKey: WRONG_BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongBoardKey.ok, false);
  assert.equal(wrongBoardKey.reason, ReportRejectReason.DecryptFailed);

  const missingBoardKey = await openAndVerifyReportItem({
    rawItem: rawReport,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(missingBoardKey.ok, false);
  assert.equal(missingBoardKey.reason, ReportRejectReason.DecryptFailed);

  // Guard 2: Wrong target_hash fails closed
  const wrongTarget = await openAndVerifyReportItem({
    rawItem: { ...rawReport, target_hash: 'ff'.repeat(32) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(wrongTarget.ok, false);
  assert.equal(wrongTarget.reason, ReportRejectReason.WrongTargetHash);

  // Guard 3: Cross-objectId AAD transplant fails closed
  const transplanted = await openAndVerifyReportItem({
    rawItem: { ...rawReport, object_id: 'bb'.repeat(32) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(transplanted.ok, false);
  assert.equal(transplanted.reason, ReportRejectReason.DecryptFailed);

  // Guard 4: Tampered contact evidence (framing attempt) -> InvalidSignedContact + Unverified!
  const tamperedId = 'cc'.repeat(32);
  const tamperedCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: tamperedId,
    targetKind: ReportTargetKind.ContactReveal,
    targetId: hid,
    targetEpoch: 1n,
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.FakeContact,
    contactEvidence: {
      hid,
      epoch: '1',
      senderRole: openedFake.contact.senderRole,
      senderPkHex: offender.pkHex,
      name: 'Framed Harsh Text',
      contact: openedFake.contact.contact,
      note: openedFake.contact.note,
      senderSig: openedFake.contact.senderSig,
    },
    reporterAttribution: ReportAttribution.Handle,
    reporterClaimSeq: String(reporter.claimSeq),
    reporterSeed: reporter.personaSeed,
  });
  const openedTampered = await openAndVerifyReportItem({
    rawItem: { object_id: tamperedId, target_hash: targetHash, created_at: 120, ciphertext: bytesToHex(tamperedCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedTampered.ok, true);
  assert.equal(openedTampered.item.evidenceStatus, EvidenceVerification.InvalidSignedContact);
  assert.equal(openedTampered.item.targetVerification, TargetVerification.Unverified);
  assert.equal(openedTampered.item.targetAuthorPkHex, null);

  // Guard 5: Attaching offender's valid signature while accusing bystander -> InvalidSignedContact + Unverified!
  const framedBystanderId = 'cd'.repeat(32);
  const framedBystanderCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: framedBystanderId,
    targetKind: ReportTargetKind.ContactReveal,
    targetId: hid,
    targetEpoch: 1n,
    targetAuthorPkHex: bystander.pkHex,
    reason: ReportReason.FakeContact,
    contactEvidence: {
      hid,
      epoch: '1',
      senderRole: openedFake.contact.senderRole,
      senderPkHex: offender.pkHex,
      name: openedFake.contact.name,
      contact: openedFake.contact.contact,
      note: openedFake.contact.note,
      senderSig: openedFake.contact.senderSig,
    },
    reporterAttribution: ReportAttribution.Handle,
    reporterClaimSeq: String(reporter.claimSeq),
    reporterSeed: reporter.personaSeed,
  });
  const openedFramed = await openAndVerifyReportItem({
    rawItem: { object_id: framedBystanderId, target_hash: targetHash, created_at: 120, ciphertext: bytesToHex(framedBystanderCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedFramed.ok, true);
  assert.equal(openedFramed.item.evidenceStatus, EvidenceVerification.InvalidSignedContact);
  assert.equal(openedFramed.item.targetVerification, TargetVerification.Unverified);

  // Guard 5b (Finding 3 PoC): Throwaway key NOT in protocolState.claims CANNOT forge VerifiedSignedContact
  // or attach a reporter-supplied handle like @victim!
  const throwaway = makeActor(0x99, 999, 'throwaway');
  const throwawayRole = resolveIntroRoleAndKeys({ viewerPkHex: reporter.pkHex, peerPkHex: throwaway.pkHex });
  const throwawayHid = deriveIntroHid({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    reqPkHex: throwawayRole.reqPkHex,
    respPkHex: throwawayRole.respPkHex,
  });
  const throwawaySealed = await sealIntroContact({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: throwawayHid,
    role: throwawayRole.peerRole,
    contact: { name: 'Fabricated Victim', contact: 'framed@example.com', note: 'fake threat' },
    personaSeed: throwaway.personaSeed,
  });
  const throwawayWrapped = await wrapIntroDepositKey({
    depositKey: throwawaySealed.depositKey,
    recipientKemPub: reporter.epochKem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: throwawayHid,
    role: throwawayRole.peerRole,
  });
  const throwawayOpened = await openAndVerifyIntroContact({
    ciphertextHex: bytesToHex(throwawaySealed.ciphertext),
    keyWrapHex: bytesToHex(throwawayWrapped.keyWrap),
    expectedPackageHash: throwawaySealed.packageHash,
    recipientSecretKey: reporter.epochKem.secretKey,
    senderPkHex: throwaway.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: throwawayHid,
    senderRole: throwawayRole.peerRole,
  });
  assert.equal(throwawayOpened.ok, true);
  const forgedThrowawayId = 'cf'.repeat(32);
  // Hand-craft raw payload including legacy untrusted targetAuthorHandle/targetAuthorClaimSeq/targetSnippet fields!
  const craftedPayload = {
    op: 'submit_report',
    targetKind: ReportTargetKind.ContactReveal,
    targetId: throwawayHid,
    targetEpoch: '1',
    targetAuthorPkHex: throwaway.pkHex,
    targetAuthorHandle: 'carol-other',
    targetAuthorClaimSeq: String(bystander.claimSeq),
    targetSnippet: 'FABRICATED QUOTE',
    reason: ReportReason.FakeContact,
    note: 'Trying to frame @carol-other',
    contactEvidence: {
      hid: throwawayHid,
      epoch: '1',
      senderRole: throwawayOpened.contact.senderRole,
      senderPkHex: throwaway.pkHex,
      name: throwawayOpened.contact.name,
      contact: throwawayOpened.contact.contact,
      note: throwawayOpened.contact.note,
      senderSig: throwawayOpened.contact.senderSig,
    },
    reporterAttribution: ReportAttribution.Anonymous,
  };
  // Encrypt craftedPayload using real boardKey + steward KEM to simulate a malicious member.
  const dek = new Uint8Array(32).fill(7);
  const innerIv = new Uint8Array(12).fill(8);
  const innerAad = canonical(['proxeny-report-aead-v2', DEPLOYMENT, '1', forgedThrowawayId]);
  const innerKey = await globalThis.crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['encrypt']);
  const innerCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: innerIv, additionalData: innerAad },
    innerKey,
    utf8ToBytes(JSON.stringify(craftedPayload)),
  ));
  const encap = xwing.encapsulate(adminKem.publicKey);
  const wAad = canonical(['proxeny-report-wrap-v2', DEPLOYMENT, '1', forgedThrowawayId, 'admin:0']);
  const wCombined = new Uint8Array(encap.sharedSecret.length + wAad.length);
  wCombined.set(encap.sharedSecret, 0);
  wCombined.set(wAad, encap.sharedSecret.length);
  const wKey = await globalThis.crypto.subtle.importKey('raw', sha256(wCombined), 'AES-GCM', false, ['encrypt']);
  const wIv = new Uint8Array(12).fill(9);
  const wCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: wIv, additionalData: wAad },
    wKey,
    dek,
  ));
  const innerJson = utf8ToBytes(JSON.stringify({
    v: 2,
    iv: encodeBase64(innerIv),
    ct: encodeBase64(innerCt),
    wraps: [{ id: 'admin:0', kemCt: encodeBase64(encap.cipherText), iv: encodeBase64(wIv), ct: encodeBase64(wCt) }],
  }));
  const outerDomain = canonical(['proxeny-report-board-key-v2', DEPLOYMENT, '1']);
  const outerComb = new Uint8Array(BOARD_KEY.length + outerDomain.length);
  outerComb.set(BOARD_KEY, 0);
  outerComb.set(outerDomain, BOARD_KEY.length);
  const outerKey = await globalThis.crypto.subtle.importKey('raw', sha256(outerComb), 'AES-GCM', false, ['encrypt']);
  const outerIv = new Uint8Array(12).fill(10);
  const outerAad = canonical(['proxeny-report-outer-v2', DEPLOYMENT, '1', forgedThrowawayId]);
  const outerCt = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: outerIv, additionalData: outerAad },
    outerKey,
    innerJson,
  ));
  const openedThrowaway = await openAndVerifyReportItem({
    rawItem: {
      object_id: forgedThrowawayId,
      target_hash: targetHash,
      created_at: 125,
      ciphertext: bytesToHex(concatBytes(outerIv, outerCt)),
    },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedThrowaway.ok, true);
  assert.equal(openedThrowaway.item.evidenceStatus, EvidenceVerification.InvalidSignedContact);
  assert.equal(openedThrowaway.item.targetVerification, TargetVerification.Unverified);
  assert.equal(openedThrowaway.item.targetAuthorHandle, null);
  assert.equal(openedThrowaway.item.targetAuthorPkHex, null);
  assert.equal(openedThrowaway.item.targetAuthorClaimSeq, null);
  assert.equal(openedThrowaway.item.verifiedSnippet, '');

  // Guard 5c (Finding 4 PoC): Content reports MUST resolve strictly against locally verified projections!
  const realPostId = '22'.repeat(32);
  const fakePostId = '99'.repeat(32);
  const verifiedTargets = buildVerifiedTargetsIndex({
    posts: [{
      objectId: realPostId,
      epoch: '1',
      authorPkHex: offender.pkHex,
      authorClaimSeq: String(offender.claimSeq),
      authorHandle: offender.handle,
      subject: 'Actual subject',
      body: 'Actual verified post body',
    }],
  });
  // Case A: Non-existent targetId -> Unverified, zero snippet, zero author!
  const fakeTargetId = 'c1'.repeat(32);
  const fakeTargetCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: fakeTargetId,
    targetKind: ReportTargetKind.Post,
    targetId: fakePostId,
    targetAuthorPkHex: bystander.pkHex,
    reason: ReportReason.Harassment,
    note: 'Fabricated post report',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  // Anonymous report explicitly tagged submission_route='named' MUST fail closed with AnonymousRouteRequired,
  // while submission_route='anonymous' and legacy unlabeled null rows are accepted.
  const wrongRouteReport = await openAndVerifyReportItem({
    rawItem: { object_id: fakeTargetId, target_hash: targetHash, created_at: 130, ciphertext: bytesToHex(fakeTargetCt), submission_route: 'named' },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    verifiedTargets,
  });
  assert.equal(wrongRouteReport.ok, false);
  assert.equal(wrongRouteReport.reason, ReportRejectReason.AnonymousRouteRequired);

  const openedFakeTarget = await openAndVerifyReportItem({
    rawItem: { object_id: fakeTargetId, target_hash: targetHash, created_at: 130, ciphertext: bytesToHex(fakeTargetCt), submission_route: 'anonymous' },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    verifiedTargets,
  });
  assert.equal(openedFakeTarget.ok, true);
  assert.equal(openedFakeTarget.item.targetVerification, TargetVerification.Unverified);
  assert.equal(openedFakeTarget.item.targetAuthorPkHex, null);
  assert.equal(openedFakeTarget.item.targetAuthorHandle, null);
  assert.equal(openedFakeTarget.item.verifiedSnippet, '');

  // Case B: Real post targetId where reporter accuses bystander -> resolves to REAL post author (offender) & real excerpt!
  const spoofedAuthorId = 'c2'.repeat(32);
  const spoofedAuthorCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: spoofedAuthorId,
    targetKind: ReportTargetKind.Post,
    targetId: realPostId,
    targetAuthorPkHex: bystander.pkHex,
    reason: ReportReason.Harassment,
    note: 'Accusing wrong person',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  const openedSpoofedAuthor = await openAndVerifyReportItem({
    rawItem: { object_id: spoofedAuthorId, target_hash: targetHash, created_at: 131, ciphertext: bytesToHex(spoofedAuthorCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    verifiedTargets,
  });
  assert.equal(openedSpoofedAuthor.ok, true);
  assert.equal(openedSpoofedAuthor.item.targetVerification, TargetVerification.VerifiedObject);
  assert.equal(openedSpoofedAuthor.item.targetAuthorPkHex, offender.pkHex);
  assert.equal(openedSpoofedAuthor.item.targetAuthorHandle, 'oscar-bad');
  assert.equal(openedSpoofedAuthor.item.verifiedSnippet, 'Actual subject — Actual verified post body');

  // Guard 6: Forged reporter signature (wrong seed for claimSeq) -> InvalidReporterSig!
  const forgedRepId = 'ce'.repeat(32);
  const forgedRepCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: forgedRepId,
    targetKind: ReportTargetKind.Post,
    targetId: '11'.repeat(32),
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.Spam,
    reporterAttribution: ReportAttribution.Handle,
    reporterClaimSeq: String(reporter.claimSeq),
    reporterSeed: bystander.personaSeed,
  });
  const openedForgedRep = await openAndVerifyReportItem({
    rawItem: { object_id: forgedRepId, target_hash: targetHash, created_at: 120, ciphertext: bytesToHex(forgedRepCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedForgedRep.ok, false);
  assert.equal(openedForgedRep.reason, ReportRejectReason.InvalidReporterSig);

  // Guard 6b: Subsequently muting a reporter MUST NOT silence their already-filed abuse report in steward triage
  // (prevents retaliatory cover-ups by a rogue moderator), while surfacing `reporterCurrentlyMuted: true`.
  const mutedState = {
    ...protocolState,
    moderationLog: new Map([
      [1n, { kind: 'MutePersona', epoch: '1', target_persona_pk: reporter.pkHex }],
    ]),
  };
  const openedFromMuted = await openAndVerifyReportItem({
    rawItem: rawReport,
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState: mutedState,
    resolvedHandles,
  });
  assert.equal(openedFromMuted.ok, true);
  assert.equal(openedFromMuted.item.reporterCurrentlyMuted, true);

  // 4. Anonymous board report hides reporter identity completely and resolves verified post
  const anonId = 'dd'.repeat(32);
  const anonCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: anonId,
    targetKind: ReportTargetKind.Post,
    targetId: realPostId,
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.Harassment,
    note: 'Please review',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  const openedAnon = await openAndVerifyReportItem({
    rawItem: { object_id: anonId, target_hash: targetHash, created_at: 180, ciphertext: bytesToHex(anonCt) },
    boardKey: BOARD_KEY,
    stewardKeys: modKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
    verifiedTargets,
  });
  assert.equal(openedAnon.ok, true);
  assert.equal(openedAnon.item.reporterAttribution, ReportAttribution.Anonymous);
  assert.equal(openedAnon.item.reporterPkHex, null);
  assert.equal(openedAnon.item.reporterHandle, null);
  assert.equal(openedAnon.item.targetVerification, TargetVerification.VerifiedObject);

  // 5. Steward-signed ResolveReport works for Admin & Mod, and rejects unauthorized members!
  const unauthResId = 'ee'.repeat(32);
  const unauthResCt = await sealReportResolution({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: unauthResId,
    reportObjectId: reportId,
    resolution: ReportResolution.Dismissed,
    resolverKind: 'moderator',
    resolverSeed: bystander.personaSeed,
  });
  const openedUnauthRes = await openAndVerifyReportItem({
    rawItem: { object_id: unauthResId, target_hash: targetHash, created_at: 120, ciphertext: bytesToHex(unauthResCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedUnauthRes.ok, false);
  assert.equal(openedUnauthRes.reason, ReportRejectReason.UnauthorizedMod);

  const modResId = 'ef'.repeat(32);
  const modResCt = await sealReportResolution({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: modResId,
    reportObjectId: reportId,
    resolution: ReportResolution.ActionTaken,
    note: 'Banned after verified evidence',
    resolverKind: 'moderator',
    resolverSeed: modSign.ed25519Seed,
  });
  const openedModRes = await openAndVerifyReportItem({
    rawItem: { object_id: modResId, target_hash: targetHash, created_at: 120, ciphertext: bytesToHex(modResCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedModRes.ok, true);

  // Same-60s-bucket projection resolves report cleanly (even if resolution objectId sorts before reportId!)
  // and preserves resolver identity for the triage card.
  const projected = projectAbuseReports({ items: [openedModRes.item, asAdmin.item, openedAnon.item] });
  assert.equal(projected.openReports.length, 1);
  assert.equal(projected.openReports[0].objectId, anonId);
  assert.equal(projected.resolvedReports.length, 1);
  assert.equal(projected.resolvedReports[0].objectId, reportId);
  assert.equal(projected.resolvedReports[0].resolution, ReportResolution.ActionTaken);
  assert.equal(projected.resolvedReports[0].resolvedByKind, 'moderator');
  assert.equal(projected.resolvedReports[0].resolvedByHandle, 'mike-mod');

  // 6. Accused moderator exclusion (with indistinguishable decoy slot), anti-self-resolution, and fixed-size report padding!
  const recipientsExcludingMod = collectStewardRecipients({
    protocolState,
    targetEpoch: 1n,
    excludePersonaPkHex: mod.pkHex,
  });
  assert.equal(recipientsExcludingMod.length, 2, 'Excluded accused moderator must be replaced by an indistinguishable decoy slot');
  assert.equal(recipientsExcludingMod.filter(r => !r.isDecoy).length, 1);
  assert.equal(recipientsExcludingMod.find(r => !r.isDecoy).id, 'admin:0');
  assert.equal(recipientsExcludingMod.filter(r => r.isDecoy).length, 1);

  const modAccusedId = 'f1'.repeat(32);
  const modAccusedCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients: recipientsExcludingMod,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: modAccusedId,
    targetKind: ReportTargetKind.Member,
    targetId: mod.pkHex,
    targetAuthorPkHex: mod.pkHex,
    reason: ReportReason.Policy,
    note: 'Moderator abused mute powers',
    reporterAttribution: ReportAttribution.Handle,
    reporterClaimSeq: String(reporter.claimSeq),
    reporterSeed: reporter.personaSeed,
  });
  // Accused moderator CANNOT decrypt report targeting them; Admin CAN!
  const accusedCannotRead = await openAndVerifyReportItem({
    rawItem: { object_id: modAccusedId, target_hash: targetHash, created_at: 200, ciphertext: bytesToHex(modAccusedCt) },
    boardKey: BOARD_KEY,
    stewardKeys: modKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(accusedCannotRead.ok, false);
  assert.equal(accusedCannotRead.reason, ReportRejectReason.DecryptFailed);

  const adminReadsAccused = await openAndVerifyReportItem({
    rawItem: { object_id: modAccusedId, target_hash: targetHash, created_at: 200, ciphertext: bytesToHex(modAccusedCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(adminReadsAccused.ok, true);
  assert.equal(adminReadsAccused.item.targetVerification, TargetVerification.VerifiedMember);
  assert.equal(adminReadsAccused.item.targetAuthorPkHex, mod.pkHex);

  // Even if accused moderator crafts a valid ResolveReport for modAccusedId, projectAbuseReports MUST ignore self-dismissal!
  const selfDismissId = 'f2'.repeat(32);
  const selfDismissCt = await sealReportResolution({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: selfDismissId,
    reportObjectId: modAccusedId,
    resolution: ReportResolution.Dismissed,
    note: 'Nothing to see here',
    resolverKind: 'moderator',
    resolverSeed: modSign.ed25519Seed,
  });
  const openedSelfDismiss = await openAndVerifyReportItem({
    rawItem: { object_id: selfDismissId, target_hash: targetHash, created_at: 210, ciphertext: bytesToHex(selfDismissCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedSelfDismiss.ok, true);
  const projectedSelfDismiss = projectAbuseReports({
    items: [adminReadsAccused.item, openedSelfDismiss.item],
  });
  assert.equal(projectedSelfDismiss.openReports.length, 1, 'Accused moderator must not be able to self-dismiss their own report');
  assert.equal(projectedSelfDismiss.resolvedReports.length, 0);

  // Admin resolution DOES close the report and preserves resolvedByAdminIndex!
  const adminResId = 'f3'.repeat(32);
  const adminResCt = await sealReportResolution({
    boardKey: BOARD_KEY,
    recipients: recipientsExcludingMod,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: adminResId,
    reportObjectId: modAccusedId,
    resolution: ReportResolution.ActionTaken,
    note: 'Removed moderator',
    resolverKind: 'admin',
    resolverAdminIndex: 0,
    resolverSeed: adminSign.ed25519Seed,
  });
  const openedAdminRes = await openAndVerifyReportItem({
    rawItem: { object_id: adminResId, target_hash: targetHash, created_at: 220, ciphertext: bytesToHex(adminResCt) },
    boardKey: BOARD_KEY,
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedAdminRes.ok, true);
  const projectedByAdmin = projectAbuseReports({
    items: [adminReadsAccused.item, openedSelfDismiss.item, openedAdminRes.item],
  });
  assert.equal(projectedByAdmin.openReports.length, 0);
  assert.equal(projectedByAdmin.resolvedReports.length, 1);
  assert.equal(projectedByAdmin.resolvedReports[0].resolvedByKind, 'admin');
  assert.equal(projectedByAdmin.resolvedReports[0].resolvedByAdminIndex, 0);

  // Fixed-size padding: short report without evidence and long report with signed contact evidence have identical ciphertext size!
  const shortPadCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: 'f4'.repeat(32),
    targetKind: ReportTargetKind.Member,
    targetId: offender.pkHex,
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.Spam,
    note: '',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  assert.equal(
    shortPadCt.length,
    reportCt.length,
    'Padded abuse report ciphertexts with the same recipient set must be identical size',
  );
  // Decoy-replaced excluded-moderator report MUST be the exact same byte length as full-steward report!
  assert.equal(
    modAccusedCt.length,
    reportCt.length,
    'Accused-moderator report must match full-steward ciphertext length via decoy slot',
  );

  // Outer board-key decryption MUST NOT expose plaintext recipient IDs ('admin:0', 'mod:<pk>') to regular members!
  const outerDomainCheck = canonical(['proxeny-report-board-key-v2', DEPLOYMENT, '1']);
  const outerCombCheck = new Uint8Array(BOARD_KEY.length + outerDomainCheck.length);
  outerCombCheck.set(BOARD_KEY, 0);
  outerCombCheck.set(outerDomainCheck, BOARD_KEY.length);
  const outerKeyCheck = await globalThis.crypto.subtle.importKey('raw', sha256(outerCombCheck), 'AES-GCM', false, ['decrypt']);
  const outerPlain = new Uint8Array(await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: modAccusedCt.slice(0, 12), additionalData: canonical(['proxeny-report-outer-v2', DEPLOYMENT, '1', modAccusedId]) },
    outerKeyCheck,
    modAccusedCt.slice(12),
  ));
  const outerText = new TextDecoder('utf-8', { fatal: false }).decode(outerPlain);
  assert.equal(outerText.includes('admin:0'), false, 'Outer board-key layer must never leak plaintext admin recipient IDs');
  assert.equal(outerText.includes(mod.pkHex), false, 'Outer board-key layer must never leak plaintext moderator pubkeys');
  // Slot prefixes MUST be pure CSPRNG bytes (never computable via public SHA-256 of reportNonce + recipientId).
  const extractedNonceHex = bytesToHex(outerPlain.slice(1, 17));
  const publicAdminTagHex = bytesToHex(sha256(canonical([
    'proxeny-report-wrap-tag-v3', DEPLOYMENT, '1', modAccusedId, extractedNonceHex, 'admin:0',
  ])).slice(0, 16));
  const slot0TagHex = bytesToHex(outerPlain.slice(18, 34));
  const slot1TagHex = bytesToHex(outerPlain.slice(18 + 1196, 18 + 1196 + 16));
  assert.notEqual(slot0TagHex, publicAdminTagHex, 'Wrap slot tags must not be publicly recomputable');
  assert.notEqual(slot1TagHex, publicAdminTagHex, 'Wrap slot tags must not be publicly recomputable');

  // Binary v3 steward fan-out capacity: 9 stewards fit strictly under 32 KiB wire cap; 10 stewards fail cleanly!
  const nineRecipients = Array.from({ length: 9 }, (_, i) => ({
    id: `admin:${i}`,
    kind: 'admin',
    index: i,
    kemPub: adminKem.publicKey,
    isDecoy: false,
  }));
  const nineCt = await sealAbuseReport({
    boardKey: BOARD_KEY,
    recipients: nineRecipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: 'f5'.repeat(32),
    targetKind: ReportTargetKind.Member,
    targetId: offender.pkHex,
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.Spam,
    note: 'Nine-steward fan-out test',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  assert.ok(nineCt.length * 2 + 1200 < 32768, `9-steward report wire size (${nineCt.length * 2 + 1200}) must fit under 32 KiB`);
  const tenRecipients = [...nineRecipients, { id: 'admin:9', kind: 'admin', index: 9, kemPub: adminKem.publicKey, isDecoy: false }];
  await assert.rejects(
    () => sealAbuseReport({
      boardKey: BOARD_KEY,
      recipients: tenRecipients,
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      objectId: 'f6'.repeat(32),
      targetKind: ReportTargetKind.Member,
      targetId: offender.pkHex,
      targetAuthorPkHex: offender.pkHex,
      reason: ReportReason.Spam,
      note: 'Too many stewards',
      reporterAttribution: ReportAttribution.Anonymous,
    }),
    /maximum steward recipient cap/u,
  );

  // Unused xwing import guard sanity
  assert.equal(typeof xwing.keygen, 'function');
});
