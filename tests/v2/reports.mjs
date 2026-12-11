import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveAdminKemKeypair, deriveEpochKemKeypair, digest } from '../../sdk/v2/crypto.mjs';
import { encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { PersonaSlot } from '../../sdk/v2/types.mjs';
import { deriveAdminSigningKeypairs, deriveModeratorSigningKeypairs } from '../../pwa/v2/admin.mjs';
import {
  deriveIntroHid,
  openAndVerifyIntroContact,
  resolveIntroRoleAndKeys,
  sealIntroContact,
} from '../../pwa/v2/intro.mjs';
import {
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
} from '../../pwa/v2/reports.mjs';

const DEPLOYMENT = 'abuse-reports-test-v2';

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
  const modSign = deriveModeratorSigningKeypairs(mod.entropy, DEPLOYMENT);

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
    recipientKemPub: reporter.epochKem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid,
    role: roleInfo.peerRole,
    contact: { name: 'Fake Name', contact: 'lol-gotcha@invalid', note: 'troll' },
    personaSeed: offender.personaSeed,
  });
  const openedFake = await openAndVerifyIntroContact({
    ciphertextHex: bytesToHex(sealedFake.ciphertext),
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
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: reportId,
    targetKind: ReportTargetKind.ContactReveal,
    targetId: hid,
    targetEpoch: 1n,
    targetAuthorPkHex: offender.pkHex,
    targetAuthorClaimSeq: String(offender.claimSeq),
    targetAuthorHandle: offender.handle,
    targetSnippet: 'Fake Name — lol-gotcha@invalid',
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asAdmin.ok, true);
  assert.equal(asAdmin.item.evidenceStatus, EvidenceVerification.VerifiedSignedContact);
  assert.equal(asAdmin.item.reporterHandle, 'rachel-rep');
  assert.equal(asAdmin.item.targetAuthorHandle, 'oscar-bad');
  assert.equal(asAdmin.item.contactEvidence.contact, 'lol-gotcha@invalid');

  const asMod = await openAndVerifyReportItem({
    rawItem: rawReport,
    stewardKeys: modKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asMod.ok, true);
  assert.equal(asMod.item.evidenceStatus, EvidenceVerification.VerifiedSignedContact);

  // Guard 1: Non-steward cannot decrypt
  const asBystander = await openAndVerifyReportItem({
    rawItem: rawReport,
    stewardKeys: bystanderKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(asBystander.ok, false);
  assert.equal(asBystander.reason, ReportRejectReason.DecryptFailed);

  // Guard 2: Wrong target_hash fails closed
  const wrongTarget = await openAndVerifyReportItem({
    rawItem: { ...rawReport, target_hash: 'ff'.repeat(32) },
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(transplanted.ok, false);
  assert.equal(transplanted.reason, ReportRejectReason.DecryptFailed);

  // Guard 4: Tampered contact evidence (framing attempt) -> InvalidSignedContact!
  const tamperedId = 'cc'.repeat(32);
  const tamperedCt = await sealAbuseReport({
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedTampered.ok, true);
  assert.equal(openedTampered.item.evidenceStatus, EvidenceVerification.InvalidSignedContact);

  // Guard 5: Attaching offender's valid signature while accusing bystander -> InvalidSignedContact!
  const framedBystanderId = 'cd'.repeat(32);
  const framedBystanderCt = await sealAbuseReport({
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedFramed.ok, true);
  assert.equal(openedFramed.item.evidenceStatus, EvidenceVerification.InvalidSignedContact);

  // Guard 6: Forged reporter signature (wrong seed for claimSeq) -> InvalidReporterSig!
  const forgedRepId = 'ce'.repeat(32);
  const forgedRepCt = await sealAbuseReport({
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedForgedRep.ok, false);
  assert.equal(openedForgedRep.reason, ReportRejectReason.InvalidReporterSig);

  // 4. Anonymous board report hides reporter identity completely
  const anonId = 'dd'.repeat(32);
  const anonCt = await sealAbuseReport({
    recipients,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    objectId: anonId,
    targetKind: ReportTargetKind.Post,
    targetId: '22'.repeat(32),
    targetAuthorPkHex: offender.pkHex,
    reason: ReportReason.Harassment,
    note: 'Please review',
    reporterAttribution: ReportAttribution.Anonymous,
  });
  const openedAnon = await openAndVerifyReportItem({
    rawItem: { object_id: anonId, target_hash: targetHash, created_at: 180, ciphertext: bytesToHex(anonCt) },
    stewardKeys: modKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedAnon.ok, true);
  assert.equal(openedAnon.item.reporterAttribution, ReportAttribution.Anonymous);
  assert.equal(openedAnon.item.reporterPkHex, null);
  assert.equal(openedAnon.item.reporterHandle, null);

  // 5. Steward-signed ResolveReport works for Admin & Mod, and rejects unauthorized members!
  const unauthResId = 'ee'.repeat(32);
  const unauthResCt = await sealReportResolution({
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
    stewardKeys: adminKeys,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    protocolState,
    resolvedHandles,
  });
  assert.equal(openedModRes.ok, true);

  // Same-60s-bucket projection resolves report cleanly (even if resolution objectId sorts before reportId!)
  const projected = projectAbuseReports({ items: [openedModRes.item, asAdmin.item, openedAnon.item] });
  assert.equal(projected.openReports.length, 1);
  assert.equal(projected.openReports[0].objectId, anonId);
  assert.equal(projected.resolvedReports.length, 1);
  assert.equal(projected.resolvedReports[0].objectId, reportId);
  assert.equal(projected.resolvedReports[0].resolution, ReportResolution.ActionTaken);

  // Unused xwing import guard sanity
  assert.equal(typeof xwing.keygen, 'function');
});
