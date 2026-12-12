import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import {
  classifyIntroDecryptFailure,
  deriveIntroHid,
  deriveIntroView,
  generateIntroDepositKey,
  INTRO_KEY_WRAP_BYTES,
  IntroAction,
  IntroFailureAttribution,
  IntroPhase,
  IntroRejectReason,
  IntroRole,
  introActionSigningValue,
  introListSigningValue,
  MIN_INTRO_CIPHERTEXT_BYTES,
  openAndVerifyIntroContact,
  resolveIntroRoleAndKeys,
  sealIntroContact,
  signIntroAction,
  signIntroList,
  wrapIntroDepositKey,
} from '../../pwa/v2/intro.mjs';
import { parseTabSession, serializeTabSession } from '../../pwa/v2/unread.mjs';
import { createMemoryVaultKeyring, openVaultRecord, sealVaultRecord } from '../../pwa/v2/vault.mjs';

const DEPLOYMENT = 'intro-escrow-test-v2';

function makeActor(byte) {
  const seed = new Uint8Array(32).fill(byte);
  const pk = ed25519.getPublicKey(seed);
  const pkHex = bytesToHex(pk).toLowerCase();
  const kem = xwing.keygen(new Uint8Array(32).fill(byte + 0x40));
  return { seed, pk, pkHex, kem };
}

test('intro: canonical role/hid derivation, fixed-size X-Wing sealing, and strict negative guards', async () => {
  const actorA = makeActor(0x11);
  const actorB = makeActor(0x22);
  const actorC = makeActor(0x33);

  // Self-exchange MUST reject
  assert.throws(
    () => resolveIntroRoleAndKeys({ viewerPkHex: actorA.pkHex, peerPkHex: actorA.pkHex }),
    /yourself/u,
  );

  // Both peers derive identical (reqPkHex, respPkHex, hid) and complementary roles
  const fromA = resolveIntroRoleAndKeys({ viewerPkHex: actorA.pkHex, peerPkHex: actorB.pkHex });
  const fromB = resolveIntroRoleAndKeys({ viewerPkHex: actorB.pkHex, peerPkHex: actorA.pkHex });
  assert.equal(fromA.reqPkHex, fromB.reqPkHex);
  assert.equal(fromA.respPkHex, fromB.respPkHex);
  assert.notEqual(fromA.role, fromB.role);
  assert.equal(fromA.peerRole, fromB.role);
  assert.ok(fromA.reqPkHex < fromA.respPkHex);

  const hidA = deriveIntroHid({ deploymentId: DEPLOYMENT, epoch: 1n, reqPkHex: fromA.reqPkHex, respPkHex: fromA.respPkHex });
  const hidB = deriveIntroHid({ deploymentId: DEPLOYMENT, epoch: 1n, reqPkHex: fromB.reqPkHex, respPkHex: fromB.respPkHex });
  assert.equal(hidA, hidB);

  // Reversed keys MUST reject
  assert.throws(
    () => deriveIntroHid({ deploymentId: DEPLOYMENT, epoch: 1n, reqPkHex: fromA.respPkHex, respPkHex: fromA.reqPkHex }),
    /Invalid introduction keys/u,
  );

  // Short and long contact packets MUST produce identical fixed ciphertext length (zero length leak)
  // and Stage 1 Deposit does NOT require or use the peer's KEM public key.
  const shortSealed = await sealIntroContact({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    role: fromA.role,
    contact: { name: 'Al', contact: 'a@b.c', note: '' },
    personaSeed: actorA.seed,
  });
  const longSealed = await sealIntroContact({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    role: fromA.role,
    contact: {
      name: 'Alice Example-Longer-Name',
      contact: 'signal:+1-555-0199 / alice@example.org',
      note: 'Happy to chat Tuesday or Thursday afternoon.\nLet me know what works best!',
    },
    personaSeed: actorA.seed,
  });
  assert.equal(shortSealed.ciphertext.length, longSealed.ciphertext.length, 'Padded escrow ciphertexts must be identical size');
  assert.equal(shortSealed.ciphertext.length, 12 + 2048 + 16);

  // Each deposit MUST generate a fresh random 32-byte key K so cancelling Deposit #1 and
  // accepting Deposit #2 later in the same epoch can NEVER make Deposit #1 decryptable!
  assert.notEqual(
    bytesToHex(shortSealed.depositKey),
    bytesToHex(longSealed.depositKey),
    'Per-deposit intro key K must be fresh and random across deposits',
  );
  assert.equal(generateIntroDepositKey().length, 32);

  // Stage 2 (Accept): wrap ONLY longSealed's fresh key K2 to actorB's X-Wing key.
  const { keyWrap, keyWrapHash } = await wrapIntroDepositKey({
    depositKey: longSealed.depositKey,
    recipientKemPub: actorB.kem.publicKey,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    role: fromA.role,
  });
  assert.equal(keyWrap.length, INTRO_KEY_WRAP_BYTES);

  // Wrapped K2 from Deposit #2 MUST NOT decrypt cancelled Deposit #1 (encrypted under fresh K1)!
  const cannotDecryptCancelled = await openAndVerifyIntroContact({
    ciphertextHex: bytesToHex(shortSealed.ciphertext),
    keyWrapHex: bytesToHex(keyWrap),
    expectedPackageHash: shortSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(cannotDecryptCancelled.ok, false);
  assert.equal(cannotDecryptCancelled.reason, IntroRejectReason.DecryptFailed);

  const ctHex = bytesToHex(longSealed.ciphertext);
  const wrapHex = bytesToHex(keyWrap);

  // Happy path: recipient unwraps K, decrypts, and verifies exact hash + Ed25519 signature
  const opened = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(opened.ok, true);
  assert.equal(opened.contact.name, 'Alice Example-Longer-Name');
  assert.equal(opened.contact.contact, 'signal:+1-555-0199 / alice@example.org');

  // Guard 0: Missing or malformed keyWrap fails closed -> InvalidKeyWrap (cancelled deposit cannot be decrypted!)
  const missingWrap = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: null,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(missingWrap.ok, false);
  assert.equal(missingWrap.reason, IntroRejectReason.InvalidKeyWrap);

  const shortWrap = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: 'aa'.repeat(32),
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(shortWrap.ok, false);
  assert.equal(shortWrap.reason, IntroRejectReason.InvalidKeyWrap);

  // Guard 1: Coordinator substitutes a ciphertext that does not match committed packageHash -> HashMismatch
  const wrongHash = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: shortSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(wrongHash.ok, false);
  assert.equal(wrongHash.reason, IntroRejectReason.HashMismatch);

  // Guard 2: Wrong recipient KEM key -> DecryptFailed
  const wrongKem = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorC.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(wrongKem.ok, false);
  assert.equal(wrongKem.reason, IntroRejectReason.DecryptFailed);

  // Guard 3: Cross-role / cross-hid / cross-epoch AAD transplant -> DecryptFailed
  const wrongRole = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.peerRole,
  });
  assert.equal(wrongRole.ok, false);
  assert.equal(wrongRole.reason, IntroRejectReason.DecryptFailed);

  const wrongEpoch = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 2n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(wrongEpoch.ok, false);
  assert.equal(wrongEpoch.reason, IntroRejectReason.DecryptFailed);

  // Guard 4: Wrong sender public key (spoofed identity) -> InvalidSenderSig
  const wrongSender = await openAndVerifyIntroContact({
    ciphertextHex: ctHex,
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorC.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(wrongSender.ok, false);
  assert.equal(wrongSender.reason, IntroRejectReason.InvalidSenderSig);

  // Guard 5: Malformed / short hex fails closed
  const badHex = await openAndVerifyIntroContact({
    ciphertextHex: 'zz-not-hex',
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(badHex.ok, false);
  assert.equal(badHex.reason, IntroRejectReason.InvalidHex);

  // A truncated package whose hash does NOT match the pinned Accept hash MUST classify as
  // HashMismatch (ServerTamper), never as an ambiguous TooShort failure.
  const truncatedServerTamper = await openAndVerifyIntroContact({
    ciphertextHex: 'aa'.repeat(MIN_INTRO_CIPHERTEXT_BYTES - 1),
    keyWrapHex: wrapHex,
    expectedPackageHash: longSealed.packageHash,
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(truncatedServerTamper.ok, false);
  assert.equal(truncatedServerTamper.reason, IntroRejectReason.HashMismatch);
  assert.equal(classifyIntroDecryptFailure(truncatedServerTamper.reason), IntroFailureAttribution.ServerTamper);

  // Only when the pinned hash itself matches a too-short deposit does it return TooShort.
  const { digest } = await import('../../sdk/v2/crypto.mjs');
  const shortBytes = new Uint8Array(MIN_INTRO_CIPHERTEXT_BYTES - 1).fill(0xaa);
  const tooShort = await openAndVerifyIntroContact({
    ciphertextHex: bytesToHex(shortBytes),
    keyWrapHex: wrapHex,
    expectedPackageHash: digest(shortBytes),
    recipientSecretKey: actorB.kem.secretKey,
    senderPkHex: actorA.pkHex,
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    senderRole: fromA.role,
  });
  assert.equal(tooShort.ok, false);
  assert.equal(tooShort.reason, IntroRejectReason.TooShort);

  // Pure failure-attribution classification must distinguish local-pin absence and server tampering
  // from ambiguous decrypt/wrap/sig failures so UI never blames the peer for HashMismatch.
  assert.equal(classifyIntroDecryptFailure(IntroRejectReason.MissingLocalPin), IntroFailureAttribution.MissingLocalPin);
  assert.equal(classifyIntroDecryptFailure(IntroRejectReason.HashMismatch), IntroFailureAttribution.ServerTamper);
  for (const ambiguous of [
    IntroRejectReason.DecryptFailed,
    IntroRejectReason.InvalidKeyWrap,
    IntroRejectReason.TooShort,
    IntroRejectReason.InvalidSenderSig,
    IntroRejectReason.BadPayload,
  ]) {
    assert.equal(classifyIntroDecryptFailure(ambiguous), IntroFailureAttribution.UnverifiedFailure);
  }

  // Action & List signing payloads match canonical Rust v3 format (binding package hashes to prevent replay)
  const acceptVal = introActionSigningValue({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    role: IntroRole.Requester,
    action: IntroAction.Accept,
    reqPkgHash: shortSealed.packageHash,
    respPkgHash: longSealed.packageHash,
    keyWrapHash,
  });
  assert.deepEqual(acceptVal, [
    'proxeny-intro-accept-v3',
    DEPLOYMENT,
    '1',
    hidA,
    'requester',
    shortSealed.packageHash,
    longSealed.packageHash,
    keyWrapHash,
  ]);
  assert.deepEqual(
    introActionSigningValue({
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      hid: hidA,
      role: IntroRole.Requester,
      action: IntroAction.Ack,
      reqPkgHash: shortSealed.packageHash,
      respPkgHash: longSealed.packageHash,
    }),
    ['proxeny-intro-ack-v3', DEPLOYMENT, '1', hidA, 'requester', shortSealed.packageHash, longSealed.packageHash],
  );
  assert.throws(
    () => introActionSigningValue({
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      hid: hidA,
      role: IntroRole.Requester,
      action: IntroAction.Ack,
    }),
    /Expected reqPkgHash hex/u,
  );
  assert.deepEqual(
    introActionSigningValue({
      deploymentId: DEPLOYMENT,
      epoch: 1n,
      hid: hidA,
      role: IntroRole.Requester,
      action: IntroAction.Cancel,
      reqPkgHash: shortSealed.packageHash,
      respPkgHash: null,
    }),
    ['proxeny-intro-cancel-v3', DEPLOYMENT, '1', hidA, 'requester', shortSealed.packageHash, ''],
  );
  assert.deepEqual(
    introListSigningValue({ deploymentId: DEPLOYMENT, epoch: 1n, personaPkHex: actorA.pkHex, timestamp: 120 }),
    ['proxeny-intro-list-v3', DEPLOYMENT, '1', actorA.pkHex, 120],
  );
  const signedList = signIntroList({ deploymentId: DEPLOYMENT, epoch: 1n, personaSeed: actorA.seed, timestamp: 120 });
  assert.equal(signedList.personaPkHex, actorA.pkHex);
  assert.match(signedList.signature, /^[0-9a-f]{128}$/u);
  const sig = signIntroAction({
    deploymentId: DEPLOYMENT,
    epoch: 1n,
    hid: hidA,
    role: IntroRole.Requester,
    action: IntroAction.Cancel,
    personaSeed: actorA.seed,
  });
  assert.match(sig, /^[0-9a-f]{128}$/u);
});

test('intro: deriveIntroView projects all 6 phases, vault persists revealedContacts, and tab-session excludes them', async () => {
  const hid = 'ab'.repeat(32);
  const peerPkHex = 'cd'.repeat(32);
  const reqHash = '11'.repeat(32);
  const respHash = '22'.repeat(32);

  assert.equal(deriveIntroView({ status: null, role: IntroRole.Requester }).phase, IntroPhase.Idle);
  assert.equal(
    deriveIntroView({
      status: { exists: true, has_req_deposit: true, has_resp_deposit: false, committed: false },
      role: IntroRole.Requester,
    }).phase,
    IntroPhase.WaitingPeerDeposit,
  );
  assert.equal(
    deriveIntroView({
      status: { exists: true, has_req_deposit: true, has_resp_deposit: false, committed: false },
      role: IntroRole.Responder,
    }).phase,
    IntroPhase.PeerDeposited,
  );
  assert.equal(
    deriveIntroView({
      status: { exists: true, has_req_deposit: true, has_resp_deposit: true, req_accepted: false, resp_accepted: false, committed: false, req_pkg_hash: reqHash, resp_pkg_hash: respHash },
      role: IntroRole.Requester,
    }).phase,
    IntroPhase.ReadyToAccept,
  );
  assert.equal(
    deriveIntroView({
      status: { exists: true, has_req_deposit: true, has_resp_deposit: true, req_accepted: true, resp_accepted: false, committed: false },
      role: IntroRole.Requester,
    }).phase,
    IntroPhase.WaitingPeerAccept,
  );

  const committedView = deriveIntroView({
    status: {
      exists: true,
      has_req_deposit: true,
      has_resp_deposit: true,
      req_accepted: true,
      resp_accepted: true,
      committed: true,
      req_acked: false,
      resp_acked: false,
      req_pkg_hash: reqHash,
      resp_pkg_hash: respHash,
      req_ciphertext: 'aa'.repeat(64),
      resp_ciphertext: 'bb'.repeat(64),
      req_key_wrap: 'cc'.repeat(64),
      resp_key_wrap: 'dd'.repeat(64),
    },
    role: IntroRole.Requester,
    savedContact: null,
  });
  assert.equal(committedView.phase, IntroPhase.Committed);
  assert.equal(committedView.needsDecrypt, true);
  assert.equal(committedView.needsAckRetry, false);
  assert.equal(committedView.ownPkgHash, reqHash);
  assert.equal(committedView.peerCiphertextHex, 'bb'.repeat(64));
  assert.equal(committedView.peerKeyWrapHex, 'dd'.repeat(64));
  assert.equal(committedView.canCancel, false);

  // If contact is already saved locally while server still has !ownAcked, needsAckRetry MUST be true!
  const retryAckView = deriveIntroView({
    status: {
      exists: true,
      has_req_deposit: true,
      has_resp_deposit: true,
      req_accepted: true,
      resp_accepted: true,
      committed: true,
      req_acked: false,
      resp_acked: false,
      req_pkg_hash: reqHash,
      resp_pkg_hash: respHash,
      req_ciphertext: 'aa'.repeat(64),
      resp_ciphertext: 'bb'.repeat(64),
      req_key_wrap: 'cc'.repeat(64),
      resp_key_wrap: 'dd'.repeat(64),
    },
    role: IntroRole.Requester,
    savedContact: { name: 'Bob', contact: 'bob@example.org', note: '' },
  });
  assert.equal(retryAckView.needsDecrypt, false);
  assert.equal(retryAckView.needsAckRetry, true);

  // Vault persistence + strict negative rejection of bad revealedContacts
  const keyring = createMemoryVaultKeyring();
  const key = await keyring.getOrCreateKey(DEPLOYMENT);
  const env = await sealVaultRecord({
    deploymentId: DEPLOYMENT,
    key,
    record: {
      version: 1,
      entropyHex: '12'.repeat(16),
      backedUp: true,
      boardKeys: { 1: 'ef'.repeat(32) },
      revealedContacts: {
        [hid]: { peerPkHex, epoch: '1', name: 'Bob', contact: 'bob@example.org', note: 'Hi!' },
      },
      pendingIntros: {
        [hid]: { epoch: '1', depositKeyHex: '77'.repeat(32), ownPkgHash: reqHash, acceptedPeerPkgHash: respHash },
      },
    },
  });
  const loaded = await openVaultRecord({ rawEnvelope: env, deploymentId: DEPLOYMENT, key });
  assert.equal(loaded.revealedContacts[hid].name, 'Bob');
  assert.equal(loaded.revealedContacts[hid].contact, 'bob@example.org');
  assert.equal(loaded.pendingIntros[hid].depositKeyHex, '77'.repeat(32));
  assert.equal(loaded.pendingIntros[hid].acceptedPeerPkgHash, respHash);

  await assert.rejects(
    () => sealVaultRecord({
      deploymentId: DEPLOYMENT,
      key,
      record: {
        version: 1,
        entropyHex: '12'.repeat(16),
        backedUp: true,
        pendingIntros: { [hid]: { epoch: '1', depositKeyHex: 'bad', ownPkgHash: reqHash } },
      },
    }),
    /Invalid vault pendingIntros entry/u,
  );

  await assert.rejects(
    () => sealVaultRecord({
      deploymentId: DEPLOYMENT,
      key,
      record: {
        version: 1,
        entropyHex: '12'.repeat(16),
        backedUp: true,
        revealedContacts: { 'bad-hid': { peerPkHex, name: 'X', contact: 'Y' } },
      },
    }),
    /Invalid vault revealedContacts entry/u,
  );

  // Tab session MUST NEVER serialize or restore revealedContacts or boardKeys into sessionStorage.
  const genHash = 'de'.repeat(32);
  const encoded = serializeTabSession({
    entropyHex: '12'.repeat(16),
    genesisHash: genHash,
    snapshot: {
      boardKeys: { 1: 'ef'.repeat(32) },
      revealedContacts: {
        [hid]: { peerPkHex, epoch: '1', name: 'Bob', contact: 'bob@example.org', note: 'Hi!' },
      },
    },
  });
  assert.equal(encoded.includes('bob@example.org'), false);
  assert.equal(encoded.includes('boardKeys'), false);
  const parsed = parseTabSession(encoded, genHash);
  assert.deepEqual(parsed, { entropyHex: '12'.repeat(16), genesisHash: genHash });
});
