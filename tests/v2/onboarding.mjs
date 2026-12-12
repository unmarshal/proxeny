import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { SessionGate } from '../../pwa/v2/alarm.mjs';
import {
  checkHandleAvailability,
  deriveOnboardingView,
  detectMemberStanding,
  findOwnedHandle,
  HandleAvailability,
  isRetryablePeerWrapBatchError,
  OnboardingStep,
  resolveClaimRolloverMode,
} from '../../pwa/v2/onboarding.mjs';
import {
  ClaimSlotStatus,
  emptyRolloverProgress,
  JoinStatus,
  MAX_PENDING_CLAIM_RETRIES,
  RolloverMode,
} from '../../pwa/v2/rollover.mjs';
import { createMemoryBlobCache, wrapTransportWithBlobCache } from '../../pwa/v2/blob_cache.mjs';
import {
  classifyPasskeyFailure,
  detectInAppBrowser,
  generateRandomHandle,
  InAppBrowserKind,
  inspectPrfExtensionResult,
  parsePasskeyWrap,
  parsePassphraseWrap,
  PasskeyFailureKind,
  PasskeyPrfState,
  unwrapPayloadWithPassphrase,
  unwrapPayloadWithPrf,
  wrapPayloadWithPassphrase,
  wrapPayloadWithPrf,
} from '../../pwa/v2/passkey.mjs';
import {
  buildOnboardingCardRenderKey,
  waitForConfirmedHandle,
} from '../../pwa/v2/onboarding_ui.mjs';
import { createDefaultBlobCredential } from '../../pwa/v2/runtime.mjs';
import { createMemoryV2Store, PinPersistenceStatus } from '../../pwa/v2/storage.mjs';
import {
  createMemberVault,
  createMemoryVaultKeyring,
  createProtectedMemberVault,
  deriveMemberIdentity,
  encodeInviteBundleFragment,
  generateRecoveryMnemonic,
  normalizeVaultRecord,
  openVaultRecord,
  parseInviteBundle,
  parseRecoveryMnemonic,
  sealVaultRecord,
  VAULT_ENTRY_PREFIX,
  VAULT_PASSKEY_PREFIX,
  VAULT_PASSPHRASE_PREFIX,
  VaultStatus,
  VaultUnlockMethod,
} from '../../pwa/v2/vault.mjs';
import { d, e, inputs } from './fixtures.mjs';

test('vault mnemonic generation, strict parsing, deterministic member identity, and invite bundle validation fail closed', () => {
  const fixedEntropy = hexToBytes(inputs.entropy);
  const generated = generateRecoveryMnemonic(() => fixedEntropy);
  assert.equal(generated.mnemonic.split(' ').length, 12);
  assert.deepEqual(generated.entropy, fixedEntropy);

  const parsed = parseRecoveryMnemonic(`  ${generated.mnemonic.toUpperCase().replaceAll(' ', '   ')}  `);
  assert.equal(parsed.mnemonic, generated.mnemonic);
  assert.deepEqual(parsed.entropy, fixedEntropy);

  assert.throws(() => parseRecoveryMnemonic(123), /must be a string/);
  assert.throws(() => parseRecoveryMnemonic('abandon abandon abandon'), /exactly 12 words/);
  assert.throws(
    () => parseRecoveryMnemonic('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon'),
    /Invalid 12-word BIP-39/,
  );

  const id1 = deriveMemberIdentity({ entropy: fixedEntropy, deploymentId: d, epoch: e, initialEpoch: 1n });
  const id2 = deriveMemberIdentity({ entropy: fixedEntropy, deploymentId: d, epoch: e + 1n, initialEpoch: 1n });
  assert.equal(id1.directoryId, id2.directoryId);
  assert.notEqual(id1.epochCommitment, id2.epochCommitment, 'Epoch commitment rotates every term');
  assert.equal(id1.personaPk0Hex, id2.personaPk0Hex, 'Persistent slot-0 persona_pk stays stable across terms');
  assert.deepEqual(id1.personaSeed0, v.derivePersonaSeed(fixedEntropy, d, 1n, 0));

  const validBundle = {
    code: 'ab'.repeat(16),
    cert: {
      admit_kind: String(v.AdmitKind.InviteClaim),
      code_hash_or_zero: 'cd'.repeat(32),
      directory_id_hash: id1.directoryId,
      e_mint: '42',
      valid_epochs: '2',
      admin_pk: '11'.repeat(32),
      admin_sig: '22'.repeat(64),
    },
  };
  assert.deepEqual(parseInviteBundle(validBundle), validBundle);
  assert.deepEqual(parseInviteBundle(JSON.stringify(validBundle)), validBundle);
  const frag = encodeInviteBundleFragment(validBundle);
  assert.deepEqual(parseInviteBundle(`#invite=${frag}`), validBundle);
  assert.deepEqual(parseInviteBundle(`https://community.example/?v2=1#invite=${frag}&other=1`), validBundle);

  // Blank bearer invite bundle (no directory_id_hash yet, binds bearer_pk).
  const validBearerBundle = {
    code: 'fe'.repeat(16),
    cert: {
      admit_kind: String(v.AdmitKind.BearerInvite),
      code_hash_or_zero: 'dc'.repeat(32),
      e_mint: '42',
      valid_epochs: '2',
      admin_pk: '11'.repeat(32),
      admin_sig: '22'.repeat(64),
      bearer_pk: '33'.repeat(32),
    },
  };
  assert.deepEqual(parseInviteBundle(validBearerBundle), validBearerBundle);
  const bearerFrag = encodeInviteBundleFragment(validBearerBundle);
  assert.deepEqual(parseInviteBundle(`#invite=${bearerFrag}`), validBearerBundle);
  assert.throws(
    () => parseInviteBundle({ ...validBearerBundle, cert: { ...validBearerBundle.cert, bearer_pk: 'short' } }),
    /bearer_pk/,
  );

  for (const [label, bad] of [
    ['empty', '   '],
    ['bad json', '{not-json'],
    ['short code', { ...validBundle, code: 'abcd' }],
    ['wrong admit_kind', { ...validBundle, cert: { ...validBundle.cert, admit_kind: String(v.AdmitKind.DirectQr) } }],
    ['bad code_hash', { ...validBundle, cert: { ...validBundle.cert, code_hash_or_zero: 'zz' } }],
    ['bad dir id', { ...validBundle, cert: { ...validBundle.cert, directory_id_hash: 'abc' } }],
    ['zero e_mint', { ...validBundle, cert: { ...validBundle.cert, e_mint: '0' } }],
    ['zero valid_epochs', { ...validBundle, cert: { ...validBundle.cert, valid_epochs: '0' } }],
    ['bad admin_pk', { ...validBundle, cert: { ...validBundle.cert, admin_pk: '00' } }],
    ['bad admin_sig', { ...validBundle, cert: { ...validBundle.cert, admin_sig: '00' } }],
  ]) {
    assert.throws(() => parseInviteBundle(bad), Error, `Expected rejection for ${label}`);
  }

  assert.throws(() => normalizeVaultRecord({ version: 2, entropyHex: inputs.entropy }), /Unsupported vault record version/);
  assert.throws(() => normalizeVaultRecord({ version: 1, entropyHex: 'short' }), /Invalid vault entropyHex/);
  assert.throws(() => normalizeVaultRecord({ version: 1, entropyHex: inputs.entropy, boardKeys: { '1': 'bad' } }), /Invalid vault boardKeys entry/);
});

test('encrypted member vault uses non-extractable WebCrypto AES-GCM with deployment AAD and ownerEpoch fencing', async () => {
  const keyring = createMemoryVaultKeyring();
  const key = await keyring.getOrCreateKey(d);
  assert.equal(key.extractable, false, 'Vault CryptoKey MUST be non-extractable');
  await assert.rejects(() => crypto.subtle.exportKey('raw', key));

  const record = {
    version: 1,
    entropyHex: inputs.entropy,
    backedUp: true,
    boardKeys: { '42': '33'.repeat(32) },
    handle: 'alice',
    handleClaimSeq: '9',
    mutedPks: [],
    votedPolls: {},
    savedHandles: [],
    ignoredPks: [],
    seenReplyIds: [],
    seenDmIds: [],
    seenJobsReplyIds: [],
    revealedContacts: {},
    pendingIntros: {},
    anonUsedSlots: {},
  };
  const sealed = await sealVaultRecord({ record, deploymentId: d, key });
  assert.equal(sealed.includes(inputs.entropy), false, 'Ciphertext must never contain plaintext entropy');
  assert.equal(sealed.includes('33'.repeat(32)), false, 'Ciphertext must never contain plaintext board key');

  const opened = await openVaultRecord({ rawEnvelope: sealed, deploymentId: d, key });
  assert.deepEqual(opened, record);

  // Cross-deployment AAD transplant MUST fail closed!
  await assert.rejects(() => openVaultRecord({ rawEnvelope: sealed, deploymentId: 'other-deployment', key }));

  // Tampered ciphertext MUST fail closed!
  const parsedEnv = JSON.parse(sealed);
  const tamperedCt = (parsedEnv.ct.startsWith('00') ? 'ff' : '00') + parsedEnv.ct.slice(2);
  await assert.rejects(() => openVaultRecord({ rawEnvelope: JSON.stringify({ ...parsedEnv, ct: tamperedCt }), deploymentId: d, key }));

  // Missing key MUST fail closed!
  await assert.rejects(() => openVaultRecord({ rawEnvelope: sealed, deploymentId: d, key: null }), /Vault key missing/);

  // ownerEpoch fencing through store: superseded epoch gets VaultStatus.Fenced with zero mutation.
  const store = createMemoryV2Store();
  const ep1 = (await store.advanceOwnerEpoch()).ownerEpoch;
  const vaultKey = VAULT_ENTRY_PREFIX + d;
  const vaultTab1 = createMemberVault({
    deploymentId: d,
    keyring,
    readEnvelope: () => store.readOriginBinding(vaultKey),
    saveEnvelope: (prev, next) => store.saveOriginBinding(vaultKey, prev, next, { expectedOwnerEpoch: ep1 }),
  });
  assert.equal(await vaultTab1.load(), null);
  const save1 = await vaultTab1.save(record);
  assert.equal(save1.status, VaultStatus.Saved);
  assert.deepEqual(vaultTab1.getCached(), record);

  // Tab 2 steals ownership (advances ownerEpoch to 2).
  const ep2 = (await store.advanceOwnerEpoch()).ownerEpoch;
  assert.equal(ep2, 2);
  const fencedSave = await vaultTab1.save({ ...record, handle: 'stale-write' });
  assert.equal(fencedSave.status, VaultStatus.Fenced);

  // Tab 2 reads untouched Tab 1 record cleanly.
  const vaultTab2 = createMemberVault({
    deploymentId: d,
    keyring,
    readEnvelope: () => store.readOriginBinding(vaultKey),
    saveEnvelope: (prev, next) => store.saveOriginBinding(vaultKey, prev, next, { expectedOwnerEpoch: ep2 }),
  });
  const loadedByTab2 = await vaultTab2.load();
  assert.equal(loadedByTab2.handle, 'alice');
  assert.equal(await store.saveOriginBinding(vaultKey, null, 'bad'), PinPersistenceStatus.Fenced);
});

test('deriveOnboardingView projects all 10 onboarding and restore steps purely from vault + verified state + progress', () => {
  const entropy = hexToBytes(inputs.entropy);
  const identity = deriveMemberIdentity({ entropy, deploymentId: d, epoch: e });
  const readyPosture = { gate: SessionGate.Ready, banners: [] };

  function makeState({ admitted = false, sealed = false, claimPk = null, claimSeq = 12n, named = false } = {}) {
    const claims = new Map();
    if (claimPk) {
      claims.set(claimSeq, { epoch: e, slot: 0, pk: claimPk });
    }
    const names = new Map();
    if (named && claimPk) {
      names.set(13n, { claimSeq, epoch: e, digest: 'aa'.repeat(32) });
    }
    return {
      liveEpoch: e,
      latestEpoch: e,
      admissionRoster: () => (admitted ? [identity.directoryId] : []),
      epochRecord: () => ({ enrollmentMembers: sealed ? [identity.epochCommitment] : [] }),
      claims,
      names,
    };
  }

  const baseVault = {
    version: 1,
    entropyHex: bytesToHex(entropy),
    backedUp: true,
    boardKeys: { [String(e)]: '44'.repeat(32) },
    handle: null,
    handleClaimSeq: null,
  };

  // 1. SessionNotReady when parked or halted (must not leak vault.handle into header telemetry!).
  const haltedView = deriveOnboardingView({
    deploymentId: d,
    vault: { ...baseVault, handle: 'alice' },
    protocolState: makeState(),
    sessionPosture: { gate: SessionGate.HaltedCompromise },
  });
  assert.equal(haltedView.step, OnboardingStep.SessionNotReady);
  assert.equal(haltedView.handle, null);
  assert.equal(
    deriveOnboardingView({ deploymentId: d, vault: baseVault, protocolState: makeState(), sessionPosture: { gate: SessionGate.Parked } }).step,
    OnboardingStep.SessionNotReady,
  );

  // 2. CreateOrRestoreSeed when no vault exists.
  assert.equal(
    deriveOnboardingView({ deploymentId: d, vault: null, protocolState: makeState(), sessionPosture: readyPosture }).step,
    OnboardingStep.CreateOrRestoreSeed,
  );

  // 3. ConfirmSeedBackup when backedUp is false.
  assert.equal(
    deriveOnboardingView({ deploymentId: d, vault: { ...baseVault, backedUp: false }, protocolState: makeState(), sessionPosture: readyPosture }).step,
    OnboardingStep.ConfirmSeedBackup,
  );

  // 4. AwaitAdmission when directoryId not in admissionRoster.
  const awaitAdmit = deriveOnboardingView({ deploymentId: d, vault: baseVault, protocolState: makeState({ admitted: false }), sessionPosture: readyPosture });
  assert.equal(awaitAdmit.step, OnboardingStep.AwaitAdmission);
  assert.equal(awaitAdmit.identity.directoryId, identity.directoryId);

  // 5. ReadyToJoinEpoch when admitted but not sealed and no join pending.
  assert.equal(
    deriveOnboardingView({
      deploymentId: d,
      vault: baseVault,
      protocolState: makeState({ admitted: true, sealed: false }),
      progress: emptyRolloverProgress(),
      sessionPosture: readyPosture,
    }).step,
    OnboardingStep.ReadyToJoinEpoch,
  );

  // Rejected join also returns ReadyToJoinEpoch (retryable!).
  assert.equal(
    deriveOnboardingView({
      deploymentId: d,
      vault: baseVault,
      protocolState: makeState({ admitted: true, sealed: false }),
      progress: { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 's1', joinStatus: JoinStatus.Rejected },
      sessionPosture: readyPosture,
    }).step,
    OnboardingStep.ReadyToJoinEpoch,
  );

  // 6. AwaitEnrollmentSeal when join is Posting/Confirmed/Unknown and not yet sealed.
  for (const status of [JoinStatus.Posting, JoinStatus.Confirmed, JoinStatus.Unknown]) {
    assert.equal(
      deriveOnboardingView({
        deploymentId: d,
        vault: baseVault,
        protocolState: makeState({ admitted: true, sealed: false }),
        progress: { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 's1', joinStatus: status },
        sessionPosture: readyPosture,
      }).step,
      OnboardingStep.AwaitEnrollmentSeal,
    );
  }

  // 7. ClaimHandle when sealed and no slot-0 claim yet (or another member's pk is in claims!).
  assert.equal(
    deriveOnboardingView({
      deploymentId: d,
      vault: baseVault,
      protocolState: makeState({ admitted: true, sealed: true, claimPk: 'ff'.repeat(32) }),
      progress: emptyRolloverProgress(),
      sessionPosture: readyPosture,
    }).step,
    OnboardingStep.ClaimHandle,
  );

  // 8. RetryPendingClaim when slot 0 is Posting or Unknown.
  const retryView = deriveOnboardingView({
    deploymentId: d,
    vault: baseVault,
    protocolState: makeState({ admitted: true, sealed: true }),
    progress: {
      ...emptyRolloverProgress(),
      claimedSlots: {
        [`${String(e)}:0`]: {
          status: ClaimSlotStatus.Unknown,
          sessionId: 's1',
          personaPkHex: identity.personaPk0Hex,
          nullifier: null,
          linkTag: null,
          retryCount: 1,
        },
      },
    },
    sessionPosture: readyPosture,
  });
  assert.equal(retryView.step, OnboardingStep.RetryPendingClaim);
  assert.equal(retryView.pendingClaim.retriesRemaining, MAX_PENDING_CLAIM_RETRIES - 1);

  // 8b. AwaitClaimConfirmation when slot 0 is Confirmed locally but the Coordinator checkpoint has not yet flushed.
  const awaitConfirmView = deriveOnboardingView({
    deploymentId: d,
    vault: { ...baseVault, handle: 'alice', handleClaimSeq: '77' },
    protocolState: makeState({ admitted: true, sealed: true }),
    progress: {
      ...emptyRolloverProgress(),
      claimedSlots: {
        [`${String(e)}:0`]: {
          status: ClaimSlotStatus.Confirmed,
          sessionId: 's1',
          personaPkHex: identity.personaPk0Hex,
          nullifier: null,
          linkTag: null,
          retryCount: 0,
        },
      },
    },
    sessionPosture: readyPosture,
  });
  assert.equal(awaitConfirmView.step, OnboardingStep.AwaitClaimConfirmation);
  assert.equal(awaitConfirmView.handle, 'alice');

  // 9. NameHandle when slot-0 claim landed on-chain for our personaPk0Hex, without a published name yet.
  const nameView = deriveOnboardingView({
    deploymentId: d,
    vault: baseVault,
    protocolState: makeState({ admitted: true, sealed: true, claimPk: identity.personaPk0Hex, claimSeq: 77n, named: false }),
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
  });
  assert.equal(nameView.step, OnboardingStep.NameHandle);
  assert.equal(nameView.standing.confirmedClaimSeq, '77');

  // 10. EnrolledReady when slot-0 claim AND name exist (including fresh 12-word restore with vault.handle === null!).
  const resolvedOwned = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 13n, ownerClaimSeq: 77n, personaPk: identity.personaPk0 }],
      ['taken-mod', { status: 'suspended', ownerNameSeq: 14n, ownerClaimSeq: 78n, personaPk: new Uint8Array(32).fill(9) }],
    ]),
  };
  const restoredReady = deriveOnboardingView({
    deploymentId: d,
    vault: baseVault,
    protocolState: makeState({ admitted: true, sealed: true, claimPk: identity.personaPk0Hex, claimSeq: 77n, named: true }),
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
    resolvedHandles: resolvedOwned,
  });
  assert.equal(restoredReady.step, OnboardingStep.EnrolledReady);
  assert.equal(restoredReady.handle, 'alice', '12-word restore must recover verified @handle from resolvedHandles');
  assert.equal(restoredReady.handleCollision, false);
  assert.equal(detectMemberStanding({ identity, protocolState: makeState({ admitted: true, sealed: true, claimPk: identity.personaPk0Hex, named: true }), targetEpoch: e }).hasPublishedName, true);

  // Handle collision: our PersonaName leaf landed, but resolvedHandles shows another persona owns it!
  const resolvedOtherWinner = {
    owners: new Map([
      ['alice', { status: 'active', ownerNameSeq: 10n, ownerClaimSeq: 50n, personaPk: new Uint8Array(32).fill(7) }],
    ]),
  };
  const collisionView = deriveOnboardingView({
    deploymentId: d,
    vault: { ...baseVault, handle: 'alice', handleClaimSeq: '77' },
    protocolState: makeState({ admitted: true, sealed: true, claimPk: identity.personaPk0Hex, claimSeq: 77n, named: true }),
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
    resolvedHandles: resolvedOtherWinner,
  });
  assert.equal(collisionView.step, OnboardingStep.EnrolledReady);
  assert.equal(collisionView.handleCollision, true);
  assert.equal(collisionView.handle, null, 'Losing a handle race must never display the winner handle as ours');

  // Fail-closed handle availability checks against resolvedHandles.
  const validate = s => /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,23}$/u.test(s);
  const normalize = s => s.toLowerCase();
  assert.equal(
    checkHandleAvailability({ rawHandle: 'alice', resolvedHandles: null, validateHandle: validate, normalizeHandle: normalize }).status,
    HandleAvailability.Unknown,
    'Unresolved handle registry MUST fail closed as Unknown',
  );
  assert.equal(
    checkHandleAvailability({ rawHandle: '@alice', resolvedHandles: resolvedOwned, validateHandle: validate, normalizeHandle: normalize }).status,
    HandleAvailability.Taken,
  );
  assert.equal(
    checkHandleAvailability({ rawHandle: 'taken-mod', resolvedHandles: resolvedOwned, validateHandle: validate, normalizeHandle: normalize }).status,
    HandleAvailability.Suspended,
  );
  assert.equal(
    checkHandleAvailability({ rawHandle: 'fresh-name', resolvedHandles: resolvedOwned, validateHandle: validate, normalizeHandle: normalize }).status,
    HandleAvailability.Available,
  );
  assert.equal(
    checkHandleAvailability({ rawHandle: '-bad', resolvedHandles: resolvedOwned, validateHandle: validate, normalizeHandle: normalize }).status,
    HandleAvailability.Invalid,
  );
  assert.equal(findOwnedHandle({ resolvedHandles: resolvedOwned, personaPkHex: identity.personaPk0Hex })?.handle, 'alice');

  // 11. Term 2+ rollover without K_board(e) yet: ClaimRolloverPersona -> AwaitRolloverWrap -> NameHandle,
  // plus RolloverSeparation privacy-pause detection when effectiveOpenId already performed a claim or join.
  const noKeyVault = { ...baseVault, boardKeys: {} };
  const rolloverClaimView = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: makeState({ admitted: true, sealed: true }),
    progress: { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 'open-1', joinStatus: JoinStatus.Confirmed },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-1',
  });
  assert.equal(rolloverClaimView.step, OnboardingStep.ClaimRolloverPersona);
  assert.equal(rolloverClaimView.rolloverSeparationBlocked, true, 'Same openId as join must surface privacy pause');

  const rolloverClaimFreshOpen = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: makeState({ admitted: true, sealed: true }),
    progress: { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 'open-1', joinStatus: JoinStatus.Confirmed },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(rolloverClaimFreshOpen.step, OnboardingStep.ClaimRolloverPersona);
  assert.equal(rolloverClaimFreshOpen.rolloverSeparationBlocked, false);

  // After rollover claim lands without boardKey, step MUST be AwaitRolloverWrap (not EnrolledReady!).
  const rolloverWrapView = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: makeState({ admitted: true, sealed: true, claimPk: identity.personaPk0Hex, claimSeq: 90n, named: false }),
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-2',
  });
  assert.equal(rolloverWrapView.step, OnboardingStep.AwaitRolloverWrap);

  // ReadyToJoinEpoch in the same openId as a previous term's claim must flag rolloverSeparationBlocked.
  const joinBlockedView = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: makeState({ admitted: true, sealed: false }),
    progress: {
      ...emptyRolloverProgress(),
      claimedSlots: {
        '1:0': {
          status: ClaimSlotStatus.Confirmed,
          sessionId: 'open-1',
          personaPkHex: identity.personaPk0Hex,
          nullifier: null,
          linkTag: null,
          retryCount: 0,
        },
      },
    },
    sessionPosture: readyPosture,
    effectiveOpenId: 'open-1',
  });
  assert.equal(joinBlockedView.step, OnboardingStep.ReadyToJoinEpoch);
  assert.equal(joinBlockedView.rolloverSeparationBlocked, true);

  // 12. Persistent handle across Term 1 -> Term 2 rollover: PersonaName published in Term 1
  // automatically satisfies standing in Term 2 with the same persistent personaPk0Hex!
  const term2Epoch = e + 1n;
  const term2Id = deriveMemberIdentity({ entropy, deploymentId: d, epoch: term2Epoch, initialEpoch: 1n });
  assert.equal(term2Id.personaPk0Hex, identity.personaPk0Hex);
  const term2Claims = new Map([
    [10n, { epoch: e, slot: 0, pk: identity.personaPk0Hex }],
    [90n, { epoch: term2Epoch, slot: 0, pk: identity.personaPk0Hex }],
  ]);
  const term2Names = new Map([
    [11n, { claimSeq: 10n, epoch: e, digest: 'bb'.repeat(32) }],
  ]);
  const term2State = {
    liveEpoch: term2Epoch,
    latestEpoch: term2Epoch,
    admissionRoster: () => [term2Id.directoryId],
    epochRecord: () => ({ enrollmentMembers: [term2Id.epochCommitment] }),
    claims: term2Claims,
    names: term2Names,
  };
  const term2Ready = deriveOnboardingView({
    deploymentId: d,
    initialEpoch: 1n,
    vault: { ...baseVault, boardKeys: { [String(term2Epoch)]: '55'.repeat(32) }, handle: null },
    protocolState: term2State,
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
    resolvedHandles: resolvedOwned,
  });
  assert.equal(term2Ready.step, OnboardingStep.EnrolledReady, 'Re-enrolled member must keep original handle without re-naming');
  assert.equal(term2Ready.handle, 'alice');

  // 13. Pre-existing legacy per-epoch Term 2 claim (bound by matching wrapOwnerPkE) is adopted
  // cleanly so members who rolled over before persistent persona keys aren't stuck in AwaitClaimConfirmation;
  // a spoofed claim with a different wrapOwnerPkE is rejected.
  const legacySeed = v.derivePersonaSeed(entropy, d, term2Epoch, 0);
  const legacyPkHex = bytesToHex(ed25519.getPublicKey(legacySeed)).toLowerCase();
  const legacyOwnerHex = bytesToHex(v.deriveWrapOwnerKeypair(entropy, d, term2Epoch).publicKey).toLowerCase();
  const legacyClaims = new Map([
    [16n, { epoch: term2Epoch, slot: 0, pk: legacyPkHex, wrapOwnerPkE: legacyOwnerHex }],
  ]);
  const legacyNames = new Map([
    [17n, { claimSeq: 16n, epoch: term2Epoch, digest: 'cc'.repeat(32) }],
  ]);
  const legacyState = {
    liveEpoch: term2Epoch,
    latestEpoch: term2Epoch,
    admissionRoster: () => [term2Id.directoryId],
    epochRecord: () => ({ enrollmentMembers: [term2Id.epochCommitment] }),
    claims: legacyClaims,
    names: legacyNames,
  };
  const legacyResolved = {
    owners: new Map([
      ['river-harbor-58', { status: 'active', ownerClaimSeq: 16n, personaPk: hexToBytes(legacyPkHex) }],
    ]),
  };
  const adoptedView = deriveOnboardingView({
    deploymentId: d,
    initialEpoch: 1n,
    vault: { ...baseVault, boardKeys: { [String(term2Epoch)]: '55'.repeat(32) }, handle: null },
    protocolState: legacyState,
    progress: {
      ...emptyRolloverProgress(),
      claimedSlots: {
        [`${String(term2Epoch)}:0`]: {
          status: ClaimSlotStatus.Confirmed,
          sessionId: 'open-1',
          personaPkHex: legacyPkHex,
          nullifier: null,
          linkTag: null,
          retryCount: 0,
        },
      },
    },
    sessionPosture: readyPosture,
    resolvedHandles: legacyResolved,
  });
  assert.equal(adoptedView.step, OnboardingStep.EnrolledReady, 'Legacy Term 2 claim must resolve to EnrolledReady');
  assert.equal(adoptedView.identity.personaPk0Hex, legacyPkHex);
  assert.equal(adoptedView.handle, 'river-harbor-58');

  // Negative check: mismatched wrapOwnerPkE must NOT adopt the legacy claim.
  const spoofedClaims = new Map([
    [16n, { epoch: term2Epoch, slot: 0, pk: legacyPkHex, wrapOwnerPkE: '00'.repeat(32) }],
  ]);
  const spoofedView = deriveOnboardingView({
    deploymentId: d,
    initialEpoch: 1n,
    vault: { ...baseVault, boardKeys: { [String(term2Epoch)]: '55'.repeat(32) }, handle: null },
    protocolState: { ...legacyState, claims: spoofedClaims },
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
    resolvedHandles: legacyResolved,
  });
  assert.equal(spoofedView.identity.personaPk0Hex, identity.personaPk0Hex, 'Mismatched wrapOwnerPkE must stay on persistent key');
  assert.equal(spoofedView.standing.confirmedClaimSeq, null);

  // 14. isZeroLeadEpoch fails closed (true ONLY when policy.open_epoch_lead_secs_min === '0').
  const zeroLeadJoin = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: { ...makeState({ admitted: true, sealed: false }), policy: { open_epoch_lead_secs_min: '0' } },
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
  });
  assert.equal(zeroLeadJoin.isZeroLeadEpoch, true);
  const nonzeroLeadJoin = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: { ...makeState({ admitted: true, sealed: false }), policy: { open_epoch_lead_secs_min: '3600' } },
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
  });
  assert.equal(nonzeroLeadJoin.isZeroLeadEpoch, false);
  const missingPolicyJoin = deriveOnboardingView({
    deploymentId: d,
    vault: noKeyVault,
    protocolState: makeState({ admitted: true, sealed: false }),
    progress: emptyRolloverProgress(),
    sessionPosture: readyPosture,
  });
  assert.equal(missingPolicyJoin.isZeroLeadEpoch, false);
});

test('verified blob cache rejects tampered cached bytes and createDefaultBlobCredential skips PoW for cached blobs or boardKey read-tokens', async () => {
  const payload = new TextEncoder().encode('immutable-companion-blob');
  const expectedDigest = v.digest(payload);
  const cache = createMemoryBlobCache();

  // Putting bytes that do not match the declared digest MUST fail closed.
  assert.equal(await cache.putVerified('00'.repeat(32), payload), false);
  assert.equal(await cache.getVerified('00'.repeat(32)), null);

  let networkCalls = 0;
  const wrapped = wrapTransportWithBlobCache({
    async blob(digestHex) {
      networkCalls += 1;
      assert.equal(digestHex, expectedDigest);
      return payload;
    },
  }, cache);

  // First read fetches from network and populates cache; second read hits verified cache (0 network calls).
  const first = await wrapped.blob(expectedDigest);
  assert.deepEqual(first, payload);
  assert.equal(networkCalls, 1);
  const second = await wrapped.blob(expectedDigest);
  assert.deepEqual(second, payload);
  assert.equal(networkCalls, 1);

  // Corrupt cached bytes on disk -> getVerified MUST reject, evict, and re-fetch from network!
  cache._corruptForTest(expectedDigest, new TextEncoder().encode('tampered-bytes'));
  assert.equal(await cache.getVerified(expectedDigest), null);
  const third = await wrapped.blob(expectedDigest);
  assert.deepEqual(third, payload);
  assert.equal(networkCalls, 2);

  // createDefaultBlobCredential skips PoW completely on verified cache hit!
  let powParamsCalled = 0;
  const credCached = createDefaultBlobCredential({
    transport: { powParams: () => { powParamsCalled += 1; throw new Error('Should not solve PoW'); } },
    deploymentId: d,
    fallbackEpoch: e,
    blobCache: cache,
  });
  assert.equal(await credCached(expectedDigest, { epoch: e }), undefined);
  assert.equal(powParamsCalled, 0);

  // For uncached blobs, resolveBoardKey yields a read-token instead of PoW!
  const bk = new Uint8Array(32).fill(5);
  const credReadToken = createDefaultBlobCredential({
    transport: { powParams: () => { powParamsCalled += 1; throw new Error('Should not solve PoW'); } },
    deploymentId: d,
    fallbackEpoch: e,
    blobCache: cache,
    resolveBoardKey: async () => bk,
  });
  const uncachedDigest = 'ff'.repeat(32);
  const tokenCred = await credReadToken(uncachedDigest, { epoch: e });
  assert.equal(tokenCred.kind, 'read-token');
  assert.deepEqual(tokenCred.token, v.deriveReadToken(bk, d, e));
  assert.equal(powParamsCalled, 0);
});

test('passkey PRF wrap, PBKDF2-600k passphrase wrap, protected vault lock/fencing, and in-app webview helpers fail closed', async () => {
  const origin = 'proxeny.example/test';
  const payload = new TextEncoder().encode(JSON.stringify({ entropyHex: inputs.entropy }));
  const prfOutput = new Uint8Array(32).fill(7);
  const prfSalt = new Uint8Array(32).fill(3);
  const credIdHex = 'ab'.repeat(16);

  // 1. WebAuthn PRF wrapping roundtrip + cross-origin/cross-deployment/tamper rejections.
  const wrappedPrf = await wrapPayloadWithPrf({
    payloadBytes: payload,
    prfOutput,
    deploymentId: d,
    origin,
    credentialIdHex: credIdHex,
    prfSalt,
  });
  assert.ok(parsePasskeyWrap(wrappedPrf.record));
  const unwrappedPrf = await unwrapPayloadWithPrf({
    record: wrappedPrf.record,
    prfOutput,
    deploymentId: d,
    origin,
  });
  assert.deepEqual(unwrappedPrf.payloadBytes, payload);

  await assert.rejects(() => unwrapPayloadWithPrf({
    record: wrappedPrf.record,
    prfOutput,
    deploymentId: 'other-deployment',
    origin,
  }));
  await assert.rejects(() => unwrapPayloadWithPrf({
    record: wrappedPrf.record,
    prfOutput,
    deploymentId: d,
    origin: 'other.example/origin',
  }));
  await assert.rejects(() => unwrapPayloadWithPrf({
    record: wrappedPrf.record,
    prfOutput: new Uint8Array(32).fill(8),
    deploymentId: d,
    origin,
  }));
  assert.equal(parsePasskeyWrap({ ...wrappedPrf.record, v: 2 }), null);

  // 2. PBKDF2-600k passphrase wrap roundtrip + short/wrong-passphrase/low-iteration rejections.
  await assert.rejects(() => wrapPayloadWithPassphrase({
    payloadBytes: payload,
    passphrase: 'short',
    deploymentId: d,
    origin,
  }), /at least 8 characters/);

  const wrappedPass = await wrapPayloadWithPassphrase({
    payloadBytes: payload,
    passphrase: 'correct-horse-battery',
    deploymentId: d,
    origin,
  });
  assert.equal(wrappedPass.record.iterations, 600_000);
  assert.equal(parsePassphraseWrap({ ...wrappedPass.record, iterations: 1000 }), null);
  assert.equal(parsePassphraseWrap({ ...wrappedPass.record, iterations: 100_000 }), null);
  assert.equal(parsePassphraseWrap({ ...wrappedPass.record, iterations: 599_999 }), null);

  const unwrappedPass = await unwrapPayloadWithPassphrase({
    record: wrappedPass.record,
    passphrase: 'correct-horse-battery',
    deploymentId: d,
    origin,
  });
  assert.deepEqual(unwrappedPass.payloadBytes, payload);

  await assert.rejects(() => unwrapPayloadWithPassphrase({
    record: wrappedPass.record,
    passphrase: 'wrong-passphrase-123',
    deploymentId: d,
    origin,
  }));
  await assert.rejects(() => unwrapPayloadWithPassphrase({
    record: wrappedPass.record,
    passphrase: 'correct-horse-battery',
    deploymentId: d,
    origin: 'evil.example/origin',
  }));

  // 3. Protected member vault: locked by default, passphrase unlock, live update persistence, lock clears secrets, ownerEpoch fencing.
  const store = createMemoryV2Store();
  const ep1 = (await store.advanceOwnerEpoch()).ownerEpoch;
  const mockConfig = { deploymentId: d, communityName: 'Test', anchor: { origin } };
  const makeVault = ownerEpoch => createProtectedMemberVault({
    config: mockConfig,
    readPasskeyEnvelope: () => store.readOriginBinding(VAULT_PASSKEY_PREFIX + d),
    savePasskeyEnvelope: (prev, next) => store.saveOriginBinding(VAULT_PASSKEY_PREFIX + d, prev, next, { expectedOwnerEpoch: ownerEpoch }),
    readPassphraseEnvelope: () => store.readOriginBinding(VAULT_PASSPHRASE_PREFIX + d),
    savePassphraseEnvelope: (prev, next) => store.saveOriginBinding(VAULT_PASSPHRASE_PREFIX + d, prev, next, { expectedOwnerEpoch: ownerEpoch }),
    readVaultEnvelope: () => store.readOriginBinding(VAULT_ENTRY_PREFIX + d),
    saveVaultEnvelope: (prev, next) => store.saveOriginBinding(VAULT_ENTRY_PREFIX + d, prev, next, { expectedOwnerEpoch: ownerEpoch }),
    createPasskeyWrapImpl: async ({ payloadBytes }) => wrapPayloadWithPrf({
      payloadBytes,
      prfOutput,
      deploymentId: d,
      origin,
      credentialIdHex: credIdHex,
      prfSalt,
    }),
    unlockPasskeyWrapImpl: async ({ record }) => unwrapPayloadWithPrf({
      record,
      prfOutput,
      deploymentId: d,
      origin,
    }),
  });

  const v1 = makeVault(ep1);
  assert.deepEqual(await v1.inspectSavedMethods(), { hasPasskey: false, hasPassphrase: false });
  assert.equal(v1.isUnlocked(), false);
  v1.unlockInMemory({
    version: 1,
    entropyHex: inputs.entropy,
    backedUp: true,
    boardKeys: { '42': '33'.repeat(32) },
    handle: 'alice',
    handleClaimSeq: '9',
    mutedPks: [],
  });
  assert.equal(v1.getUnlockMethod(), VaultUnlockMethod.MemoryOnly);
  assert.equal((await v1.enablePasskey()).status, VaultStatus.Saved);
  assert.equal((await v1.enablePassphrase('my-secret-passphrase')).status, VaultStatus.Saved);
  assert.equal(v1.hasSavedPasskey(), true);
  assert.equal(v1.hasSavedPassphrase(), true);

  // Updating the record while unlocked re-encrypts persisted wraps without re-prompting.
  const updated = await v1.save({ ...v1.getCached(), handle: 'alice-2' });
  assert.equal(updated.status, VaultStatus.Saved);

  // Locking clears all in-memory secrets immediately.
  v1.lock();
  assert.equal(v1.isUnlocked(), false);
  assert.equal(v1.getCached(), null);
  assert.equal(v1.getUnlockMethod(), VaultUnlockMethod.Locked);

  // Fresh instance starts locked, then unlocks cleanly with passkey OR passphrase and sees updated handle!
  const v2 = makeVault(ep1);
  assert.deepEqual(await v2.inspectSavedMethods(), { hasPasskey: true, hasPassphrase: true });
  assert.equal(v2.isUnlocked(), false);
  await assert.rejects(() => v2.unlockWithPassphrase('wrong-passphrase-123'), /Incorrect device passphrase/);
  const unlockedByPass = await v2.unlockWithPassphrase('my-secret-passphrase');
  assert.equal(unlockedByPass.handle, 'alice-2');
  v2.lock();
  const unlockedByKey = await v2.unlockWithPasskey();
  assert.equal(unlockedByKey.handle, 'alice-2');

  // Master-DEK dual-envelope sync: saving while unlocked by Passkey ONLY MUST be visible
  // when later unlocking via Passphrase ONLY (zero dual-envelope drift!).
  assert.equal(
    (await v2.save({
      ...v2.getCached(),
      handle: 'alice-3',
      boardKeys: { '42': '33'.repeat(32), '43': '44'.repeat(32) },
    })).status,
    VaultStatus.Saved,
  );
  v2.lock();
  const v3 = makeVault(ep1);
  const syncedByPass = await v3.unlockWithPassphrase('my-secret-passphrase');
  assert.equal(syncedByPass.handle, 'alice-3');
  assert.equal(syncedByPass.boardKeys['43'], '44'.repeat(32));
  v3.lock();
  const v2Reopen = makeVault(ep1);
  await v2Reopen.unlockWithPasskey();

  // Regression guard: a restore-phrase (memory-only) session on a device that ALREADY has
  // saved lock envelopes MUST fail closed rather than minting a fresh DEK and orphaning them.
  const restoreVault = makeVault(ep1);
  await restoreVault.inspectSavedMethods();
  restoreVault.unlockInMemory({
    version: 1,
    entropyHex: inputs.entropy,
    backedUp: true,
    boardKeys: { '42': '33'.repeat(32) },
    handle: 'thin-restore',
    handleClaimSeq: '9',
    mutedPks: [],
  });
  await assert.rejects(
    () => restoreVault.enablePasskey(),
    /An existing device lock is saved on this browser/u,
  );
  await assert.rejects(
    () => restoreVault.enablePassphrase('different-passphrase-123'),
    /An existing device lock is saved on this browser/u,
  );
  // Existing passkey/passphrase vault MUST remain intact with all boardKeys after rejected restore enables!
  const stillIntact = makeVault(ep1);
  const intactRecord = await stillIntact.unlockWithPassphrase('my-secret-passphrase');
  assert.equal(intactRecord.handle, 'alice-3');
  assert.equal(intactRecord.boardKeys['43'], '44'.repeat(32));

  // Regression guard: cancelling WebAuthn during enablePasskey MUST leave zero writes to shared vault!
  const cancelStore = createMemoryV2Store();
  const cancelEp = (await cancelStore.advanceOwnerEpoch()).ownerEpoch;
  const cancelVault = createProtectedMemberVault({
    config: mockConfig,
    readPasskeyEnvelope: () => cancelStore.readOriginBinding(VAULT_PASSKEY_PREFIX + d),
    savePasskeyEnvelope: (prev, next) => cancelStore.saveOriginBinding(VAULT_PASSKEY_PREFIX + d, prev, next, { expectedOwnerEpoch: cancelEp }),
    readPassphraseEnvelope: () => cancelStore.readOriginBinding(VAULT_PASSPHRASE_PREFIX + d),
    savePassphraseEnvelope: (prev, next) => cancelStore.saveOriginBinding(VAULT_PASSPHRASE_PREFIX + d, prev, next, { expectedOwnerEpoch: cancelEp }),
    readVaultEnvelope: () => cancelStore.readOriginBinding(VAULT_ENTRY_PREFIX + d),
    saveVaultEnvelope: (prev, next) => cancelStore.saveOriginBinding(VAULT_ENTRY_PREFIX + d, prev, next, { expectedOwnerEpoch: cancelEp }),
    createPasskeyWrapImpl: async () => {
      throw Object.assign(new Error('User cancelled WebAuthn'), { name: 'NotAllowedError' });
    },
    unlockPasskeyWrapImpl: async () => { throw new Error('unused'); },
  });
  cancelVault.unlockInMemory({
    version: 1,
    entropyHex: inputs.entropy,
    backedUp: true,
    boardKeys: { '42': '33'.repeat(32) },
    handle: 'alice',
    handleClaimSeq: '9',
    mutedPks: [],
  });
  await assert.rejects(() => cancelVault.enablePasskey(), /User cancelled WebAuthn/u);
  assert.equal(await cancelStore.readOriginBinding(VAULT_ENTRY_PREFIX + d), null, 'Cancelled passkey setup must not write shared vault');
  assert.equal(await cancelStore.readOriginBinding(VAULT_PASSKEY_PREFIX + d), null);

  // Stale ownerEpoch is fenced out on passkey/passphrase writes.
  await store.advanceOwnerEpoch();
  assert.equal((await v2Reopen.save({ ...v2Reopen.getCached(), handle: 'stale' })).status, VaultStatus.Fenced);

  // 3b. Dual legacy v1 lock envelopes (no shared vault ciphertext) allow updating the actively held
  // lock method in place without orphaning the unheld legacy envelope, while still failing closed on
  // cross-method overwrite. Also verify anonUsedSlots persistence and validation.
  const legacyStore = createMemoryV2Store();
  const legAdv = await legacyStore.advanceOwnerEpoch();
  const legacyOwnerEpoch = legAdv.ownerEpoch;
  const legacyPassRec = await wrapPayloadWithPassphrase({
    payloadBytes: new TextEncoder().encode(JSON.stringify({
      version: 1,
      entropyHex: inputs.entropy,
      backedUp: true,
      boardKeys: { '1': '11'.repeat(32) },
      handle: 'legacy-alice',
      anonUsedSlots: { '1:board': [4, 2, 4] },
    })),
    passphrase: 'old-legacy-passphrase-123',
    deploymentId: mockConfig.deploymentId,
    origin: mockConfig.anchor.origin,
  });
  await legacyStore.saveOriginBinding(
    VAULT_PASSPHRASE_PREFIX + d,
    null,
    JSON.stringify(legacyPassRec.record),
    { expectedOwnerEpoch: legacyOwnerEpoch },
  );
  const legacyPasskeyStub = JSON.stringify(wrappedPrf.record);
  await legacyStore.saveOriginBinding(
    VAULT_PASSKEY_PREFIX + d,
    null,
    legacyPasskeyStub,
    { expectedOwnerEpoch: legacyOwnerEpoch },
  );
  const legacyVault = createProtectedMemberVault({
    config: mockConfig,
    readPasskeyEnvelope: () => legacyStore.readOriginBinding(VAULT_PASSKEY_PREFIX + d),
    savePasskeyEnvelope: (prev, next) => legacyStore.saveOriginBinding(VAULT_PASSKEY_PREFIX + d, prev, next, { expectedOwnerEpoch: legacyOwnerEpoch }),
    readPassphraseEnvelope: () => legacyStore.readOriginBinding(VAULT_PASSPHRASE_PREFIX + d),
    savePassphraseEnvelope: (prev, next) => legacyStore.saveOriginBinding(VAULT_PASSPHRASE_PREFIX + d, prev, next, { expectedOwnerEpoch: legacyOwnerEpoch }),
    readVaultEnvelope: () => legacyStore.readOriginBinding(VAULT_ENTRY_PREFIX + d),
    saveVaultEnvelope: (prev, next) => legacyStore.saveOriginBinding(VAULT_ENTRY_PREFIX + d, prev, next, { expectedOwnerEpoch: legacyOwnerEpoch }),
    createPasskeyWrapImpl: async ({ payloadBytes }) => wrapPayloadWithPrf({
      payloadBytes,
      prfOutput,
      deploymentId: d,
      origin,
      credentialIdHex: credIdHex,
      prfSalt,
    }),
    unlockPasskeyWrapImpl: async ({ record }) => unwrapPayloadWithPrf({
      record,
      prfOutput,
      deploymentId: d,
      origin,
    }),
  });
  const unlockedLegacy = await legacyVault.unlockWithPassphrase('old-legacy-passphrase-123');
  assert.deepEqual(unlockedLegacy.anonUsedSlots, { '1:board': [2, 4] });
  // Rotating the held legacy passphrase succeeds and preserves the untouched legacy passkey envelope!
  const rotatedRes = await legacyVault.enablePassphrase('new-legacy-passphrase-456');
  assert.equal(rotatedRes.status, VaultStatus.Saved);
  assert.equal(await legacyStore.readOriginBinding(VAULT_PASSKEY_PREFIX + d), legacyPasskeyStub);
  assert.equal(await legacyStore.readOriginBinding(VAULT_ENTRY_PREFIX + d), null);
  // Attempting to overwrite the unheld legacy passkey still fails closed!
  await assert.rejects(
    () => legacyVault.enablePasskey(),
    /An existing device lock is saved on this browser/u,
  );
  // Verify the rotated legacy passphrase unlocks cleanly.
  legacyVault.lock();
  const unlockedRotated = await legacyVault.unlockWithPassphrase('new-legacy-passphrase-456');
  assert.equal(unlockedRotated.handle, 'legacy-alice');
  assert.deepEqual(unlockedRotated.anonUsedSlots, { '1:board': [2, 4] });

  // 4. Pure v1 UX helper checks.
  assert.equal(inspectPrfExtensionResult({ prf: { results: { first: prfOutput.buffer } } }).state, PasskeyPrfState.OutputReady);
  assert.equal(inspectPrfExtensionResult({ prf: { enabled: true } }).state, PasskeyPrfState.EnabledNeedsAssertion);
  assert.equal(inspectPrfExtensionResult({}).state, PasskeyPrfState.Unsupported);
  assert.equal(detectInAppBrowser({ userAgent: 'Mozilla/5.0 Instagram 300' }), InAppBrowserKind.Instagram);
  assert.equal(detectInAppBrowser({ userAgent: 'Mozilla/5.0 (iPhone) AppleWebKit/605 Safari/604.1' }), InAppBrowserKind.None);
  assert.equal(classifyPasskeyFailure({ errorName: 'NotAllowedError' }).kind, PasskeyFailureKind.Cancelled);
  assert.match(generateRandomHandle(), /^[a-z]+-[a-z]+$/u);
});

test('onboarding helpers: Term 1 claim mode bypasses rollover separation & peer-wrap retries only repeated-nullifier errors', () => {
  // Term 1 (initialEpoch) always uses Day1Onboarding so direct-admitted members without K_board can claim immediately.
  assert.equal(
    resolveClaimRolloverMode({ targetEpoch: '1', initialEpoch: 1n, emergencyOverride: false }),
    RolloverMode.Day1Onboarding,
  );
  assert.equal(
    resolveClaimRolloverMode({ targetEpoch: 5n, initialEpoch: 5n, emergencyOverride: false }),
    RolloverMode.Day1Onboarding,
  );
  // Term 2+ fails closed (strict separation) unless emergencyOverride is explicitly requested.
  assert.equal(
    resolveClaimRolloverMode({ targetEpoch: '2', initialEpoch: 1n, emergencyOverride: false }),
    undefined,
  );
  assert.equal(
    resolveClaimRolloverMode({ targetEpoch: '2', initialEpoch: 1n, emergencyOverride: true }),
    RolloverMode.EmergencyZeroLead,
  );

  // Peer wrap batch retries ONLY on 409 or 400 "Repeated wrap batch nullifier", never on unrelated errors.
  assert.equal(isRetryablePeerWrapBatchError({ status: 409, message: 'Conflict' }), true);
  assert.equal(
    isRetryablePeerWrapBatchError({ status: 400, message: 'HTTP 400: Repeated wrap batch nullifier' }),
    true,
  );
  assert.equal(isRetryablePeerWrapBatchError({ status: 400, message: 'Invalid proof' }), false);
  assert.equal(isRetryablePeerWrapBatchError({ status: 401, message: 'Repeated wrap batch nullifier' }), false);
  assert.equal(isRetryablePeerWrapBatchError({ status: 500, message: 'Internal error' }), false);
  assert.equal(isRetryablePeerWrapBatchError(null), false);
});

test('onboarding UI: card render key preserves active 12-word restore DOM across background syncs and waits for handle checkpoint confirmation', async () => {
  const baseArgs = {
    view: {
      step: OnboardingStep.CreateOrRestoreSeed,
      targetEpoch: '1',
      isBanned: false,
      rolloverSeparationBlocked: false,
      isZeroLeadEpoch: false,
      boardKeyHex: null,
      standing: null,
      identity: null,
    },
    vaultRecord: null,
    config: {
      deploymentId: 'community-v2',
      communityName: 'Proxeny Community',
      front_door_copy: '',
      onboardingMode: 'InviteAndQr',
    },
    hasPendingInvite: false,
    inviteModeDismissed: false,
    quickUnlockPending: false,
    quickUnlockError: null,
    busyMessage: null,
    errorMessage: null,
    rolloverHandleChoice: 'keep_existing',
    directAdmitState: null,
    hasPasskey: false,
    hasPassphrase: false,
  };

  // Identical state across periodic background sync produces the exact same render key (preserving DOM input).
  assert.equal(
    buildOnboardingCardRenderKey(baseArgs),
    buildOnboardingCardRenderKey({ ...baseArgs, view: { ...baseArgs.view } }),
  );
  // Changing errorMessage, busyMessage, or step immediately invalidates the render key.
  assert.notEqual(
    buildOnboardingCardRenderKey(baseArgs),
    buildOnboardingCardRenderKey({ ...baseArgs, errorMessage: 'Invalid phrase' }),
  );
  assert.notEqual(
    buildOnboardingCardRenderKey(baseArgs),
    buildOnboardingCardRenderKey({ ...baseArgs, busyMessage: 'Restoring…' }),
  );
  assert.notEqual(
    buildOnboardingCardRenderKey(baseArgs),
    buildOnboardingCardRenderKey({
      ...baseArgs,
      view: { ...baseArgs.view, step: OnboardingStep.ClaimHandle },
    }),
  );

  // waitForConfirmedHandle retries across stale pre-flush checkpoints until confirmed.
  let syncCalls = 0;
  let waitingNotices = 0;
  const confirmed = await waitForConfirmedHandle({
    syncFn: async () => { syncCalls += 1; },
    isConfirmedFn: () => syncCalls >= 3,
    maxAttempts: 5,
    delayMs: 1,
    sleepFn: async () => {},
    onWaiting: () => { waitingNotices += 1; },
  });
  assert.equal(confirmed, true);
  assert.equal(syncCalls, 3);
  assert.equal(waitingNotices, 1);

  // Fails cleanly (returns false) if never confirmed within maxAttempts.
  let failedCalls = 0;
  const notConfirmed = await waitForConfirmedHandle({
    syncFn: async () => { failedCalls += 1; },
    isConfirmedFn: () => false,
    maxAttempts: 3,
    delayMs: 1,
    sleepFn: async () => {},
  });
  assert.equal(notConfirmed, false);
  assert.equal(failedCalls, 3);
});
