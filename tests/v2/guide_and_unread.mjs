import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import * as sdk from '../../sdk/v2/index.mjs';
import {
  canGenerateNewPhrase,
  canUseInPersonDirectAdmit,
  canUseInviteCode,
  GuideBlockKind,
  motdDismissalKey,
  parseGuideBlocks,
  resolveAllowedUnlockMethods,
} from '../../pwa/v2/guide.mjs';
import {
  buildBanHandleTagAction,
  buildServerMuteAction,
  countUnreadDirectMessages,
  countUnreadPrivateReplies,
  isModeratedAuthor,
  isServerMutedPersona,
  isSuspendedPersona,
  mergeSeenObjectIds,
  parseTabSession,
  serializeTabSession,
  ServerMuteOp,
  shouldAllowTabSession,
} from '../../pwa/v2/unread.mjs';
import { runInit } from '../../scripts/bootstrap-v2.mjs';
import { d, fill } from './fixtures.mjs';

test('guide onboarding-mode policies, unlock methods, guide blocks, and MOTD keys fail closed', () => {
  // Onboarding mode policy matrix.
  assert.equal(canGenerateNewPhrase({ onboardingMode: sdk.V2OnboardingMode.InviteOnly, hasPendingInvite: false }), false);
  assert.equal(canGenerateNewPhrase({ onboardingMode: sdk.V2OnboardingMode.InviteOnly, hasPendingInvite: true }), true);
  assert.equal(canGenerateNewPhrase({ onboardingMode: sdk.V2OnboardingMode.DirectQrOnly, hasPendingInvite: false }), true);
  assert.equal(canGenerateNewPhrase({ onboardingMode: sdk.V2OnboardingMode.InviteAndQr, hasPendingInvite: false }), true);
  assert.throws(() => canGenerateNewPhrase({ onboardingMode: 'open' }), /Invalid onboardingMode/);

  assert.equal(canUseInPersonDirectAdmit({ onboardingMode: sdk.V2OnboardingMode.InviteOnly }), false);
  assert.equal(canUseInPersonDirectAdmit({ onboardingMode: sdk.V2OnboardingMode.DirectQrOnly }), true);
  assert.equal(canUseInPersonDirectAdmit({ onboardingMode: sdk.V2OnboardingMode.InviteAndQr }), true);
  assert.throws(() => canUseInPersonDirectAdmit({ onboardingMode: 'bad' }), /Invalid onboardingMode/);

  assert.equal(canUseInviteCode({ onboardingMode: sdk.V2OnboardingMode.DirectQrOnly }), false);
  assert.equal(canUseInviteCode({ onboardingMode: sdk.V2OnboardingMode.InviteOnly }), true);
  assert.equal(canUseInviteCode({ onboardingMode: sdk.V2OnboardingMode.InviteAndQr }), true);
  assert.throws(() => canUseInviteCode({ onboardingMode: 'bad' }), /Invalid onboardingMode/);

  // Unlock methods policy.
  assert.deepEqual(resolveAllowedUnlockMethods(undefined), { allowPasskey: false, allowPassword: true });
  assert.deepEqual(resolveAllowedUnlockMethods(['passkey']), { allowPasskey: true, allowPassword: false });
  assert.deepEqual(resolveAllowedUnlockMethods([]), { allowPasskey: false, allowPassword: false });
  assert.throws(() => resolveAllowedUnlockMethods(['sms']), /Unknown unlock method/);
  assert.throws(() => resolveAllowedUnlockMethods('passkey'), /must be an array/);

  // Plain-text guide block parsing & control character rejection.
  const blocks = parseGuideBlocks('## Charter\n\nBe kind.\nStay safe.\n\n- Rule one\n- Rule two');
  assert.deepEqual(blocks, [
    { kind: GuideBlockKind.Heading, text: 'Charter' },
    { kind: GuideBlockKind.Paragraph, text: 'Be kind.\nStay safe.' },
    { kind: GuideBlockKind.List, items: ['Rule one', 'Rule two'] },
  ]);
  assert.throws(() => parseGuideBlocks('Bad\x07bell'), /disallowed control characters/);

  // MOTD dismissal key changes when notice text changes.
  const keyA = motdDismissalKey(d, 'Term 2 opens Friday.');
  const keyB = motdDismissalKey(d, 'Term 2 opens Saturday.');
  assert.notEqual(keyA, keyB);
  assert.throws(() => motdDismissalKey(d, '   '), /non-empty/);
});

test('unread watermarks, genesis-bound tab session, and server person-moderation builders enforce guards', () => {
  const id1 = '11'.repeat(32);
  const id2 = '22'.repeat(32);
  const id3 = '33'.repeat(32);

  // Unread private replies.
  const rCount1 = countUnreadPrivateReplies({
    privateReplies: [{ objectId: id1 }, { objectId: id2 }],
    seenReplyIds: [id1],
  });
  assert.equal(rCount1.unreadCount, 1);
  assert.equal(rCount1.unreadIds.has(id2), true);
  assert.equal(rCount1.unreadIds.has(id1), false);

  // Unread direct messages ignore own, deleted, and archived conversations.
  const dmCount = countUnreadDirectMessages({
    conversations: [
      {
        peerPkHex: 'aa'.repeat(32),
        ignored: false,
        messages: [
          { objectId: id1, isOwn: false, deleted: false },
          { objectId: id2, isOwn: false, deleted: false },
          { objectId: id3, isOwn: true, deleted: false },
        ],
      },
      {
        peerPkHex: 'bb'.repeat(32),
        ignored: true,
        messages: [{ objectId: '44'.repeat(32), isOwn: false, deleted: false }],
      },
    ],
    seenDmIds: [id1],
  });
  assert.equal(dmCount.totalUnread, 1);
  assert.equal(dmCount.unreadByPeer.get('aa'.repeat(32)), 1);
  assert.equal(dmCount.unreadByPeer.has('bb'.repeat(32)), false);

  // mergeSeenObjectIds deduplicates, filters malformed IDs, and caps length.
  assert.deepEqual(mergeSeenObjectIds([id1], ['not-hex', id1, id2, id3], 2), [id2, id3]);

  // Tab session codec binds strictly to expectedGenesisHash and strips any legacy vault snapshots.
  const entropyHex = 'ab'.repeat(16);
  const genesisHash = 'cd'.repeat(32);
  const encoded = serializeTabSession({
    entropyHex,
    genesisHash,
    snapshot: { boardKeys: { 1: '11'.repeat(32) }, revealedContacts: { ['22'.repeat(32)]: { name: 'Leak' } } },
  });
  assert.equal(encoded.includes('boardKeys'), false);
  assert.equal(encoded.includes('revealedContacts'), false);
  assert.deepEqual(parseTabSession(encoded, genesisHash), { entropyHex, genesisHash });
  const legacyRaw = JSON.stringify({
    v: 2,
    entropyHex,
    genesisHash,
    snapshot: { boardKeys: { 1: '11'.repeat(32) } },
  });
  assert.deepEqual(parseTabSession(legacyRaw, genesisHash), { entropyHex, genesisHash });
  assert.equal(parseTabSession(encoded, 'ef'.repeat(32)), null);
  assert.equal(parseTabSession('not-json', genesisHash), null);
  assert.throws(() => serializeTabSession({ entropyHex: 'short', genesisHash }), /Invalid entropyHex/);

  // Passkey/passphrase-protected vaults MUST NEVER use sessionStorage tab sessions.
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: false, hasSavedPassphrase: false }), true);
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: true, hasSavedPassphrase: false }), false);
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: false, hasSavedPassphrase: true }), false);
  assert.equal(shouldAllowTabSession({ hasSavedPasskey: true, hasSavedPassphrase: true }), false);

  // Server mute + ban suspension state replay & action builder.
  const targetSeed = fill(32, 31);
  const targetPkHex = bytesToHex(ed25519.getPublicKey(targetSeed)).toLowerCase();
  const stateMuted = {
    moderationLog: new Map([
      [5n, { kind: 'MutePersona', target_persona_pk: targetPkHex }],
    ]),
  };
  const stateSuspended = {
    globalBans: [[77n, 888n]],
    claims: new Map([
      [9n, { epoch: 1n, slot: 0, pk: targetPkHex, tagNonce: 77n, tag: 888n }],
    ]),
  };
  assert.equal(isSuspendedPersona({ protocolState: stateSuspended, personaPkHex: targetPkHex }), true);
  assert.equal(isModeratedAuthor({ protocolState: stateSuspended, personaPkHex: targetPkHex }), true);
  assert.equal(isModeratedAuthor({ protocolState: stateMuted, personaPkHex: targetPkHex }), true);
  assert.equal(isSuspendedPersona({ protocolState: stateMuted, personaPkHex: targetPkHex }), false);
  assert.equal(isServerMutedPersona({ protocolState: stateMuted, personaPkHex: targetPkHex }), true);
  const stateUnmuted = {
    moderationLog: new Map([
      [5n, { kind: 'MutePersona', target_persona_pk: targetPkHex }],
      [9n, { kind: 'UnmutePersona', target_persona_pk: targetPkHex }],
    ]),
  };
  assert.equal(isServerMutedPersona({ protocolState: stateUnmuted, personaPkHex: targetPkHex }), false);

  const muteAction = buildServerMuteAction({
    epoch: 2n,
    targetPersonaPkHex: targetPkHex,
    targetClaimSeq: '14',
    op: ServerMuteOp.Mute,
  });
  assert.equal(muteAction.kind, 'MutePersona');
  assert.equal(muteAction.target_persona_pk, targetPkHex);
  assert.equal(muteAction.target_claim_log_seq, '14');
  assert.throws(
    () => buildServerMuteAction({ epoch: 2n, targetPersonaPkHex: targetPkHex, targetClaimSeq: '14', op: 'bad' }),
    /Unknown ServerMuteOp/,
  );

  // BanHandleTag action builder signs exact banCertPreimage.
  const actorSeed = fill(32, 32);
  const actorPk = ed25519.getPublicKey(actorSeed);
  const banAction = buildBanHandleTagAction({
    deploymentId: d,
    epoch: 2n,
    targetClaimSeq: 14n,
    targetTag: 123456n,
    targetPersonaPkHex: targetPkHex,
    banSlotIndex: 3n,
    actorEd25519Seed: actorSeed,
  });
  assert.equal(banAction.kind, 'BanHandleTag');
  assert.equal(banAction.target_persona_pk_hash, sdk.digest(hexToBytes(targetPkHex)));
  const expectedBanPreimage = sdk.banCertPreimage(
    d,
    2n,
    14n,
    123456n,
    hexToBytes(banAction.target_persona_pk_hash),
    3n,
  );
  assert.equal(
    sdk.verifyEd25519StrictBytes(actorPk, sdk.canonical(expectedBanPreimage), hexToBytes(banAction.ban_cert_sig)),
    true,
  );
});

test('scripts/bootstrap-v2.mjs init generates valid genesis, community.json, vkeys, and refuses overwrite without --force', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'proxeny-bootstrap-v2-'));
  try {
    const res = await runInit({
      out: dir,
      deployment: 'test-bootstrap-v2',
      origin: 'community.example/v2',
      name: 'Bootstrap Test Community',
      'coordinator-url': 'https://coord.community.example',
      'onboarding-mode': sdk.V2OnboardingMode.InviteOnly,
    });
    assert.equal(res.deploymentId, 'test-bootstrap-v2');
    assert.equal(existsSync(join(dir, 'genesis.json')), true);
    assert.equal(existsSync(join(dir, 'community.json')), true);
    assert.equal(existsSync(join(dir, 'coord.seed')), true);
    assert.equal(existsSync(join(dir, 'admin.phrase')), true);
    assert.equal(existsSync(join(dir, 'vkeys', 'join_gate_vkey.json')), true);
    assert.equal(statSync(join(dir, 'coord.seed')).mode & 0o777, 0o600);

    const parsedConfig = sdk.parseV2CommunityConfig(JSON.parse(readFileSync(join(dir, 'community.json'), 'utf8')));
    assert.equal(parsedConfig.onboardingMode, sdk.V2OnboardingMode.InviteOnly);
    assert.equal(parsedConfig.genesis.initial_epoch, '1');

    // Negative: refuses to overwrite existing genesis.json without --force.
    await assert.rejects(
      () => runInit({
        out: dir,
        deployment: 'test-bootstrap-v2',
        origin: 'community.example/v2',
        name: 'Bootstrap Test Community',
        'coordinator-url': 'https://coord.community.example',
      }),
      /Refusing to overwrite/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
