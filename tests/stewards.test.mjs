import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  base64, claimRequest, directoryIdentity, inviteCodeHash, hashValue, digest, hex,
  HYBRID_KEM_CIPHERTEXT_BYTES, HYBRID_KEM_PUBLIC_KEY_BYTES,
  isValidHybridKemCiphertext, isValidHybridKemPub, mldsa65PublicKey,
  MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, publicKey, randomBytes,
  signMldsa65Value, signValue, signAdminRequest, unbase64, utf8ToBytes,
  validMldsa65PublicKey, verifyMldsa65Value, verifyValue,
} from '../sdk/crypto.mjs';
import { adminClient, api, claimInvite, extractInviteCode, coordinatorEndpoint } from '../sdk/member.mjs';
import { communityClient, deriveReadToken, deriveReadTokenHash, encryptPadded } from '../sdk/community.mjs';
import {
  MAX_PERSONA_SLOTS, normalizeHandle, rollHandle, derivePersonaKey, derivePersonaDmKem, deriveHandleHash,
  derivePersonaLogKey, personaClaimAad, personaClaimSigValue, personaActivateSigValue,
  personaBurnSigValue, boardPersonaSigValue, boardPersonaPayloadDigest, parsePersonaRecord,
  ResponseAttributionState, responsePersonaSigValue, verifyResponsePersona,
} from '../sdk/persona.mjs';
import {
  ConversationKind, MessageVerificationState, introChatTag, introMessageSigValue,
  dmInboxTag, dmPairId, dmMessageSigValue, personaKemPublicKey, personaKemSecretKey,
  verifyIntroMessage, verifyDirectMessage, parseContactsVault,
} from '../sdk/messages.mjs';
import { buildCommentTree } from '../pwa/community-ui.mjs';
import * as boardFormats from '../sdk/community-format.mjs';
import { modHideSigValue, modMuteSigValue } from '../sdk/index.mjs';
import { ModRole, PersonaLifecycle, EpochActivity, decideModAction, decideModHide, decideModMute, decideModMuteTarget,
  parseModHideRequest, parseModMuteRequest, parseModeratorGrant, parseModActor, requireModTimestamp } from '../stewards/core.mjs';
import { parseMutePersonaRequest } from '../stewards/core.mjs';
import { loadAdminKey } from '../stewards/admin-key.mjs';
import { decideClaim, parseMintInvitesRequest, parseAutoSealInterval, decideIssuance, decideLookup, decideOpenEpoch } from '../stewards/core.mjs';
import {
  createStewards, decryptEscrow, encryptEscrow, makeDecryptionShare, MAX_STEWARDS,
  parseQuorumPolicy, signRevocation, verifyRevocationQuorum,
} from '../sdk/escrow.mjs';
import { listen, send } from '../sdk/http.mjs';
import qrcode from 'qrcode-generator';
import {
  authPubkeyQrSvg, decodeQrText, inviteQrSvg, parseScannedAuthPubkey, ScannedPubkeyStatus,
} from '../sdk/qr.mjs';
import { startStewards } from '../stewards/server.mjs';

// Persona boundaries and deterministic domains are browser-independent.
{
  assert.equal(MAX_PERSONA_SLOTS, 2);
  assert.equal(normalizeHandle('  IRON-Harbor  '), 'iron-harbor');
  for (const invalid of ['', 'ab', '-abc', 'abc-', 'a--b', 'a_b', 'éclair', 'x'.repeat(25), null, 12]) {
    assert.throws(() => normalizeHandle(invalid));
  }
  assert.equal(normalizeHandle('a'.repeat(24)), 'a'.repeat(24));
  const entropy = new Uint8Array(16).fill(7);
  const key = derivePersonaKey(entropy, 'sample', 0);
  assert.deepEqual(derivePersonaKey(entropy, 'sample', 0), key);
  assert.notEqual(derivePersonaKey(entropy, 'other', 0).persona_pk, key.persona_pk);
  assert.notEqual(derivePersonaKey(entropy, 'sample', 1).persona_pk, key.persona_pk);
  assert.equal(key.persona_pk, publicKey(key.seed));
  const first = rollHandle(key.persona_pk);
  assert.equal(rollHandle(key.persona_pk), first);
  assert.match(first, /^[a-z]+-[a-z]+$/u);
  const rolls = new Set();
  for (let attempt = 1; attempt <= 256; attempt++) {
    const rolled = rollHandle(key.persona_pk, attempt);
    assert.equal(rolled, rollHandle(key.persona_pk, attempt));
    assert.equal(normalizeHandle(rolled), rolled);
    assert.match(rolled, /^[a-z]+-[a-z]+$/u);
    rolls.add(rolled);
  }
  assert(rolls.size > 240);
  for (const attempt of [-1, 0.5, '0', Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => rollHandle(key.persona_pk, attempt));
    assert.throws(() => derivePersonaKey(entropy, 'sample', attempt));
  }
  assert.throws(() => rollHandle('00'.repeat(32)));
  const salt = 'ab'.repeat(32);
  const handleHash = deriveHandleHash('sample', salt, first);
  assert.equal(deriveHandleHash('sample', salt, ' ' + first.toUpperCase() + ' '), handleHash);
  assert.notEqual(deriveHandleHash('other', salt, first), handleHash);
  assert.notEqual(deriveHandleHash('sample', 'cd'.repeat(32), first), handleHash);
  assert.equal(derivePersonaLogKey('sample', salt).length, 32);
  assert.notDeepEqual(derivePersonaLogKey('sample', salt), derivePersonaLogKey('other', salt));
  for (const [D, badSalt] of [['', salt], ['sample', salt.toUpperCase()], ['sample', 'ab'.repeat(31)]]) {
    assert.throws(() => deriveHandleHash(D, badSalt, first));
    assert.throws(() => derivePersonaLogKey(D, badSalt));
  }
  assert.deepEqual(parseMutePersonaRequest({ persona_pk_hash: key.persona_pk_hash }), { persona_pk_hash: key.persona_pk_hash });
  for (const body of [{}, { persona_pk_hash: null }, { persona_pk_hash: 'AB'.repeat(32) },
    { persona_pk_hash: 'ab'.repeat(31) }, { persona_pk_hash: key.persona_pk_hash, extra: 1 }]) {
    assert.throws(() => parseMutePersonaRequest(body));
  }
  const dmKem = derivePersonaDmKem(entropy, 'sample', 0);
  assert(isValidHybridKemPub(dmKem.dm_pq_kem_pub));
  assert.equal(unbase64(dmKem.dm_pq_kem_pub, HYBRID_KEM_PUBLIC_KEY_BYTES).length, HYBRID_KEM_PUBLIC_KEY_BYTES);
  const zeroSuffixPub = base64(new Uint8Array(HYBRID_KEM_PUBLIC_KEY_BYTES).fill(1).map((v, i) => (i >= HYBRID_KEM_PUBLIC_KEY_BYTES - 32 ? 0 : v)));
  assert.equal(isValidHybridKemPub(zeroSuffixPub), false);
  assert.equal(isValidHybridKemPub(dmKem.dm_pq_kem_pub.slice(0, -1)), false);
  assert.throws(() => unbase64('not valid!!', 4));
  const validCt = 'aa'.repeat(HYBRID_KEM_CIPHERTEXT_BYTES - 32) + '11'.repeat(32);
  const zeroCtSuffix = 'aa'.repeat(HYBRID_KEM_CIPHERTEXT_BYTES - 32) + '00'.repeat(32);
  assert.equal(isValidHybridKemCiphertext(validCt), true);
  assert.equal(isValidHybridKemCiphertext(zeroCtSuffix), false);
  assert.equal(isValidHybridKemCiphertext('11'.repeat(32)), false);

  const row = { persona_pk_hash: key.persona_pk_hash, handle_hash: handleHash, status: 'active', active_in_epoch: 1 };
  const payload = { persona_pk: key.persona_pk, handle: first };
  assert.equal(parsePersonaRecord('sample', salt, row, payload).handle, first);
  const pqParsed = parsePersonaRecord('sample', salt, row, { ...payload, dm_pq_kem_pub: dmKem.dm_pq_kem_pub });
  assert.equal(pqParsed.dm_pq_kem_pub, dmKem.dm_pq_kem_pub);
  assert.throws(() => parsePersonaRecord('sample', salt, row, { ...payload, dm_pq_kem_pub: zeroSuffixPub }));
  dmKem.secretKey.fill(0);
  for (const changed of [{ ...row, persona_pk_hash: salt }, { ...row, handle_hash: salt },
    { ...row, status: 'unknown' }, { ...row, active_in_epoch: 2 }]) {
    assert.throws(() => parsePersonaRecord('sample', salt, changed, payload));
  }
  const sdk = await import('../sdk/index.mjs');
  for (const name of ['MAX_PERSONA_SLOTS', 'normalizeHandle', 'rollHandle', 'derivePersonaKey', 'deriveHandleHash',
    'derivePersonaLogKey', 'personaClaimAad', 'personaClaimSigValue', 'personaActivateSigValue', 'personaBurnSigValue',
    'boardPersonaSigValue', 'boardPersonaPayloadDigest', 'personaSlotScope', 'personaClaimMessage', 'personaActivateMessage']) {
    assert.notEqual(sdk[name], undefined, name);
  }
  assert.equal(sdk.paddedSizes.persona, 256);
  // Literal domain vectors catch accidental spelling or integer/string drift.
  assert.deepEqual(personaClaimAad('D', 'p', 'h'), ['proxeny-persona-claim-v1', 'D', 'p', 'h']);
  assert.deepEqual(personaClaimSigValue('D', 2, 'p', 'h', 'c'), ['proxeny-persona-claim-sig-v1', 'D', '2', 'p', 'h', 'c']);
  assert.deepEqual(personaActivateSigValue('D', 2, 'p'), ['proxeny-persona-activate-v1', 'D', '2', 'p']);
  assert.deepEqual(personaBurnSigValue('D', 'p'), ['proxeny-persona-burn-v1', 'D', 'p']);
  assert.deepEqual(boardPersonaSigValue('D', 2, 'i', 'c'), ['proxeny-board-persona-v1', 'D', '2', 'i', 'c']);
  assert.equal(boardPersonaPayloadDigest('i', 'p', 'c'), hashValue(['proxeny-board-post-v1', 'i', 'p', 'c']));

  // Private response persona attribution verifies signatures against epoch-active personas and fails closed.
  const attackerKey = derivePersonaKey(new Uint8Array(16).fill(9), 'sample', 0);
  const baseResponse = {
    post_id: '11'.repeat(16),
    response_id: '22'.repeat(16),
    text: 'Happy to meet Wednesday.',
    responder_intro_kem_pub: '33'.repeat(32),
    responder_intro_sig_pub: publicKey(new Uint8Array(32).fill(4)),
  };
  const validSig = signValue(key.seed, responsePersonaSigValue(
    'sample', 2, baseResponse.post_id, baseResponse.response_id,
    baseResponse.responder_intro_kem_pub, baseResponse.responder_intro_sig_pub, baseResponse.text,
  ));
  const authors = new Map([[key.persona_pk_hash, {
    persona_pk_hash: key.persona_pk_hash, persona_pk: key.persona_pk, handle: first,
    status: 'active', active_in_epoch: true, own: false,
  }]]);
  assert.deepEqual(verifyResponsePersona('sample', 2, baseResponse, authors), {
    state: ResponseAttributionState.Anonymous, author: null,
  });
  const attributedResponse = { ...baseResponse, persona_pk: key.persona_pk, persona_sig: validSig };
  assert.deepEqual(verifyResponsePersona('sample', 2, attributedResponse, authors), {
    state: ResponseAttributionState.Verified,
    author: { handle: first, status: 'active', persona_pk_hash: key.persona_pk_hash, own: false },
  });
  const impersonatedSig = signValue(attackerKey.seed, responsePersonaSigValue(
    'sample', 2, baseResponse.post_id, baseResponse.response_id,
    baseResponse.responder_intro_kem_pub, baseResponse.responder_intro_sig_pub, baseResponse.text,
  ));
  for (const invalid of [
    { ...baseResponse, persona_pk: key.persona_pk },
    { ...baseResponse, persona_sig: validSig },
    { ...attributedResponse, persona_pk: '00'.repeat(32) },
    { ...attributedResponse, persona_sig: '00'.repeat(64) },
    { ...attributedResponse, persona_sig: impersonatedSig },
    { ...attributedResponse, persona_pk: attackerKey.persona_pk, persona_sig: impersonatedSig },
    { ...attributedResponse, text: 'Tampered text.' },
    { ...attributedResponse, post_id: 'ff'.repeat(16) },
    { ...attributedResponse, response_id: 'ee'.repeat(16) },
    { ...attributedResponse, responder_intro_kem_pub: '44'.repeat(32) },
    { ...attributedResponse, responder_intro_sig_pub: attackerKey.persona_pk },
  ]) {
    assert.deepEqual(verifyResponsePersona('sample', 2, invalid, authors), {
      state: ResponseAttributionState.Invalid, author: null,
    });
  }
  assert.deepEqual(verifyResponsePersona('other', 2, attributedResponse, authors).state, ResponseAttributionState.Invalid);
  assert.deepEqual(verifyResponsePersona('sample', 1, attributedResponse, authors).state, ResponseAttributionState.Invalid);
  const inactiveAuthors = new Map([[key.persona_pk_hash, { ...authors.get(key.persona_pk_hash), active_in_epoch: false }]]);
  assert.deepEqual(verifyResponsePersona('sample', 2, attributedResponse, inactiveAuthors).state, ResponseAttributionState.Invalid);

  // Pairwise intro messages, direct persona messages, and local encrypted vault parsing fail closed.
  const reqSigSeed = new Uint8Array(32).fill(11);
  const respSigSeed = new Uint8Array(32).fill(12);
  const introFixture = {
    hid: 'aa'.repeat(32), role: 'requester',
    req_sig_pub: publicKey(reqSigSeed), resp_sig_pub: publicKey(respSigSeed),
  };
  const msgRow = { msg_id: '55'.repeat(16), created_at: 1700000000 };
  const validIntroMsg = {
    kind: ConversationKind.PostIntro, hid: introFixture.hid, msg_id: msgRow.msg_id,
    role: 'responder', text: 'What time works?',
    sender_sig: signValue(respSigSeed, introMessageSigValue('sample', 2, introFixture.hid, msgRow.msg_id, 'responder', 'What time works?')),
  };
  assert.equal(verifyIntroMessage('sample', 2, introFixture, msgRow, validIntroMsg).state, MessageVerificationState.Verified);
  for (const bad of [
    { ...validIntroMsg, role: 'requester' },
    { ...validIntroMsg, text: 'Tampered' },
    { ...validIntroMsg, hid: 'bb'.repeat(32) },
    { ...validIntroMsg, msg_id: '66'.repeat(16) },
    { ...validIntroMsg, sender_sig: '00'.repeat(64) },
  ]) {
    assert.equal(verifyIntroMessage('sample', 2, introFixture, msgRow, bad).state, MessageVerificationState.Invalid);
  }
  assert.equal(verifyIntroMessage('sample', 1, introFixture, msgRow, validIntroMsg).state, MessageVerificationState.Invalid);
  assert.equal(introChatTag('sample', 2, introFixture.hid).length, 64);

  assert.deepEqual(dmPairId('sample', 2, key.persona_pk_hash, attackerKey.persona_pk_hash),
    dmPairId('sample', 2, attackerKey.persona_pk_hash, key.persona_pk_hash));
  assert.equal(dmInboxTag('sample', 2, key.persona_pk_hash).length, 64);
  assert.equal(personaKemSecretKey(key.seed).length, 32);
  const dmKemPub = personaKemPublicKey(key.persona_pk);
  const dmSigPub = publicKey(reqSigSeed);
  const validDm = {
    kind: ConversationKind.Direct, msg_id: msgRow.msg_id,
    sender_persona_pk: key.persona_pk, recipient_persona_pk_hash: attackerKey.persona_pk_hash,
    intro_kem_pub: dmKemPub, intro_sig_pub: dmSigPub, text: 'Direct hello.',
    sender_sig: signValue(key.seed, dmMessageSigValue(
      'sample', 2, msgRow.msg_id, key.persona_pk, attackerKey.persona_pk_hash, dmKemPub, dmSigPub, 'Direct hello.',
    )),
  };
  assert.equal(verifyDirectMessage('sample', 2, attackerKey.persona_pk_hash, msgRow, validDm, authors).state,
    MessageVerificationState.Verified);
  const pqDm = {
    ...validDm,
    intro_pq_kem_pub: dmKem.dm_pq_kem_pub,
    sender_sig: signValue(key.seed, dmMessageSigValue(
      'sample', 2, msgRow.msg_id, key.persona_pk, attackerKey.persona_pk_hash,
      dmKemPub, dmSigPub, 'Direct hello.', dmKem.dm_pq_kem_pub,
    )),
  };
  assert.equal(verifyDirectMessage('sample', 2, attackerKey.persona_pk_hash, msgRow, pqDm, authors).state,
    MessageVerificationState.Verified);
  assert.equal(verifyDirectMessage('sample', 2, attackerKey.persona_pk_hash, msgRow, { ...pqDm, intro_pq_kem_pub: zeroSuffixPub }, authors).state,
    MessageVerificationState.Invalid);
  for (const bad of [
    { ...validDm, text: 'Forged' },
    { ...validDm, intro_kem_pub: '00'.repeat(32) },
    { ...validDm, intro_sig_pub: publicKey(respSigSeed) },
    { ...validDm, recipient_persona_pk_hash: key.persona_pk_hash },
    { ...validDm, sender_sig: signValue(attackerKey.seed, dmMessageSigValue(
      'sample', 2, msgRow.msg_id, key.persona_pk, attackerKey.persona_pk_hash, dmKemPub, dmSigPub, 'Direct hello.',
    )) },
  ]) {
    assert.equal(verifyDirectMessage('sample', 2, attackerKey.persona_pk_hash, msgRow, bad, authors).state,
      MessageVerificationState.Invalid);
  }
  assert.equal(verifyDirectMessage('sample', 2, attackerKey.persona_pk_hash, msgRow, validDm, inactiveAuthors).state,
    MessageVerificationState.Invalid);
  assert.deepEqual(parseContactsVault({
    contacts: [{ persona_pk_hash: key.persona_pk_hash, handle: '  Cedar-Harbor ', contact: 'should-be-stripped' },
      { persona_pk_hash: key.persona_pk_hash, handle: 'duplicate' }, { persona_pk_hash: 'bad', handle: 'nope' }],
    ignored: ['direct:aa', 'direct:aa', 123, ''],
    deleted: {
      responses: ['02'.repeat(16), '02'.repeat(16), 'bad'],
      messages: ['03'.repeat(16), 99, 'short'],
    },
    seen: {
      responses: ['01'.repeat(16), '01'.repeat(16), 'not-hex', 42],
      threads: { 'direct:aa': 'dm:11', '': 'drop', 'bad': '' },
    },
    responded: { '2': ['aa'.repeat(16), 'aa'.repeat(16), 'short'], '0': ['bb'.repeat(16)], bad: ['cc'.repeat(16)] },
    dmPeers: { '2': ['11'.repeat(32), '11'.repeat(32), 'bad'], '-1': ['22'.repeat(32)] },
  }), {
    contacts: [{ persona_pk_hash: key.persona_pk_hash, handle: 'cedar-harbor' }],
    ignored: ['direct:aa'],
    deleted: { responses: ['02'.repeat(16)], messages: ['03'.repeat(16)] },
    seen: { responses: ['01'.repeat(16)], threads: { 'direct:aa': 'dm:11' } },
    responded: { '2': ['aa'.repeat(16)] },
    dmPeers: { '2': ['11'.repeat(32)] },
  });
  assert.deepEqual(parseContactsVault(null), {
    contacts: [],
    ignored: [],
    deleted: { responses: [], messages: [] },
    seen: { responses: [], threads: {} },
    responded: {},
    dmPeers: {},
  });
}

// Passkey (WebAuthn PRF) local wrapping core: round-trip, tamper rejection, and iOS detection.
{
  const {
    PasskeyPrfState, inspectPrfExtensionResult, isIosNonStandalone,
    parsePasskeyWrap, unwrapEntropyWithPrf, wrapEntropyWithPrf,
  } = await import('../pwa/passkey.mjs');
  const prfOutput = new Uint8Array(32).fill(7);
  const prfSalt = new Uint8Array(32).fill(9);
  const entropy = new Uint8Array(16).fill(42);
  const manifestFingerprint = 'ab'.repeat(32);
  const credentialIdHex = '0123456789abcdef0123456789abcdef';

  const ready = inspectPrfExtensionResult({ prf: { enabled: true, results: { first: prfOutput.buffer } } });
  assert.equal(ready.state, PasskeyPrfState.OutputReady);
  assert.deepEqual(ready.output, prfOutput);
  assert.equal(inspectPrfExtensionResult({ prf: { enabled: true } }).state, PasskeyPrfState.EnabledNeedsAssertion);
  assert.equal(inspectPrfExtensionResult({ prf: { enabled: false } }).state, PasskeyPrfState.Unsupported);
  assert.equal(inspectPrfExtensionResult({}).state, PasskeyPrfState.Unsupported);

  const wrapped = await wrapEntropyWithPrf({
    entropy, prfOutput, deploymentId: 'sample', manifestFingerprint, credentialIdHex, prfSalt,
  });
  assert.deepEqual(parsePasskeyWrap(wrapped), wrapped);
  assert.equal(parsePasskeyWrap({ ...wrapped, v: 2 }), null);
  assert.equal(parsePasskeyWrap({ ...wrapped, credential_id: 'not-hex' }), null);
  assert.equal(parsePasskeyWrap({ ...wrapped, prf_salt: 'aa' }), null);

  const unwrapped = await unwrapEntropyWithPrf({
    record: wrapped, prfOutput, deploymentId: 'sample', manifestFingerprint,
  });
  assert.deepEqual(unwrapped, entropy);
  await assert.rejects(() => unwrapEntropyWithPrf({
    record: wrapped, prfOutput: new Uint8Array(32).fill(8), deploymentId: 'sample', manifestFingerprint,
  }));
  await assert.rejects(() => unwrapEntropyWithPrf({
    record: wrapped, prfOutput, deploymentId: 'other', manifestFingerprint,
  }));
  await assert.rejects(() => unwrapEntropyWithPrf({
    record: wrapped, prfOutput, deploymentId: 'sample', manifestFingerprint: 'cd'.repeat(32),
  }));

  assert.equal(isIosNonStandalone({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', standalone: false }), true);
  assert.equal(isIosNonStandalone({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', standalone: true }), false);
  assert.equal(isIosNonStandalone({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', matchStandalone: true }), false);
  assert.equal(isIosNonStandalone({ userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', maxTouchPoints: 5 }), true);
  assert.equal(isIosNonStandalone({ userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', maxTouchPoints: 0 }), false);
}

// Wire domains must remain identical to the Rust verifier, including decimal strings.
{
  const sdk = await import('../sdk/index.mjs');
  for (const name of ['MAX_POST_REVISIONS', 'boardEditSigValue', 'boardDeleteSigValue',
    'boardPersonaV2SigValue', 'boardPersonaV2PayloadDigest', 'boardAnonV2PayloadDigest']) {
    assert.equal(sdk[name], boardFormats[name]);
  }
  assert.equal(sdk.MAX_POST_REVISIONS, 20);
  assert.deepEqual(sdk.boardEditSigValue('D', 2, 'i', 3, 'c'), ['proxeny-board-edit-v1', 'D', '2', 'i', '3', 'c']);
  assert.deepEqual(sdk.boardDeleteSigValue('D', 2, 'i'), ['proxeny-board-delete-v1', 'D', '2', 'i']);
  assert.deepEqual(sdk.boardPersonaV2SigValue('D', 2, 'i', 'k', 'c'), ['proxeny-board-persona-v3', 'D', '2', 'i', 'k', 'c']);
  assert.equal(sdk.boardPersonaV2PayloadDigest('i', 'p', 'k', 'c'), hashValue(['proxeny-board-post-v3', 'i', 'p', 'k', 'c']));
  assert.equal(sdk.boardAnonV2PayloadDigest('i', 'k', 'c'), hashValue(['proxeny-board-anon-v3', 'i', 'k', 'c']));
  assert.notEqual(sdk.boardAnonV2PayloadDigest('i', 'k', 'c'), sdk.boardAnonV2PayloadDigest('i', 'other', 'c'));
}

// Comments bind encryption, ancestry and deterministic ownership to the thread.
{
  const sdk = await import('../sdk/index.mjs');
  const postId = '11'.repeat(16);
  const commentId = '22'.repeat(16);
  const boardKey = 'ab'.repeat(32);
  const entropy = new Uint8Array(16).fill(7);
  for (const name of ['deriveThreadTag', 'commentEditKeyPair', 'commentPayload', 'parseCommentPayload']) {
    assert.equal(sdk[name], boardFormats[name]);
  }
  assert.deepEqual(sdk.RATE_LIMITS.comment, { scope: 'comment', slots: 30 });
  const tag = sdk.deriveThreadTag(boardKey, 'sample', 1, postId);
  assert.equal(tag, createHmac('sha256', Buffer.from(boardKey, 'hex'))
    .update(JSON.stringify(['proxeny-thread-tag-v1', 'sample', '1', postId])).digest('hex'));
  for (const args of [['cd'.repeat(32), 'sample', 1, postId], [boardKey, 'other', 1, postId],
    [boardKey, 'sample', 2, postId], [boardKey, 'sample', 1, commentId]]) {
    assert.notEqual(tag, sdk.deriveThreadTag(...args));
  }
  const edit = sdk.commentEditKeyPair(entropy, 'sample', 1, commentId);
  assert.deepEqual(edit, sdk.commentEditKeyPair(entropy, 'sample', 1, commentId));
  assert.notEqual(edit.publicKey, sdk.commentEditKeyPair(entropy, 'sample', 2, commentId).publicKey);
  assert.notEqual(edit.publicKey, sdk.commentEditKeyPair(entropy, 'other', 1, commentId).publicKey);
  const payload = sdk.commentPayload(postId, '  A nested reply  ', { parentId: '33'.repeat(16) });
  assert.equal(payload.body, 'A nested reply');
  assert.deepEqual(sdk.parseCommentPayload(payload, postId), payload);
  assert.throws(() => sdk.parseCommentPayload(payload, commentId), /another post/u);
  for (const body of ['', '  ', null, 12]) assert.throws(() => sdk.commentPayload(postId, body));
  for (const parentId of ['bad', null, 'AA'.repeat(16)]) assert.throws(() => sdk.commentPayload(postId, 'reply', { parentId }));
  // Even valid GCM for a requested tag cannot splice an encrypted different post_id into its thread.
  let rows = [];
  const fetcher = async () => new Response(JSON.stringify(rows), { status: 200 });
  const client = communityClient({ coordinatorUrl: 'https://coord.example' }, { D: 'sample', active_epoch: 1 }, entropy, boardKey, fetcher);
  const envelope = value => encryptPadded(sdk.unhex(boardKey, 32), value, sdk.paddedSizes.comment,
    ['board-comment-v1', 'sample', '1', commentId, tag]);
  const row = { comment_id: commentId, thread_tag: tag, edit_pubkey_hash: sdk.editPubkeyHash(edit.publicKey), revision: 0 };
  rows = [{ ...row, ...await envelope(payload) }];
  assert.equal((await client.comments({ post_id: postId }))[0].own, true);
  rows = [{ ...row, ...await envelope({ ...payload, post_id: commentId }) }];
  assert.deepEqual(await client.comments({ post_id: postId }), []);
  rows = [{ ...row, ...await envelope(payload), thread_tag: 'ff'.repeat(32) }];
  assert.deepEqual(await client.comments({ post_id: postId }), []);
  edit.seed.fill(0);

  const comments = [
    { comment_id: 'child', parent_id: 'missing', body: 'child' },
    { comment_id: 'grandchild', parent_id: 'child', body: 'grandchild' },
    { comment_id: 'root', body: 'root' },
  ];
  const original = structuredClone(comments);
  const tree = buildCommentTree(comments);
  assert.deepEqual(comments, original);
  const stub = tree.find(item => item.comment_id === 'missing');
  assert.equal(stub.comment, null);
  assert.equal(stub.children[0].children[0].comment_id, 'grandchild');
  for (const cyclic of [[{ comment_id: 'a', parent_id: 'a' }],
    [{ comment_id: 'a', parent_id: 'b' }, { comment_id: 'b', parent_id: 'a' }]]) {
    const roots = buildCommentTree(cyclic);
    const pending = [...roots];
    const seen = new Set();
    while (pending.length) {
      const item = pending.pop();
      assert(!seen.has(item.comment_id));
      seen.add(item.comment_id);
      pending.push(...item.children);
    }
    assert.equal(seen.size, cyclic.length);
  }
}

// Read token vectors are shared with the Rust verifier; the second hash uses raw bytes.
{
  const token = 'dced6132556620c5b4a851204aa7a72b160f3449a571a605ef1b0c691d9db730';
  const hash = '096924ca3f36f9ecea7cc07c6b9fcc4c46290fc11b2e6fe14069d17dd8849c0d';
  const args = ['sample', 1, 'ab'.repeat(32)];
  assert.equal(deriveReadToken(...args), token);
  assert.equal(deriveReadTokenHash(...args), hash);
  assert.notEqual(hash, digest(utf8ToBytes(token)));
  for (const changed of [['other', 1, args[2]], ['sample', 2, args[2]], ['sample', 1, 'ac'.repeat(32)]]) {
    assert.notEqual(deriveReadToken(...changed), token);
    assert.notEqual(deriveReadTokenHash(...changed), hash);
  }
  for (const [index, invalid] of [
    [0, ''], [0, null], [0, 'sample\n'], [0, 'x'.repeat(129)], [0, 1],
    [1, 0], [1, -1], [1, 1.5], [1, '1'], [1, Number.MAX_SAFE_INTEGER + 1],
    [2, null], [2, 'AB'.repeat(32)], [2, 'ab'.repeat(31)], [2, 'ab'.repeat(33)],
    [2, 'gg'.repeat(32)], [2, args[2] + '\n'],
  ]) {
    const bad = [...args];
    bad[index] = invalid;
    assert.throws(() => deriveReadToken(...bad));
    assert.throws(() => deriveReadTokenHash(...bad));
  }
  const seen = [];
  const fetcher = async (url, options) => {
    seen.push({ url, options });
    return new Response('[]', { status: 200 });
  };
  const client = communityClient({ coordinatorUrl: 'https://coord.example' }, { D: args[0], active_epoch: 1 },
    new Uint8Array(16), args[2], fetcher);
  await client.board();
  await client.responses([]);
  await client.mailbox();
  await client.mailbox('12'.repeat(32));
  await client.polls();
  await client.comments({ post_id: '56'.repeat(16) });
  await client.commentCounts();
  await client.status({ hid: '34'.repeat(32) });
  assert.equal(seen.length, 8);
  for (const { options } of seen) assert.equal(options.headers['X-Proxeny-Read-Token'], token);
  assert(seen[3].url.endsWith('/mailbox?tag=' + '12'.repeat(32)));
  assert.throws(() => client.mailbox('bad'));
  await api('https://coord.example', '/test', undefined, fetcher);
  assert.deepEqual(seen.at(-1).options.headers, {});
  await api('https://coord.example', '/test', { value: 1 }, fetcher, { 'X-Test': 'value' });
  assert.deepEqual(seen.at(-1).options.headers, { 'Content-Type': 'application/json', 'X-Test': 'value' });
}

// Configuration and introduction discovery are pure and usable without browser globals.
{
  assert.equal(typeof document, 'undefined');
  assert.equal(typeof window, 'undefined');
  const sdk = await import('../sdk/index.mjs');
  for (const name of ['parseCommunityConfig', 'communityClient', 'decryptPadded', 'encryptEscrow',
    'deriveReadToken', 'deriveReadTokenHash', 'inviteQrSvg', 'verifySnapshot', 'claimInvite', 'proveMembership', 'hashValue', 'paddedSizes']) {
    assert.notEqual(sdk[name], undefined, name);
  }
  for (const name of ['byId', 'node', 'message', 'openDb']) assert.equal(sdk[name], undefined, name);
  const { parseCommunityConfig } = sdk;
  const minimal = {
    deploymentId: 'sample', communityName: 'Sample community',
    coordinatorUrl: 'https://coordinator.example/v1/c/sample', directoryUrl: 'https://directory.example',
    manifestFingerprint: 'ab'.repeat(32), categories: ['General'],
  };
  const original = structuredClone(minimal);
  const parsed = parseCommunityConfig(minimal);
  assert.deepEqual(minimal, original);
  assert.deepEqual(parsed.theme, { mode: 'auto', accent: '#235a97', accentDark: '#6ea8e5' });
  assert.deepEqual(parsed.branding, { imageAlt: minimal.communityName });
  assert.deepEqual(parsed.unlockMethods, ['password']);
  assert.deepEqual(parsed.features, { jobs: false });
  assert.deepEqual(parseCommunityConfig({ ...minimal, features: { jobs: true } }).features, { jobs: true });
  for (const badFeatures of [null, [], { jobs: 'yes' }, { unknown: true }]) {
    assert.throws(() => parseCommunityConfig({ ...minimal, features: badFeatures }));
  }
  const full = parseCommunityConfig({ ...minimal, tagline: '  Connect here.  ', unlockMethods: ['passkey', 'password'],
    theme: { mode: 'dark', accent: '#A123BC', accentDark: '#c2d3e4' },
    branding: { favicon: './assets/mark.svg', image: './images/banner.jpeg', imageAlt: 'Community mark' },
  });
  assert.equal(full.tagline, 'Connect here.');
  assert.deepEqual(full.theme, { mode: 'dark', accent: '#A123BC', accentDark: '#c2d3e4' });
  assert.deepEqual(full.branding, { favicon: './assets/mark.svg', image: './images/banner.jpeg', imageAlt: 'Community mark' });
  assert.equal(parseCommunityConfig({ ...minimal, directoryUrl: 'https://directory.example/' }).directoryUrl,
    'https://directory.example');
  assert.equal(parseCommunityConfig({ ...minimal, theme: { mode: 'light' }, branding: { imageAlt: '' } }).branding.imageAlt, '');
  for (const key of Object.keys(minimal)) {
    const incomplete = { ...minimal };
    delete incomplete[key];
    assert.throws(() => parseCommunityConfig(incomplete), undefined, key);
  }
  for (const theme of [null, [], { mode: 'system' }, { mode: null }, { accent: '#abc' }, { accent: 'red' },
    { accent: '#123456; color:red' }, { accent: '#123456\n' }, { accentDark: '#12345g' }, { accentDark: null }, { unknown: 1 }]) {
    assert.throws(() => parseCommunityConfig({ ...minimal, theme }));
  }
  for (const path of ['https://example.com/x.png', '../x.png', 'javascript:alert(1)', './a/../x.png',
    './a\\x.png', './x.png?q=1', './x.png#x', './%2e%2e/x.png', './%2fx.png', './/x.png', './x.html', './x..png']) {
    for (const field of ['favicon', 'image']) assert.throws(() => parseCommunityConfig({ ...minimal, branding: { [field]: path } }));
  }
  for (const patch of [null, [], { ...minimal, extra: 1 }, { ...minimal, branding: { extra: 1 } },
    { ...minimal, tagline: '' }, { ...minimal, tagline: 'x'.repeat(161) },
    { ...minimal, branding: { imageAlt: 'x'.repeat(121) } }, { ...minimal, categories: ['General', 'General'] },
    { ...minimal, categories: [] }, { ...minimal, unlockMethods: null }, { ...minimal, unlockMethods: ['unknown'] },
    { ...minimal, manifestFingerprint: '' }, { ...minimal, pqManifestFingerprint: '' },
    { ...minimal, pqManifestFingerprint: 'zz'.repeat(32) }, { ...minimal, deploymentId: '' },
    { ...minimal, directoryUrl: 'javascript:alert(1)' }]) {
    assert.throws(() => parseCommunityConfig(patch));
  }
  const withPqPin = parseCommunityConfig({ ...minimal, pqManifestFingerprint: 'cd'.repeat(32) });
  assert.equal(withPqPin.pqManifestFingerprint, 'cd'.repeat(32));
  assert.doesNotThrow(() => parseCommunityConfig(JSON.parse(readFileSync(new URL('../pwa/community.json', import.meta.url)))));

  // Hybrid ML-DSA-65 + Ed25519 manifest and checkpoint verification (pinned, opportunistic, and legacy modes).
  {
    const {
      deploymentManifest, pqDeploymentManifest, pqKeyBindingPayload, pqRosterPayload,
      pqCheckpointPayload, signRoster, trustManifest, verifyRosterPinTransition, verifySnapshot,
      newEpochState, checkpointPayload, VerificationError, VerificationFailure,
    } = sdk;
    const interopSeed = new Uint8Array(32).fill(7);
    const interopPk = mldsa65PublicKey(interopSeed);
    assert.equal(validMldsa65PublicKey(interopPk), true);
    assert.equal(validMldsa65PublicKey('ab'.repeat(32)), false);
    assert.equal(digest(unhexBytes(interopPk)), 'd3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa');
    const interopSig = signMldsa65Value(interopSeed, ['ml-dsa-65-check']);
    assert.equal(interopSig.length, MLDSA65_SIGNATURE_BYTES * 2);
    assert.equal(verifyMldsa65Value(interopPk, ['ml-dsa-65-check'], interopSig), true);
    assert.equal(verifyMldsa65Value(interopPk, ['mutated'], interopSig), false);

    const edSeed = new Uint8Array(32).fill(11);
    const mldsaSeed = new Uint8Array(32).fill(12);
    const K = publicKey(edSeed);
    const K_pq = mldsa65PublicKey(mldsaSeed);
    const D = 'sample';
    const F = hashValue(deploymentManifest(D, K));
    const F_pq = hashValue(pqDeploymentManifest(D, K, K_pq));
    const baseCfg = { ...minimal, deploymentId: D, manifestFingerprint: F };
    const pqCfg = { ...baseCfg, pqManifestFingerprint: F_pq };
    const classicalManifest = {
      D,
      K,
      F,
      active_epoch: null,
      posting_policy: 'handle_required',
      epochs: [],
      roster_signature: signRoster(edSeed, F, null, []),
    };
    assert.equal(trustManifest(baseCfg, classicalManifest).F, F);
    assert.throws(() => trustManifest(pqCfg, classicalManifest), /ML-DSA-65 public key/iu);

    const hybridManifest = {
      ...classicalManifest,
      K_pq,
      F_pq,
      pq_key_binding_sig: signValue(edSeed, pqKeyBindingPayload(D, F, F_pq)),
      roster_mldsa_sig: signMldsa65Value(mldsaSeed, pqRosterPayload(F, F_pq, null, 'handle_required', [])),
    };
    assert.equal(trustManifest(pqCfg, hybridManifest).F_pq, F_pq);
    assert.equal(trustManifest(baseCfg, hybridManifest).F_pq, F_pq);
    assert.throws(() => trustManifest({ ...baseCfg, pqManifestFingerprint: 'ee'.repeat(32) }, hybridManifest), /Pinned PQ/iu);
    for (const mutated of [
      { ...hybridManifest, pq_key_binding_sig: '00'.repeat(64) },
      { ...hybridManifest, roster_mldsa_sig: '00'.repeat(MLDSA65_SIGNATURE_BYTES) },
      { ...hybridManifest, posting_policy: 'allow_anonymous' },
      (() => { const m = { ...hybridManifest }; delete m.K_pq; return m; })(),
    ]) {
      assert.throws(() => trustManifest(pqCfg, mutated));
      assert.throws(() => trustManifest(baseCfg, mutated));
    }

    const epochSpki = 'ab'.repeat(422);
    const epochObj = {
      epoch: 1,
      spki: epochSpki,
      key_id: digest(unhexBytes(epochSpki)),
      opens: 100,
      closes: 200,
      fingerprint: '',
    };
    epochObj.fingerprint = hashValue(['epoch-manifest-v2', D, '1', 'epoch-derived-v1', K, 'RSABSSA-SHA384-PSS-Deterministic', epochObj.key_id, '100', '200']);
    const snapshotManifest = {
      ...classicalManifest,
      K_pq,
      F_pq,
      active_epoch: 1,
      epochs: [epochObj],
      roster_signature: signRoster(edSeed, F, 1, [epochObj]),
      pq_key_binding_sig: signValue(edSeed, pqKeyBindingPayload(D, F, F_pq)),
      roster_mldsa_sig: signMldsa65Value(mldsaSeed, pqRosterPayload(F, F_pq, 1, 'handle_required', [epochObj])),
    };
    const cpPayload = checkpointPayload(D, epochObj.fingerprint, newEpochState(epochObj.fingerprint));
    const kPqHash = digest(unhexBytes(K_pq));
    const snap = {
      epoch: 1,
      log: [],
      members: [],
      checkpoint: [cpPayload, signValue(edSeed, cpPayload)],
      checkpoint_mldsa_sig: signMldsa65Value(mldsaSeed, pqCheckpointPayload(kPqHash, cpPayload)),
    };
    assert.equal(verifySnapshot(snapshotManifest, 1, snap, '1').count, 0);
    assert.throws(() => verifySnapshot(snapshotManifest, 1, { ...snap, checkpoint_mldsa_sig: '00'.repeat(MLDSA65_SIGNATURE_BYTES) }, '1'), /PQ signed checkpoint/iu);
    const strippedSnap = { ...snap };
    delete strippedSnap.checkpoint_mldsa_sig;
    assert.throws(() => verifySnapshot(snapshotManifest, 1, strippedSnap, '1'), /PQ signed checkpoint/iu);

    // Local roster pin transition: classical pin upgrades to pinned PQ, while rollbacks and PQ mismatches fail closed.
    const legacyEpochManifest = {
      ...classicalManifest,
      active_epoch: 1,
      epochs: [epochObj],
      roster_signature: signRoster(edSeed, F, 1, [epochObj]),
    };
    const pqPinCfg = { ...baseCfg, pqManifestFingerprint: F_pq };
    assert.equal(verifyRosterPinTransition(pqPinCfg, legacyEpochManifest, snapshotManifest).F_pq, F_pq);
    assert.equal(verifyRosterPinTransition(pqPinCfg, snapshotManifest, snapshotManifest).F_pq, F_pq);
    assert.throws(() => verifyRosterPinTransition(pqPinCfg, { ...legacyEpochManifest, roster_signature: '00'.repeat(64) }, snapshotManifest), /epoch roster signature/iu);
    assert.throws(() => verifyRosterPinTransition(pqPinCfg, legacyEpochManifest, hybridManifest),
      error => error instanceof VerificationError && error.failure === VerificationFailure.Older);
    const alteredEpoch = { ...epochObj, opens: 101 };
    alteredEpoch.fingerprint = hashValue(['epoch-manifest-v2', D, '1', 'epoch-derived-v1', K, 'RSABSSA-SHA384-PSS-Deterministic', epochObj.key_id, '101', '200']);
    assert.throws(() => verifyRosterPinTransition(pqPinCfg, { ...legacyEpochManifest, epochs: [alteredEpoch], roster_signature: signRoster(edSeed, F, 1, [alteredEpoch]) }, snapshotManifest),
      error => error instanceof VerificationError && error.failure === VerificationFailure.Conflicting);
    const otherMldsaSeed = new Uint8Array(32).fill(13);
    const otherKPq = mldsa65PublicKey(otherMldsaSeed);
    const otherFPq = hashValue(pqDeploymentManifest(D, K, otherKPq));
    const mismatchedPqPin = {
      ...classicalManifest,
      K_pq: otherKPq,
      F_pq: otherFPq,
      pq_key_binding_sig: signValue(edSeed, pqKeyBindingPayload(D, F, otherFPq)),
      roster_mldsa_sig: signMldsa65Value(otherMldsaSeed, pqRosterPayload(F, otherFPq, null, 'handle_required', [])),
    };
    assert.throws(() => verifyRosterPinTransition(pqPinCfg, mismatchedPqPin, snapshotManifest), /Pinned PQ/iu);
    assert.throws(() => verifyRosterPinTransition(baseCfg, snapshotManifest, legacyEpochManifest), /downgrade post-quantum/iu);
  }
  function unhexBytes(hexStr) {
    return Uint8Array.from(hexStr.match(/.{2}/gu).map(pair => Number.parseInt(pair, 16)));
  }

  const { OnboardingMode, canGenerateNewPhrase, RedemptionCodeKind, parseRedemptionCode } = sdk;
  assert.equal(parsed.onboardingMode, OnboardingMode.Manual);
  for (const mode of Object.values(OnboardingMode)) {
    assert.equal(parseCommunityConfig({ ...minimal, onboardingMode: mode }).onboardingMode, mode);
  }
  assert.throws(() => parseCommunityConfig({ ...minimal, onboardingMode: 'secret' }));
  assert.equal(canGenerateNewPhrase({ onboardingMode: OnboardingMode.InviteOnly, hasPendingInvite: false }), false);
  assert.equal(canGenerateNewPhrase({ onboardingMode: OnboardingMode.InviteOnly, hasPendingInvite: true }), true);
  assert.equal(canGenerateNewPhrase({ onboardingMode: OnboardingMode.Manual, hasPendingInvite: false }), true);
  assert.equal(canGenerateNewPhrase({ onboardingMode: OnboardingMode.Open, hasPendingInvite: false }), true);
  const sampleCode = 'ab'.repeat(16);
  const upperCode = sampleCode.toUpperCase();
  assert.deepEqual(parseRedemptionCode('https://community.example/#invite=' + upperCode), { kind: RedemptionCodeKind.Invite, code: sampleCode });
  assert.deepEqual(parseRedemptionCode('#invite=' + sampleCode), { kind: RedemptionCodeKind.Invite, code: sampleCode });
  assert.deepEqual(parseRedemptionCode('invite=' + sampleCode), { kind: RedemptionCodeKind.Invite, code: sampleCode });
  assert.deepEqual(parseRedemptionCode('https://community.example/#admin=' + upperCode), { kind: RedemptionCodeKind.AdminGrant, code: sampleCode });
  assert.deepEqual(parseRedemptionCode('#admin=' + sampleCode), { kind: RedemptionCodeKind.AdminGrant, code: sampleCode });
  assert.deepEqual(parseRedemptionCode(upperCode, { defaultKind: RedemptionCodeKind.Invite }), { kind: RedemptionCodeKind.Invite, code: sampleCode });
  assert.deepEqual(parseRedemptionCode(sampleCode, { defaultKind: RedemptionCodeKind.AdminGrant }), { kind: RedemptionCodeKind.AdminGrant, code: sampleCode });
  for (const bad of ['', '   ', sampleCode, '#invite=short', '#admin=zzzz', 'https://community.example/#other=' + sampleCode]) {
    assert.equal(parseRedemptionCode(bad), null);
  }

  {
    const { CheckFailure, classifyCheckFailure, describeCheckFailure, StatusTone } = await import('../pwa/check-failure.mjs');
    const { VerificationError, VerificationFailure } = await import('../sdk/history.mjs');
    const { ApiError } = await import('../sdk/member.mjs');
    const cases = [
      [new VerificationError('fork', VerificationFailure.Conflicting), CheckFailure.RecordConflict, StatusTone.Alarm],
      [new VerificationError('older', VerificationFailure.Older), CheckFailure.RecordOlder, StatusTone.Neutral],
      [new VerificationError('bad signature', VerificationFailure.Invalid), CheckFailure.RecordInvalid, StatusTone.Alarm],
      [new TypeError('Failed to fetch'), CheckFailure.OutOfContact, StatusTone.Neutral],
      [new ApiError('Bad gateway', 502), CheckFailure.OutOfContact, StatusTone.Neutral],
      [new ApiError('Writes are paused', 402), CheckFailure.Refused, StatusTone.Neutral],
      [new Error('Unexpected'), CheckFailure.Unexplained, StatusTone.Neutral],
    ];
    const lastVerified = new Date(2026, 11, 4, 9, 5);
    for (const [error, kind, tone] of cases) {
      assert.equal(classifyCheckFailure(error), kind, error.message);
      const described = describeCheckFailure(kind, error, lastVerified);
      assert.equal(described.tone, tone, error.message);
      assert.ok(described.status && described.text, error.message);
    }
    // Only a record this device rejected may raise the alarm; a lost connection must say nothing failed.
    assert.match(describeCheckFailure(CheckFailure.OutOfContact, new TypeError('x'), lastVerified).text, /nothing has failed.*09:05/u);
    assert.doesNotMatch(describeCheckFailure(CheckFailure.OutOfContact, new TypeError('x'), undefined).text, /Last verified/u);
  }

  {
    const { renderServiceWorker, validateThemeAssetPath, validateThemeCss } = await import('../scripts/theme.mjs');
    assert.deepEqual(validateThemeAssetPath('tokens.css'), { path: 'tokens.css', mimeType: 'text/css; charset=utf-8' });
    assert.deepEqual(validateThemeAssetPath('fonts/serif.woff2'), { path: 'fonts/serif.woff2', mimeType: 'font/woff2' });
    for (const badPath of ['', '/tokens.css', '../secret.css', 'fonts/../a.woff2', 'evil.js', 'index.html', 'a\\b.css']) {
      assert.throws(() => validateThemeAssetPath(badPath), badPath);
    }
    validateThemeCss('/* https://example.com in comment */ @font-face { src: url("fonts/test.woff2"); }');
    for (const badCss of [
      '@import url("other.css");',
      '@font-face { src: url("https://cdn.example/font.woff2"); }',
      'body { background: url(//cdn.example/bg.png); }',
      'body { background: url(javascript:alert(1)); }',
    ]) {
      assert.throws(() => validateThemeCss(badCss), badCss);
    }
    const renderedSw = renderServiceWorker(
      "const SHELL = 'proxeny-shell-old';\nconst shellAssets = [\n  './index.html',\n/* THEME_ASSETS */\n];\n",
      { shellName: 'proxeny-shell-deadbeef', extraShellAssets: ['./theme/fonts/a.woff2', './theme/tokens.css', './theme/tokens.css'] },
    );
    assert.match(renderedSw, /const SHELL = 'proxeny-shell-deadbeef';/u);
    assert.match(renderedSw, /'\.\/theme\/fonts\/a\.woff2',\n {2}'\.\/theme\/tokens\.css',/u);
    assert.throws(() => renderServiceWorker("const SHELL = 'x';\n/* THEME_ASSETS */", { shellName: 'bad name' }));
  }

  const { availablePersonActions, isSelfAuthor, PersonActionKind } = await import('../pwa/author-actions.mjs');
  const selfHash = '11'.repeat(32);
  const peerHash = '22'.repeat(32);
  const modHash = '33'.repeat(32);
  const selfActor = { persona_pk_hash: selfHash, handle: 'unmarshal', status: 'active', active_in_epoch: true };
  const selfAuthor = { persona_pk_hash: selfHash, handle: 'unmarshal', status: 'active', own: true };
  const peerActive = { persona_pk_hash: peerHash, handle: 'ash-ridge', status: 'active', own: false };
  const peerMuted = { persona_pk_hash: peerHash, handle: 'ash-ridge', status: 'muted', own: false };
  const otherMod = { persona_pk_hash: modHash, handle: 'other-mod', status: 'active', own: false };
  const modSet = new Set([selfHash, modHash]);

  // Self-targeted moderation (including admin who is also a mod) is always empty.
  assert.equal(isSelfAuthor({ author: selfAuthor, actor: selfActor }), true);
  assert.deepEqual(availablePersonActions({
    author: selfAuthor, actor: selfActor, memberRole: 'admin', moderatorHashes: modSet, hasPost: true, postOwn: true, peerKnown: true,
  }), []);
  assert.deepEqual(availablePersonActions({
    author: { ...selfAuthor, own: false }, actor: selfActor, memberRole: 'admin', moderatorHashes: modSet, hasPost: false, peerKnown: true,
  }), []);

  // Admin viewing another active non-mod post (Open introduction never appears on Boards).
  assert.deepEqual(availablePersonActions({
    author: peerActive, actor: selfActor, memberRole: 'admin', moderatorHashes: modSet, hasPost: true, peerKnown: true,
  }), [
    PersonActionKind.PrivateResponse,
    PersonActionKind.DirectMessage,
    PersonActionKind.GrantModerator,
    PersonActionKind.MutePersona,
  ]);

  // Admin viewing another mod vs muted member.
  assert.deepEqual(availablePersonActions({
    author: otherMod, actor: selfActor, memberRole: 'admin', moderatorHashes: modSet, hasPost: false, peerKnown: true,
  }), [
    PersonActionKind.DirectMessage,
    PersonActionKind.RevokeModerator,
    PersonActionKind.MutePersona,
  ]);
  assert.deepEqual(availablePersonActions({
    author: peerMuted, actor: selfActor, memberRole: 'admin', moderatorHashes: modSet, hasPost: false, peerKnown: true,
  }), [PersonActionKind.UnmutePersona]);

  // Active moderator viewing non-mod vs another mod.
  assert.deepEqual(availablePersonActions({
    author: peerActive, actor: selfActor, memberRole: 'member', moderatorHashes: modSet, hasPost: false, peerKnown: true,
  }), [PersonActionKind.DirectMessage, PersonActionKind.MutePersona]);
  assert.deepEqual(availablePersonActions({
    author: otherMod, actor: selfActor, memberRole: 'member', moderatorHashes: modSet, hasPost: false, peerKnown: true,
  }), [PersonActionKind.DirectMessage]);
}
{
  const {
    RevealActionState, buildIntroductionList, computeActivityCounts, conversationWatermark,
    filterDirectMessagePeers, introductionId, parseRespondedPosts, respondedStorageKey,
    revealActionState, selectIntroduction,
  } = await import('../pwa/intro-list.mjs');
  const own = { post_id: '01'.repeat(16), own: true, title: 'Own post' };
  const peer = { post_id: '02'.repeat(16), own: false, title: 'Peer post' };
  const other = { post_id: '03'.repeat(16), own: false, title: 'Unanswered post' };
  const responses = [1, 2].map(id => ({ response_id: String(id).padStart(32, '0'), post_id: own.post_id, text: 'Response ' + id }));
  const input = [own, peer, other];
  const before = structuredClone(input);
  const list = buildIntroductionList(input, [...responses, responses[0], { post_id: peer.post_id }, { post_id: 'missing' }],
    [own.post_id, peer.post_id, peer.post_id, 'missing']);
  assert.deepEqual(input, before);
  assert.deepEqual(list.map(entry => entry.role), ['requester', 'requester', 'responder']);
  assert.equal(list[0].preview, 'Response 1');
  assert.equal(list[2].title, 'Peer post');
  assert.equal(selectIntroduction(list, introductionId(own, responses[1])), list[1]);
  assert.equal(selectIntroduction(list, introductionId(peer)), list[2]);
  assert.equal(selectIntroduction(list, 'missing'), list[0]);
  assert.equal(selectIntroduction([], 'missing'), null);
  assert.deepEqual(buildIntroductionList([], responses, [peer.post_id]), []);
  assert.deepEqual(buildIntroductionList([peer], [], []), []);
  assert.deepEqual(parseRespondedPosts([peer.post_id, peer.post_id]), [peer.post_id]);
  for (const raw of [null, {}, ['plaintext'], ['ff'], [123]]) assert.throws(() => parseRespondedPosts(raw));
  const keyA = publicKey(new Uint8Array(32).fill(1));
  const keyB = publicKey(new Uint8Array(32).fill(2));
  const key = respondedStorageKey('sample', 1, keyA);
  assert(!key.includes(keyA));
  assert.notEqual(key, respondedStorageKey('sample', 2, keyA));
  assert.notEqual(key, respondedStorageKey('sample', 1, keyB));
  assert.notEqual(key, respondedStorageKey('other', 1, keyA));

  // Pure activity counters, watermarks, reveal states, and searchable DM peer picker.
  assert.equal(revealActionState('requester', {}), RevealActionState.None);
  assert.equal(revealActionState('requester', { has_resp_deposit: true }), RevealActionState.PeerDeposited);
  assert.equal(revealActionState('requester', { has_req_deposit: true, has_resp_deposit: true }), RevealActionState.AwaitingYourAccept);
  assert.equal(revealActionState('requester', { committed: true }), RevealActionState.ReadyToReveal);
  assert.equal(revealActionState('requester', { committed: true, req_acked: true }), RevealActionState.None);

  const ownOnlyDm = {
    id: 'direct:' + 'aa'.repeat(32),
    kind: 'direct',
    messages: [{ msg_id: '11'.repeat(16), own: true }],
    intro: { role: 'requester' },
    ignored: false,
  };
  assert.equal(conversationWatermark(ownOnlyDm), '');
  const peerDm = {
    ...ownOnlyDm,
    id: 'direct:' + 'bb'.repeat(32),
    messages: [...ownOnlyDm.messages, { msg_id: '22'.repeat(16), own: false }],
  };
  const dmMark = conversationWatermark(peerDm, [], { committed: true });
  assert.equal(dmMark, 'dm:' + '22'.repeat(16) + '|rev:ready_to_reveal');

  const activity = computeActivityCounts({
    replies: responses,
    introductions: [...list, ownOnlyDm, peerDm],
    vault: {
      contacts: [],
      ignored: [list[1].id],
      seen: { responses: [responses[0].response_id], threads: { [list[0].id]: conversationWatermark(list[0]) } },
    },
    introActivity: new Map([[peerDm.id, { messages: [], state: { committed: true } }]]),
  });
  assert.equal(activity.boardUnread, 0);
  assert.equal(activity.messagesUnread, 1);
  assert.equal(activity.unreadThreadIds.has(peerDm.id), true);
  assert.equal(activity.unreadThreadIds.has(ownOnlyDm.id), false);

  const peers = [
    { persona_pk_hash: '11'.repeat(32), handle: 'zebra-oak', status: 'active', active_in_epoch: true, own: false },
    { persona_pk_hash: '22'.repeat(32), handle: 'amber-pine', status: 'active', active_in_epoch: true, own: false },
    { persona_pk_hash: '33'.repeat(32), handle: 'self-node', status: 'active', active_in_epoch: true, own: true },
    { persona_pk_hash: '44'.repeat(32), handle: 'muted-birch', status: 'muted', active_in_epoch: true, own: false },
    { persona_pk_hash: '55'.repeat(32), handle: 'old-maple', status: 'active', active_in_epoch: false, own: false },
  ];
  assert.deepEqual(
    filterDirectMessagePeers(peers, '', new Set(['11'.repeat(32)])).map(p => p.handle),
    ['zebra-oak', 'amber-pine', 'old-maple'],
  );
  assert.deepEqual(
    filterDirectMessagePeers(peers, '  @PINE ', new Set()).map(p => p.handle),
    ['amber-pine'],
  );
  const { parseEpochKeysMap } = await import('../sdk/member.mjs');
  assert.deepEqual(
    parseEpochKeysMap({ '1': 'aa'.repeat(32), '2': 'bb'.repeat(32), '3': 'cc'.repeat(32), bad: 'dd'.repeat(32), '0': 'ee'.repeat(32) }, 2, 'ff'.repeat(32)),
    { '1': 'aa'.repeat(32), '2': 'ff'.repeat(32) },
  );
}
{
  const { parseHideRequest, summarizeEpochSeal } = await import('../stewards/core.mjs');
  const request = { epoch: 1, object_type: 'board', object_id: '01'.repeat(16) };
  assert.equal(parseHideRequest(request).object_type, 'board_post');
  assert.equal(parseHideRequest({ ...request, object_type: 'board_comment' }).object_type, 'board_comment');
  assert.equal(parseHideRequest({ ...request, object_type: 'poll' }).object_type, 'poll');
  assert.equal(parseHideRequest({ ...request, object_type: 'board_post' }).object_type, 'board_post');
  for (const patch of [{ epoch: 0 }, { object_type: 'response' }, { object_id: 'bad' }, { extra: 1 }]) {
    assert.throws(() => parseHideRequest({ ...request, ...patch }));
  }
  assert.equal(summarizeEpochSeal({ activeEpoch: null, issuedCount: 0, sealedCount: 0, activeMembersCount: 0 }), null);
  assert.deepEqual(summarizeEpochSeal({ activeEpoch: 1, issuedCount: 3, sealedCount: 1, activeMembersCount: 5 }), {
    epoch: 1, issued_count: 3, sealed_count: 1, awaiting_seal: 2, unissued_active: 2,
  });
  assert.deepEqual(summarizeEpochSeal({ activeEpoch: 2, issuedCount: 2, sealedCount: 2, activeMembersCount: 1 }), {
    epoch: 2, issued_count: 2, sealed_count: 2, awaiting_seal: 0, unissued_active: 0,
  });
  for (const bad of [
    { activeEpoch: 0, issuedCount: 0, sealedCount: 0, activeMembersCount: 0 },
    { activeEpoch: 1, issuedCount: -1, sealedCount: 0, activeMembersCount: 0 },
    { activeEpoch: 1, issuedCount: 0, sealedCount: 1.5, activeMembersCount: 0 },
    { activeEpoch: 1, issuedCount: 0, sealedCount: 0, activeMembersCount: -2 },
  ]) assert.throws(() => summarizeEpochSeal(bad));
}

// Coordinator routes preserve the base path and the exact escaped signing path.
{
  const bases = [
    ['http://127.0.0.1:8787', 'http://127.0.0.1:8787/v1'],
    ['https://coord.example/', 'https://coord.example/v1'],
    ['https://coord.example///', 'https://coord.example/v1'],
    ['https://coord.example/v1', 'https://coord.example/v1'],
    ['https://coord.example/v1///', 'https://coord.example/v1'],
    ['https://coord.example/v1/c/community-poc', 'https://coord.example/v1/c/community-poc'],
    ['https://coord.example/v1/c/community-poc///', 'https://coord.example/v1/c/community-poc'],
    ['https://coord.example/v1/c/community%2Dpoc/', 'https://coord.example/v1/c/community%2Dpoc'],
  ];
  const seed = new Uint8Array(32).fill(1);
  for (const [base, prefix] of bases) {
    for (const route of ['/manifest', '/redeem', '/epochs/1/snapshot', '/board/posts', '/epochs/1/mailbox?tag=abcd']) {
      assert.equal(coordinatorEndpoint(base, route), prefix + route);
    }
    for (const route of ['/admin/epochs', '/admin/seal', '/admin/hide', '/admin/mute-persona']) {
      const path = new URL(coordinatorEndpoint(base, route)).pathname;
      assert.equal(path, new URL(prefix).pathname + route);
      const body = '{"epoch":1}';
      const nonce = 'ab'.repeat(16);
      const headers = signAdminRequest(seed, { deploymentId: 'community-poc', method: 'POST', path, body, timestamp: 123, nonce });
      const payload = ['proxeny-admin-v1', 'steward:community-poc', 'POST', path, '123', nonce, digest(utf8ToBytes(body))];
      assert(verifyValue(publicKey(seed), payload, headers['x-admin-sig']));
      assert(!verifyValue(publicKey(seed), [...payload.slice(0, 3), '/admin/epochs', ...payload.slice(4)], headers['x-admin-sig']));
    }
  }
  for (const base of [
    undefined, null, 1, '', 'not a URL', '/v1', 'https://', 'https:///coord.example',
    'ftp://coord.example', 'https://user:password@coord.example', 'https://coord.example?x=1',
    'https://coord.example#fragment', ' https://coord.example', 'https://coord.example/\n',
    'https://coord.example/v1/../other', 'https://coord.example/v1/%2e%2e/other',
    'https://coord.example/v1/\\other', 'https://coord.example/v1/%2fother', 'https://coord.example/v1/%zz',
  ]) {
    assert.throws(() => coordinatorEndpoint(base, '/manifest'), /coordinator|credentials/iu);
  }
  for (const route of [
    undefined, null, 1, '', 'manifest', 'https://other.example/manifest', '//other.example/manifest',
    '/v1/manifest', '/v1', '/../manifest', '/epochs/../../manifest', '/%2e%2e/manifest',
    '/%2fmanifest', '/\\manifest', '/manifest#fragment', '/manifest\n', '/manifest?tag=%zz',
  ]) {
    assert.throws(() => coordinatorEndpoint('https://coord.example/v1/c/community-poc', route), /coordinator/iu);
  }
  for (const path of ['/v1/c/other/admin/epochs', '/v1/c/community-poc/admin/delete', '/v1/admin/epochs?x=1']) {
    assert.throws(() => signAdminRequest(seed, {
      deploymentId: 'community-poc', method: 'POST', path, body: '{}', timestamp: 123, nonce: 'ab'.repeat(16),
    }), /path/iu);
  }
}

// Environment aliases and public-key pinning fail before persisting a bad key.
{
  const root = mkdtempSync(join(tmpdir(), 'proxeny-admin-key-'));
  const seed = new Uint8Array(32).fill(1);
  const seedHex = hex(seed);
  const pubkey = publicKey(seed);
  const otherSeed = '02'.repeat(32);
  try {
    for (const [name, environment] of [
      ['seed', { STEWARD_ADMIN_SEED: seedHex }],
      ['hex', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: pubkey }],
      ['both', { STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: pubkey }],
    ]) {
      const dataDir = join(root, name);
      const key = loadAdminKey(dataDir, undefined, environment);
      assert.equal(key.publicKey, pubkey);
      assert.deepEqual(key.seed, seed);
      key.seed.fill(0);
      assert.equal(readFileSync(join(dataDir, 'admin-seed.hex'), 'utf8'), seedHex + '\n');
      const reloaded = loadAdminKey(dataDir, undefined, { STEWARD_ADMIN_PUBKEY: pubkey });
      assert.equal(reloaded.publicKey, pubkey);
      reloaded.seed.fill(0);
      assert.throws(() => loadAdminKey(dataDir, otherSeed, {}), /differs from persisted key/u);
      assert.throws(() => loadAdminKey(dataDir, undefined, { STEWARD_ADMIN_PUBKEY: '00'.repeat(32) }), /STEWARD_ADMIN_PUBKEY/u);
    }
    for (const [name, environment, expected] of [
      ['conflict', { STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: otherSeed }, /Conflicting/u],
      ['mismatch', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: '00'.repeat(32) }, /STEWARD_ADMIN_PUBKEY/u],
      ['invalid-seed', { STEWARD_ADMIN_SEED_HEX: '' }, /Invalid hex/u],
      ['invalid-pubkey', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: 'bad' }, /Invalid hex/u],
    ]) {
      const dataDir = join(root, name);
      assert.throws(() => loadAdminKey(dataDir, undefined, environment), expected);
      assert(!existsSync(join(dataDir, 'admin-seed.hex')));
    }
    assert.throws(() => loadAdminKey(join(root, 'explicit-conflict'), seedHex, {
      STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: otherSeed,
    }), /Conflicting/u);
    const generated = loadAdminKey(join(root, 'generated'), undefined, {});
    const reloaded = loadAdminKey(join(root, 'generated'), undefined, {});
    assert.deepEqual(reloaded, generated);
    generated.seed.fill(0);
    reloaded.seed.fill(0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// Standing Directory pure lookup, issuance, and open-epoch decisions
{
  const pub = publicKey(randomBytes(32));
  assert.deepEqual(
    decideLookup({
      challenge: { nonce: 'n1', auth_pubkey: pub, expires: 200 },
      authPubkey: pub,
      now: 150,
      signatureValid: true,
      member: null,
    }),
    { deleteNonce: 'n1', result: { pseudonym_id: null, standing: 'unregistered' } },
  );
  assert.throws(() => decideLookup({
    challenge: { nonce: 'n1', auth_pubkey: pub, expires: 150 },
    authPubkey: pub,
    now: 150,
    signatureValid: true,
    member: null,
  }), /expired/u);

  const key = { key_id: 'aa'.repeat(32), opens: 100, closes: 200, board_key: 'bb'.repeat(32) };
  assert.throws(() => decideIssuance({
    member: { standing: 'revoked' },
    signatureValid: true,
    epoch: 1,
    activeEpoch: 1,
    epochKey: key,
    keyId: key.key_id,
    now: 150,
    savedLedgerRow: null,
    blindedHash: 'cc'.repeat(32),
    issuedCount: 0,
  }), { status: 403, message: 'revoked' });

  assert.deepEqual(decideIssuance({
    member: { standing: 'active' },
    signatureValid: true,
    epoch: 1,
    activeEpoch: 1,
    epochKey: key,
    keyId: key.key_id,
    now: 150,
    savedLedgerRow: { blinded_msg_hash: 'cc'.repeat(32), blind_sig: 'dd'.repeat(384) },
    blindedHash: 'cc'.repeat(32),
    issuedCount: 1,
  }), { action: 'retry', blind_sig: 'dd'.repeat(384), board_key: key.board_key });

  assert.deepEqual(
    decideOpenEpoch({ remoteD: 'd1', D: 'd1', remoteActiveEpoch: 1, epoch: 2, hasLocalKey: false }),
    { needsKeyGeneration: true },
  );
}

// Policies and quorum inputs are parsed before cryptographic verification.
assert.equal(MAX_STEWARDS, 15);
assert.deepEqual(parseQuorumPolicy(), { threshold: 3, total: 5 });
assert.deepEqual(parseQuorumPolicy({ threshold: 1 }), { threshold: 1, total: 5 });
for (const policy of [
  { threshold: 0, total: 3 }, { threshold: 4, total: 3 }, { threshold: 1, total: 16 },
  { threshold: -1, total: 3 }, { threshold: 1.5, total: 3 }, { threshold: 1, total: 2.5 },
  { threshold: '2', total: 3 }, { threshold: 2, total: '3' }, { threshold: null, total: 3 },
  { threshold: NaN, total: 3 }, { threshold: 1, total: Infinity }, { threshold: 1, total: 0 },
]) {
  assert.throws(() => parseQuorumPolicy(policy), /Invalid steward/u);
  assert.throws(() => createStewards(policy), /Invalid steward/u);
}

const D = 'steward-quorum-test';
const plaintext = { person_ref: 'Alice', pseudonym_id: 'ab'.repeat(16) };
const tamperShare = proof => ({
  ...proof,
  share_hex: (proof.share_hex.startsWith('00') ? 'ff' : '00') + proof.share_hex.slice(2),
});
const tamperEdSig = sig => ({
  ...sig,
  ed25519_sig: (sig.ed25519_sig.startsWith('00') ? 'ff' : '00') + sig.ed25519_sig.slice(2),
});
const tamperMlDsaSig = sig => ({
  ...sig,
  mldsa_sig: (sig.mldsa_sig.startsWith('00') ? 'ff' : '00') + sig.mldsa_sig.slice(2),
});
for (const [threshold, total, subsets] of [
  [1, 1, [[0]]],
  [1, 3, [[0], [1], [2], [0, 1, 2]]],
  [2, 3, [[0, 1], [0, 2], [1, 2], [0, 1, 2]]],
  [3, 5, [[0, 1, 2], [0, 2, 4], [1, 3, 4], [0, 1, 2, 3], [0, 1, 2, 3, 4]]],
  [2, 15, [[0, 14], [7, 14]]],
  [15, 15, [Array.from({ length: 15 }, (_, index) => index)]],
]) {
  const setup = createStewards({ threshold, total });
  assert.equal(setup.version, 2);
  assert.equal(setup.threshold, threshold);
  assert.equal(setup.total, total);
  assert.deepEqual(setup.shares.map(share => share.index), Array.from({ length: total }, (_, index) => index + 1));
  assert.equal(setup.PK_stewards.version, 2);
  assert.equal(setup.PK_stewards.stewards.length, total);
  const quorum = {
    version: setup.version,
    threshold,
    shares: setup.shares.map(({ index, kem_pk, ed25519_pk, mldsa_pk }) => ({ index, kem_pk, ed25519_pk, mldsa_pk })),
  };
  const blob = await encryptEscrow(D, setup.PK_stewards, plaintext);
  const proofs = await Promise.all(setup.shares.map(share => makeDecryptionShare(D, blob, share)));
  const signatures = setup.shares.map(share => signRevocation(D, plaintext.pseudonym_id, share));
  for (const subset of subsets) {
    assert.deepEqual(await decryptEscrow(D, blob, subset.map(i => proofs[i]), quorum), plaintext);
    verifyRevocationQuorum(D, plaintext.pseudonym_id, subset.map(i => signatures[i]), quorum);
  }
  // Every single share is insufficient in 2-of-3, and every t-1 set is insufficient generally.
  for (let offset = 0; offset <= total - threshold + 1; offset++) {
    await assert.rejects(decryptEscrow(D, blob, proofs.slice(offset, offset + threshold - 1), quorum), /At least/u);
    assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
      signatures.slice(offset, offset + threshold - 1), quorum), /At least/u);
  }
  const chosenProofs = proofs.slice(0, threshold);
  const chosenSignatures = signatures.slice(0, threshold);
  await assert.rejects(decryptEscrow(D, blob, [tamperShare(proofs[0]), ...chosenProofs.slice(1)], quorum), /Invalid decryption share/u);
  assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
    [tamperEdSig(signatures[0]), ...chosenSignatures.slice(1)], quorum), /Invalid steward revocation signature/u);
  assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
    [tamperMlDsaSig(signatures[0]), ...chosenSignatures.slice(1)], quorum), /Invalid steward revocation signature/u);
  await assert.rejects(decryptEscrow(D + '-other', blob, chosenProofs, quorum), /Invalid decryption share/u);
  assert.throws(() => verifyRevocationQuorum(D, 'cd'.repeat(16), chosenSignatures, quorum), /Invalid steward revocation signature/u);
  if (threshold >= 2) {
    await assert.rejects(decryptEscrow(D, blob, [proofs[0], ...chosenProofs.slice(0, -1)], quorum), /Duplicate steward/u);
    assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
      [signatures[0], ...chosenSignatures.slice(0, -1)], quorum), /Duplicate steward/u);
  }
  await assert.rejects(decryptEscrow(D, blob, [...proofs, proofs[0]], quorum), /Too many/u);
  assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, [...signatures, signatures[0]], quorum), /Too many/u);

  if (threshold === 2 && total === 3) {
    for (const invalid of [
      undefined, setup.shares, {}, { version: 2, shares: quorum.shares }, { version: 2, threshold, shares: null },
      { version: 2, threshold: 0, shares: quorum.shares }, { version: 2, threshold: 4, shares: quorum.shares },
      { version: 2, threshold: 1.5, shares: quorum.shares }, { version: 2, threshold: '2', shares: quorum.shares },
      { version: 2, threshold, shares: [] }, { version: 2, threshold, shares: [quorum.shares[0], quorum.shares[0], quorum.shares[2]] },
      ...[0, 4, 16, 1.5, '1'].map(index => ({ version: 2, threshold, shares: [{ ...quorum.shares[0], index }, ...quorum.shares.slice(1)] })),
      { version: 2, threshold: 1, shares: Array.from({ length: 16 }, (_, index) => ({ ...quorum.shares[0], index: index + 1 })) },
    ]) {
      await assert.rejects(decryptEscrow(D, blob, chosenProofs, invalid), /steward/iu);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, chosenSignatures, invalid), /steward/iu);
    }
    for (const index of [0, 4, 16, 1.5, '1']) {
      await assert.rejects(decryptEscrow(D, blob, [{ ...proofs[0], index }, proofs[1]], quorum), /Invalid decryption share/u);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
        [{ ...signatures[0], index }, signatures[1]], quorum), /Invalid steward revocation signature/u);
    }
    for (const index of [0, 16, 1.5, '1']) {
      const invalid = { ...setup.shares[0], index };
      await assert.rejects(makeDecryptionShare(D, blob, invalid), /Invalid steward index/u);
      assert.throws(() => signRevocation(D, plaintext.pseudonym_id, invalid), /Invalid steward index/u);
    }
    for (const invalid of [undefined, null, {}]) {
      await assert.rejects(decryptEscrow(D, blob, invalid, quorum), /Invalid steward/u);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, invalid, quorum), /Invalid steward/u);
    }
    // Quorum order is immaterial: indices, not array positions, bind shares.
    assert.deepEqual(await decryptEscrow(D, blob, chosenProofs, { version: 2, threshold, shares: [...quorum.shares].reverse() }), plaintext);
  }
}
console.log('Configurable PQ quorum encryption, commitments, hybrid revocation, and boundary tests passed');

// Startup reads explicit options/environment, pins persisted policy, and exposes it via HTTP.
{
  const root = mkdtempSync(join(tmpdir(), 'proxeny-steward-quorum-'));
  const savedEnvironment = {
    STEWARD_THRESHOLD: process.env.STEWARD_THRESHOLD,
    STEWARD_COUNT: process.env.STEWARD_COUNT,
  };
  function setEnvironment(threshold, total) {
    for (const [name, value] of Object.entries({ STEWARD_THRESHOLD: threshold, STEWARD_COUNT: total })) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
  const coordinator = await listen(0, (_req, res) => send(res, { active_epoch: null }));
  const options = { port: 0, D, coordinatorUrl: coordinator.url };
  const setupAdminEntropy = randomBytes(16);
  const setupAdminKey = directoryIdentity(setupAdminEntropy, D);
  async function readSetup(dataDir, policy = {}) {
    const service = await startStewards({ ...options, dataDir, ...policy });
    try {
      service.db.prepare("INSERT OR IGNORE INTO members VALUES (?, ?, 'active', 1)").run('aa'.repeat(16), setupAdminKey.auth_pubkey);
      service.db.prepare("INSERT OR IGNORE INTO admins VALUES (?, 'Test', 1)").run(setupAdminKey.auth_pubkey);
      const client = adminClient({ deploymentId: D, directoryUrl: service.url }, setupAdminEntropy);
      const [setup, quorum] = await Promise.all([client.adminSetup(), client.adminQuorum()]);
      return { ...setup, ...quorum };
    } finally {
      await new Promise(resolve => service.server.close(resolve));
      service.db.close();
    }
  }
  try {
    for (const [threshold, total] of [[2, 3], [1, 1]]) {
      const dataDir = join(root, threshold + '-of-' + total);
      setEnvironment(String(threshold), String(total));
      const setup = await readSetup(dataDir);
      assert.equal(setup.threshold, threshold);
      assert.equal(setup.total, total);
      assert.equal(setup.shares.length, total);
      const path = join(dataDir, 'steward-shares.json');
      const original = readFileSync(path, 'utf8');
      assert.deepEqual(JSON.parse(original), {
        version: 2, threshold, total, PK_stewards: setup.PK_stewards, shares: setup.shares,
      });
      assert.deepEqual(await readSetup(dataDir), setup);
      setEnvironment(undefined, undefined);
      assert.deepEqual(await readSetup(dataDir), setup);
      // An omitted setting uses persisted metadata, even when the default would differ.
      assert.deepEqual(await readSetup(dataDir, { total }), setup);
      assert.deepEqual(await readSetup(dataDir, { threshold }), setup);
      for (const mismatch of [{ threshold: threshold + 1 }, { total: total + 1 }]) {
        await assert.rejects(startStewards({ ...options, dataDir, ...mismatch }), /differs from persisted/u);
      }
      setEnvironment(String(threshold + 1), undefined);
      await assert.rejects(startStewards({ ...options, dataDir }), /differs from persisted/u);
      setEnvironment(undefined, String(total + 1));
      await assert.rejects(startStewards({ ...options, dataDir }), /differs from persisted/u);
      assert.equal(readFileSync(path, 'utf8'), original);
      // Explicit options take precedence over environment fallbacks.
      setEnvironment('3', '5');
      assert.deepEqual(await readSetup(dataDir, { threshold, total }), setup);
      setEnvironment(undefined, undefined);
      for (const corrupt of [
        { ...JSON.parse(original), threshold: 0 },
        { ...JSON.parse(original), total: total + 1 },
        { ...JSON.parse(original), shares: [] },
        { PK_stewards: setup.PK_stewards, shares: setup.shares },
      ]) {
        writeFileSync(path, JSON.stringify(corrupt));
        await assert.rejects(startStewards({ ...options, dataDir }), /Invalid steward/u);
        assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), corrupt);
      }
      writeFileSync(path, original);
    }
    setEnvironment(undefined, undefined);
    const defaults = await readSetup(join(root, 'defaults'));
    assert.equal(defaults.threshold, 3);
    assert.equal(defaults.total, 5);
    const explicit = await readSetup(join(root, 'explicit'), { threshold: 2, total: 3 });
    assert.equal(explicit.threshold, 2);
    assert.equal(explicit.total, 3);
    for (const [threshold, total] of [['1', undefined], [undefined, '3']]) {
      setEnvironment(threshold, total);
      const partial = await readSetup(join(root, 'partial-' + threshold + '-' + total));
      assert.equal(partial.threshold, Number(threshold ?? 3));
      assert.equal(partial.total, Number(total ?? 5));
    }
    for (const value of ['abc', '2.5', '0', '-1', '+2', '02', ' 2', '2 ', '2\n', '', '2e0', '0x2', '9007199254740993']) {
      for (const [threshold, total] of [[value, '3'], ['1', value]]) {
        setEnvironment(threshold, total);
        await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-env') }), /Invalid STEWARD_/u);
        assert(!existsSync(join(root, 'invalid-env', 'steward-shares.json')));
      }
    }
    for (const [threshold, total] of [['4', '3'], ['1', '16']]) {
      setEnvironment(threshold, total);
      await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-policy') }), /Invalid steward/u);
      assert(!existsSync(join(root, 'invalid-policy', 'steward-shares.json')));
    }
    setEnvironment(undefined, undefined);
    for (const policy of [{ threshold: '2', total: 3 }, { threshold: 1, total: 2.5 }, { threshold: 0, total: 3 }]) {
      await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-options'), ...policy }), /Invalid/u);
    }
  } finally {
    setEnvironment(savedEnvironment.STEWARD_THRESHOLD, savedEnvironment.STEWARD_COUNT);
    await new Promise(resolve => coordinator.server.close(resolve));
    rmSync(root, { recursive: true, force: true });
  }
}
console.log('Steward startup, persistence, environment parsing, and policy mismatch tests passed');
console.log('Coordinator endpoints, administrator keys, and pure functional core unit tests passed');

// Invite domains, strict fragment parsing, signing and claim precedence.
{
  const code = 'ab'.repeat(16);
  const entropy = new Uint8Array(16).fill(9);
  const pub = publicKey(new Uint8Array(32).fill(1));
  const other = publicKey(new Uint8Array(32).fill(2));
  const codeHash = inviteCodeHash(D, code);
  assert.equal(codeHash, hashValue(['proxeny-invite-v1', D, code]));
  assert.notEqual(codeHash, inviteCodeHash(D + '-other', code));
  assert.deepEqual(claimRequest(D, codeHash, pub), ['proxeny-invite-claim-v1', D, codeHash, pub]);
  for (const invalid of ['', null, code.toUpperCase(), code + 'a', 'gg'.repeat(16)]) {
    assert.throws(() => inviteCodeHash(D, invalid));
  }
  assert.throws(() => inviteCodeHash('', code));
  for (const args of [['', codeHash, pub], [D, code, pub], [D, codeHash, '00'.repeat(32)]]) {
    assert.throws(() => claimRequest(...args));
  }
  assert.equal(extractInviteCode('#invite=' + code), code);
  for (const hash of [undefined, null, '', '#other=' + code, '#invite=' + code.toUpperCase(),
    '#invite=', '#invite=bad', '#invite=' + code + '\n', '#invite=' + code + '&x=1', '#invite=%61' + code.slice(1)]) {
    assert.equal(extractInviteCode(hash), null);
  }
  const result = { pseudonym_id: 'cd'.repeat(16), standing: 'active' };
  assert.deepEqual(await claimInvite({ deploymentId: D, directoryUrl: 'https://directory.example' }, entropy, code,
    async (url, options) => {
      assert.equal(url, 'https://directory.example/api/directory/claim');
      assert.equal(options.credentials, 'omit');
      const body = JSON.parse(options.body);
      assert.deepEqual(Object.keys(body).sort(), ['auth_pubkey', 'auth_sig', 'invite_code']);
      assert.equal(body.invite_code, code);
      assert(verifyValue(body.auth_pubkey, claimRequest(D, codeHash, body.auth_pubkey), body.auth_sig));
      assert(!verifyValue(body.auth_pubkey, claimRequest(D + '-other', codeHash, body.auth_pubkey), body.auth_sig));
      return new Response(JSON.stringify(result));
    }), result);

  const open = { status: 'open', pseudonym_id: null, expires_at: 200 };
  const state = { invite: open, authPubkey: pub, existingMember: null, signatureValid: true, now: 100 };
  assert.deepEqual(decideClaim(state), { action: 'claim', kind: 'bearer', pseudonym_id: null });
  assert.deepEqual(decideClaim({ ...state, invite: { ...open, pseudonym_id: result.pseudonym_id } }),
    { action: 'claim', kind: 'named', pseudonym_id: result.pseudonym_id });
  const claimed = { ...open, status: 'claimed', claimed_auth_pubkey: pub, pseudonym_id: result.pseudonym_id };
  for (const standing of ['active', 'revoked']) {
    assert.deepEqual(decideClaim({ ...state, invite: claimed, existingMember: { standing }, now: 300 }),
      { action: 'retry', pseudonym_id: result.pseudonym_id, standing });
  }
  assert.throws(() => decideClaim({ ...state, invite: claimed }), { status: 409, message: 'Claimed invite has no member' });
  for (const invite of [open, null, { ...open, status: 'revoked' }, claimed]) {
    assert.throws(() => decideClaim({ ...state, invite, authPubkey: other, existingMember: result }),
      { status: 409, message: 'Directory public key already registered' });
  }
  for (const invite of [null, { ...open, status: 'revoked' }, { ...open, expires_at: 100 },
    { ...open, expires_at: 99 }, { ...claimed, expires_at: 100 }]) {
    assert.throws(() => decideClaim({ ...state, invite, authPubkey: other }), { status: 403, message: 'Invite invalid or expired' });
  }
  assert.throws(() => decideClaim({ ...state, invite: claimed, authPubkey: other }), { status: 409, message: 'Invite already used' });
  for (const overrides of [{ signatureValid: false }, { signatureValid: 'true' }, { authPubkey: '00'.repeat(32) }]) {
    assert.throws(() => decideClaim({ ...state, invite: claimed, existingMember: result, ...overrides }),
      { status: 401, message: 'Directory signature is invalid' });
  }
  const svg = inviteQrSvg('https://example.org/#invite=' + code);
  assert.match(svg, /^<svg xmlns="http:\/\/www.w3.org\/2000\/svg" viewBox="0 0 ([0-9]+) \1"/u);
  assert.match(svg, /shape-rendering="crispEdges"/u);
  assert.match(svg, /<path d="(?:M[0-9]+ [0-9]+h1v1h-1z)+" fill="black"\/><\/svg>$/u);
  assert(!/script|href|style|image/u.test(svg));
  assert(!svg.includes(code));
}

// Both batch variants enforce bounds, distinct identities and escrow validity.
{
  for (const count of [1, 200]) {
    assert.deepEqual(parseMintInvitesRequest({ count }), { kind: 'bearer', count, expiresInHours: 168 });
  }
  for (const hours of [1, 8760]) assert.equal(parseMintInvitesRequest({ count: 1, expires_in_hours: hours }).expiresInHours, hours);
  for (const body of [null, [], {}, { count: 0 }, { count: 201 }, { count: 1.5 }, { count: '1' },
    { count: 1, named: [] }, { named: [] }, { named: null }, { named: [{}] }, { count: 1, extra: 1 },
    ...[0, 8761, 1.5, '168', null].map(expires_in_hours => ({ count: 1, expires_in_hours }))]) {
    assert.throws(() => parseMintInvitesRequest(body), { status: 400 });
  }
  const setup = createStewards({ threshold: 1, total: 1 });
  const entry = { pseudonym_id: 'ab'.repeat(16) };
  entry.escrow = await encryptEscrow(D, setup.PK_stewards, { ...entry, person_ref: 'Example member' });
  assert.deepEqual(parseMintInvitesRequest({ named: [entry] }), { kind: 'named', named: [entry], expiresInHours: 168 });
  const named = Array.from({ length: 200 }, (_, i) => ({
    pseudonym_id: i.toString(16).padStart(32, '0'),
    escrow: { ...entry.escrow, blob_id: i.toString(16).padStart(32, '0') },
  }));
  assert.equal(parseMintInvitesRequest({ named }).named.length, 200);
  for (const entries of [[entry, entry], [...named, entry],
    [entry, { ...entry, pseudonym_id: 'cd'.repeat(16) }],
    [{ ...entry, pseudonym_id: 'bad' }], [{ ...entry, escrow: {} }],
    [{ ...entry, escrow: { ...entry.escrow, iv_hex: 'bad' } }]]) {
    assert.throws(() => parseMintInvitesRequest({ named: entries }), { status: 400 });
  }
}

// Exercise timer lifecycle without wall-clock sleeps, including overlapping ticks.
{
  for (const [input, expected] of [[undefined, 0], ['0', 0], [0, 0], ['5', 5], [5, 5], ['168', 168]]) {
    assert.equal(parseAutoSealInterval(input), expected);
  }
  for (const input of [null, true, '', '00', '05', '+5', '-5', '5.0', '5e0', ' 5', '5 ', '5\n',
    1, 4, 5.1, Infinity, NaN, '9007199254740993', '2147484']) {
    assert.throws(() => parseAutoSealInterval(input), /AUTO_SEAL_INTERVAL_SECONDS/u);
  }
  const root = mkdtempSync(join(tmpdir(), 'proxeny-auto-seal-'));
  const originalSet = globalThis.setInterval;
  const originalClear = globalThis.clearInterval;
  const originalEnv = process.env.AUTO_SEAL_INTERVAL_SECONDS;
  const originalError = console.error;
  const timers = [];
  const calls = [];
  const errors = [];
  let finish;
  let started;
  let responseMode = 'hold';
  const probe = await listen(0, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push({ path: req.url, body: JSON.parse(Buffer.concat(chunks)) });
    started?.();
    if (responseMode === 'hold') await new Promise(resolve => { finish = resolve; });
    send(res, responseMode === 'error' ? { error: 'test seal failure' } : { added: 0 }, responseMode === 'error' ? 503 : 200);
  });
  const services = [];
  globalThis.setInterval = (callback, delay) => {
    const timer = { callback, delay, referenced: true, cleared: false, unref() { this.referenced = false; } };
    timers.push(timer);
    return timer;
  };
  globalThis.clearInterval = timer => { if (timer) timer.cleared = true; };
  console.error = value => errors.push(value);
  try {
    process.env.AUTO_SEAL_INTERVAL_SECONDS = '05';
    await assert.rejects(startStewards({ port: 0, dataDir: root }), /AUTO_SEAL_INTERVAL_SECONDS/u);
    assert(!existsSync(join(root, 'directory.sqlite')));
    const disabled = await startStewards({ port: 0, dataDir: join(root, 'off'), autoSealIntervalSeconds: 0 });
    services.push(disabled);
    assert.equal(timers.length, 0);
    process.env.AUTO_SEAL_INTERVAL_SECONDS = '5';
    const service = await startStewards({ port: 0, dataDir: join(root, 'on'), coordinatorUrl: probe.url });
    services.push(service);
    const [timer] = timers;
    assert.equal(timer.delay, 5000);
    assert.equal(timer.referenced, false);
    await timer.callback();
    assert.equal(calls.length, 0);
    service.db.prepare('INSERT INTO settings VALUES (?, ?)').run('active_epoch', '1');
    const requestStarted = new Promise(resolve => { started = resolve; });
    const inFlight = timer.callback();
    await requestStarted;
    await timer.callback();
    assert.equal(calls.length, 1);
    finish();
    await inFlight;
    assert.deepEqual(calls[0], { path: '/v1/admin/seal', body: { epoch: 1 } });
    responseMode = 'error';
    await timer.callback();
    assert.match(errors[0], /Auto-seal failed: test seal failure/u);
    responseMode = 'ok';
    await timer.callback();
    assert.equal(calls.length, 3);
    await new Promise(resolve => service.server.close(resolve));
    assert.equal(timer.cleared, true);
    service.db.close();
    services.pop();
  } finally {
    finish?.();
    globalThis.setInterval = originalSet;
    globalThis.clearInterval = originalClear;
    console.error = originalError;
    if (originalEnv === undefined) delete process.env.AUTO_SEAL_INTERVAL_SECONDS;
    else process.env.AUTO_SEAL_INTERVAL_SECONDS = originalEnv;
    for (const service of services) {
      await new Promise(resolve => service.server.close(resolve));
      service.db.close();
    }
    await new Promise(resolve => probe.server.close(resolve));
    rmSync(root, { recursive: true, force: true });
  }
}
console.log('Invite crypto, claim precedence, batch parsing, QR SVG and auto-seal lifecycle tests passed');

// An existing directory gains the STRICT invite table without changing its members.
{
  const dataDir = mkdtempSync(join(tmpdir(), 'proxeny-invite-migration-'));
  let service;
  try {
    const options = { port: 0, dataDir, D, autoSealIntervalSeconds: 0 };
    service = await startStewards(options);
    service.db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)')
      .run('ef'.repeat(16), publicKey(new Uint8Array(32).fill(7)), 'active', 100);
    service.db.exec(`
      DROP TABLE invites; DROP TABLE escrow_blobs; DROP TABLE moderators; DROP TABLE mod_nonces;
      CREATE TABLE escrow_blobs (
        blob_id TEXT PRIMARY KEY,
        c1_x TEXT NOT NULL,
        c1_y TEXT NOT NULL,
        iv_hex TEXT NOT NULL,
        ciphertext_hex TEXT NOT NULL,
        created_at INTEGER NOT NULL
      ) STRICT;
      INSERT INTO escrow_blobs VALUES ('11111111111111111111111111111111', '1', '2', '333333333333333333333333', '44444444444444444444444444444444', 100);
    `);
    writeFileSync(join(dataDir, 'steward-shares.json'), JSON.stringify({
      threshold: 2, total: 3, PK_stewards: ['1', '2'],
      shares: [{ index: 1, scalar: '1', publicShare: ['1', '2'] }, { index: 2, scalar: '2', publicShare: ['1', '2'] }, { index: 3, scalar: '3', publicShare: ['1', '2'] }],
    }));
    const original = service.db.prepare('SELECT * FROM members').all();
    await new Promise(resolve => service.server.close(resolve));
    service.db.close();
    service = await startStewards({ ...options, threshold: 2, total: 3 });
    assert.deepEqual(service.db.prepare('SELECT * FROM members').all(), original);
    assert.equal(existsSync(join(dataDir, 'steward-shares.v1.bak.json')), true);
    const rotated = JSON.parse(readFileSync(join(dataDir, 'steward-shares.json'), 'utf8'));
    assert.equal(rotated.version, 2);
    assert.equal(rotated.threshold, 2);
    assert.equal(rotated.total, 3);
    // Legacy v1 escrow row stays in SQLite for FK integrity while new PQ v2 blobs save alongside it.
    assert.equal(service.db.prepare('SELECT version FROM escrow_blobs WHERE blob_id = ?').get('11111111111111111111111111111111').version, 1);
    const v2Blob = await encryptEscrow(D, rotated.PK_stewards, { person_ref: 'Migrated', pseudonym_id: 'cd'.repeat(16) });
    const migrateAdminEntropy = randomBytes(16);
    const migrateAdminKey = directoryIdentity(migrateAdminEntropy, D);
    service.db.prepare("INSERT INTO members VALUES (?, ?, 'active', 101)").run('ab'.repeat(16), migrateAdminKey.auth_pubkey);
    service.db.prepare("INSERT INTO admins VALUES (?, 'Mig', 101)").run(migrateAdminKey.auth_pubkey);
    const migrateAdmin = adminClient({ deploymentId: D, directoryUrl: service.url }, migrateAdminEntropy);
    await migrateAdmin.adminOnboard({
      pseudonym_id: 'cd'.repeat(16),
      auth_pubkey: publicKey(randomBytes(32)),
      escrow: v2Blob,
    });
    const listedEscrow = await migrateAdmin.adminEscrow();
    assert.equal(listedEscrow.length, 1);
    assert.equal(listedEscrow[0].blob_id, v2Blob.blob_id);
    assert.equal(listedEscrow[0].version, 2);
    assert.equal(service.db.prepare("SELECT strict FROM pragma_table_list WHERE name = 'invites'").get().strict, 1);
    for (const name of ['moderators', 'mod_nonces']) {
      assert.equal(service.db.prepare('SELECT strict FROM pragma_table_list WHERE name = ?').get(name).strict, 1);
    }
    assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM invites').get().n, 0);
    assert(service.db.prepare("SELECT name FROM sqlite_schema WHERE name = 'invites_by_batch'").get());
  } finally {
    if (service) {
      await new Promise(resolve => service.server.close(resolve));
      service.db.close();
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
}
console.log('Existing directory invite-schema migration passed');

// Moderation is bound to an active persona key in the current epoch, never a directory identity.
{
  const state = { actorRole: ModRole.Moderator, actorStatus: PersonaLifecycle.Active,
    actorEpochActivity: EpochActivity.ActiveInEpoch, activeEpoch: 1, requestEpoch: 1 };
  assert.deepEqual(decideModMuteTarget({ status: 'active' }), { action: 'mute' });
  assert.throws(() => decideModMuteTarget(undefined), { status: 404 });
  for (const status of ['muted', 'burned']) assert.throws(() => decideModMuteTarget({ status }), { status: 409 });
  const target = { actorPkHash: 'aa'.repeat(32), targetPkHash: 'bb'.repeat(32), targetRole: ModRole.Member };
  assert.deepEqual(decideModHide(state), { action: 'hide' });
  assert.deepEqual(decideModHide({ ...state, activeEpoch: 2, requestEpoch: 1 }), { action: 'hide' });
  assert.throws(() => decideModHide({ ...state, activeEpoch: 2, requestEpoch: 3 }), { status: 403 });
  assert.throws(() => decideModMute({ ...state, activeEpoch: 2, requestEpoch: 1, ...target }), { status: 403 });
  assert.deepEqual(decideModMute({ ...state, ...target }), { action: 'mute' });
  for (const actorRole of Object.values(ModRole)) {
    for (const actorStatus of Object.values(PersonaLifecycle)) {
      for (const actorEpochActivity of Object.values(EpochActivity)) {
        for (const requestEpoch of [1, 2]) {
          const candidate = { ...state, actorRole, actorStatus, actorEpochActivity, requestEpoch };
          if (actorRole === ModRole.Moderator && actorStatus === PersonaLifecycle.Active
            && actorEpochActivity === EpochActivity.ActiveInEpoch && requestEpoch === 1) continue;
          for (const decide of [decideModAction, decideModHide, value => decideModMute({ ...value, ...target })]) {
            assert.throws(() => decide(candidate), { status: 403 });
          }
        }
      }
    }
  }
  for (const activeEpoch of [null, 0, undefined]) assert.throws(() => decideModHide({ ...state, activeEpoch }), { status: 403 });
  assert.throws(() => decideModMute({ ...state, ...target, targetPkHash: target.actorPkHash }),
    { status: 409, message: 'Cannot mute yourself' });
  assert.throws(() => decideModMute({ ...state, ...target, targetRole: ModRole.Moderator }),
    { status: 403, message: 'Cannot mute another moderator' });
  assert.throws(() => parseModActor(undefined), { status: 403 });
  for (const active_in_epoch of [0, 1, false, true]) {
    assert.equal(parseModActor({ status: 'active', active_in_epoch }).actorEpochActivity,
      active_in_epoch ? EpochActivity.ActiveInEpoch : EpochActivity.InactiveInEpoch);
  }
  for (const row of [{ status: 'other', active_in_epoch: true }, { status: 'active', active_in_epoch: 'true' }]) {
    assert.throws(() => parseModActor(row), { status: 502 });
  }
  for (const offset of [-300, 300]) requireModTimestamp(1000 + offset, 1000);
  for (const offset of [-301, 301]) assert.throws(() => requireModTimestamp(1000 + offset, 1000), { status: 403 });

  const credentials = { epoch: 1, persona_pk: publicKey(new Uint8Array(32).fill(5)), timestamp: 123,
    nonce: 'ab'.repeat(16), signature: 'cd'.repeat(64) };
  const hide = { ...credentials, object_type: 'board_post', object_id: 'ef'.repeat(16) };
  const mute = { ...credentials, persona_pk_hash: target.targetPkHash };
  for (const object_type of ['board_post', 'board_comment', 'poll']) {
    assert.deepEqual(parseModHideRequest({ ...hide, object_type }), { ...hide, object_type });
  }
  assert.deepEqual(parseModMuteRequest(mute), mute);
  assert.deepEqual(parseModeratorGrant({ persona_pk_hash: target.targetPkHash }), { persona_pk_hash: target.targetPkHash });
  for (const [parse, request] of [[parseModHideRequest, hide], [parseModMuteRequest, mute]]) {
    for (const key of Object.keys(request)) {
      const missing = { ...request }; delete missing[key];
      assert.throws(() => parse(missing), { status: 400 });
    }
    for (const patch of [{ extra: 1 }, { epoch: 0 }, { epoch: '1' }, { nonce: 'aa' },
      { persona_pk: '00'.repeat(32) }, { signature: 'bb' }, { timestamp: 1.5 }, { timestamp: '123' },
      { timestamp: Number.MAX_SAFE_INTEGER + 1 }]) assert.throws(() => parse({ ...request, ...patch }), { status: 400 });
  }
  for (const patch of [{ object_type: 'board' }, { object_type: 'other' }, { object_id: 'AA'.repeat(16) }]) {
    assert.throws(() => parseModHideRequest({ ...hide, ...patch }), { status: 400 });
  }
  for (const raw of [{}, { persona_pk_hash: 'a' }, { persona_pk_hash: target.targetPkHash, extra: true }]) {
    assert.throws(() => parseModeratorGrant(raw), { status: 400 });
  }
  assert.deepEqual(modHideSigValue('sample', 1, 'poll', hide.object_id, 123, hide.nonce),
    ['proxeny-mod-hide-v1', 'sample', '1', 'poll', hide.object_id, '123', hide.nonce]);
  assert.deepEqual(modMuteSigValue('sample', 1, target.targetPkHash, 123, mute.nonce),
    ['proxeny-mod-mute-v1', 'sample', '1', target.targetPkHash, '123', mute.nonce]);
}

// Real HTTP + SQLite, with a Coordinator probe checking read tokens and server signatures.
{
  const dataDir = mkdtempSync(join(tmpdir(), 'proxeny-moderation-'));
  const entropy = new Uint8Array(16).fill(15);
  const actor = derivePersonaKey(entropy, D, 0);
  const peer = derivePersonaKey(new Uint8Array(16).fill(16), D, 0);
  const boardKey = '34'.repeat(32);
  const clientOrigin = 'https://member.example';
  let rows = [{ persona_pk_hash: actor.persona_pk_hash, status: 'active', active_in_epoch: true },
    { persona_pk_hash: peer.persona_pk_hash, status: 'active', active_in_epoch: true }];
  const forwarded = [];
  let beforePersonas;
  let service;
  const probe = await listen(0, async (req, res, path) => {
    if (path === '/v1/epochs/1/personas') {
      assert.equal(req.headers['x-proxeny-read-token'], deriveReadToken(D, 1, boardKey));
      await beforePersonas?.();
      return send(res, rows);
    }
    if (/\/admin\/(hide|mute-persona)$/u.test(path)) {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const raw = Buffer.concat(chunks).toString();
      assert(verifyValue(service.adminPublicKey, ['proxeny-admin-v1', 'steward:' + D, 'POST', path,
        req.headers['x-admin-timestamp'], req.headers['x-admin-nonce'], digest(utf8ToBytes(raw))], req.headers['x-admin-sig']));
      forwarded.push({ path, body: JSON.parse(raw) });
      return send(res, { applied: true });
    }
    return send(res, [], 200);
  });
  const options = { port: 0, dataDir, D, clientOrigin, coordinatorUrl: probe.url, autoSealIntervalSeconds: 0 };
  const adminEntropy = randomBytes(16);
  const adminKey = directoryIdentity(adminEntropy, D);
  const call = (path, body) => api(service.url, path, body);
  let modAdmin;
  const role = (operation, hash = actor.persona_pk_hash) => operation === 'grant'
    ? modAdmin.adminGrantModerator(hash) : modAdmin.adminRevokeModerator(hash);
  function signed(kind, patch = {}, domain = D) {
    const request = { epoch: 1, persona_pk: actor.persona_pk, timestamp: Math.floor(Date.now() / 1000), nonce: hex(randomBytes(16)),
      ...(kind === 'hide' ? { object_type: 'board_comment', object_id: '78'.repeat(16) } : { persona_pk_hash: peer.persona_pk_hash }), ...patch };
    const value = kind === 'hide'
      ? modHideSigValue(domain, request.epoch, request.object_type, request.object_id, request.timestamp, request.nonce)
      : modMuteSigValue(domain, request.epoch, request.persona_pk_hash, request.timestamp, request.nonce);
    return { ...request, signature: signValue(actor.seed, value) };
  }
  try {
    service = await startStewards(options);
    service.db.prepare("INSERT INTO members VALUES (?, ?, 'active', 1)").run('10'.repeat(16), adminKey.auth_pubkey);
    service.db.prepare("INSERT INTO admins VALUES (?, 'ModTest', 1)").run(adminKey.auth_pubkey);
    modAdmin = adminClient({ deploymentId: D, directoryUrl: service.url }, adminEntropy);
    service.db.prepare('INSERT INTO settings VALUES (?, ?)').run('active_epoch', '1');
    service.db.prepare('INSERT INTO epoch_keys VALUES (?, ?, ?, ?, ?, ?, ?)').run(1, 'spki', 'private', 'key', 1, 2, boardKey);
    for (const name of ['moderators', 'mod_nonces']) {
      assert.equal(service.db.prepare('SELECT strict FROM pragma_table_list WHERE name = ?').get(name).strict, 1);
    }
    assert.deepEqual(await call('/api/directory/moderators'), { moderators: [] });
    await assert.rejects(call('/api/mod/hide', signed('hide')), { status: 403 });
    assert.deepEqual(await role('grant'), { persona_pk_hash: actor.persona_pk_hash, role: 'moderator' });
    await role('grant');
    assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM moderators').get().n, 1);
    await role('grant', peer.persona_pk_hash);
    const hashes = [actor.persona_pk_hash, peer.persona_pk_hash].sort();
    const modResp1 = await fetch(service.url + '/api/directory/moderators', { headers: { Origin: clientOrigin } });
    assert.equal(modResp1.status, 200);
    const modEtag = modResp1.headers.get('etag');
    assert(modEtag && modEtag.startsWith('"') && modEtag.endsWith('"'));
    assert.equal(modResp1.headers.get('access-control-expose-headers'), 'ETag');
    assert.deepEqual((await modResp1.json()).moderators, hashes);
    const modResp304 = await fetch(service.url + '/api/directory/moderators', {
      headers: { Origin: clientOrigin, 'If-None-Match': modEtag },
    });
    assert.equal(modResp304.status, 304);
    assert.equal(modResp304.headers.get('etag'), modEtag);
    assert.equal(await modResp304.text(), '');
    assert.deepEqual((await modAdmin.adminContent()).moderators, hashes);
    await assert.rejects(role('grant', 'ff'.repeat(32)), { status: 403 });
    await assert.rejects(role('grant', 'bad'), { status: 400 });
    await assert.rejects(call('/api/mod/mute-persona', signed('mute', { persona_pk_hash: actor.persona_pk_hash })),
      { status: 409, message: 'Cannot mute yourself' });
    await assert.rejects(call('/api/mod/mute-persona', signed('mute')), { status: 403, message: 'Cannot mute another moderator' });
    await role('revoke', peer.persona_pk_hash);
    for (const kind of ['hide', 'mute']) {
      const path = '/api/mod/' + (kind === 'hide' ? 'hide' : 'mute-persona');
      const request = signed(kind);
      assert.deepEqual(await call(path, request), { applied: true });
      await assert.rejects(call(path, request), { status: 403, message: 'Moderation nonce already used' });
      await assert.rejects(call(path, { ...signed(kind), signature: '00'.repeat(64) }), { status: 403 });
      await assert.rejects(call(path, signed(kind, {}, D + '-other')), { status: 403 });
      for (const offset of [-600, 600]) {
        await assert.rejects(call(path, signed(kind, { timestamp: Math.floor(Date.now() / 1000) + offset })), { status: 403 });
      }
      await assert.rejects(call(path, signed(kind, { epoch: 2 })), { status: 403 });
      for (const status of ['muted', 'burned']) {
        rows[0].status = status;
        await assert.rejects(call(path, signed(kind)), { status: 403 });
        await assert.rejects(role('grant'), { status: 403 });
      }
      rows[0].status = 'active';
      rows[0].active_in_epoch = false;
      await assert.rejects(call(path, signed(kind)), { status: 403 });
      rows[0].active_in_epoch = true;
      const saved = rows; rows = [rows[1]];
      await assert.rejects(call(path, signed(kind)), { status: 403 });
      rows = saved;
    }
    for (const status of ['muted', 'burned']) {
      rows[1].status = status;
      await assert.rejects(call('/api/mod/mute-persona', signed('mute')), { status: 409 });
    }
    rows[1].status = 'active';
    assert.equal(forwarded.length, 2);
    assert.deepEqual(forwarded[0], { path: '/v1/admin/hide', body: { epoch: 1, object_type: 'board_comment', object_id: '78'.repeat(16) } });
    assert.deepEqual(forwarded[1], { path: '/v1/admin/mute-persona', body: { persona_pk_hash: peer.persona_pk_hash } });

    // Same nonce on competing requests has exactly one winner, across action domains too.
    const repeated = signed('hide');
    const results = await Promise.allSettled([call('/api/mod/hide', repeated), call('/api/mod/hide', repeated)]);
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(results.find(result => result.status === 'rejected').reason.message, 'Moderation nonce already used');
    await assert.rejects(call('/api/mod/mute-persona', signed('mute', { nonce: repeated.nonce })), { status: 403 });
    service.db.prepare('INSERT INTO mod_nonces VALUES (?, ?)').run('expired', 0);
    const future = signed('hide', { timestamp: Math.floor(Date.now() / 1000) + 250 });
    await call('/api/mod/hide', future);
    assert.equal(service.db.prepare('SELECT expires FROM mod_nonces WHERE nonce = ?').get(future.nonce).expires, future.timestamp + 300);
    assert.equal(service.db.prepare('SELECT 1 FROM mod_nonces WHERE nonce = ?').get('expired'), undefined);
    await new Promise(resolve => service.server.close(resolve)); service.db.close();
    service = await startStewards(options);
    modAdmin = adminClient({ deploymentId: D, directoryUrl: service.url }, adminEntropy);
    assert.deepEqual((await call('/api/directory/moderators')).moderators, [actor.persona_pk_hash]);
    await assert.rejects(call('/api/mod/hide', future), { status: 403, message: 'Moderation nonce already used' });

    // Revoke while the Coordinator read is in flight: no action reaches the admin endpoint.
    beforePersonas = async () => { await role('revoke'); };
    const beforeCount = forwarded.length;
    await assert.rejects(call('/api/mod/hide', signed('hide')), { status: 403 });
    assert.equal(forwarded.length, beforeCount);
    beforePersonas = undefined;
    assert.deepEqual(await role('revoke'), { persona_pk_hash: actor.persona_pk_hash, role: 'member' });
    await assert.rejects(call('/api/mod/mute-persona', signed('mute')), { status: 403 });

    for (const [path, method] of [['/api/directory/moderators', 'GET'], ['/api/mod/hide', 'POST'], ['/api/mod/mute-persona', 'POST']]) {
      const preflight = await fetch(service.url + path, { method: 'OPTIONS', headers: {
        Origin: clientOrigin, 'Access-Control-Request-Method': method, 'Access-Control-Request-Headers': 'content-type',
      } });
      assert.equal(preflight.status, 204);
      assert.equal(preflight.headers.get('access-control-allow-origin'), clientOrigin);
      const response = await fetch(service.url + path, { method, headers: { Origin: clientOrigin, 'Content-Type': 'application/json' },
        ...(method === 'POST' ? { body: '{}' } : {}) });
      assert.equal(response.headers.get('access-control-allow-origin'), clientOrigin);
      assert.equal(response.status, method === 'GET' ? 200 : 400);
      for (const requestMethod of ['OPTIONS', method]) {
        const denied = await fetch(service.url + path, { method: requestMethod, headers: {
          Origin: 'https://other.example', 'Access-Control-Request-Method': method,
        } });
        assert.equal(denied.status, 403);
        assert.equal(denied.headers.get('access-control-allow-origin'), null);
      }
    }
    for (const legacy of ['/', '/ui.html', '/stewards.js', '/api/stewards/setup',
      '/api/stewards/moderators/grant', '/api/stewards/moderators/revoke']) {
      const removed = await fetch(service.url + legacy, { method: legacy.startsWith('/api/') ? 'POST' : 'GET' });
      assert.equal(removed.status, 404, legacy);
    }
    // SDK fallback and signed wire requests use the same real HTTP boundary.
    const manifest = { D, active_epoch: 1 };
    const config = { directoryUrl: service.url, coordinatorUrl: probe.url };
    const client = communityClient(config, manifest, entropy, boardKey);
    const persona = { ...actor, generation: 0 };
    await role('grant');
    assert.deepEqual(await client.moderators(), [actor.persona_pk_hash]);
    await client.modHide(persona, { objectType: 'poll', objectId: '56'.repeat(16) });
    await client.modMutePersona(persona, peer.persona_pk_hash);
    await assert.rejects(client.modHide({ ...persona, persona_pk_hash: peer.persona_pk_hash }, { objectType: 'poll', objectId: '56'.repeat(16) }));
    assert.deepEqual(await communityClient({}, manifest, entropy, boardKey).moderators(), []);
    assert.deepEqual(await communityClient(config, manifest, entropy, boardKey,
      async () => new Response('not found', { status: 404 })).moderators(), []);
    await assert.rejects(communityClient(config, manifest, entropy, boardKey,
      async () => new Response('{}', { status: 500 })).moderators(), { status: 500 });
  } finally {
    actor.seed.fill(0); peer.seed.fill(0);
    if (service) { await new Promise(resolve => service.server.close(resolve)); service.db.close(); }
    await new Promise(resolve => probe.server.close(resolve));
    rmSync(dataDir, { recursive: true, force: true });
  }
}
console.log('Moderator decisions, signed requests, persistence, revocation, replay protection, SDK and CORS passed');

// Community admin authority is bound to the directory key, independent of personas.
{
  const { execFileSync } = await import('node:child_process');
  const { directoryIdentity, communityAdminSigValue, claimAdminGrantSigValue, unhex } = await import('../sdk/crypto.mjs');
  const { adminClient, claimAdminGrant, extractAdminGrantCode, lookupMember } = await import('../sdk/member.mjs');
  const { DirectoryRole, AdminGrantStatus, parseCommunityAdminEnvelope, parseMintAdminGrantPayload,
    parseClaimAdminRequest, parseRevokeAdminPayload, decideCommunityAdminAction, decideRevokeAdmin,
    decideClaimAdminGrant, decideRevokeMemberStanding, parseOnboardingModeRequest, decideBootstrapInvite } = await import('../stewards/core.mjs');
  assert(Object.isFrozen(DirectoryRole));
  assert(Object.isFrozen(AdminGrantStatus));
  assert.deepEqual(communityAdminSigValue('D', '/p', 123, 'n', {}), ['proxeny-community-admin-v1', 'D', '/p', '123', 'n', hashValue({})]);
  assert.deepEqual(claimAdminGrantSigValue('D', 'h', 123, 'n'), ['proxeny-claim-admin-v1', 'D', 'h', '123', 'n']);
  assert.deepEqual(parseMintAdminGrantPayload({}), { label: '', expires_in_hours: 48 });
  assert.deepEqual(parseMintAdminGrantPayload({ label: '  ops  ', expires_in_hours: 720 }), { label: 'ops', expires_in_hours: 720 });
  for (const payload of [{ label: null }, { label: 'x'.repeat(65) }, { expires_in_hours: 0 },
    { expires_in_hours: 721 }, { expires_in_hours: 1.5 }, { expires_in_hours: null }, { unknown: 1 }]) {
    assert.throws(() => parseMintAdminGrantPayload(payload), { status: 400 });
  }
  for (const member of [undefined, { standing: 'revoked' }, { standing: 'active' }]) {
    for (const isAdmin of [false, true]) {
      if (member?.standing === 'active' && isAdmin) decideCommunityAdminAction({ member, isAdmin });
      else assert.throws(() => decideCommunityAdminAction({ member, isAdmin }), { status: 403 });
    }
  }
  const state = { targetMember: { standing: 'active' }, targetIsAdmin: true, activeAdminCount: 2 };
  decideRevokeAdmin(state);
  assert.throws(() => decideRevokeAdmin({ ...state, targetMember: undefined }), { status: 404 });
  assert.throws(() => decideRevokeAdmin({ ...state, targetIsAdmin: false }), { status: 404 });
  for (const count of [0, 1]) assert.throws(() => decideRevokeAdmin({ ...state, activeAdminCount: count }), { status: 409 });
  assert.throws(() => decideRevokeMemberStanding({ ...state, activeAdminCount: 1 }), { status: 409 });
  decideRevokeMemberStanding({ ...state, targetIsAdmin: false, activeAdminCount: 1 });
  decideRevokeMemberStanding({ ...state, targetMember: { standing: 'revoked' }, activeAdminCount: 1 });
  const claimState = { grant: { status: 'open', expires_at: 100 }, member: { standing: 'active' }, alreadyAdmin: false, now: 99 };
  assert.deepEqual(decideClaimAdminGrant(claimState), { action: 'grant' });
  assert.deepEqual(decideClaimAdminGrant({ ...claimState, alreadyAdmin: true }), { action: 'noop' });
  for (const patch of [{ member: undefined }, { member: { standing: 'revoked' } }, { grant: undefined }, { now: 100 }]) {
    assert.throws(() => decideClaimAdminGrant({ ...claimState, ...patch }), { status: 403 });
  }
  assert.throws(() => decideClaimAdminGrant({ ...claimState, grant: { status: 'claimed', expires_at: 100 } }), { status: 409 });
  assert.equal(extractAdminGrantCode('#admin=' + 'ab'.repeat(16)), 'ab'.repeat(16));
  for (const hash of [null, '#invite=' + 'ab'.repeat(16), '#admin=' + 'AB'.repeat(16), '#admin=bad']) assert.equal(extractAdminGrantCode(hash), null);
  assert.throws(() => parseRevokeAdminPayload({ pseudonym_id: 'x' }), { status: 400 });

  const dataDir = mkdtempSync(join(tmpdir(), 'proxeny-admin-'));
  const origin = 'https://member.example';
  const materials = [randomBytes(16), randomBytes(16), randomBytes(16)];
  const identities = materials.map(entropy => directoryIdentity(entropy, D));
  const ids = ['a1', 'b2', 'c3'].map(byte => byte.repeat(16));
  const routes = ['setup', 'members', 'quorum', 'content', 'onboard', 'escrow', 'revoke', 'seal', 'epochs/open',
    'invites/mint', 'invites/revoke', 'moderators/grant', 'moderators/revoke', 'hide', 'mute-persona',
    'onboarding-mode', 'guide', 'grants/mint', 'admins/revoke'];
  const forwarded = [];
  let service;
  let beforePersonas;
  const probe = await listen(0, async (req, res, path) => {
    if (path === '/v1/manifest') return send(res, { D, active_epoch: null });
    if (path === '/v1/epochs/1/personas') {
      await beforePersonas?.();
      return send(res, [{ persona_pk_hash: 'ab'.repeat(32), status: 'active', active_in_epoch: true }]);
    }
    forwarded.push(path);
    return send(res, { applied: true });
  });
  const options = { port: 0, dataDir, D, clientOrigin: origin, coordinatorUrl: probe.url, autoSealIntervalSeconds: 0 };
  const signed = (path, payload = {}, index = 0, patch = {}, domain = D) => {
    const request = { auth_pubkey: identities[index].auth_pubkey, timestamp: Math.floor(Date.now() / 1000), nonce: hex(randomBytes(16)), payload, ...patch };
    return { ...request, signature: signValue(identities[index].seed,
      communityAdminSigValue(domain, path, request.timestamp, request.nonce, request.payload)) };
  };
  const call = (path, body) => api(service.url, path, body, (url, init) => fetch(url, { ...init, headers: { ...init.headers, Origin: origin } }));
  const cli = (...args) => JSON.parse(execFileSync(process.execPath, ['stewards/server.mjs', args[0], '--data-dir', dataDir, ...args.slice(1)], { encoding: 'utf8' }));
  try {
    service = await startStewards(options);
    identities.forEach((key, index) => service.db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(ids[index], key.auth_pubkey, 'active', 1));
    assert.deepEqual(cli('grant-admin', ids[0], 'Primary'), { pseudonym_id: ids[0], role: 'admin', label: 'Primary' });
    const config = { deploymentId: D, directoryUrl: service.url };
    let admin = adminClient(config, materials[0]);
    assert.equal((await lookupMember(config, materials[0])).role, 'admin');
    assert.equal((await lookupMember(config, materials[1])).role, 'member');
    const setup = await admin.adminSetup();
    assert.deepEqual(Object.keys(setup.admins[0]).sort(), ['granted_at', 'label', 'pseudonym_id', 'standing']);
    assert(!JSON.stringify(setup).includes(identities[0].auth_pubkey));
    assert(!Object.hasOwn(setup, 'shares'));
    for (const name of ['admins', 'admin_grants', 'admin_nonces']) assert.equal(service.db.prepare('SELECT strict FROM pragma_table_list WHERE name = ?').get(name).strict, 1);
    const path = '/api/admin/setup';
    const envelope = signed(path);
    parseCommunityAdminEnvelope(envelope);
    for (const patch of [{ payload: [] }, { payload: null }, { payload: new Date() }, { auth_pubkey: '00'.repeat(32) },
      { timestamp: 1.1 }, { nonce: 'AB'.repeat(16) }, { signature: '00' }]) assert.throws(() => parseCommunityAdminEnvelope({ ...envelope, ...patch }), { status: 400 });
    const replayed = await Promise.allSettled([call(path, envelope), call(path, envelope)]);
    assert.equal(replayed.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(replayed.find(result => result.status === 'rejected').reason.status, 403);
    await assert.rejects(call(path, envelope), { status: 403 });
    for (const body of [{ ...signed(path), signature: '00'.repeat(64) }, signed(path, {}, 0, {}, 'other'),
      { ...signed(path), payload: { extra: true } }, signed('/api/admin/seal'), signed(path, {}, 0, { timestamp: 1 }),
      signed(path, {}, 0, { timestamp: Math.floor(Date.now() / 1000) + 600 })]) await assert.rejects(call(path, body), { status: 403 });
    for (const route of routes) {
      const routePath = '/api/admin/' + route;
      await assert.rejects(call(routePath, signed(routePath, {}, 1)), { status: 403 });
      const response = await fetch(service.url + routePath, { method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'POST' } });
      assert.equal(response.status, 204);
      assert.equal(response.headers.get('access-control-allow-origin'), origin);
    }
    const denied = await fetch(service.url + path, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(signed(path, {}, 1)) });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers.get('access-control-allow-origin'), origin);
    assert.equal((await fetch(service.url + path, { method: 'OPTIONS', headers: { Origin: 'https://bad.example', 'Access-Control-Request-Method': 'POST' } })).status, 403);
    await assert.rejects(admin.adminRevokeAdmin(ids[0]), { status: 409 });
    const quorum = await admin.adminQuorum();
    assert.equal(quorum.shares.length, setup.total);
    assert.equal((await admin.adminMembers()).length, 3);
    const onboardedKey = publicKey(randomBytes(32));
    const onboardedId = 'd4'.repeat(16);
    const onboardedEscrow = await encryptEscrow(D, setup.PK_stewards, { person_ref: 'Dana Admin', pseudonym_id: onboardedId });
    assert.deepEqual(await admin.adminOnboard({ pseudonym_id: onboardedId, auth_pubkey: onboardedKey, escrow: onboardedEscrow }),
      { pseudonym_id: onboardedId, standing: 'active' });
    assert.equal((await admin.adminEscrow()).length, 1);
    const validSignatures = quorum.shares.slice(0, quorum.threshold).map(share => signRevocation(D, ids[0], share));
    await assert.rejects(admin.adminRevokeStanding({ pseudonym_id: ids[0], signatures: validSignatures }), { status: 409 });
    const revokeDanaSigs = quorum.shares.slice(0, quorum.threshold).map(share => signRevocation(D, onboardedId, share));
    assert.deepEqual(await admin.adminRevokeStanding({ pseudonym_id: onboardedId, signatures: revokeDanaSigs }),
      { pseudonym_id: onboardedId, standing: 'revoked' });
    // bootstrap-admin is idempotent on existing active members and registers new keys directly.
    const bootKey = publicKey(randomBytes(32));
    const bootstrapped = cli('bootstrap-admin', bootKey, 'Bootstrapped');
    assert.equal(bootstrapped.auth_pubkey, bootKey);
    assert.equal(bootstrapped.role, 'admin');
    assert.equal(cli('bootstrap-admin', bootKey, 'Bootstrapped').pseudonym_id, bootstrapped.pseudonym_id);
    cli('revoke-admin', bootstrapped.pseudonym_id);
    service.db.prepare('DELETE FROM members WHERE pseudonym_id = ?').run(bootstrapped.pseudonym_id);
    assert.equal((await fetch(service.url + '/api/stewards/revoke', { method: 'POST' })).status, 404);
    const minted = await admin.adminMintInvites({ count: 2, expires_in_hours: 1 });
    assert.equal(minted.invites.length, 2);
    assert.equal((await admin.adminRevokeBatch(minted.batch_id)).revoked, 2);
    await admin.adminSeal(1);
    await assert.rejects(admin.adminSeal(0), { status: 400 });
    await admin.adminHide({ epoch: 1, objectType: 'board_comment', objectId: 'ef'.repeat(16) });
    await admin.adminMutePersona('ab'.repeat(32));
    service.db.prepare('INSERT INTO settings VALUES (?, ?)').run('active_epoch', '1');
    service.db.prepare('INSERT INTO epoch_keys VALUES (?, ?, ?, ?, ?, ?, ?)').run(1, 'spki', 'private', 'key', 1, 2, 'ab'.repeat(32));
    await admin.adminGrantModerator('ab'.repeat(32));
    await admin.adminRevokeModerator('ab'.repeat(32));
    beforePersonas = () => {
      cli('grant-admin', ids[1]);
      cli('revoke-admin', ids[0]);
    };
    await assert.rejects(admin.adminGrantModerator('ab'.repeat(32)), { status: 403 });
    assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM moderators').get().n, 0);
    beforePersonas = undefined;
    cli('grant-admin', ids[0], 'Primary');
    cli('revoke-admin', ids[1]);
    assert(forwarded.includes('/v1/admin/hide'));
    assert(forwarded.includes('/v1/admin/mute-persona'));
    const grant = await admin.adminMintGrant({ label: 'Second' });
    const stored = service.db.prepare('SELECT * FROM admin_grants').get();
    assert.equal(stored.code_hash, digest(unhex(grant.code, 16)));
    assert(!JSON.stringify(stored).includes(grant.code));
    const claims = await Promise.allSettled(materials.slice(1).map(entropy => claimAdminGrant(config, entropy, grant.code)));
    assert.equal(claims.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(claims.find(result => result.status === 'rejected').reason.status, 409);
    const winner = claims[0].status === 'fulfilled' ? 1 : 2;
    const claimed = service.db.prepare('SELECT * FROM admin_grants').get();
    assert.equal(claimed.status, 'claimed');
    assert.equal(claimed.claimed_auth_pubkey, identities[winner].auth_pubkey);
    await assert.rejects(claimAdminGrant(config, materials[winner], grant.code), { status: 409 });
    const noop = await admin.adminMintGrant({});
    assert.equal((await claimAdminGrant(config, materials[0], noop.code)).label, 'Primary');
    assert.equal(cli('list-admins').length, 2);
    const invalidGrant = await admin.adminMintGrant({});
    service.db.prepare('UPDATE admin_grants SET expires_at = 0 WHERE code_hash = ?').run(digest(unhex(invalidGrant.code, 16)));
    await assert.rejects(claimAdminGrant(config, materials[1], invalidGrant.code), { status: 403 });
    const now = Math.floor(Date.now() / 1000);
    const claimRequest = { code: noop.code, auth_pubkey: identities[1].auth_pubkey, timestamp: now, nonce: hex(randomBytes(16)), signature: '00'.repeat(64) };
    parseClaimAdminRequest(claimRequest);
    assert.throws(() => parseClaimAdminRequest({ ...claimRequest, code: 'bad' }), { status: 400 });
    await assert.rejects(call('/api/directory/claim-admin', claimRequest), { status: 403 });
    const preflight = await fetch(service.url + '/api/directory/claim-admin', { method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'POST' } });
    assert.equal(preflight.status, 204);
    service.db.prepare('INSERT INTO admin_nonces VALUES (?, ?)').run('expired', 0);
    const future = signed(path, {}, 0, { timestamp: now + 250 });
    await call(path, future);
    assert.equal(service.db.prepare('SELECT expires FROM admin_nonces WHERE nonce = ?').get(future.nonce).expires, future.timestamp + 300);
    assert.equal(service.db.prepare('SELECT 1 FROM admin_nonces WHERE nonce = ?').get('expired'), undefined);
    await new Promise(resolve => service.server.close(resolve)); service.db.close();
    service = await startStewards(options);
    config.directoryUrl = service.url;
    admin = adminClient(config, materials[0]);
    assert.equal((await admin.adminSetup()).admins.length, 2);
    await assert.rejects(call(path, future), { status: 403 });
    assert.equal(service.db.prepare('SELECT status FROM admin_grants WHERE code_hash = ?').get(stored.code_hash).status, 'claimed');

    const guideSaved = await admin.adminUpdateGuide({
      front_door: { welcome_heading: 'Welcome', welcome_body: 'Short note.', invite_only_note: 'By invite.' },
      member_guide: { title: 'Charter', body: '## Rules\n\n- Be civil\n\nWelcome aboard.' },
      motd: 'Term 1 is open.',
    });
    assert.equal(guideSaved.community_copy.version, 1);
    const statusJson = await api(service.url, '/api/directory/status');
    assert.deepEqual(statusJson.front_door, {
      welcome_heading: 'Welcome', welcome_body: 'Short note.', invite_only_note: 'By invite.',
    });
    assert.equal(statusJson.copy_version, 1);
    assert.equal(Object.hasOwn(statusJson, 'member_guide'), false);
    assert.equal(Object.hasOwn(statusJson, 'motd'), false);
    const activeCopyLookup = await lookupMember(config, materials[1], undefined, { knownCopyVersion: 0 });
    assert.equal(activeCopyLookup.copy_version, 1);
    assert.deepEqual(activeCopyLookup.member_guide, { title: 'Charter', body: '## Rules\n\n- Be civil\n\nWelcome aboard.' });
    assert.equal(activeCopyLookup.motd, 'Term 1 is open.');
    const freshLookup = await lookupMember(config, materials[1], undefined, { knownCopyVersion: 1 });
    assert.equal(Object.hasOwn(freshLookup, 'member_guide'), false);
    assert.equal(Object.hasOwn(freshLookup, 'motd'), false);

    assert.deepEqual(await admin.adminUpdateOnboardingMode('invite-only'), { onboarding_mode: 'invite-only' });
    assert.equal((await api(service.url, '/api/directory/status')).onboarding_mode, 'invite-only');
    assert.equal((await admin.adminSetup()).onboarding_mode, 'invite-only');
    assert.deepEqual(await admin.adminUpdateOnboardingMode('manual'), { onboarding_mode: 'manual' });
    assert.equal((await api(service.url, '/api/directory/status')).onboarding_mode, 'manual');

    service.db.prepare("UPDATE members SET standing = 'revoked' WHERE pseudonym_id = ?").run(ids[0]);
    const revokedLookup = await lookupMember(config, materials[0], undefined, { knownCopyVersion: 0 });
    assert.equal(revokedLookup.standing, 'revoked');
    assert.equal(Object.hasOwn(revokedLookup, 'member_guide'), false);
    assert.equal(Object.hasOwn(revokedLookup, 'motd'), false);
    for (const route of routes) {
      const routePath = '/api/admin/' + route;
      await assert.rejects(call(routePath, signed(routePath)), { status: 403 });
    }
    await assert.rejects(claimAdminGrant(config, materials[0], noop.code), { status: 403 });
    service.db.prepare("UPDATE members SET standing = 'active' WHERE pseudonym_id = ?").run(ids[0]);
    assert.equal(cli('revoke-admin', ids[winner]).role, 'member');
    await assert.rejects(adminClient(config, materials[winner]).adminSetup(), { status: 403 });
    assert.throws(() => cli('revoke-admin', ids[0]));
    cli('grant-admin', ids[winner]);
    const lastAdminRace = await Promise.allSettled([admin.adminRevokeAdmin(ids[0]),
      adminClient(config, materials[winner]).adminRevokeAdmin(ids[winner])]);
    assert.equal(lastAdminRace.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(lastAdminRace.find(result => result.status === 'rejected').reason.status, 409);
    assert.equal(cli('list-admins').length, 1);
    const survivor = cli('list-admins')[0].pseudonym_id;
    await assert.rejects(adminClient(config, materials[ids.indexOf(survivor)]).adminRevokeAdmin(survivor), { status: 409 });
  } finally {
    if (service) { await new Promise(resolve => service.server.close(resolve)); service.db.close(); }
    await new Promise(resolve => probe.server.close(resolve));
    identities.forEach(identity => identity.seed.fill(0));
    materials.forEach(material => material.fill(0));
    rmSync(dataDir, { recursive: true, force: true });
  }

  // Pure onboarding-mode/bootstrap-invite guards + Day-0 bootstrap-invite flow.
  assert.deepEqual(parseOnboardingModeRequest({ onboarding_mode: 'invite-only' }), { onboarding_mode: 'invite-only' });
  assert.deepEqual(parseOnboardingModeRequest({ onboarding_mode: 'manual' }), { onboarding_mode: 'manual' });
  assert.throws(() => parseOnboardingModeRequest({ onboarding_mode: 'open' }), { status: 400 });
  decideBootstrapInvite({ activeAdminCount: 0 });
  assert.throws(() => decideBootstrapInvite({ activeAdminCount: 1 }), { status: 409 });

  const bootDir = mkdtempSync(join(tmpdir(), 'proxeny-boot-'));
  const bootProbe = await listen(0, async (req, res, path) => {
    if (path === '/v1/manifest') return send(res, { D, active_epoch: null });
    return send(res, {});
  });
  let bootService;
  const founderEntropy = randomBytes(16);
  try {
    bootService = await startStewards({
      port: 0, dataDir: bootDir, D, clientOrigin: 'https://society.example',
      coordinatorUrl: bootProbe.url, autoSealIntervalSeconds: 0,
    });
    const bootCli = (...args) => JSON.parse(execFileSync(
      process.execPath, ['stewards/server.mjs', args[0], '--data-dir', bootDir, ...args.slice(1)],
      { encoding: 'utf8' },
    ));
    const minted = bootCli('bootstrap-invite', 'Founder');
    assert.equal(minted.label, 'Founder');
    assert.equal(minted.url, 'https://society.example/#invite=' + minted.code);
    const bootConfig = { deploymentId: D, directoryUrl: bootService.url };
    const claimed = await claimInvite(bootConfig, founderEntropy, minted.code);
    assert.equal(claimed.standing, 'active');
    assert.equal(claimed.role, 'admin');
    const verified = await lookupMember(bootConfig, founderEntropy);
    assert.equal(verified.role, 'admin');
    assert.equal(verified.standing, 'active');
    assert.throws(() => bootCli('bootstrap-invite', 'Second'));
  } finally {
    if (bootService) { await new Promise(resolve => bootService.server.close(resolve)); bootService.db.close(); }
    await new Promise(resolve => bootProbe.server.close(resolve));
    founderEntropy.fill(0);
    rmSync(bootDir, { recursive: true, force: true });
  }
}
// Pure QR business-card onboarding & CSV print export helpers.
{
  const {
    classifyPasskeyFailure, detectInAppBrowser, InAppBrowserKind, inAppBrowserLabel,
    nextStepAfterQuickUnlock, onboardingProgress, OnboardingStep, formatInviteCsv,
    PasskeyFailureKind, recoveryKeyFilename,
  } = await import('../pwa/onboarding.mjs');
  const safariIos = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1';
  const chromeIos = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1';
  const webviewIos = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148';
  assert.equal(detectInAppBrowser({ userAgent: safariIos }), InAppBrowserKind.None);
  assert.equal(detectInAppBrowser({ userAgent: chromeIos }), InAppBrowserKind.None);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos, standalone: true }), InAppBrowserKind.None);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos, matchStandalone: true }), InAppBrowserKind.None);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos }), InAppBrowserKind.IosWebView);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' Instagram 350.0' }), InAppBrowserKind.Instagram);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' FBAN/FBIOS' }), InAppBrowserKind.Facebook);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' Signal/7.0' }), InAppBrowserKind.Signal);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' WhatsApp/2.24' }), InAppBrowserKind.WhatsApp);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' Twitter for iPhone' }), InAppBrowserKind.X);
  assert.equal(detectInAppBrowser({ userAgent: webviewIos + ' LinkedInApp' }), InAppBrowserKind.LinkedIn);
  assert.equal(inAppBrowserLabel(InAppBrowserKind.Signal), 'Signal');
  assert.equal(inAppBrowserLabel(InAppBrowserKind.IosWebView), 'an in-app browser');
  assert.equal(inAppBrowserLabel(InAppBrowserKind.None), '');

  assert.equal(onboardingProgress(OnboardingStep.Inactive).index, 0);
  assert.equal(onboardingProgress(OnboardingStep.Welcome).index, 1);
  assert.equal(onboardingProgress(OnboardingStep.Backup).index, 2);
  assert.equal(onboardingProgress(OnboardingStep.QuickUnlock).index, 3);
  assert.equal(onboardingProgress(OnboardingStep.Activating).index, 4);
  assert.equal(onboardingProgress(OnboardingStep.Handle).index, 4);

  assert.equal(nextStepAfterQuickUnlock({ sealed: false, hasActiveHandle: false }), OnboardingStep.Activating);
  assert.equal(nextStepAfterQuickUnlock({ sealed: true, hasActiveHandle: true }), OnboardingStep.Inactive);
  assert.equal(nextStepAfterQuickUnlock({ sealed: true, hasActiveHandle: false }), OnboardingStep.Handle);

  const csv = formatInviteCsv({
    batch_id: 'batch,"quoted"',
    expires_at: 1700000000,
    invites: [
      { url: 'https://example.org/#invite=' + 'ab'.repeat(16) },
      { code: 'cd'.repeat(16), url: 'https://example.org/?note=a,b#invite=' + 'cd'.repeat(16) },
    ],
  });
  const rows = csv.trim().split('\n');
  assert.equal(rows[0], 'card_number,code,url,batch_id,expires_at');
  assert.equal(rows[1], '1,' + 'ab'.repeat(16) + ',https://example.org/#invite=' + 'ab'.repeat(16) + ',"batch,""quoted""",2023-11-14T22:13:20.000Z');
  assert.equal(rows[2], '2,' + 'cd'.repeat(16) + ',"https://example.org/?note=a,b#invite=' + 'cd'.repeat(16) + '","batch,""quoted""",2023-11-14T22:13:20.000Z');

  assert.equal(recoveryKeyFilename('Community PoC'), 'community-poc-recovery-key.txt');
  assert.equal(recoveryKeyFilename(''), 'community-recovery-key.txt');
  assert.equal(recoveryKeyFilename('!!!'), 'community-recovery-key.txt');
  assert.equal(recoveryKeyFilename('  Civic Jobs & Mutual Aid Network 2026!!! '), 'civic-jobs-mutual-aid-network-2026-recovery-key.txt');
  assert.equal(recoveryKeyFilename('a'.repeat(50) + '---tail'), 'a'.repeat(40) + '-recovery-key.txt');

  assert.equal(classifyPasskeyFailure({ stalled: true }).kind, PasskeyFailureKind.Stalled);
  assert.equal(classifyPasskeyFailure({ errorName: 'NotAllowedError' }).kind, PasskeyFailureKind.Cancelled);
  assert.equal(classifyPasskeyFailure({ errorName: 'AbortError' }).kind, PasskeyFailureKind.Cancelled);
  assert.deepEqual(
    classifyPasskeyFailure({ errorMessage: 'Missing WebAuthn PRF support' }),
    { kind: PasskeyFailureKind.PrfUnsupported, message: 'Missing WebAuthn PRF support' },
  );
  assert.equal(classifyPasskeyFailure({ errorMessage: 'Unexpected error' }).kind, PasskeyFailureKind.Other);
}
// Feature-flagged Jobs & Blind Talent Pool pure core + reveal packet.
{
  const {
    Availability, ExperienceBand, filterJobCards, formatRevealPacket, JobCardKind,
    JobStatus, JobVisibility, parseJobPayload, parseRevealPacket, parseSkills, WorkType,
  } = await import('../sdk/jobs.mjs');

  assert.deepEqual(parseSkills(' Python,  Polling , SQL , python '), ['python', 'polling', 'sql']);
  assert.throws(() => parseSkills(''));
  assert.throws(() => parseSkills(' , '));
  assert.throws(() => parseSkills('x'.repeat(33)));
  assert.throws(() => parseSkills(Array.from({ length: 13 }, (_, i) => 's' + i)));

  const talentJob = parseJobPayload({
    v: 1,
    kind: JobCardKind.Talent,
    track: 'Data & Tech',
    experience: ExperienceBand.Senior,
    work_type: WorkType.FullTime,
    location: 'Remote (US)',
    skills: ['python', 'polling'],
    status: JobStatus.Open,
    availability: Availability.Active,
  });
  assert.equal(talentJob.kind, JobCardKind.Talent);
  assert.throws(() => parseJobPayload({ ...talentJob, track: 'Unknown' }));
  assert.throws(() => parseJobPayload({ ...talentJob, status: JobStatus.Filled }));
  assert.throws(() => parseJobPayload({ ...talentJob, compensation: '$150k' }));

  const roleJob = parseJobPayload({
    v: 1,
    kind: JobCardKind.Role,
    track: 'Legal',
    experience: ExperienceBand.Mid,
    work_type: WorkType.Contract,
    location: 'Washington, DC',
    skills: 'campaign finance, compliance',
    status: JobStatus.Open,
    compensation: '$130k',
  });
  assert.equal(roleJob.kind, JobCardKind.Role);
  assert.equal(roleJob.compensation, '$130k');
  assert.throws(() => parseJobPayload({ ...roleJob, availability: Availability.Active }));
  assert.throws(() => parseJobPayload({ ...roleJob, status: JobStatus.Paused }));

  const talentPost = { post_id: '01'.repeat(16), title: 'Senior Data Lead', body: 'Survey models', job: talentJob, author: null };
  const pausedTalent = { post_id: '02'.repeat(16), title: 'Paused Analyst', body: 'SQL models', job: { ...talentJob, status: JobStatus.Paused }, author: null };
  const rolePost = { post_id: '03'.repeat(16), title: 'Voting Rights Counsel', body: 'State litigation', job: roleJob, author: { handle: 'harbor-oak' } };
  const regularPost = { post_id: '04'.repeat(16), title: 'General Thread', body: 'Hello' };

  assert.equal(filterJobCards([talentPost, pausedTalent, rolePost, regularPost], { kind: JobCardKind.Talent }).length, 1);
  assert.equal(filterJobCards([talentPost, pausedTalent, rolePost], {
    kind: JobCardKind.Talent, visibility: JobVisibility.IncludeClosed,
  }).length, 2);
  assert.equal(filterJobCards([talentPost, rolePost], {
    kind: JobCardKind.Talent, track: 'Data & Tech', query: 'polling remote',
  }).length, 1);
  assert.equal(filterJobCards([talentPost, rolePost], {
    kind: JobCardKind.Talent, query: 'litigation',
  }).length, 0);

  assert.equal(formatRevealPacket({ contact: ' @alice on Signal ' }), '@alice on Signal');
  assert.deepEqual(parseRevealPacket('@alice on Signal'), {
    name: '', contact: '@alice on Signal', resume: '', structured: false,
  });
  const packetText = formatRevealPacket({
    name: 'Jordan Smith',
    contact: '@jordan.signal',
    resume: '8 yrs campaign data engineering\nhttps://example.invalid/cv',
  });
  assert.deepEqual(parseRevealPacket(packetText), {
    name: 'Jordan Smith',
    contact: '@jordan.signal',
    resume: '8 yrs campaign data engineering\nhttps://example.invalid/cv',
    structured: true,
  });
}
// Link policy config parsing and pure link analyzer / tracking-parameter cleaner.
{
  const { LinkPolicy, parseCommunityConfig } = await import('../sdk/config.mjs');
  const {
    assertLinksAllowed, cleanTrackingParamsInText, ComposerLinkStatus, findLinks,
    inspectComposerFields, inspectComposerLinks, LinkFlag, LinkSurface,
  } = await import('../sdk/links.mjs');
  const sdk = await import('../sdk/index.mjs');
  for (const name of [
    'LinkPolicy', 'LinkSurface', 'LinkFlag', 'ComposerLinkStatus',
    'findLinks', 'cleanTrackingParamsInText', 'inspectComposerFields',
    'inspectComposerLinks', 'assertLinksAllowed',
  ]) {
    assert.notEqual(sdk[name], undefined, name);
  }

  const baseConfig = JSON.parse(readFileSync(new URL('../pwa/community.json', import.meta.url), 'utf8'));
  const { links: _omitted, ...withoutLinks } = baseConfig;
  assert.equal(parseCommunityConfig(withoutLinks).links, LinkPolicy.Plain);
  assert.equal(parseCommunityConfig({ ...withoutLinks, links: 'plain' }).links, LinkPolicy.Plain);
  assert.equal(parseCommunityConfig({ ...withoutLinks, links: 'disallow' }).links, LinkPolicy.Disallow);
  for (const invalidLinks of ['allow', 'auto', '', null, 123, true]) {
    assert.throws(() => parseCommunityConfig({ ...withoutLinks, links: invalidLinks }));
  }

  // No false positives on ordinary prose, versions, filenames, handles, or paths.
  assert.deepEqual(
    findLinks('Discussing node.js v1.2.3 (e.g. @iron-harbor in docs/readme) and foo/bar.'),
    [],
  );

  // Explicit schemes, scheme-less www., balanced vs. unbalanced delimiters, trailing punctuation, and IP literals.
  const prose = 'See (https://en.wikipedia.org/wiki/Foo_(bar)), [http://192.0.2.10:8080/status?ok=1], and www.example.org/docs!';
  const detected = findLinks(prose);
  assert.equal(detected.length, 3);
  assert.deepEqual(
    detected.map(item => item.raw),
    [
      'https://en.wikipedia.org/wiki/Foo_(bar)',
      'http://192.0.2.10:8080/status?ok=1',
      'www.example.org/docs',
    ],
  );
  assert.equal(detected[0].host, 'en.wikipedia.org');
  assert.equal(detected[1].host, '192.0.2.10');
  assert.equal(detected[2].href, 'https://www.example.org/docs');

  // Tracking-parameter cleanup preserves functional query parameters, fragments, and surrounding text.
  const dirtyText = [
    'Video: https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=share123&feature=share#t=10',
    'IG: https://www.instagram.com/p/ABC123/?img_index=2&igsh=sharer99',
    'X: https://x.com/user/status/42?s=20&t=tok123',
    'Substack: https://writer.substack.com/p/post?r=reader1&triedRedirect=true',
    'Spotify: https://open.spotify.com/track/123?si=abc',
    'Reddit: https://www.reddit.com/r/privacy/comments/1/x/?share_id=xyz&rdt=9',
    'LinkedIn: https://www.linkedin.com/in/someone/?lipi=abc&trk=xyz',
    'Docs: https://docs.google.com/document/d/123/edit?usp=sharing',
    'NYT: https://www.nytimes.com/2026/01/01/news.html?unlocked_article_code=keepme&smid=url-share',
    'Bare: https://example.com?utm_source=newsletter&fbclid=fb1&gclid=g1',
    'WWW: www.example.org?utm_medium=social',
  ].join('\n');
  const cleaned = cleanTrackingParamsInText(dirtyText);
  assert.equal(cleaned.cleanedUrlCount, 11);
  assert.equal(cleaned.removedCount, 18);
  assert.equal(
    cleaned.text,
    [
      'Video: https://www.youtube.com/watch?v=dQw4w9WgXcQ#t=10',
      'IG: https://www.instagram.com/p/ABC123/?img_index=2',
      'X: https://x.com/user/status/42',
      'Substack: https://writer.substack.com/p/post',
      'Spotify: https://open.spotify.com/track/123',
      'Reddit: https://www.reddit.com/r/privacy/comments/1/x/',
      'LinkedIn: https://www.linkedin.com/in/someone/',
      'Docs: https://docs.google.com/document/d/123/edit',
      'NYT: https://www.nytimes.com/2026/01/01/news.html?unlocked_article_code=keepme',
      'Bare: https://example.com',
      'WWW: www.example.org',
    ].join('\n'),
  );
  assert.deepEqual(cleanTrackingParamsInText('Plain text only'), {
    text: 'Plain text only',
    removedCount: 0,
    cleanedUrlCount: 0,
  });

  // Composer inspection & policy enforcement across Board and Message surfaces.
  assert.equal(
    inspectComposerLinks({ text: 'No links here', policy: LinkPolicy.Plain, surface: LinkSurface.Board }).status,
    ComposerLinkStatus.Clear,
  );
  assert.equal(
    inspectComposerLinks({ text: 'No links here', policy: LinkPolicy.Disallow, surface: LinkSurface.Board }).status,
    ComposerLinkStatus.Clear,
  );

  const riskyInspect = inspectComposerFields({
    fields: ['Check https://docs.google.com/document/d/1?usp=sharing and https://bit.ly/abc'],
    policy: LinkPolicy.Plain,
    surface: LinkSurface.Board,
  });
  assert.equal(riskyInspect.status, ComposerLinkStatus.Warn);
  assert.equal(riskyInspect.removableParamCount, 1);
  assert.deepEqual(
    [...riskyInspect.flags].sort(),
    [LinkFlag.IdentityLeakingHost, LinkFlag.TrackingParams, LinkFlag.UrlShortener].sort(),
  );
  assert.match(riskyInspect.message, /not clickable/u);

  const messagePlain = inspectComposerFields({
    fields: ['Look at https://example.org/notes'],
    policy: LinkPolicy.Plain,
    surface: LinkSurface.Message,
  });
  assert.equal(messagePlain.status, ComposerLinkStatus.Warn);
  assert.equal(messagePlain.removableParamCount, 0);
  assert.match(messagePlain.message, /in messages/u);

  const blockedBoardTitle = inspectComposerFields({
    fields: ['See https://example.org', 'Plain body'],
    policy: LinkPolicy.Disallow,
    surface: LinkSurface.Board,
  });
  assert.equal(blockedBoardTitle.status, ComposerLinkStatus.Blocked);
  assert.throws(
    () => assertLinksAllowed({ fields: ['See https://example.org', 'Plain body'], policy: LinkPolicy.Disallow, surface: LinkSurface.Board }),
    /Links are disabled on boards/u,
  );

  // Messages continue to warn rather than block even when board links are disallowed.
  const messageUnderDisallow = assertLinksAllowed({
    fields: ['Resume: https://example.org/cv?utm_source=dm'],
    policy: LinkPolicy.Disallow,
    surface: LinkSurface.Message,
  });
  assert.equal(messageUnderDisallow.status, ComposerLinkStatus.Warn);
  assert.equal(messageUnderDisallow.removableParamCount, 1);

  // Static IANA TLD list + all scheme:// URIs + bare domains with prose/file-extension guards.
  const { IANA_TLDS, isIanaTld } = await import('../sdk/tlds.mjs');
  assert(IANA_TLDS.size > 1000);
  assert.equal(isIanaTld('com'), true);
  assert.equal(isIanaTld('coffee'), true);
  assert.equal(isIanaTld('js'), false);
  assert.equal(isIanaTld('notatld'), false);

  for (const nonHttp of [
    'ftp://www.google.com',
    'tg://resolve?domain=test',
    'sgnl://addstickers/?pack_id=1',
    'file:///etc/hosts',
  ]) {
    const found = findLinks('Check ' + nonHttp + ' now');
    assert.equal(found.length, 1, nonHttp);
    assert.equal(found[0].raw, nonHttp);
    const withUtm = nonHttp + (nonHttp.includes('?') ? '&' : '?') + 'utm_source=x';
    assert.deepEqual(cleanTrackingParamsInText(withUtm), {
      text: withUtm,
      removedCount: 0,
      cleanedUrlCount: 0,
    });
    assert.throws(
      () => assertLinksAllowed({ fields: [nonHttp], policy: LinkPolicy.Disallow, surface: LinkSurface.Board }),
      /Links are disabled on boards/u,
    );
  }

  for (const bare of [
    'google.com',
    'Google.com',
    'proxeny.net',
    'bit.ly/abc',
    'docs.google.com/document/d/1?usp=sharing',
    'notion.so',
    'youtu.be/abc?si=share1',
    'bbc.co.uk',
    'shop.coffee',
  ]) {
    const found = findLinks('Visit ' + bare + '.');
    assert.equal(found.length, 1, bare);
    assert.equal(found[0].raw, bare);
    assert.throws(
      () => assertLinksAllowed({ fields: [bare], policy: LinkPolicy.Disallow, surface: LinkSurface.Board }),
      /Links are disabled on boards/u,
    );
  }
  assert.equal(
    cleanTrackingParamsInText('Read docs.google.com/document/d/1?usp=sharing and youtu.be/abc?si=share1').text,
    'Read docs.google.com/document/d/1 and youtu.be/abc',
  );

  // Zero false positives on filenames, capitalized prose typos, English ccTLDs without paths, and emails.
  for (const safeProse of [
    'README.md',
    'main.rs',
    'script.py',
    'deploy.sh',
    'archive.zip',
    'clip.mov',
    'node.js',
    'index.html',
    'v1.2.3',
    'e.g.',
    'Agreed.It',
    'Done.Now',
    'Hello.World',
    'Dr.Love',
    'worked.in',
    'end.it',
    'tell.me',
    'alice@google.com',
    'john.lee@gmail.com',
  ]) {
    assert.deepEqual(findLinks('Note: ' + safeProse + ' works'), [], safeProse);
  }
  // Pure guide/copy validation and build-time branding chrome checks.
  const {
    GuideBlockKind, parseFrontDoor, parseMemberGuide, parseMotd, parseCommunityCopyUpdate,
    parseGuideBlocks, motdDismissalKey, DEFAULT_GUIDE_TITLE, MAX_MOTD,
  } = await import('../sdk/guide.mjs');
  const { applyBrandingToChrome } = await import('../scripts/build.mjs');

  assert.deepEqual(parseFrontDoor({ welcome_heading: '  Hello \r\n', welcome_body: 'Line 1\r\nLine 2' }), {
    welcome_heading: 'Hello',
    welcome_body: 'Line 1\nLine 2',
    invite_only_note: '',
  });
  assert.deepEqual(parseMemberGuide({ title: '  ', body: '## Rules\n- One\n- Two\n\nClose.' }), {
    title: DEFAULT_GUIDE_TITLE,
    body: '## Rules\n- One\n- Two\n\nClose.',
  });
  assert.equal(parseMotd('  Notice  '), 'Notice');
  assert.throws(() => parseMotd('x'.repeat(MAX_MOTD + 1)), /exceeds maximum length/u);
  assert.throws(() => parseFrontDoor({ welcome_heading: 'bad\nnewline' }), /Invalid welcome heading/u);
  assert.throws(() => parseMemberGuide({ body: 'bad\x07bell' }), /Invalid guide body/u);
  assert.throws(() => parseCommunityCopyUpdate({ front_door: {}, member_guide: {}, motd: '', extra: 1 }), /Unknown/u);

  assert.deepEqual(parseGuideBlocks('## Heading\n\nFirst para\nline 2\n\n- Alpha\n- Beta\n\nFinal para'), [
    { kind: GuideBlockKind.Heading, text: 'Heading' },
    { kind: GuideBlockKind.Paragraph, text: 'First para\nline 2' },
    { kind: GuideBlockKind.List, items: ['Alpha', 'Beta'] },
    { kind: GuideBlockKind.Paragraph, text: 'Final para' },
  ]);

  const motdKey1 = motdDismissalKey(D, 'Notice A');
  const motdKey2 = motdDismissalKey(D, 'Notice B');
  assert.notEqual(motdKey1, motdKey2);
  assert.throws(() => motdDismissalKey(D, '   '), /Empty MOTD/u);

  const branded = applyBrandingToChrome({
    indexHtml: '<meta name="apple-mobile-web-app-title" content="Proxeny"><title>Member · Proxeny</title>',
    manifestText: JSON.stringify({ name: 'Proxeny Membership', short_name: 'Proxeny' }),
    communityName: 'Civic & Guild <Test>',
  });
  assert(branded.indexHtml.includes('<title>Civic &amp; Guild &lt;Test&gt;</title>'));
  assert(branded.indexHtml.includes('<meta name="apple-mobile-web-app-title" content="Civic &amp; Guild &lt;Test&gt;">'));
  const parsedManifest = JSON.parse(branded.manifestText);
  assert.equal(parsedManifest.name, 'Civic & Guild <Test>');
  assert.equal(parsedManifest.short_name, 'Civic & Guild <Test>');

  const sampleAuthPubkey = publicKey(randomBytes(32));
  const authQr = authPubkeyQrSvg(sampleAuthPubkey);
  assert(authQr.startsWith('<svg ') && authQr.includes('aria-label="Onboarding public key QR code"'));
  for (const invalidKey of ['', 'bad', '00'.repeat(32), sampleAuthPubkey.toUpperCase()]) {
    assert.throws(() => authPubkeyQrSvg(invalidKey), /Invalid onboarding public key/u);
  }

  assert.deepEqual(parseScannedAuthPubkey(sampleAuthPubkey), {
    status: ScannedPubkeyStatus.Valid,
    pubkey: sampleAuthPubkey,
  });
  assert.deepEqual(parseScannedAuthPubkey('  ' + sampleAuthPubkey.toUpperCase() + '\n'), {
    status: ScannedPubkeyStatus.Valid,
    pubkey: sampleAuthPubkey,
  });
  assert.deepEqual(parseScannedAuthPubkey('https://example.org/#register=' + sampleAuthPubkey), {
    status: ScannedPubkeyStatus.Valid,
    pubkey: sampleAuthPubkey,
  });
  for (const badScan of [
    null,
    '',
    '   ',
    'bad',
    '00'.repeat(32),
    'https://example.org/#invite=' + 'ab'.repeat(16),
    'https://example.org/#register=bad',
  ]) {
    assert.equal(parseScannedAuthPubkey(badScan).status, ScannedPubkeyStatus.Invalid);
  }

  const qr = qrcode(0, 'M');
  qr.addData(sampleAuthPubkey, 'Byte');
  qr.make();
  const modules = qr.getModuleCount();
  const quiet = 4;
  const pxPerModule = 4;
  const imgSize = (modules + quiet * 2) * pxPerModule;
  const rgba = new Uint8ClampedArray(imgSize * imgSize * 4);
  rgba.fill(255);
  for (let my = 0; my < modules; my++) {
    for (let mx = 0; mx < modules; mx++) {
      if (!qr.isDark(my, mx)) continue;
      for (let dy = 0; dy < pxPerModule; dy++) {
        for (let dx = 0; dx < pxPerModule; dx++) {
          const px = (mx + quiet) * pxPerModule + dx;
          const py = (my + quiet) * pxPerModule + dy;
          const offset = (py * imgSize + px) * 4;
          rgba[offset] = 0;
          rgba[offset + 1] = 0;
          rgba[offset + 2] = 0;
          rgba[offset + 3] = 255;
        }
      }
    }
  }
  const decodedPayload = decodeQrText(rgba, imgSize, imgSize);
  assert.equal(decodedPayload, sampleAuthPubkey);
  assert.deepEqual(parseScannedAuthPubkey(decodedPayload), {
    status: ScannedPubkeyStatus.Valid,
    pubkey: sampleAuthPubkey,
  });
  const blankRgba = new Uint8ClampedArray(64 * 64 * 4).fill(255);
  assert.equal(decodeQrText(blankRgba, 64, 64), null);
  assert.throws(() => decodeQrText(blankRgba, 32, 32), /Invalid RGBA buffer length/u);
}
console.log('Community admin decisions, CLI, signature binding, CORS, single-use grants and durable role/nonce guards passed');
