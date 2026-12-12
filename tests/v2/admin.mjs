import assert from 'node:assert/strict';
import test from 'node:test';
import { hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import * as sdk from '../../sdk/v2/index.mjs';
import {
  buildNextModeratorRoster,
  computeDirectAdmitSas,
  deriveAdminSigningActor,
  deriveAdminSigningKeypairs,
  deriveModeratorSigningKeypairs,
  encodeDirectAdmitChallenge,
  encodeDirectAdmitConfirm,
  encodeDirectAdmitQr,
  formatV2InviteCsv,
  ModeratorRosterOp,
  parseDirectAdmitChallenge,
  parseDirectAdmitConfirm,
  parseScannedQrPayload,
  resolvePersonaModeratorStatus,
  ScannedQrKind,
} from '../../pwa/v2/admin.mjs';
import { selectUnwrappedPeerClaims } from '../../pwa/v2/rollover.mjs';
import { d, fill, inputs } from './fixtures.mjs';

test('admin hybrid key matching, Direct-Admit QR parsing, 6-digit SAS, and CSV export fail closed', () => {
  const entropy = hexToBytes(inputs.entropy);
  const otherEntropy = fill(16, 77);
  const keys = deriveAdminSigningKeypairs(entropy, d);
  const otherKeys = deriveAdminSigningKeypairs(otherEntropy, d);

  const adminSet = {
    threshold_m: '1',
    members: [
      { signing: { ed25519: otherKeys.ed25519PkHex, mldsa65: otherKeys.mldsa65PkHex } },
      { signing: { ed25519: keys.ed25519PkHex, mldsa65: keys.mldsa65PkHex } },
    ],
  };

  // Exact match on BOTH hybrid halves succeeds and returns index 1.
  const matched = deriveAdminSigningActor({ entropy, deploymentId: d, adminSet });
  assert.equal(matched.isAdmin, true);
  assert.equal(matched.index, 1);
  assert.equal(matched.actor.index, 1);

  // Negative 1: Matching ONLY Ed25519 while ML-DSA-65 differs MUST fail closed!
  const partialAdminSet = {
    threshold_m: '1',
    members: [
      { signing: { ed25519: keys.ed25519PkHex, mldsa65: otherKeys.mldsa65PkHex } },
    ],
  };
  assert.equal(deriveAdminSigningActor({ entropy, deploymentId: d, adminSet: partialAdminSet }).isAdmin, false);

  // Negative 2: Non-admin entropy MUST fail closed.
  assert.equal(deriveAdminSigningActor({ entropy: fill(16, 99), deploymentId: d, adminSet }).isAdmin, false);

  // Direct-Admit QR encode/parse + 6-digit SAS verification.
  const kem = xwing.keygen(fill(32, 55));
  const dirId = '12345678901234567890';
  const qrText = encodeDirectAdmitQr({ deploymentId: d, directoryId: dirId, publicKey: kem.publicKey });

  const parsedDirect = parseScannedQrPayload(qrText, d);
  assert.equal(parsedDirect.kind, ScannedQrKind.DirectAdmit);
  assert.equal(parsedDirect.directoryId, dirId);
  assert.deepEqual(parsedDirect.publicKey, kem.publicKey);

  // Bare decimal directory ID parses cleanly.
  const parsedDir = parseScannedQrPayload(`  ${dirId}  `, d);
  assert.equal(parsedDir.kind, ScannedQrKind.DirectoryId);
  assert.equal(parsedDir.directoryId, dirId);

  // Negative 3: Cross-deployment Direct-Admit QR MUST fail closed!
  const wrongDep = parseScannedQrPayload(qrText, 'other-community');
  assert.equal(wrongDep.kind, ScannedQrKind.Invalid);

  // Negative 4: Zero directory ID, bad JSON, and truncated KEM key MUST fail closed!
  assert.equal(parseScannedQrPayload('0', d).kind, ScannedQrKind.Invalid);
  assert.equal(parseScannedQrPayload('{bad-json', d).kind, ScannedQrKind.Invalid);
  assert.equal(
    parseScannedQrPayload(JSON.stringify({ v: 2, kind: 'direct_admit', d, dir: dirId, pk: 'AAAA' }), d).kind,
    ScannedQrKind.Invalid,
  );

  // 6-digit SAS matches SDK qrSas6Digit exactly (zero-padded to 6 chars).
  const adminNonce = fill(16, 9);
  const sas = computeDirectAdmitSas({ deploymentId: d, directoryId: dirId, publicKey: kem.publicKey, adminNonce });
  assert.match(sas, /^\d{6}$/u);
  assert.equal(sas, String(sdk.qrSas6Digit(d, BigInt(dirId), kem.publicKey, adminNonce)).padStart(6, '0'));

  // RFC-4180 CSV escaping for printable invite batches.
  const csv = formatV2InviteCsv([
    {
      directoryId: dirId,
      code: 'ab'.repeat(16),
      url: 'https://example.org/?v2=1#invite=xyz',
      cert: { e_mint: '1', valid_epochs: '2' },
    },
    {
      directoryId: '999',
      code: 'cd'.repeat(16),
      url: 'https://example.org/?v2=1#invite="quoted,url"',
      cert: { e_mint: '1', valid_epochs: '2' },
    },
  ]);
  const lines = csv.trim().split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[0], 'card_number,directory_id,code,url,mint_epoch,valid_epochs');
  assert.ok(lines[2].includes('"https://example.org/?v2=1#invite=""quoted,url"""'));
});

test('JS createBearerInvite and claimInviteAndAck match Rust/WASM BearerInvite verification end-to-end', async () => {
  const { boardKey, e, genesis, admin } = await import('./fixtures.mjs');
  const memberEntropy = fill(16, 88);
  let storedInvite = null;
  let claimedPayload = null;
  let ackedPayload = null;

  const mockTransport = {
    async createInvite(body) {
      storedInvite = body;
      return { ok: true };
    },
    async claimInvite(_ep, body) {
      claimedPayload = body;
      return { wrapped_board_key: storedInvite.wrapped_board_key, e_mint: storedInvite.e_mint };
    },
    async ackInvite(_ep, body) {
      ackedPayload = body;
      return { ok: true };
    },
  };

  // Admin mints a blank bearer invite with NO directoryId known yet.
  const minted = await sdk.createBearerInvite({
    transport: mockTransport,
    deploymentId: d,
    epoch: e,
    admin: { index: 0, ed25519: admin.secret.ed25519, mldsa65: admin.secret.mldsa65 },
    boardKey,
    validEpochs: 2,
  });
  assert.equal(minted.cert.admit_kind, String(sdk.AdmitKind.BearerInvite));
  assert.equal(minted.cert.directory_id_hash, undefined);
  assert.ok(storedInvite);
  assert.equal(typeof storedInvite.valid_epochs, 'number');

  // Member redeems the blank bearer invite with their own freshly generated entropy.
  const mockState = {
    deploymentId: d,
    verifyEpochBoardKey: () => {},
  };
  const claimed = await sdk.claimInviteAndAck({
    transport: mockTransport,
    state: mockState,
    epoch: e,
    code: minted.code,
    cert: minted.cert,
    entropy: memberEntropy,
  });
  assert.deepEqual(claimed.boardKey, boardKey);
  assert.equal(claimed.mintEpoch, e);
  assert.ok(ackedPayload);

  // Now verify the exact wire cert emitted by JS against the compiled Rust WASM V2ClientState!
  const wasmState = sdk.V2ClientState.fromGenesis(genesis);
  const certBytes = sdk.canonical(claimedPayload.cert);
  const leaf = {
    class: sdk.StateLeafClass.Admission,
    header: new sdk.LeafHeader(wasmState.treeSize, wasmState.typeHeads),
    admitKind: sdk.AdmitKind.BearerInvite,
    directoryId: BigInt(claimedPayload.cert.directory_id_hash),
    certDigest: hexToBytes(sdk.digest(certBytes)),
  };
  const rawLeaf = sdk.encodeStateLeaf(leaf);
  const nextState = wasmState.applyLeaf(leaf, rawLeaf, {
    blobs: new Map([[sdk.digest(certBytes), certBytes]]),
    aux_json: null,
  });
  assert.ok(nextState.directory.includes(BigInt(claimedPayload.cert.directory_id_hash)));
  // Replaying the same bearer cert for a second directory ID fails in WASM too!
  const otherDir = BigInt(claimedPayload.cert.directory_id_hash) + 1n;
  const bearerSeed = sdk.deriveBearerClaimSeed(d, minted.code);
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const { bytesToHex } = await import('@noble/hashes/utils.js');
  const replayCert = {
    ...claimedPayload.cert,
    directory_id_hash: String(otherDir),
    bearer_sig: bytesToHex(ed25519.sign(
      sdk.canonical(sdk.bearerClaimSigPreimage(d, minted.codeHash, otherDir, e, 2)),
      bearerSeed,
    )),
  };
  const replayBytes = sdk.canonical(replayCert);
  const replayLeaf = {
    class: sdk.StateLeafClass.Admission,
    header: new sdk.LeafHeader(nextState.treeSize, nextState.typeHeads),
    admitKind: sdk.AdmitKind.BearerInvite,
    directoryId: otherDir,
    certDigest: hexToBytes(sdk.digest(replayBytes)),
  };
  assert.throws(
    () => nextState.applyLeaf(replayLeaf, sdk.encodeStateLeaf(replayLeaf), {
      blobs: new Map([[sdk.digest(replayBytes), replayBytes]]),
      aux_json: null,
    }),
    /Bearer invite already redeemed/,
  );
  nextState.free();
  wasmState.free();
});

test('ModAccept, SetModeratorRoster, and bound_moderator signing enforce fail-closed guards', async () => {
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const { bytesToHex } = await import('@noble/hashes/utils.js');
  const { e } = await import('./fixtures.mjs');

  const personaSeed = fill(32, 42);
  const rotatedPersonaSeed = fill(32, 43);
  const personaPkHex = bytesToHex(ed25519.getPublicKey(personaSeed)).toLowerCase();
  const personaHashHex = sdk.digest(ed25519.getPublicKey(personaSeed));
  const modKeys = deriveModeratorSigningKeypairs(personaSeed, d);
  const rotatedModKeys = deriveModeratorSigningKeypairs(rotatedPersonaSeed, d);
  // Rotating to a fresh personaSeed MUST derive a fresh unlinkable moderator signing keypair.
  assert.notEqual(modKeys.ed25519PkHex, rotatedModKeys.ed25519PkHex);
  assert.notEqual(modKeys.mldsa65PkHex, rotatedModKeys.mldsa65PkHex);
  assert.throws(() => deriveModeratorSigningKeypairs(fill(16, 41), d), /32-byte personaSeed/u);

  // 1. submitModAccept produces verifiable Ed25519 persona_sig + hybrid moderator signature.
  let modAcceptBody = null;
  const mockTransport = {
    async submitModAccept(body) {
      modAcceptBody = body;
      return { log_seq: '10' };
    },
    async submitModeration(body) {
      return { log_seq: '11', body };
    },
  };
  const mockState = { deploymentId: d };
  const acceptRes = await sdk.submitModAccept({
    transport: mockTransport,
    state: mockState,
    personaSeed,
    moderator: modKeys,
  });
  assert.equal(acceptRes.personaPkHex, personaPkHex);
  assert.equal(modAcceptBody.persona_pk, personaPkHex);
  assert.equal(modAcceptBody.keys.ed25519, modKeys.ed25519PkHex);
  assert.equal(modAcceptBody.keys.mldsa65, modKeys.mldsa65PkHex);
  const preimage = sdk.modAcceptSigPreimage(d, hexToBytes(personaHashHex), hexToBytes(sdk.hashValue(modAcceptBody.keys)));
  assert.equal(
    sdk.verifyEd25519StrictBytes(hexToBytes(personaPkHex), sdk.canonical(preimage), hexToBytes(modAcceptBody.persona_sig)),
    true,
  );
  assert.equal(
    sdk.verifyEd25519StrictBytes(hexToBytes(modKeys.ed25519PkHex), sdk.canonical(preimage), hexToBytes(modAcceptBody.signatures.ed25519)),
    true,
  );

  // 2. resolvePersonaModeratorStatus checks sha256(persona_pk) against acceptedModerators & activeModerators.
  const stateWithAcceptedOnly = {
    acceptedModerators: new Map([[personaHashHex, modKeys.ed25519PkHex]]),
    activeModerators: new Map(),
  };
  const acceptedOnly = resolvePersonaModeratorStatus({
    protocolState: stateWithAcceptedOnly,
    personaPkHex,
  });
  assert.equal(acceptedOnly.isAccepted, true);
  assert.equal(acceptedOnly.isActive, false);
  assert.equal(acceptedOnly.acceptedModPkHex, modKeys.ed25519PkHex);

  const nextRoster = buildNextModeratorRoster({
    protocolState: stateWithAcceptedOnly,
    targetModPkHex: modKeys.ed25519PkHex,
    op: ModeratorRosterOp.Appoint,
  });
  assert.deepEqual(nextRoster, [modKeys.ed25519PkHex]);

  // Negative: cannot appoint a moderator who has not published ModAccept.
  assert.throws(
    () => buildNextModeratorRoster({
      protocolState: { acceptedModerators: new Map(), activeModerators: new Map() },
      targetModPkHex: modKeys.ed25519PkHex,
      op: ModeratorRosterOp.Appoint,
    }),
    /ModAccept/,
  );
  // Negative: invalid op or malformed key fails closed.
  assert.throws(
    () => buildNextModeratorRoster({
      protocolState: stateWithAcceptedOnly,
      targetModPkHex: modKeys.ed25519PkHex,
      op: 'invalid',
    }),
    /Unknown ModeratorRosterOp/,
  );
  assert.throws(
    () => buildNextModeratorRoster({
      protocolState: stateWithAcceptedOnly,
      targetModPkHex: 'not-hex',
      op: ModeratorRosterOp.Revoke,
    }),
    /32-byte lowercase hex/,
  );

  // Active moderator lookup & revoke.
  const stateWithActive = {
    acceptedModerators: new Map([[personaHashHex, modKeys.ed25519PkHex]]),
    activeModerators: new Map([[modKeys.ed25519PkHex, personaHashHex]]),
  };
  const activeStatus = resolvePersonaModeratorStatus({
    protocolState: stateWithActive,
    personaPkHex,
  });
  assert.equal(activeStatus.isAccepted, true);
  assert.equal(activeStatus.isActive, true);
  assert.deepEqual(
    buildNextModeratorRoster({
      protocolState: stateWithActive,
      targetModPkHex: modKeys.ed25519PkHex,
      op: ModeratorRosterOp.Revoke,
    }),
    [],
  );

  // 3. submitModeration with bound moderator signs with role 'bound_moderator' and emits ['moderator', pk, sig].
  const action = { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: 'aa'.repeat(32) };
  const modNonce = fill(16, 7);
  const modRes = await sdk.submitModeration({
    transport: mockTransport,
    state: mockState,
    action,
    moderator: modKeys,
    nonce: modNonce,
  });
  assert.equal(modRes.authorization[0], 'moderator');
  assert.equal(modRes.authorization[1], modKeys.ed25519PkHex);
  const expectedModMsg = sdk.moderationSigPreimage(
    d,
    e,
    sdk.ModerationKind.HideObject,
    'bound_moderator',
    hexToBytes(sdk.hashValue(action)),
    modNonce,
  );
  assert.equal(
    sdk.verifyEd25519StrictBytes(
      hexToBytes(modKeys.ed25519PkHex),
      sdk.canonical(expectedModMsg),
      hexToBytes(modRes.authorization[2].ed25519),
    ),
    true,
  );

  // Negative: passing neither or multiple moderation authorities throws.
  await assert.rejects(
    () => sdk.submitModeration({ transport: mockTransport, state: mockState, action }),
    /Expected exactly one moderation authority/,
  );
  await assert.rejects(
    () => sdk.submitModeration({
      transport: mockTransport,
      state: mockState,
      action,
      admin: { index: 0, ed25519: fill(32, 1), mldsa65: modKeys.mldsa65 },
      moderator: modKeys,
    }),
    /Expected exactly one moderation authority/,
  );
});

test('Direct-Admit member SAS challenge + confirmation receipt and peer wrap selector fail closed', async () => {
  const { admin, boardKey, e } = await import('./fixtures.mjs');
  const memberKem = xwing.keygen(fill(32, 61));
  const dirId = '9876543210987654321';
  const adminNonce = fill(16, 13);

  // Challenge round-trip and identical 6-digit SAS on both sides.
  const challengeText = encodeDirectAdmitChallenge({ deploymentId: d, adminNonce });
  const parsedChallenge = parseDirectAdmitChallenge(challengeText, d);
  assert.equal(parsedChallenge.ok, true);
  assert.deepEqual(parsedChallenge.adminNonce, adminNonce);
  const adminSas = computeDirectAdmitSas({ deploymentId: d, directoryId: dirId, publicKey: memberKem.publicKey, adminNonce });
  const memberSas = computeDirectAdmitSas({
    deploymentId: d,
    directoryId: dirId,
    publicKey: memberKem.publicKey,
    adminNonce: parsedChallenge.adminNonce,
  });
  assert.equal(memberSas, adminSas);

  // Negative challenge guards: wrong deployment, wrong nonce length.
  assert.equal(parseDirectAdmitChallenge(challengeText, 'other-deployment').ok, false);
  assert.equal(parseDirectAdmitChallenge(JSON.stringify({ v: 2, kind: 'direct_admit_challenge', d, n: 'abcd' }), d).ok, false);

  // Full Direct-Admit -> Confirm QR -> fetchDirectAdmit round-trip.
  let storedWrapBytes = null;
  const mockTransport = {
    async directAdmit(_ep, body) {
      storedWrapBytes = hexToBytes(body.wrapped_board_key);
      return { log_seq: '4' };
    },
    async fetchDirectAdmit(_ep, _hash) {
      return storedWrapBytes;
    },
  };
  const admitted = await sdk.directAdmit({
    transport: mockTransport,
    deploymentId: d,
    epoch: e,
    admin: { index: 0, ed25519: admin.secret.ed25519, mldsa65: admin.secret.mldsa65 },
    directoryId: BigInt(dirId),
    publicKey: memberKem.publicKey,
    boardKey,
    adminNonce,
    confirmedSas: adminSas,
    validEpochs: 2,
  });
  const confirmText = encodeDirectAdmitConfirm({ deploymentId: d, epoch: e, cert: admitted.cert });
  const parsedConfirm = parseDirectAdmitConfirm(confirmText, {
    expectedDeploymentId: d,
    expectedDirectoryId: dirId,
  });
  assert.equal(parsedConfirm.ok, true);
  assert.equal(parsedConfirm.epoch, String(e));

  const recoveredKey = await sdk.fetchDirectAdmit({
    transport: mockTransport,
    state: { deploymentId: d, verifyEpochBoardKey: () => {} },
    epoch: BigInt(parsedConfirm.epoch),
    cert: parsedConfirm.cert,
    keypair: memberKem,
  });
  assert.deepEqual(recoveredKey, boardKey);

  // Negative confirm guards: wrong deployment, wrong directory ID, wrong admit_kind, non-zero code_hash.
  assert.equal(parseDirectAdmitConfirm(confirmText, { expectedDeploymentId: 'other', expectedDirectoryId: dirId }).ok, false);
  assert.equal(parseDirectAdmitConfirm(confirmText, { expectedDeploymentId: d, expectedDirectoryId: '11111' }).ok, false);
  assert.equal(
    parseDirectAdmitConfirm(
      JSON.stringify({ v: 2, kind: 'direct_admit_confirm', d, e: String(e), cert: { ...admitted.cert, admit_kind: '0' } }),
      { expectedDeploymentId: d, expectedDirectoryId: dirId },
    ).ok,
    false,
  );
  assert.equal(
    parseDirectAdmitConfirm(
      JSON.stringify({ v: 2, kind: 'direct_admit_confirm', d, e: String(e), cert: { ...admitted.cert, code_hash_or_zero: '11'.repeat(32) } }),
      { expectedDeploymentId: d, expectedDirectoryId: dirId },
    ).ok,
    false,
  );

  // Peer key-wrap claim selector matches bitmap bits, excludes self, skips slot-1/other-epoch, caps at 3.
  const claims = new Map([
    [10n, { epoch: 2n, slot: 0 }],
    [12n, { epoch: 2n, slot: 0 }],
    [15n, { epoch: 2n, slot: 1 }], // secondary slot ignored
    [18n, { epoch: 2n, slot: 0 }],
    [20n, { epoch: 2n, slot: 0 }],
    [25n, { epoch: 2n, slot: 0 }],
    [30n, { epoch: 1n, slot: 0 }], // other epoch ignored
  ]);
  // Sorted slot-0 claims for epoch 2: [10n (bit 0), 12n (bit 1), 18n (bit 2), 20n (bit 3), 25n (bit 4)].
  // Mark bit 0 (10n) and bit 2 (18n) as already wrapped -> 0b00000101 = 5.
  const bitmap = new Uint8Array([0b00000101]);
  const selected = selectUnwrappedPeerClaims({
    protocolState: { claims },
    epoch: 2n,
    bitmapBytes: bitmap,
    excludeClaimSeq: 12n, // viewer's own claim
    maxCount: 3,
  });
  assert.deepEqual(selected, [20n, 25n]);

  // Suspended/banned claims MUST be excluded from peer wrap selection!
  const bannedPk = 'aa'.repeat(32);
  const claimsWithBan = new Map([
    [10n, { epoch: 2n, slot: 0, pk: '11'.repeat(32), tagNonce: 1n, tag: 100n }],
    [12n, { epoch: 2n, slot: 0, pk: bannedPk, tagNonce: 2n, tag: 200n }],
    [18n, { epoch: 2n, slot: 0, pk: '33'.repeat(32), tagNonce: 3n, tag: 300n }],
  ]);
  const selectedSkipBanned = selectUnwrappedPeerClaims({
    protocolState: { claims: claimsWithBan, globalBans: [[2n, 200n]] },
    epoch: 2n,
    bitmapBytes: new Uint8Array([0]),
    maxCount: 3,
  });
  assert.deepEqual(selectedSkipBanned, [10n, 18n]);

  // Negative selector guards: out-of-range maxCount and non-Uint8Array bitmap fail closed.
  assert.throws(
    () => selectUnwrappedPeerClaims({ protocolState: { claims }, epoch: 2n, maxCount: 4 }),
    /Peer wrap count must be between 1 and 3/,
  );
  assert.throws(
    () => selectUnwrappedPeerClaims({ protocolState: { claims }, epoch: 2n, maxCount: 0 }),
    /Peer wrap count must be between 1 and 3/,
  );
  assert.throws(
    () => selectUnwrappedPeerClaims({ protocolState: { claims }, epoch: 2n, bitmapBytes: [0] }),
    /Expected Uint8Array wrap bitmap/,
  );
});
