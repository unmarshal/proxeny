import assert from 'node:assert/strict';
import test from 'node:test';
import { hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import * as sdk from '../../sdk/v2/index.mjs';
import {
  computeDirectAdmitSas,
  deriveAdminSigningActor,
  deriveAdminSigningKeypairs,
  encodeDirectAdmitQr,
  formatV2InviteCsv,
  parseScannedQrPayload,
  ScannedQrKind,
} from '../../pwa/v2/admin.mjs';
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
