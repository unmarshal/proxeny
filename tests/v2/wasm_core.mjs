import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import * as sdk from '../../sdk/v2/index.mjs';

const ROOT = resolve(new URL('../..', import.meta.url).pathname);
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : resolve(ROOT, 'target');
const PKG_DIR = process.env.PROXENY_WASM_PKG_DIR
  ? resolve(process.env.PROXENY_WASM_PKG_DIR)
  : resolve(TARGET_DIR, 'wasm-pkg');

const wasm = await import(pathToFileURL(join(PKG_DIR, 'proxeny_core_wasm.js')).href);
const wasmBytes = readFileSync(join(PKG_DIR, 'proxeny_core_wasm_bg.wasm'));
wasm.initSync({ module: wasmBytes });

const vectors = JSON.parse(readFileSync(resolve(ROOT, 'interop/v2/vectors.json'), 'utf8'));
const wire = JSON.parse(readFileSync(resolve(ROOT, 'interop/v2/wire-vectors.json'), 'utf8'));

function captureBridgeError(fn) {
  let caught = null;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof Error, 'Expected WASM call to throw Error');
  return JSON.parse(caught.message);
}

function materializeSpec(spec) {
  const prefix = sdk.wireHex(spec.prefixHex);
  const suffix = sdk.wireHex(spec.suffixHex);
  const out = new Uint8Array(prefix.length + spec.fillCount + suffix.length);
  out.set(prefix, 0);
  out.fill(spec.fillByte, prefix.length, prefix.length + spec.fillCount);
  out.set(suffix, prefix.length + spec.fillCount);
  return out;
}

function flipFirstHexByte(hexStr) {
  const prefix = hexStr.startsWith('00') ? '01' : '00';
  return prefix + hexStr.slice(2);
}

test('compiled WASM module imports only minimal wasm-bindgen exception/table shims (no RNG, clock, or network)', () => {
  const imports = WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes));
  const allowed = [
    /^__wbg_Error_/,
    /^__wbg___wbindgen_throw_/,
    /^__wbindgen_init_externref_table$/,
  ];
  assert.ok(imports.length >= 1 && imports.length <= 3, `Unexpected import count: ${imports.length}`);
  for (const imp of imports) {
    assert.equal(imp.module, './proxeny_core_wasm_bg.js', `Unexpected import module: ${imp.module}`);
    assert.ok(
      allowed.some(re => re.test(imp.name)),
      `Forbidden ambient WASM import: ${imp.module}.${imp.name}`,
    );
  }
});

test('WASM canonical JSON and depth limits match v2 vectors', () => {
  assert.equal(
    wasm.canonical_json(JSON.stringify(vectors.canonicalObject)),
    '{"a":false,"items":[{"a":1,"z":2},"first",{"nested":{"a":4,"b":3}}],"z":"last"}',
  );
  assert.equal(
    wasm.canonical_json(JSON.stringify(vectors.canonicalNonBmpObject)),
    '{"\u{E000}":1,"\u{10000}":{"10":10,"2":2}}',
  );

  const okDepth = '['.repeat(wire.canonicalDepth.maxAcceptedDepth) + '0' + ']'.repeat(wire.canonicalDepth.maxAcceptedDepth);
  assert.equal(wasm.canonical_json(okDepth), okDepth);
  const badDepth = '['.repeat(wire.canonicalDepth.rejectedDepth) + '0' + ']'.repeat(wire.canonicalDepth.rejectedDepth);
  const err = captureBridgeError(() => wasm.canonical_json(badDepth));
  assert.equal(err.kind, 'rejected');
});

test('WASM strict Ed25519 and hybrid signature verification match v2 vectors', () => {
  for (const vec of vectors.speccheck) {
    const actual = wasm.verify_ed25519_strict(vec.pubKey, hexToBytes(vec.msg), vec.sig);
    assert.equal(actual, vec.expected, vec.name);
  }
  const badHexErr = captureBridgeError(() => wasm.verify_ed25519_strict('00', new Uint8Array(0), '00'.repeat(64)));
  assert.equal(badHexErr.kind, 'rejected');

  const { coordPk, deployment, treeSize, rootHash, cases } = wire.operatorControl;
  for (const entry of cases) {
    const stmt = ['proxeny-operator-control-v2', deployment, treeSize, rootHash, entry.action];
    assert.equal(wasm.verify_ed25519_strict_value_json(coordPk, JSON.stringify(stmt), entry.signature), true);
    const wrongStmt = ['proxeny-operator-control-v2', deployment, '43', rootHash, entry.action];
    assert.equal(wasm.verify_ed25519_strict_value_json(coordPk, JSON.stringify(wrongStmt), entry.signature), false);
  }

  const { publicKeys, value, signature } = wire.hybridSig;
  const pkJson = JSON.stringify(publicKeys);
  const valJson = JSON.stringify(value);
  const sigJson = JSON.stringify(signature);
  assert.equal(wasm.verify_hybrid_value_json(pkJson, valJson, sigJson), true);
  assert.equal(wasm.verify_hybrid_value_json(pkJson, JSON.stringify({ ...value, ok: false }), sigJson), false);
  assert.equal(
    wasm.verify_hybrid_value_json(pkJson, valJson, JSON.stringify({ ...signature, ed25519: flipFirstHexByte(signature.ed25519) })),
    false,
  );
  assert.equal(
    wasm.verify_hybrid_value_json(pkJson, valJson, JSON.stringify({ ...signature, mldsa65: flipFirstHexByte(signature.mldsa65) })),
    false,
  );

  // Deterministic persona seed derivation matches interop vectors byte-for-byte in WASM.
  const entropy = sdk.wireHex(vectors.inputs.entropy);
  const dep = vectors.inputs.deployment;
  const ep = String(vectors.inputs.epoch);
  const seed0 = wasm.derive_persona_seed_wasm(entropy, dep, ep, 0);
  const seed1 = wasm.derive_persona_seed_wasm(entropy, dep, ep, 1);
  assert.equal(bytesToHex(seed0), vectors.keys.personaSeeds[0]);
  assert.equal(bytesToHex(seed1), vectors.keys.personaSeeds[1]);
  assert.equal(captureBridgeError(() => wasm.derive_persona_seed_wasm(entropy, dep, ep, 2)).kind, 'rejected');
  assert.equal(captureBridgeError(() => wasm.derive_persona_seed_wasm(new Uint8Array(15), dep, ep, 0)).kind, 'rejected');
});

test('WASM handles and PoW match v2 grammar and verification vectors', () => {
  for (const { raw, handle } of vectors.handles.valid) {
    assert.equal(wasm.validate_handle(raw), true, raw);
    assert.equal(wasm.normalize_handle(raw), handle, raw);
  }
  for (const bad of vectors.handles.invalid) {
    if (typeof bad !== 'string') continue;
    assert.equal(wasm.validate_handle(bad), false, bad);
    const err = captureBridgeError(() => wasm.normalize_handle(bad));
    assert.equal(err.kind, 'rejected');
  }

  const dep = vectors.inputs.deployment;
  const epoch = String(vectors.inputs.epoch);
  for (const entry of Object.values(vectors.pow)) {
    const subJson = JSON.stringify(entry.submission);
    const scopeJson = JSON.stringify(entry.submission.scope);
    const verified = JSON.parse(
      wasm.verify_pow_submission_wasm(subJson, dep, epoch, scopeJson, '18', String(entry.nowSecs)),
    );
    assert.equal(verified.pow_id, entry.powId);
    assert.equal(verified.expires_at_secs, entry.expiresAtSecs);

    const lowBitsErr = captureBridgeError(() =>
      wasm.verify_pow_submission_wasm(subJson, dep, epoch, scopeJson, '19', String(entry.nowSecs)),
    );
    assert.equal(lowBitsErr.kind, 'rejected');
    const expiredErr = captureBridgeError(() =>
      wasm.verify_pow_submission_wasm(subJson, dep, epoch, scopeJson, '18', String(entry.expiresAtSecs)),
    );
    assert.equal(expiredErr.kind, 'rejected');

    for (const [bits, now] of [
      ['274', String(entry.nowSecs)],
      ['018', String(entry.nowSecs)],
      ['-1', String(entry.nowSecs)],
      ['1e2', String(entry.nowSecs)],
      ['18', '18446744073709551616'],
    ]) {
      const boundErr = captureBridgeError(() =>
        wasm.verify_pow_submission_wasm(subJson, dep, epoch, scopeJson, bits, now),
      );
      assert.equal(boundErr.kind, 'rejected', `PoW boundary ${bits}/${now}`);
    }
  }
});

test('WASM tlog proofs, checkpoints, leaves, tiles, and padded pages match wire vectors', () => {
  // Leaves round-trip + hash
  const hashes = vectors.leaves.map(entry => {
    const raw = hexToBytes(entry.wire);
    assert.equal(wasm.state_leaf_hash_hex(raw), entry.hash);
    const decodedJson = wasm.decode_state_leaf_json(raw);
    assert.equal(bytesToHex(wasm.encode_state_leaf(decodedJson)), entry.wire);
    return entry.hash;
  });
  for (const bad of vectors.reject.leaves) {
    const err = captureBridgeError(() => wasm.decode_state_leaf_json(hexToBytes(bad.wire)));
    assert.equal(err.kind, 'rejected', bad.name);
  }

  // RFC 6962 roots, inclusion & consistency
  vectors.roots.forEach((rootHex, n) => {
    assert.equal(wasm.rfc6962_root_hex(JSON.stringify(hashes.slice(0, n))), rootHex);
  });
  vectors.inclusion.forEach((proof, idx) => {
    wasm.verify_inclusion(hashes[idx], String(idx), '10', vectors.roots[10], JSON.stringify(proof));
    const tampered = [flipFirstHexByte(proof[0]), ...proof.slice(1)];
    const err = captureBridgeError(() =>
      wasm.verify_inclusion(hashes[idx], String(idx), '10', vectors.roots[10], JSON.stringify(tampered)),
    );
    assert.equal(err.kind, 'rejected');
  });
  assert.equal(
    captureBridgeError(() =>
      wasm.verify_inclusion(hashes[0], '0', '18446744073709551616', vectors.roots[10], JSON.stringify(vectors.inclusion[0])),
    ).kind,
    'rejected',
  );
  for (const { old, size, proof } of vectors.consistency) {
    wasm.verify_consistency(String(old), vectors.roots[old], String(size), vectors.roots[size], JSON.stringify(proof));
    const badProof = proof.length ? [flipFirstHexByte(proof[0]), ...proof.slice(1)] : [vectors.roots[0]];
    const err = captureBridgeError(() =>
      wasm.verify_consistency(String(old), vectors.roots[old], String(size), vectors.roots[size], JSON.stringify(badProof)),
    );
    assert.equal(err.kind, 'rejected');
  }
  assert.equal(
    captureBridgeError(() =>
      wasm.verify_consistency('01', vectors.roots[1], '10', vectors.roots[10], '[]'),
    ).kind,
    'rejected',
  );

  for (const t of vectors.tiles) {
    const p = wasm.tile_path_wasm(String(t.level), String(t.index), t.width == null ? undefined : String(t.width));
    assert.equal(p, t.path);
    const parsed = JSON.parse(wasm.parse_tile_path_json(p));
    assert.equal(parsed.kind, String(t.level));
    assert.equal(parsed.index, t.index);
  }
  for (const [level, index, width] of [
    ['256', '0', undefined],
    ['0', '18446744073709551616', undefined],
    ['0', '0', '65536'],
    ['00', '0', undefined],
    ['-1', '0', undefined],
  ]) {
    assert.equal(
      captureBridgeError(() => wasm.tile_path_wasm(level, index, width)).kind,
      'rejected',
      `tile_path boundary ${level}/${index}/${width}`,
    );
  }

  // Tiles & rejects
  const hashBytes = sdk.wireHex(wire.tiles.hashTile.tileHex);
  assert.deepEqual(JSON.parse(wasm.parse_hash_tile_json(hashBytes)), wire.tiles.hashTile.hashesHex);
  assert.equal(captureBridgeError(() => wasm.parse_hash_tile_json(new Uint8Array(0))).kind, 'rejected');
  assert.equal(captureBridgeError(() => wasm.parse_hash_tile_json(hashBytes.subarray(0, 31))).kind, 'rejected');

  const dataBytes = sdk.wireHex(wire.tiles.dataTile.tileHex);
  const parsedData = JSON.parse(wasm.parse_data_tile_json(dataBytes));
  assert.deepEqual(parsedData.map(e => e.raw_hex), wire.tiles.dataTile.leavesHex);
  const leaf0 = sdk.wireHex(wire.tiles.dataTile.leaf0Hex);
  const full256 = new Uint8Array(256 * leaf0.length);
  for (let i = 0; i < 256; i++) full256.set(leaf0, i * leaf0.length);
  assert.equal(JSON.parse(wasm.parse_data_tile_json(full256)).length, 256);
  for (const item of wire.reject.dataTiles) {
    let rawTile;
    if (item.rawHex !== undefined) {
      rawTile = sdk.wireHex(item.rawHex);
    } else {
      const unit = sdk.wireHex(item.repeatHex);
      rawTile = new Uint8Array(item.repeatCount * unit.length);
      for (let i = 0; i < item.repeatCount; i++) rawTile.set(unit, i * unit.length);
    }
    assert.equal(captureBridgeError(() => wasm.parse_data_tile_json(rawTile)).kind, 'rejected', item.name);
  }

  // Padded JSON pages + rejects
  const jsonPages = JSON.parse(wasm.pack_padded_json_pages_hex_json(JSON.stringify(wire.jsonPages.items)));
  assert.equal(jsonPages.length, wire.jsonPages.pages.length);
  for (const [idx, pageHex] of jsonPages.entries()) {
    const pageBytes = hexToBytes(pageHex);
    assert.equal(sdk.digest(pageBytes), wire.jsonPages.pages[idx].sha256);
    const dec = JSON.parse(wasm.unpack_padded_json_page_wasm(pageBytes));
    assert.deepEqual(dec.items, wire.jsonPages.items);
  }
  const singleEmpty = wasm.pack_padded_json_page_wasm('[]');
  assert.equal(sdk.digest(singleEmpty), wire.jsonPages.emptySha256);
  for (const item of wire.reject.jsonPages) {
    assert.equal(
      captureBridgeError(() => wasm.unpack_padded_json_page_wasm(materializeSpec(item.bytesSpec))).kind,
      'rejected',
      item.name,
    );
  }

  // Padded wrap pages + rejects
  const wrapPages = JSON.parse(
    wasm.pack_padded_wrap_pages_hex_json(wire.wrapPages.epoch, JSON.stringify(wire.wrapPages.records)),
  );
  assert.equal(wrapPages.length, wire.wrapPages.pages.length);
  for (const [idx, pageHex] of wrapPages.entries()) {
    const pageBytes = hexToBytes(pageHex);
    assert.equal(sdk.digest(pageBytes), wire.wrapPages.pages[idx].sha256);
    const dec = JSON.parse(wasm.unpack_padded_wrap_page_json(pageBytes));
    assert.equal(dec.epoch, wire.wrapPages.epoch);
    assert.deepEqual(dec.records, wire.wrapPages.records);
  }
  for (const item of wire.reject.wrapPages) {
    assert.equal(
      captureBridgeError(() => wasm.unpack_padded_wrap_page_json(materializeSpec(item.bytesSpec))).kind,
      'rejected',
      item.name,
    );
  }

  // Padded bitmap buckets + rejects
  for (const entry of wire.bitmaps) {
    const packed = wasm.pack_padded_bitmap_bucket_wasm(
      JSON.stringify({ epoch: entry.epoch, bitmap_hex: entry.bitmapHex, slot_count: entry.slotCount }),
    );
    assert.equal(packed.length, entry.expectedSize);
    assert.equal(sdk.digest(packed), entry.sha256);
    const dec = JSON.parse(wasm.unpack_padded_bitmap_bucket_wasm(packed));
    assert.equal(dec.bitmap_hex, entry.bitmapHex);
  }
  for (const item of wire.reject.bitmaps) {
    assert.equal(
      captureBridgeError(() => wasm.unpack_padded_bitmap_bucket_wasm(materializeSpec(item.bytesSpec))).kind,
      'rejected',
      item.name,
    );
  }
});

test('WASM checkpoint verification validates signatures and rejects tampered threshold/keys', () => {
  const coordPkHex = bytesToHex(ed25519.getPublicKey(hexToBytes(vectors.inputs.coordinatorSeed)));
  const witness1PkHex = bytesToHex(ed25519.getPublicKey(hexToBytes(vectors.inputs.witnessSeed)));
  const witness2PkHex = bytesToHex(ed25519.getPublicKey(hexToBytes(vectors.inputs.witness2Seed)));
  const witnessesJson = JSON.stringify({
    witnesses: [
      { name: 'witness.example', pub_key: witness1PkHex },
      { name: 'witness2.example', pub_key: witness2PkHex },
    ],
    threshold_k: '2',
  });
  const verified = JSON.parse(
    wasm.verify_checkpoint_json(vectors.checkpoint.text, vectors.inputs.deployment, coordPkHex, witnessesJson),
  );
  assert.equal(verified.origin, vectors.inputs.deployment);
  assert.equal(verified.tree_size, '10');
  assert.equal(verified.cosignatures.length, 2);

  const badOriginErr = captureBridgeError(() =>
    wasm.verify_checkpoint_json(vectors.checkpoint.text, 'wrong-deployment', coordPkHex, witnessesJson),
  );
  assert.equal(badOriginErr.kind, 'rejected');

  const highThreshold = JSON.stringify({
    witnesses: [
      { name: 'witness.example', pub_key: witness1PkHex },
      { name: 'witness2.example', pub_key: witness2PkHex },
    ],
    threshold_k: '3',
  });
  assert.equal(
    captureBridgeError(() =>
      wasm.verify_checkpoint_json(vectors.checkpoint.text, vectors.inputs.deployment, coordPkHex, highThreshold),
    ).kind,
    'rejected',
  );
});

test('WasmProtocolState replays all 10 leaf classes with real Groth16 proofs, handles, sync audit, and exact alarms', () => {
  const tVkeyStart = performance.now();
  const vkeys = new wasm.WasmVerifyingKeys(
    JSON.stringify(vectors.vkeys.join_gate),
    JSON.stringify(vectors.vkeys.claim_gate),
    JSON.stringify(vectors.vkeys.ban_chunk_gate),
    JSON.stringify(vectors.vkeys.member_gate),
  );
  const vkeyPrepMs = performance.now() - tVkeyStart;
  assert.deepEqual(JSON.parse(vkeys.digests_json()), [
    vectors.vkeyDigests.join_gate,
    vectors.vkeyDigests.claim_gate,
    vectors.vkeyDigests.ban_chunk_gate,
    vectors.vkeyDigests.member_gate,
  ]);

  const genesis = wire.replay.genesis;
  const wrongVkeyGenesis = structuredClone(genesis);
  wrongVkeyGenesis.verifying_key_digests[0] = 'ff'.repeat(32);
  const badVkeyErr = captureBridgeError(() => new wasm.WasmProtocolState(JSON.stringify(wrongVkeyGenesis), vkeys));
  assert.equal(badVkeyErr.kind, 'rejected');

  const state = new wasm.WasmProtocolState(JSON.stringify(genesis), vkeys);
  const initialHeads = JSON.parse(state.heads_at_json('0'));
  assert.equal(initialHeads.length, 10);

  let preRotationSnapshot = null;
  let afterOpenSnapshot = null;
  let beforePollSnapshot = null;
  let totalReplayMs = 0;
  let groth16StepsMs = 0;

  for (const [idx, step] of wire.replay.validSteps.entries()) {
    const rawLeaf = sdk.wireHex(step.leafWireHex);
    const auxStr = step.companions.aux_json == null ? undefined : JSON.stringify(step.companions.aux_json);
    const blobsStr = JSON.stringify(step.companions.blobs ?? {});
    const t0 = performance.now();
    state.apply_leaf(rawLeaf, auxStr, blobsStr);
    const dt = performance.now() - t0;
    totalReplayMs += dt;
    if (step.leafClass === 3 || step.leafClass === 4) {
      groth16StepsMs += dt;
    }
    if (step.name === 'open_epoch_first') {
      afterOpenSnapshot = state.clone_state();
    }
    if (step.name === 'activate_epoch_next') {
      beforePollSnapshot = state.clone_state();
    }
    if (step.name === 'gateway_config') {
      preRotationSnapshot = state.clone_state();
    }
    assert.equal(JSON.parse(state.summary_json()).tree_size, String(idx + 1));
  }

  const summary = JSON.parse(state.summary_json());
  const expected = wire.replay.expected;
  assert.equal(summary.tree_size, expected.treeSize);
  assert.equal(summary.root_hash, expected.rootHash);
  assert.equal(summary.live_epoch, expected.liveEpoch);
  assert.equal(summary.latest_epoch, expected.latestEpoch);
  assert.equal(summary.auth_seq, expected.authSeq);
  assert.equal(summary.origin, expected.origin);
  assert.equal(summary.coord_checkpoint_pk, expected.coordCheckpointPk);
  assert.equal(summary.witnesses.threshold_k, expected.witnessThreshold);
  assert.equal(summary.ban_count, expected.banCount);
  assert.equal(summary.moderation_count, expected.moderationCount);
  assert.equal(summary.gateway_config_count, expected.gatewayConfigCount);
  assert.equal(state.prefix_root_hex(String(expected.treeSize)), expected.rootHash);
  assert.equal(captureBridgeError(() => state.prefix_root_hex('18446744073709551616')).kind, 'rejected');
  assert.equal(captureBridgeError(() => state.heads_at_json('01')).kind, 'rejected');

  console.log(
    JSON.stringify({
      vkeyPrepMs: Number(vkeyPrepMs.toFixed(2)),
      totalReplayMs: Number(totalReplayMs.toFixed(2)),
      groth16StepsMs: Number(groth16StepsMs.toFixed(2)),
    }),
  );

  // Verify negative wire-replay steps raise exact structured BridgeErrors.
  for (const neg of wire.replay.negatives) {
    const probe = state.clone_state();
    const rawLeaf = sdk.wireHex(neg.leafWireHex);
    const auxStr = neg.companions.aux_json == null ? undefined : JSON.stringify(neg.companions.aux_json);
    const blobsStr = JSON.stringify(neg.companions.blobs ?? {});
    const err = captureBridgeError(() => probe.apply_leaf(rawLeaf, auxStr, blobsStr));
    if (neg.expectedClass === 'Rejected') {
      assert.equal(err.kind, 'rejected', neg.name);
      assert.ok(err.message.includes(neg.expectedRustMessage), `${neg.name}: ${err.message}`);
    } else {
      assert.equal(err.kind, 'alarm', neg.name);
      assert.equal(err.alarm, neg.expectedClass, neg.name);
    }
    probe.free();
  }

  // Verify coordinator-signed boundary leaves preserve alarm classification on missing/stray evidence.
  const activateStep = wire.replay.validSteps.find(s => s.name === 'activate_epoch_first');
  const activateErr = captureBridgeError(() =>
    afterOpenSnapshot.apply_leaf(sdk.wireHex(activateStep.leafWireHex), JSON.stringify(['stray']), '{}'),
  );
  assert.equal(activateErr.kind, 'alarm');
  assert.equal(activateErr.alarm, 'InvalidEpochActivate');

  const pollStep = wire.replay.validSteps.find(s => s.name === 'poll_seal');
  const pollMissingBlobProbe = beforePollSnapshot.clone_state();
  const pollMissingBlobErr = captureBridgeError(() =>
    pollMissingBlobProbe.apply_leaf(sdk.wireHex(pollStep.leafWireHex), undefined, '{}'),
  );
  assert.equal(pollMissingBlobErr.kind, 'alarm');
  assert.equal(pollMissingBlobErr.alarm, 'InvalidPollSeal');
  pollMissingBlobProbe.free();

  const pollStrayAuxErr = captureBridgeError(() =>
    beforePollSnapshot.apply_leaf(
      sdk.wireHex(pollStep.leafWireHex),
      JSON.stringify(['stray']),
      JSON.stringify(pollStep.companions.blobs ?? {}),
    ),
  );
  assert.equal(pollStrayAuxErr.kind, 'alarm');
  assert.equal(pollStrayAuxErr.alarm, 'InvalidPollSeal');

  const stepMismatchErr = captureBridgeError(() =>
    afterOpenSnapshot.apply_leaf(sdk.wireHex(pollStep.leafWireHex), undefined, '{}'),
  );
  assert.equal(stepMismatchErr.kind, 'alarm');
  assert.equal(stepMismatchErr.alarm, 'TypeHeadsStepMismatch');

  afterOpenSnapshot.free();
  beforePollSnapshot.free();

  // Verify sync audit & handle resolution on preRotationSnapshot (k = 0, coord_pk == coordinatorSeed).
  assert.ok(preRotationSnapshot !== null);
  const preSummary = JSON.parse(preRotationSnapshot.summary_json());
  const coordSeed = hexToBytes(vectors.inputs.coordinatorSeed);
  const coordPkHex = bytesToHex(ed25519.getPublicKey(coordSeed));
  assert.equal(preSummary.coord_checkpoint_pk, coordPkHex);

  const preBody = new sdk.CheckpointBody(preSummary.origin, BigInt(preSummary.tree_size), hexToBytes(preSummary.root_hash));
  const preNote = sdk.formatSignedNote({
    body: preBody.formatBody(),
    signatures: [sdk.signCheckpointEd25519(preSummary.origin, coordSeed, preBody)],
  });
  const preHeads = JSON.parse(new wasm.WasmProtocolState(JSON.stringify(genesis), vkeys).heads_at_json('0'));
  const genesisPin = JSON.stringify({
    origin: genesis.origin,
    coordPk: genesis.coord_checkpoint_pk,
    treeSize: '0',
    rootHash: bytesToHex(sdk.EMPTY_TREE_ROOT),
    latestAuditTreeSize: '0',
    latestAuditRoot: bytesToHex(sdk.EMPTY_TREE_ROOT),
    latestAuditTypeHeads: preHeads.map(h => [h.count, h.last_seq, h.chain_hash]),
    thresholdK: Number(genesis.witnesses.threshold_k),
    witnesses: genesis.witnesses.witnesses.map(w => ({ name: w.name, pubKey: w.pub_key })),
  });
  const anchorJson = JSON.stringify({
    origin: genesis.origin,
    coordPk: genesis.coord_checkpoint_pk,
    thresholdK: Number(genesis.witnesses.threshold_k),
    witnesses: genesis.witnesses.witnesses.map(w => ({ name: w.name, pubKey: w.pub_key })),
  });
  const epochKeys = Object.entries(preSummary.epochs);
  const activeDeadline = BigInt(epochKeys.at(-1)[1].next_open_deadline_secs);
  const updatedPinJson = preRotationSnapshot.verify_sync_replay_json(
    genesisPin,
    preNote,
    anchorJson,
    String(activeDeadline),
    preNote,
  );
  const updatedPin = JSON.parse(updatedPinJson);
  assert.equal(updatedPin.treeSize, preSummary.tree_size);
  assert.equal(updatedPin.rootHash, preSummary.root_hash);

  // Stale deadline triggers StaleOpenEpochDeadline alarm with structured evidence.
  const staleErr = captureBridgeError(() =>
    preRotationSnapshot.verify_sync_replay_json(
      updatedPinJson,
      preNote,
      anchorJson,
      String(activeDeadline + 1n),
      undefined,
    ),
  );
  assert.equal(staleErr.kind, 'alarm');
  assert.equal(staleErr.alarm, 'StaleOpenEpochDeadline');
  assert.equal(staleErr.evidence.deadline_secs, String(activeDeadline));
  assert.equal(staleErr.evidence.now_secs, String(activeDeadline + 1n));

  // Tampered checkpoint root triggers AuditCheckpointMismatch alarm with structured evidence.
  const badBody = new sdk.CheckpointBody(
    preSummary.origin,
    BigInt(preSummary.tree_size),
    hexToBytes(flipFirstHexByte(preSummary.root_hash)),
  );
  const badRootNote = sdk.formatSignedNote({
    body: badBody.formatBody(),
    signatures: [sdk.signCheckpointEd25519(preSummary.origin, coordSeed, badBody)],
  });
  const rootMismatchErr = captureBridgeError(() =>
    preRotationSnapshot.verify_sync_replay_json(genesisPin, badRootNote, anchorJson, '5', undefined),
  );
  assert.equal(rootMismatchErr.kind, 'alarm');
  assert.equal(rootMismatchErr.alarm, 'AuditCheckpointMismatch');
  assert.equal(rootMismatchErr.evidence.observed, preSummary.root_hash);

  // Wrong trust anchor is rejected (not alarm).
  const badAnchorErr = captureBridgeError(() =>
    preRotationSnapshot.verify_sync_replay_json(
      genesisPin,
      preNote,
      JSON.stringify({
        origin: 'other-origin',
        coordPk: coordPkHex,
        thresholdK: Number(genesis.witnesses.threshold_k),
        witnesses: genesis.witnesses.witnesses.map(w => ({ name: w.name, pubKey: w.pub_key })),
      }),
      '5',
      undefined,
    ),
  );
  assert.equal(badAnchorErr.kind, 'rejected');

  // resolve_handles_json exercise with committed PersonaName leaf
  const nameEntries = Object.entries(preSummary.names);
  assert.equal(nameEntries.length, 1);
  const [nameSeq, nameMeta] = nameEntries[0];
  const nameStep = wire.replay.validSteps.find(s => s.name === 'persona_name');
  const ctHex = nameStep.companions.blobs[nameMeta.ciphertext_digest];
  assert.ok(ctHex);
  const dummyKeyHex = '11'.repeat(32);
  const resolved = JSON.parse(
    preRotationSnapshot.resolve_handles_json(
      JSON.stringify({ [nameSeq]: ctHex }),
      JSON.stringify({ [nameMeta.claim_epoch]: dummyKeyHex }),
    ),
  );
  assert.equal(resolved.by_name_leaf[nameSeq].outcome, 'undecryptable');
  assert.deepEqual(resolved.owners, {});

  preRotationSnapshot.free();
  state.free();
  vkeys.free();
});

test('Slice B WASM caps, null/empty guards, optional vkeys, pins, projections, and crypto helpers', () => {
  const vkeys = new wasm.WasmVerifyingKeys(
    JSON.stringify(vectors.vkeys.join_gate),
    JSON.stringify(vectors.vkeys.claim_gate),
    JSON.stringify(vectors.vkeys.ban_chunk_gate),
    JSON.stringify(vectors.vkeys.member_gate),
  );
  const genesis = wire.replay.genesis;

  // verifying_key_digests: null must be rejected.
  const nullVkeys = { ...genesis, verifying_key_digests: null };
  assert.equal(captureBridgeError(() => new wasm.WasmProtocolState(JSON.stringify(nullVkeys), vkeys)).kind, 'rejected');
  assert.equal(captureBridgeError(() => wasm.WasmProtocolState.from_genesis_only(JSON.stringify(nullVkeys))).kind, 'rejected');

  // Byte caps trigger before decoding.
  assert.equal(captureBridgeError(() => wasm.decode_state_leaf_json(new Uint8Array(1025))).kind, 'rejected');
  assert.equal(captureBridgeError(() => wasm.parse_hash_tile_json(new Uint8Array(512 * 1024 + 1))).kind, 'rejected');
  assert.equal(captureBridgeError(() => wasm.WasmProtocolState.from_genesis_only(' '.repeat(2 * 1024 * 1024 + 1))).kind, 'rejected');

  // from_genesis_only + empty/null aux rejection + bind_verifying_keys
  const lazyState = wasm.WasmProtocolState.from_genesis_only(JSON.stringify(genesis));
  const openStep = wire.replay.validSteps[0];
  const openWire = sdk.wireHex(openStep.leafWireHex);
  assert.equal(captureBridgeError(() => lazyState.apply_leaf(openWire, '', '{}')).kind, 'rejected');
  assert.equal(captureBridgeError(() => lazyState.apply_leaf(openWire, 'null', '{}')).kind, 'rejected');

  lazyState.apply_leaf(openWire, JSON.stringify(openStep.companions.aux_json), JSON.stringify(openStep.companions.blobs));
  // Missing keys reject on first proof leaf before bind_verifying_keys.
  for (const step of wire.replay.validSteps.slice(1)) {
    if (step.leafClass === 3) {
      assert.equal(
        captureBridgeError(() => lazyState.apply_leaf(sdk.wireHex(step.leafWireHex), undefined, JSON.stringify(step.companions.blobs ?? {}))).kind,
        'rejected',
      );
      break;
    }
    const auxStr = step.companions.aux_json == null ? undefined : JSON.stringify(step.companions.aux_json);
    lazyState.apply_leaf(sdk.wireHex(step.leafWireHex), auxStr, JSON.stringify(step.companions.blobs ?? {}));
  }
  lazyState.bind_verifying_keys(vkeys);
  // Complete replay cleanly after binding.
  const fullState = wasm.WasmProtocolState.from_genesis_only(JSON.stringify(genesis));
  fullState.bind_verifying_keys(vkeys);
  for (const step of wire.replay.validSteps) {
    const auxStr = step.companions.aux_json == null ? undefined : JSON.stringify(step.companions.aux_json);
    fullState.apply_leaf(sdk.wireHex(step.leafWireHex), auxStr, JSON.stringify(step.companions.blobs ?? {}));
  }

  // CamelCase pin_json + parse_client_sync_pin_json
  const pinStr = fullState.pin_json();
  const pin = JSON.parse(pinStr);
  assert.equal(wasm.parse_client_sync_pin_json(pinStr), pinStr);
  assert.equal(captureBridgeError(() => wasm.parse_client_sync_pin_json(JSON.stringify({ ...pin, latestAuditTreeSize: '9999' }))).message, 'Invalid pinned audit floor');
  assert.equal(captureBridgeError(() => wasm.parse_client_sync_pin_json(JSON.stringify({ ...pin, rootHash: '00' }))).message, 'Invalid hex length');

  // epoch_record_json, read_token_window_json, admission_roster_json, root_with_suffix_hex
  const sum = JSON.parse(fullState.summary_json());
  const epRec = JSON.parse(fullState.epoch_record_json(sum.live_epoch));
  assert.equal(epRec.lifecycle, 'activated');
  assert.ok(Array.isArray(epRec.admin_key_wraps) && epRec.admin_key_wraps.length >= 1);
  assert.ok(typeof epRec.admin_key_wraps[0].public_key === 'string');
  assert.ok(Array.isArray(JSON.parse(fullState.read_token_window_json())));
  assert.ok(Array.isArray(JSON.parse(fullState.admission_roster_json(sum.live_epoch))));
  assert.equal(fullState.root_with_suffix_hex('[]'), sum.root_hash);

  // bootstrap_checkpoint_authority_json & verify_checkpoint_transitions_json
  const boot = JSON.parse(fullState.bootstrap_checkpoint_authority_json('[]'));
  assert.equal(boot.origin, sum.origin);
  assert.equal(captureBridgeError(() => fullState.verify_checkpoint_transitions_json(JSON.stringify([{ raw_leaf_hex: '00' }]))).kind, 'rejected');

  // resolve_handles_from_board_key_json with invalid key rejects cleanly
  const nameEntries = Object.entries(sum.names);
  const [nameSeq, nameMeta] = nameEntries[0];
  const nameStep = wire.replay.validSteps.find(s => s.name === 'persona_name');
  const ctHex = nameStep.companions.blobs[nameMeta.ciphertext_digest];
  assert.equal(
    captureBridgeError(() => fullState.resolve_handles_from_board_key_json(sum.live_epoch, 'aa'.repeat(32), JSON.stringify({ [nameSeq]: ctHex }))).kind,
    'rejected',
  );

  // Free helpers: pubkey validation, indexed page pack, wrap validation, checkpoint/cosig verification, step helpers
  assert.equal(wasm.is_valid_ed25519_pubkey(sum.coord_checkpoint_pk), true);
  assert.equal(wasm.is_valid_ed25519_pubkey('01'.padEnd(64, '0')), false);
  const packedPage = wasm.pack_padded_json_page_indexed_wasm('0', '1', '[]');
  assert.equal(packedPage.length, 512 * 1024);
  wasm.validate_wrap_record_wasm(JSON.stringify(wire.wrapPages.records[0]), wire.wrapPages.epoch);
  assert.equal(captureBridgeError(() => wasm.validate_wrap_record_wasm(JSON.stringify(wire.wrapPages.records[0]), '999999')).message, 'Wrap epoch mismatch');

  const bodyLines = vectors.checkpoint.text.slice(0, vectors.checkpoint.text.indexOf('\n\n') + 1);
  const sigLines = vectors.checkpoint.text.slice(vectors.checkpoint.text.indexOf('\n\n') + 2).trimEnd().split('\n');
  const coordPkHex = bytesToHex(ed25519.getPublicKey(hexToBytes(vectors.inputs.coordinatorSeed)));
  const wit1PkHex = bytesToHex(ed25519.getPublicKey(hexToBytes(vectors.inputs.witnessSeed)));
  assert.equal(wasm.verify_checkpoint_ed25519_sig(vectors.inputs.deployment, coordPkHex, bodyLines, sigLines[0]), true);
  assert.notEqual(wasm.verify_cosignature_v1_sig('witness.example', wit1PkHex, bodyLines, sigLines[1]), 'null');

  const h0 = fullState.heads_at_json('0');
  const nextHeads = JSON.parse(wasm.step_type_heads_json(h0, openWire));
  assert.equal(nextHeads[0].count, '1');
  wasm.verify_adjacent_step_wasm(openWire, sdk.wireHex(wire.replay.validSteps[1].leafWireHex));

  fullState.free();
  lazyState.free();
  vkeys.free();
});

test('WASM core per-platform pin parser resolves host systems and fails closed on every invalid input', () => {
  assert.equal(sdk.resolveHostNixSystem({ platform: 'darwin', arch: 'arm64' }), 'aarch64-darwin');
  assert.equal(sdk.resolveHostNixSystem({ platform: 'linux', arch: 'x64' }), 'x86_64-linux');
  assert.equal(sdk.resolveHostNixSystem({ platform: 'linux', arch: 'arm64' }), 'aarch64-linux');
  assert.throws(
    () => sdk.resolveHostNixSystem({ platform: 'win32', arch: 'x64' }),
    /Unsupported host platform for pinned WASM core: win32:x64/u,
  );
  assert.throws(
    () => sdk.resolveHostNixSystem({ platform: 'darwin', arch: 'x64' }),
    /Unsupported host platform for pinned WASM core: darwin:x64/u,
  );

  const liveManifest = readFileSync(resolve(ROOT, 'nix/wasm-core.sha256'), 'utf8');
  const darwinSha = sdk.parsePinnedWasmSha256(liveManifest, { hostSystem: 'aarch64-darwin' });
  const linuxSha = sdk.parsePinnedWasmSha256(liveManifest, { hostSystem: 'x86_64-linux' });
  assert.match(darwinSha, /^[0-9a-f]{64}$/u);
  assert.match(linuxSha, /^[0-9a-f]{64}$/u);

  assert.throws(
    () => sdk.parsePinnedWasmSha256('', { hostSystem: 'x86_64-linux' }),
    /Pinned WASM SHA-256 manifest must be a non-empty JSON string/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256('{not json', { hostSystem: 'x86_64-linux' }),
    /Invalid JSON in pinned WASM SHA-256 manifest/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256('[]', { hostSystem: 'x86_64-linux' }),
    /Pinned WASM SHA-256 manifest must be a JSON object/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256(liveManifest, { hostSystem: 'riscv64-linux' }),
    /No pinned WASM SHA-256 for host system 'riscv64-linux'/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256(liveManifest, { hostSystem: 'toString' }),
    /No pinned WASM SHA-256 for host system 'toString'/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256(
      JSON.stringify({ 'x86_64-linux': 'ABCDEF'.repeat(10) + 'abcd' }),
      { hostSystem: 'x86_64-linux' },
    ),
    /Invalid pinned WASM SHA-256 for host system 'x86_64-linux'/u,
  );
  assert.throws(
    () => sdk.parsePinnedWasmSha256(
      JSON.stringify({ 'x86_64-linux': 'deadbeef' }),
      { hostSystem: 'x86_64-linux' },
    ),
    /Invalid pinned WASM SHA-256 for host system 'x86_64-linux'/u,
  );
});
