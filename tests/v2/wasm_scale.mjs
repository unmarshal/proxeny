import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { bytesToHex as hex, concatBytes } from '@noble/hashes/utils.js';
import { Group } from '@semaphore-protocol/group';
import * as v from '../../sdk/v2/index.mjs';
import * as w from '../../sdk/v2/wasm.mjs';
import { activate, admin, anchor, coord, d, e, entry, fill, genesis, keys, open, sign, vectors } from './fixtures.mjs';

const proofs = JSON.parse(
  await readFile(
    process.env.PROXENY_REPLAY_FIXTURE
      ?? new URL('../../crates/proxeny-coordinator/src/v2/service/tests/proofs.json', import.meta.url),
    'utf8',
  ),
);
const standardJoin = vectors.blobDigests.enrollmentSeal.value[0];

function extraJoin({ c, r, l, proof, chunk }) {
  return {
    ...standardJoin,
    commitment_c: c,
    r_root: r,
    link_tag_l: l,
    proof,
    ban_chunks: [{ ...standardJoin.ban_chunks[0], proof: chunk }],
  };
}

function makeGatewayLeafItem(builder) {
  const seq = builder.treeSize;
  const seqNum = Number(seq);
  const keyId = new Uint8Array(8);
  new DataView(keyId.buffer).setBigUint64(0, seq, true);
  const cfg = {
    key_id: hex(keyId),
    valid_from_seq: String(seq),
    hpke_config: v.encodeBase64(Uint8Array.of((seqNum >> 8) & 0xff, seqNum & 0xff, 1, 2)),
  };
  const cfgBytes = v.canonical(cfg);
  const cfgDigestHex = v.digest(cfgBytes);
  const leaf = {
    class: v.StateLeafClass.GatewayConfig,
    header: new v.LeafHeader(seq, builder.typeHeads),
    keyId,
    hpkeConfigDigest: v.wireHex(cfgDigestHex),
    validFromSeq: seq,
    coordSig: sign(coord, v.gatewayConfigSigPreimage(d, seq, keyId, v.wireHex(cfgDigestHex), seq)),
  };
  return {
    leaf,
    companions: { blobs: new Map([[cfgDigestHex, cfgBytes]]) },
  };
}

function buildTiles(raws) {
  const tiles = new Map();
  for (let start = 0; start < raws.length; start += 256) {
    const tileIdx = start / 256;
    const width = Math.min(256, raws.length - start);
    const path = v.dataTilePath(tileIdx, width === 256 ? null : width);
    tiles.set(path, concatBytes(...raws.slice(start, start + width)));
  }
  return tiles;
}

function signCheckpointFor(builder) {
  const root = builder.rootHash;
  const body = new v.CheckpointBody(anchor.origin, builder.treeSize, root);
  return {
    root,
    rawCheckpoint: v.formatSignedNote({
      body: body.formatBody(),
      signatures: [v.signCheckpointEd25519(anchor.origin, coord, body)],
    }),
  };
}

function buildScaleLogFixture(totalLeaves = 5120, extraPolls = 0) {
  assert.equal(totalLeaves % 256, 0, 'expected exact full-tile count');
  const scaleGenesis = {
    ...genesis,
    directory: [],
    bans: [],
  };
  let builder = v.V2ClientState.fromGenesis(scaleGenesis);
  const raws = [];
  const blobs = new Map();
  const evidence = new Map();

  function recordLeaf(item) {
    const rawLeaf = v.encodeStateLeaf(item.leaf);
    builder.applyLeafInPlace(item.leaf, rawLeaf, item.companions);
    raws.push(rawLeaf);
    if (item.companions.blobs) {
      for (const [k, val] of item.companions.blobs.entries()) {
        blobs.set(k, val);
      }
    }
    if (item.companions.aux_json !== undefined && item.companions.aux_json !== null) {
      evidence.set(item.leaf.header.logSeq, item.companions.aux_json);
    }
  }

  // Leaf 0: OpenEpoch with long deadline so synced state remains fresh at nowSecs = 100.
  {
    const epoch = e;
    const base = new Group([]).root;
    const heads = builder.typeHeads;
    const auditNote = [heads.map(h => [String(h.count), String(h.lastSeq), hex(h.chainHash)]), String(base), '1000000', 'normal'];
    const payload = {
      kind: 'OpenEpoch',
      epoch: String(epoch),
      opens_at_secs: '10',
      audit_checkpoint_size: '0',
      audit_checkpoint_root: hex(builder.rootHash),
      audit_note_digest: v.epochAuditNoteDigest(heads, base, 1_000_000, 'normal'),
      ban_list_digest: v.banListDigest([]),
      ban_entries: [],
      read_token_hash: keys.readTokenHash,
      epoch_key_commit: v.epochKeyCommitE(d, epoch, v.wireHex('00'.repeat(32))),
      prev_key_wrap: null,
      admission_cutoff_seq: '0',
      admin_key_wraps: [{
        member_index: '0',
        xwing_ct: v.encodeBase64(fill(1120, 0)),
        aead_nonce: '00'.repeat(12),
        wrapped_board_key: '00'.repeat(48),
      }],
    };
    const rec = { expected_auth_seq: '0', nonce: hex(fill(16, 0)), payload };
    const recBytes = v.canonical(rec);
    const payloadDigestHex = v.digest(recBytes);
    const leaf = {
      class: v.StateLeafClass.AuthorityGov,
      header: new v.LeafHeader(0n, builder.typeHeads),
      kind: v.AuthorityGovKind.OpenEpoch,
      authSeq: 1n,
      payloadDigest: v.wireHex(payloadDigestHex),
      nonce: fill(16, 0),
    };
    const msg = v.authorityGovSigPreimage(d, leaf.kind, 1n, 0n, leaf.payloadDigest);
    const cert = { signatures: [{ signer_index: '0', signature: v.signHybridValue(admin.secret, msg) }] };
    recordLeaf({
      leaf,
      companions: {
        blobs: new Map([[payloadDigestHex, recBytes]]),
        aux_json: ['open', cert, ...auditNote],
      },
    });
  }

  // Leaf 1: EpochActivate.
  {
    const leaf = {
      class: v.StateLeafClass.EpochActivate,
      header: new v.LeafHeader(builder.treeSize, builder.typeHeads),
      epoch: e,
      coordSig: sign(coord, v.epochActivateSigPreimage(d, builder.treeSize, e)),
    };
    recordLeaf({ leaf, companions: {} });
  }

  // Leaves 2..51: 50 DirectQr Admission leaves.
  for (let i = 0; i < 50; i++) {
    const dirId = BigInt(10_000 + i);
    const codeHashZero = '00'.repeat(32);
    const cert = {
      admit_kind: String(v.AdmitKind.DirectQr),
      code_hash_or_zero: codeHashZero,
      directory_id_hash: String(dirId),
      e_mint: String(e),
      valid_epochs: '2',
      admin_pk: admin.public.ed25519,
      admin_sig: hex(sign(admin.secret.ed25519, v.admissionCertPreimage(d, v.AdmitKind.DirectQr, v.wireHex(codeHashZero, 32), dirId, e, 2n))),
    };
    const certBytes = v.canonical(cert);
    const certDigestHex = v.digest(certBytes);
    const leaf = {
      class: v.StateLeafClass.Admission,
      header: new v.LeafHeader(builder.treeSize, builder.typeHeads),
      admitKind: v.AdmitKind.DirectQr,
      directoryId: dirId,
      certDigest: v.wireHex(certDigestHex),
    };
    recordLeaf({
      leaf,
      companions: { blobs: new Map([[certDigestHex, certBytes]]) },
    });
  }

  // Remaining leaves up to totalLeaves: valid signed GatewayConfig leaves.
  while (raws.length < totalLeaves) {
    recordLeaf(makeGatewayLeafItem(builder));
  }

  const { root, rawCheckpoint } = signCheckpointFor(builder);
  const tiles = buildTiles(raws);

  const pollSnapshots = [];
  for (let step = 0; step < extraPolls; step++) {
    recordLeaf(makeGatewayLeafItem(builder));
    const snap = signCheckpointFor(builder);
    pollSnapshots.push({
      treeSize: builder.treeSize,
      root: snap.root,
      rawCheckpoint: snap.rawCheckpoint,
      tiles: buildTiles(raws),
    });
  }

  builder.free();
  return { scaleGenesis, rawCheckpoint, root, tiles, blobs, evidence, pollSnapshots };
}

test('WASM core replays 5,120 leaves (20 full tiles) via syncStateLog well under 128 MiB WASM linear memory', async () => {
  const totalLeaves = 5120;
  const fixture = buildScaleLogFixture(totalLeaves);
  const coldState = v.V2ClientState.fromGenesis(fixture.scaleGenesis, vectors_vkeys());
  const transport = {
    checkpointHead: async () => ({ raw: fixture.rawCheckpoint, controlSeq: null }),
    tile: async path => {
      const tile = fixture.tiles.get(path);
      assert.ok(tile, `Missing tile ${path}`);
      return tile;
    },
    blob: async digestHex => {
      const blob = fixture.blobs.get(digestHex);
      assert.ok(blob, `Missing blob ${digestHex}`);
      return blob;
    },
    leafEvidence: async seq => fixture.evidence.get(seq) ?? null,
  };

  let synced;
  try {
    const t0 = performance.now();
    synced = await v.syncStateLog({
      state: coldState,
      anchor,
      transport,
      evidence: fixture.evidence,
      nowSecs: 100,
    });
    const replayMs = performance.now() - t0;
    const wasmMemBytes = w.wasmCurrentMemory()?.buffer?.byteLength ?? 0;
    console.log(JSON.stringify({ scaleLeaves: totalLeaves, replayMs: Number(replayMs.toFixed(1)), wasmMemMiB: Number((wasmMemBytes / (1024 * 1024)).toFixed(2)) }));

    assert.equal(synced.state.treeSize, BigInt(totalLeaves));
    assert.equal(synced.pin.treeSize, BigInt(totalLeaves));
    assert.deepEqual(synced.state.prefixRoot(BigInt(totalLeaves)), fixture.root);
    assert.deepEqual(synced.pin.rootHash, fixture.root);
    assert.equal(synced.state.admissionRoster(e).length, 50);
    assert.equal(synced.state.gatewayConfigs.size, totalLeaves - 52);

    const headsMid = synced.state.headsAt(2560n);
    assert.equal(headsMid.reduce((acc, h) => acc + h.count, 0n), 2560n);
    const headsEnd = synced.state.headsAt(BigInt(totalLeaves));
    assert.equal(headsEnd.reduce((acc, h) => acc + h.count, 0n), BigInt(totalLeaves));

    assert.ok(wasmMemBytes > 0 && wasmMemBytes < 128 * 1024 * 1024, `WASM linear memory exceeded 128 MiB: ${wasmMemBytes}`);
  } finally {
    synced?.state?.free();
    coldState.free();
  }
});

import { vectors as _unusedVectors } from './fixtures.mjs';
function vectors_vkeys() {
  return vectors.vkeys;
}

test('repeated syncStateLog polls bound WASM linear memory via zero-clone no-op and explicit handle disposal', async () => {
  const baseLeaves = 5120;
  const pollCount = 40;
  const fixture = buildScaleLogFixture(baseLeaves, pollCount);
  const cold = v.V2ClientState.fromGenesis(fixture.scaleGenesis, vectors.vkeys);
  let current = null;
  let currentPin = null;

  try {
    let activeCheckpoint = fixture.rawCheckpoint;
    let activeTiles = fixture.tiles;
    const transport = {
      checkpointHead: async () => ({ raw: activeCheckpoint, controlSeq: null }),
      tile: async path => {
        const tile = activeTiles.get(path);
        assert.ok(tile, `Missing tile ${path}`);
        return tile;
      },
      blob: async digestHex => {
        const blob = fixture.blobs.get(digestHex);
        assert.ok(blob, `Missing blob ${digestHex}`);
        return blob;
      },
      leafEvidence: async seq => fixture.evidence.get(seq) ?? null,
    };

    const initial = await v.syncStateLog({
      state: cold,
      anchor,
      transport,
      evidence: fixture.evidence,
      nowSecs: 100,
      ownership: v.StateOwnership.DisposeSupersededState,
    });
    current = initial.state;
    currentPin = initial.pin;
    assert.throws(() => cold.treeSize, /Protocol state handle was freed/);

    // Invalid ownership enum must fail closed.
    await assert.rejects(
      () => v.syncStateLog({
        state: current,
        pin: currentPin,
        anchor,
        transport,
        nowSecs: 100,
        ownership: 'invalid-mode',
      }),
      TypeError,
    );

    // 40 repeated no-op polls against unchanged checkpoint must reuse handle with zero WASM growth.
    const preNoopMem = w.wasmCurrentMemory()?.buffer?.byteLength ?? 0;
    for (let i = 0; i < pollCount; i++) {
      const polled = await v.syncStateLog({
        state: current,
        pin: currentPin,
        anchor,
        transport,
        nowSecs: 100,
        ownership: v.StateOwnership.DisposeSupersededState,
      });
      assert.equal(polled.state, current, 'no-op poll should reuse existing handle without cloning');
      assert.equal(polled.newLeaves.length, 0);
      currentPin = polled.pin;
    }
    const postNoopMem = w.wasmCurrentMemory()?.buffer?.byteLength ?? 0;
    assert.equal(postNoopMem, preNoopMem, `no-op polls grew WASM memory: ${preNoopMem} -> ${postNoopMem}`);

    // 40 repeated advancing polls with DisposeSupersededState must free every superseded handle
    // and stay well under 32 MiB WASM linear memory.
    const preAdvanceMem = postNoopMem;
    for (const snap of fixture.pollSnapshots) {
      activeCheckpoint = snap.rawCheckpoint;
      activeTiles = snap.tiles;
      const prev = current;
      const polled = await v.syncStateLog({
        state: prev,
        pin: currentPin,
        anchor,
        transport,
        evidence: fixture.evidence,
        nowSecs: 100,
        ownership: v.StateOwnership.DisposeSupersededState,
      });
      assert.notEqual(polled.state, prev);
      assert.throws(() => prev.treeSize, /Protocol state handle was freed/);
      current = polled.state;
      currentPin = polled.pin;
      assert.equal(current.treeSize, snap.treeSize);
    }
    const postAdvanceMem = w.wasmCurrentMemory()?.buffer?.byteLength ?? 0;
    const growthBytes = postAdvanceMem - preAdvanceMem;
    console.log(JSON.stringify({
      repeatedPolls: pollCount,
      baseLeaves,
      finalLeaves: Number(current.treeSize),
      preAdvanceMemMiB: Number((preAdvanceMem / (1024 * 1024)).toFixed(2)),
      postAdvanceMemMiB: Number((postAdvanceMem / (1024 * 1024)).toFixed(2)),
      growthMiB: Number((growthBytes / (1024 * 1024)).toFixed(2)),
    }));
    assert.ok(
      postAdvanceMem > 0 && postAdvanceMem < 32 * 1024 * 1024,
      `WASM linear memory exceeded 32 MiB across ${pollCount} advancing polls: ${postAdvanceMem}`,
    );
    assert.ok(
      growthBytes < 16 * 1024 * 1024,
      `WASM linear memory grew too much across ${pollCount} advancing polls: ${growthBytes} bytes`,
    );
  } finally {
    current?.free();
    cold.free();
  }
});

test('streaming rootWithSuffix handles 10,000 leaves beyond the old 8 MiB JSON cap', () => {
  const st = v.V2ClientState.fromGenesis({ ...genesis, directory: [], bans: [] });
  try {
    const rawLeaves = Array.from({ length: 10_000 }, (_, i) => {
      const buf = new Uint8Array(900); // 10,000 * 900 = 9.0 MiB raw (>18 MiB hex JSON)
      new DataView(buf.buffer).setUint32(0, i, true);
      return buf;
    });
    const expected = v.rfc6962MerkleRoot(rawLeaves.map(v.rfc6962LeafHash));
    const actual = st.rootWithSuffix(rawLeaves);
    assert.deepEqual(actual, expected);
  } finally {
    st.free();
  }
});

test('binary companion framing replays >9 MiB blobs exceeding the old 8 MiB cap and rejects oversized blobs fail-closed', async () => {
  const state = v.V2ClientState.fromGenesis({ ...genesis, directory: [], bans: [] });
  let synced;
  try {
    const rawHpke = new Uint8Array(7 * 1024 * 1024).fill(0x5a); // base64 JSON > 9.3 MiB
    const keyId = fill(8, 7);
    const cfg = {
      hpke_config: v.encodeBase64(rawHpke),
      key_id: hex(keyId),
      valid_from_seq: '0',
    };
    // Keys are already in canonical UTF-8 lexicographical order; encode directly
    // to exercise the 64 MiB binary companion path without hitting the 8 MiB JSON arg cap.
    const cfgBytes = new TextEncoder().encode(JSON.stringify(cfg));
    assert.ok(cfgBytes.byteLength > 9 * 1024 * 1024, `Expected >9 MiB blob, got ${cfgBytes.byteLength}`);
    const digestHex = v.digest(cfgBytes);
    const leaf = {
      class: v.StateLeafClass.GatewayConfig,
      header: new v.LeafHeader(0n, state.typeHeads),
      keyId,
      hpkeConfigDigest: v.wireHex(digestHex),
      validFromSeq: 0n,
      coordSig: sign(coord, v.gatewayConfigSigPreimage(d, 0n, keyId, v.wireHex(digestHex), 0n)),
    };
    const rawLeaf = v.encodeStateLeaf(leaf);
    const blobs = new Map([[digestHex, cfgBytes]]);

    const direct = state.applyLeaf(leaf, rawLeaf, { blobs });
    assert.equal(direct.treeSize, 1n);
    assert.equal(direct.gatewayConfigs.size, 1);
    direct.free();

    const body = new v.CheckpointBody(anchor.origin, 1n, v.rfc6962LeafHash(rawLeaf));
    const rawCheckpoint = v.formatSignedNote({
      body: body.formatBody(),
      signatures: [v.signCheckpointEd25519(anchor.origin, coord, body)],
    });
    synced = await v.syncStateLog({
      state,
      anchor,
      nowSecs: 100,
      transport: {
        checkpointHead: async () => ({ raw: rawCheckpoint, controlSeq: null }),
        tile: async path => {
          assert.equal(path, 'tile/data/000.p/1');
          return rawLeaf;
        },
        blob: async k => {
          assert.equal(k, digestHex);
          return cfgBytes;
        },
      },
    });
    assert.equal(synced.state.treeSize, 1n);
    assert.equal(synced.state.gatewayConfigs.size, 1);

    // Exceeding the protocol-derived leafBlobs cap must fail closed with RangeError before touching WASM.
    const halfPlus = Math.floor(w.WASM_BYTE_CAPS.leafBlobs / 2) + 1024;
    assert.throws(
      () => w.encodeBlobsBinary(new Map([
        ['00'.repeat(32), new Uint8Array(halfPlus)],
        ['11'.repeat(32), new Uint8Array(halfPlus)],
      ])),
      RangeError,
    );
  } finally {
    synced?.state?.free();
    state.free();
  }
});

test('large EnrollmentSeal syncStateLog: multi-join, split-seal, and >MAX_ENROLLMENT_SEAL_RECORDS alarm', async () => {
  const realJoins = proofs.extra.map(extraJoin);
  realJoins.splice(3, 0, standardJoin);
  assert.equal(realJoins.length, 5);

  function buildSealLog(sealBatches) {
    let cur = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    const raws = [];
    const blobs = new Map();
    const evidence = new Map();

    function push(item) {
      const raw = v.encodeStateLeaf(item.leaf);
      cur.applyLeafInPlace(item.leaf, raw, item.companions);
      raws.push(raw);
      for (const [k, val] of item.companions.blobs ?? []) blobs.set(k, val);
      if (item.companions.aux_json != null) evidence.set(item.leaf.header.logSeq, item.companions.aux_json);
    }

    push(open(cur));
    push(activate(cur));
    for (const batch of sealBatches) {
      const members = [...cur.epochRecord(e).enrollmentMembers, ...batch.map(r => BigInt(r.commitment_c))];
      const merkleRootE = new Group([...new Set(members)]).root;
      const item = entry(cur, 'EnrollmentSeal', { epoch: e, batchCount: batch.length, merkleRootE }, { batchDigest: batch });
      item.leaf.coordSig = sign(
        coord,
        v.enrollmentSealSigPreimage(d, cur.treeSize, e, batch.length, item.leaf.batchDigest, merkleRootE),
      );
      push(item);
    }
    const { root, rawCheckpoint } = signCheckpointFor(cur);
    const expectedRootE = cur.epochRecord(e).sealRoots.at(-1);
    const tiles = buildTiles(raws);
    cur.free();
    return { root, rawCheckpoint, expectedRootE, tiles, blobs, evidence };
  }

  // 1. Single multi-join seal (5 real Groth16 proofs) via syncStateLog.
  const singleFixture = buildSealLog([realJoins]);
  const singleCold = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  let singleSynced;
  try {
    singleSynced = await v.syncStateLog({
      state: singleCold,
      anchor,
      nowSecs: 25,
      evidence: singleFixture.evidence,
      transport: {
        checkpointHead: async () => ({ raw: singleFixture.rawCheckpoint, controlSeq: null }),
        tile: async path => singleFixture.tiles.get(path),
        blob: async key => singleFixture.blobs.get(key),
      },
    });
    assert.equal(singleSynced.state.epochRecord(e).enrollmentMembers.length, 5);
    assert.equal(singleSynced.state.epochRecord(e).sealRoots.at(-1), singleFixture.expectedRootE);

    // 2. Split consecutive seals (2 + 3 real Groth16 proofs) via syncStateLog produce the same root.
    const splitFixture = buildSealLog([realJoins.slice(0, 2), realJoins.slice(2)]);
    const splitCold = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    let splitSynced;
    try {
      splitSynced = await v.syncStateLog({
        state: splitCold,
        anchor,
        nowSecs: 25,
        evidence: splitFixture.evidence,
        transport: {
          checkpointHead: async () => ({ raw: splitFixture.rawCheckpoint, controlSeq: null }),
          tile: async path => splitFixture.tiles.get(path),
          blob: async key => splitFixture.blobs.get(key),
        },
      });
      assert.equal(splitSynced.state.epochRecord(e).enrollmentMembers.length, 5);
      assert.equal(splitSynced.state.epochRecord(e).sealRoots.at(-1), singleFixture.expectedRootE);
    } finally {
      splitSynced?.state?.free();
      splitCold.free();
    }
  } finally {
    singleSynced?.state?.free();
    singleCold.free();
  }

  // 3. Oversized EnrollmentSeal (MAX_ENROLLMENT_SEAL_RECORDS + 1 = 1,025 records, ~4 MiB blob)
  // crosses binary WASM framing without hitting byte caps and raises InvalidEnrollmentSeal alarm.
  const base = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  try {
    const raws = [];
    const blobs = new Map();
    const evidence = new Map();
    for (const item of [open(base), null]) {
      const curItem = item ?? activate(base);
      const raw = v.encodeStateLeaf(curItem.leaf);
      base.applyLeafInPlace(curItem.leaf, raw, curItem.companions);
      raws.push(raw);
      for (const [k, val] of curItem.companions.blobs ?? []) blobs.set(k, val);
      if (curItem.companions.aux_json != null) evidence.set(curItem.leaf.header.logSeq, curItem.companions.aux_json);
    }

    const overCount = v.MAX_ENROLLMENT_SEAL_RECORDS + 1;
    const oversizedRecords = Array.from({ length: overCount }, (_, idx) => ({
      ...standardJoin,
      commitment_c: String(idx + 1),
      link_tag_l: String(idx + 1_000_000),
    }));
    // Keys of standardJoin are already canonical; encode directly to avoid slow deep canonicalization.
    const oversizedBytes = new TextEncoder().encode(JSON.stringify(oversizedRecords));
    assert.ok(oversizedBytes.byteLength > 3 * 1024 * 1024, `Expected multi-MiB seal blob, got ${oversizedBytes.byteLength}`);
    assert.ok(oversizedBytes.byteLength < w.WASM_BYTE_CAPS.leafBlobs);
    const oversizedDigestHex = v.digest(oversizedBytes);
    blobs.set(oversizedDigestHex, oversizedBytes);

    const overLeaf = {
      class: v.StateLeafClass.EnrollmentSeal,
      header: new v.LeafHeader(base.treeSize, base.typeHeads),
      epoch: e,
      batchCount: overCount,
      batchDigest: v.wireHex(oversizedDigestHex),
      merkleRootE: 1n,
      coordSig: sign(
        coord,
        v.enrollmentSealSigPreimage(d, base.treeSize, e, overCount, v.wireHex(oversizedDigestHex), 1n),
      ),
    };
    const overRaw = v.encodeStateLeaf(overLeaf);
    raws.push(overRaw);
    const overRoot = v.rfc6962MerkleRoot(raws.map(v.rfc6962LeafHash));
    const overBody = new v.CheckpointBody(anchor.origin, BigInt(raws.length), overRoot);
    const overCheckpoint = v.formatSignedNote({
      body: overBody.formatBody(),
      signatures: [v.signCheckpointEd25519(anchor.origin, coord, overBody)],
    });
    const overTiles = buildTiles(raws);

    const coldOver = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    try {
      await assert.rejects(
        () => v.syncStateLog({
          state: coldOver,
          anchor,
          nowSecs: 25,
          evidence,
          transport: {
            checkpointHead: async () => ({ raw: overCheckpoint, controlSeq: null }),
            tile: async path => overTiles.get(path),
            blob: async key => blobs.get(key),
          },
        }),
        err => err instanceof v.V2AuditAlarm
          && err.kind === v.AuditAlarmKind.InvalidEnrollmentSeal
          && err.evidence?.log_seq === '2'
          && err.evidence?.epoch === String(e),
      );
    } finally {
      coldOver.free();
    }
  } finally {
    base.free();
  }
});

test('WASM solvePow mines valid 18-bit proofs verified by verifyPowSubmission', () => {
  const bucket = '100';
  const nonce = '0'.repeat(32);
  const t0 = performance.now();
  const solved = v.solvePow({
    deployment_id: d,
    epoch: String(e),
    scope: v.PowScope.WrapsFetch,
    target: { minute_bucket: bucket, client_nonce: nonce },
    bits: '18',
  });
  const powMs = performance.now() - t0;
  console.log(JSON.stringify({ powBits: 18, powMs: Number(powMs.toFixed(1)), solutionNonce: solved.solution_nonce }));
  const verified = v.verifyPowSubmission(solved, d, e, v.PowScope.WrapsFetch, 18, 100 * 60);
  assert.equal(verified.bits, 18);
});

test('max-size PollSeal syncStateLog: real votes, 65,536-vote (~74 MiB) boundary, and >MAX_POLL_SEAL_VOTES alarm', async () => {
  const realJoins = proofs.extra.map(extraJoin);
  realJoins.splice(3, 0, standardJoin);
  const realVotes = vectors.blobDigests.pollSeal.value;
  const pollIdHex = realVotes[0].poll_id;
  const pollIdBytes = v.wireHex(pollIdHex, 32);

  function buildPrePollCloseState() {
    const cur = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    const raws = [];
    const blobs = new Map();
    const evidence = new Map();

    function push(item) {
      const raw = v.encodeStateLeaf(item.leaf);
      cur.applyLeafInPlace(item.leaf, raw, item.companions);
      raws.push(raw);
      for (const [k, val] of item.companions.blobs ?? []) blobs.set(k, val);
      if (item.companions.aux_json != null) evidence.set(item.leaf.header.logSeq, item.companions.aux_json);
    }

    push(open(cur));
    push(activate(cur));
    const members = realJoins.map(r => BigInt(r.commitment_c));
    const merkleRootE = new Group([...new Set(members)]).root;
    const sealItem = entry(cur, 'EnrollmentSeal', { epoch: e, batchCount: realJoins.length, merkleRootE }, { batchDigest: realJoins });
    sealItem.leaf.coordSig = sign(
      coord,
      v.enrollmentSealSigPreimage(d, cur.treeSize, e, realJoins.length, sealItem.leaf.batchDigest, merkleRootE),
    );
    push(sealItem);
    // Open and activate e + 1 so epoch e closes at the PollSeal boundary.
    const nextEpoch = e + 1n;
    const bkNext = fill(32, 0x55);
    push(open(cur, {
      epoch: String(nextEpoch),
      epoch_key_commit: v.epochKeyCommitE(d, nextEpoch, bkNext),
      prev_key_wrap: hex(fill(60, 0x22)),
      opens_at_secs: '20',
    }));
    push(activate(cur));
    return { cur, raws, blobs, evidence };
  }

  // 1. Positive real-proof PollSeal replay through syncStateLog.
  {
    const { cur, raws, blobs, evidence } = buildPrePollCloseState();
    const cold = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    let synced;
    try {
      const votesBytes = v.canonical(realVotes);
      const votesDigestHex = v.digest(votesBytes);
      blobs.set(votesDigestHex, votesBytes);
      const pollLeaf = {
        class: v.StateLeafClass.PollSeal,
        header: new v.LeafHeader(cur.treeSize, cur.typeHeads),
        pollId: pollIdBytes,
        epoch: e,
        voteCount: realVotes.length,
        sortedVotesDigest: v.wireHex(votesDigestHex, 32),
        coordSig: sign(
          coord,
          v.pollSealSigPreimage(d, cur.treeSize, pollIdBytes, e, realVotes.length, v.wireHex(votesDigestHex, 32)),
        ),
      };
      const pollRaw = v.encodeStateLeaf(pollLeaf);
      raws.push(pollRaw);
      const root = v.rfc6962MerkleRoot(raws.map(v.rfc6962LeafHash));
      const body = new v.CheckpointBody(anchor.origin, BigInt(raws.length), root);
      const rawCheckpoint = v.formatSignedNote({
        body: body.formatBody(),
        signatures: [v.signCheckpointEd25519(anchor.origin, coord, body)],
      });
      const tiles = buildTiles(raws);

      synced = await v.syncStateLog({
        state: cold,
        anchor,
        nowSecs: 25,
        evidence,
        transport: {
          checkpointHead: async () => ({ raw: rawCheckpoint, controlSeq: null }),
          tile: async path => tiles.get(path),
          blob: async key => blobs.get(key),
        },
      });
      assert.equal(synced.state.sealedPolls.size, 1);
      assert.equal(synced.state.sealedPolls.get(pollIdHex).length, realVotes.length);
    } finally {
      synced?.state?.free();
      cold.free();
      cur.free();
    }
  }

  // 2. Max-size PollSeal (65,536 votes, 256-byte encrypted_choice each, ~73 MiB > 64 MiB)
  // crosses JS encodeBatchBinary + WASM framing without RangeError, reaching PollSeal verification.
  {
    const { cur, raws, blobs, evidence } = buildPrePollCloseState();
    const cold = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    try {
      const sample = realVotes[0];
      const maxChoiceB64 = v.encodeBase64(fill(v.MAX_VOTE_ENCRYPTED_CHOICE_BYTES, 0xab));
      const prefix = `{"encrypted_choice":"${maxChoiceB64}","epoch":"${sample.epoch}","merkle_root_e_p":"${sample.merkle_root_e_p}","nullifier":"`;
      const suffix = `","poll_id":"${sample.poll_id}","semaphore_proof":"${sample.semaphore_proof}"}`;
      const parts = new Array(v.MAX_POLL_SEAL_VOTES);
      for (let i = 0; i < v.MAX_POLL_SEAL_VOTES; i++) {
        // Strictly ascending 76-digit decimal nullifiers so big-endian 32-byte order is strictly ascending.
        parts[i] = `${prefix}${String(100000 + i).padStart(76, '1')}${suffix}`;
      }
      const maxPollJson = `[${parts.join(',')}]`;
      const maxPollBytes = new TextEncoder().encode(maxPollJson);
      assert.ok(
        maxPollBytes.byteLength > 64 * 1024 * 1024,
        `Expected >64 MiB max-size PollSeal blob, got ${maxPollBytes.byteLength}`,
      );
      assert.ok(
        maxPollBytes.byteLength <= v.MAX_POLL_SEAL_BLOB_BYTES,
        `Max PollSeal blob ${maxPollBytes.byteLength} exceeded MAX_POLL_SEAL_BLOB_BYTES (${v.MAX_POLL_SEAL_BLOB_BYTES})`,
      );
      const maxDigestHex = v.digest(maxPollBytes);
      blobs.set(maxDigestHex, maxPollBytes);

      const pollSeq = cur.treeSize;
      const pollLeaf = {
        class: v.StateLeafClass.PollSeal,
        header: new v.LeafHeader(pollSeq, cur.typeHeads),
        pollId: pollIdBytes,
        epoch: e,
        voteCount: v.MAX_POLL_SEAL_VOTES,
        sortedVotesDigest: v.wireHex(maxDigestHex, 32),
        coordSig: sign(
          coord,
          v.pollSealSigPreimage(d, pollSeq, pollIdBytes, e, v.MAX_POLL_SEAL_VOTES, v.wireHex(maxDigestHex, 32)),
        ),
      };
      const pollRaw = v.encodeStateLeaf(pollLeaf);
      const allRaws = [...raws, pollRaw];
      const root = v.rfc6962MerkleRoot(allRaws.map(v.rfc6962LeafHash));
      const body = new v.CheckpointBody(anchor.origin, BigInt(allRaws.length), root);
      const rawCheckpoint = v.formatSignedNote({
        body: body.formatBody(),
        signatures: [v.signCheckpointEd25519(anchor.origin, coord, body)],
      });
      const tiles = buildTiles(allRaws);

      // Must NOT throw RangeError at the JS/WASM framing boundary; must reach PollSeal proof check and raise InvalidPollSeal.
      await assert.rejects(
        () => v.syncStateLog({
          state: cold,
          anchor,
          nowSecs: 25,
          evidence,
          transport: {
            checkpointHead: async () => ({ raw: rawCheckpoint, controlSeq: null }),
            tile: async path => tiles.get(path),
            blob: async key => blobs.get(key),
          },
        }),
        err => err instanceof v.V2AuditAlarm
          && err.kind === v.AuditAlarmKind.InvalidPollSeal
          && err.evidence?.log_seq === String(pollSeq)
          && err.evidence?.epoch === String(e)
          && err.evidence?.poll_id === pollIdHex,
      );

      // 3. > MAX_POLL_SEAL_VOTES (65,537) fails closed with InvalidPollSeal alarm.
      const overCount = v.MAX_POLL_SEAL_VOTES + 1;
      const emptyBytes = new TextEncoder().encode('[]');
      const emptyDigestHex = v.digest(emptyBytes);
      blobs.set(emptyDigestHex, emptyBytes);
      const overLeaf = {
        class: v.StateLeafClass.PollSeal,
        header: new v.LeafHeader(pollSeq, cur.typeHeads),
        pollId: pollIdBytes,
        epoch: e,
        voteCount: overCount,
        sortedVotesDigest: v.wireHex(emptyDigestHex, 32),
        coordSig: sign(
          coord,
          v.pollSealSigPreimage(d, pollSeq, pollIdBytes, e, overCount, v.wireHex(emptyDigestHex, 32)),
        ),
      };
      const overRaws = [...raws, v.encodeStateLeaf(overLeaf)];
      const overRoot = v.rfc6962MerkleRoot(overRaws.map(v.rfc6962LeafHash));
      const overBody = new v.CheckpointBody(anchor.origin, BigInt(overRaws.length), overRoot);
      const overCheckpoint = v.formatSignedNote({
        body: overBody.formatBody(),
        signatures: [v.signCheckpointEd25519(anchor.origin, coord, overBody)],
      });
      const overTiles = buildTiles(overRaws);
      const coldOver = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
      try {
        await assert.rejects(
          () => v.syncStateLog({
            state: coldOver,
            anchor,
            nowSecs: 25,
            evidence,
            transport: {
              checkpointHead: async () => ({ raw: overCheckpoint, controlSeq: null }),
              tile: async path => overTiles.get(path),
              blob: async key => blobs.get(key),
            },
          }),
          err => err instanceof v.V2AuditAlarm
            && err.kind === v.AuditAlarmKind.InvalidPollSeal
            && err.evidence?.log_seq === String(pollSeq)
            && err.evidence?.epoch === String(e)
            && err.evidence?.poll_id === pollIdHex,
        );
      } finally {
        coldOver.free();
      }
    } finally {
      cold.free();
      cur.free();
    }
  }
});
