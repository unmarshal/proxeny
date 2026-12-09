import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex, concatBytes } from '@noble/hashes/utils.js';
import { Group } from '@semaphore-protocol/group';
import * as v from '../../sdk/v2/index.mjs';
import * as w from '../../sdk/v2/wasm.mjs';
import { admin, anchor, coord, d, e, fill, genesis, keys, sign } from './fixtures.mjs';

function buildScaleLogFixture(totalLeaves = 5120) {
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
    recordLeaf({
      leaf,
      companions: { blobs: new Map([[cfgDigestHex, cfgBytes]]) },
    });
  }

  const root = builder.rootHash;
  const body = new v.CheckpointBody(anchor.origin, BigInt(totalLeaves), root);
  const rawCheckpoint = v.formatSignedNote({
    body: body.formatBody(),
    signatures: [v.signCheckpointEd25519(anchor.origin, coord, body)],
  });
  const tiles = new Map();
  for (let start = 0; start < totalLeaves; start += 256) {
    const tileIdx = start / 256;
    const path = v.dataTilePath(tileIdx);
    tiles.set(path, concatBytes(...raws.slice(start, start + 256)));
  }

  builder.free();
  return { scaleGenesis, rawCheckpoint, root, tiles, blobs, evidence };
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

import { vectors } from './fixtures.mjs';
function vectors_vkeys() {
  return vectors.vkeys;
}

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

test('binary companion framing replays >9 MiB blobs exceeding the old 8 MiB cap and rejects >64 MiB fail-closed', async () => {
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

    // > 64 MiB binary blob map must fail closed with RangeError before touching WASM.
    assert.throws(
      () => w.encodeBlobsBinary(new Map([
        ['00'.repeat(32), new Uint8Array(33 * 1024 * 1024)],
        ['11'.repeat(32), new Uint8Array(33 * 1024 * 1024)],
      ])),
      RangeError,
    );
  } finally {
    synced?.state?.free();
    state.free();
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
