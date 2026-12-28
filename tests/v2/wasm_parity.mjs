import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import * as w from '../../sdk/v2/wasm.mjs';
import {
  activate,
  boardKey,
  checkpoint,
  coord,
  d,
  e,
  entry,
  fill,
  genesis,
  governance,
  inputs,
  leanImtRoot,
  open,
  sign,
  vectors,
} from './fixtures.mjs';

const ROOT = resolve(new URL('../..', import.meta.url).pathname);
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : resolve(ROOT, 'target');
const PKG_DIR = process.env.PROXENY_WASM_PKG_DIR
  ? resolve(process.env.PROXENY_WASM_PKG_DIR)
  : resolve(TARGET_DIR, 'wasm-pkg');

const realBindings = await import(pathToFileURL(join(PKG_DIR, 'proxeny_core_wasm.js')).href);
const wasmBytes = await readFile(join(PKG_DIR, 'proxeny_core_wasm_bg.wasm'));

const proofs = JSON.parse(
  await readFile(
    process.env.PROXENY_REPLAY_FIXTURE
      ?? new URL('../../crates/proxeny-coordinator/src/v2/service/tests/proofs.json', import.meta.url),
    'utf8',
  ),
);
const wire = JSON.parse(await readFile(resolve(ROOT, 'interop/v2/wire-vectors.json'), 'utf8'));

const primary = vectors.blobDigests.personaClaimProof.value;
const persona = v.wireHex(inputs.personaSeed);
const standard = vectors.blobDigests.enrollmentSeal.value[0];

function extraJoin({ c, r, l, proof, chunk }) {
  return {
    ...standard,
    commitment_c: c,
    r_root: r,
    link_tag_l: l,
    proof,
    ban_chunks: [{ ...standard.ban_chunks[0], proof: chunk }],
  };
}

function seal(state, join) {
  const members = [...state.epochRecord(e).enrollmentMembers, BigInt(join.commitment_c)];
  const merkleRootE = leanImtRoot([...new Set(members)]);
  const item = entry(state, 'EnrollmentSeal', { epoch: e, batchCount: 1, merkleRootE }, { batchDigest: [join] });
  item.leaf.coordSig = sign(
    coord,
    v.enrollmentSealSigPreimage(d, state.treeSize, e, 1, item.leaf.batchDigest, merkleRootE),
  );
  return item;
}

function claim(state, proof = primary, seed = persona, claimInputs = proof.claim_gate_inputs) {
  const i = claimInputs;
  return entry(
    state,
    'PersonaClaim',
    {
      epoch: e,
      slot: Number(i.slot),
      personaPk: ed25519.getPublicKey(seed),
      tagNonce: BigInt(i.tag_nonce),
      personaTag: BigInt(i.persona_tag),
      kemPubField: BigInt(i.kem_pub_field),
      nullifier: BigInt(i.nullifier),
      linkTagL: BigInt(i.link_tag_l),
      merkleRootE: BigInt(i.merkle_root_e),
      personaSig: sign(
        seed,
        v.personaClaimSigPreimage(
          d,
          e,
          Number(i.slot),
          BigInt(i.link_tag_l),
          BigInt(i.nullifier),
          BigInt(i.persona_tag),
          BigInt(i.tag_nonce),
          BigInt(i.persona_pk_field),
          BigInt(i.kem_pub_field),
          BigInt(i.merkle_root_e),
        ),
      ),
    },
    { claimProofDigest: proof },
  );
}

function name(state, raw, claimSeq, epochNum = e, seed = persona) {
  const pk = ed25519.getPublicKey(seed);
  return entry(
    state,
    'PersonaName',
    {
      claimSeq,
      claimEpoch: epochNum,
      personaPk: pk,
      personaSig: sign(seed, v.personaNameSigPreimage(d, v.wireHex(v.digest(pk)), claimSeq, epochNum, v.wireHex(v.digest(raw)))),
    },
    { ciphertextDigest: raw },
  );
}

function assertAlarmEvidence(kind, evidence, label) {
  assert.ok(evidence && typeof evidence === 'object', `${label}: missing alarm evidence object`);
  switch (kind) {
    case v.AuditAlarmKind.TypeHeadsStepMismatch:
    case v.AuditAlarmKind.BelowCheckpointWalkFailed:
      assert.match(String(evidence.log_seq), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing log_seq evidence`);
      break;
    case v.AuditAlarmKind.InvalidEpochActivate:
    case v.AuditAlarmKind.InvalidEnrollmentSeal:
      assert.match(String(evidence.log_seq), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing log_seq evidence`);
      assert.match(String(evidence.epoch), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing epoch evidence`);
      break;
    case v.AuditAlarmKind.InvalidPollSeal:
      assert.match(String(evidence.log_seq), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing log_seq evidence`);
      assert.match(String(evidence.epoch), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing epoch evidence`);
      assert.match(String(evidence.poll_id), /^[0-9a-f]{64}$/u, `${label}: missing poll_id evidence`);
      break;
    case v.AuditAlarmKind.AuditCheckpointMismatch:
      assert.match(String(evidence.expected), /^[0-9a-f]{64}$/u, `${label}: missing expected root evidence`);
      assert.match(String(evidence.observed), /^[0-9a-f]{64}$/u, `${label}: missing observed root evidence`);
      break;
    case v.AuditAlarmKind.NonMonotonicAuditCheckpoint:
      assert.match(String(evidence.prev_size), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing prev_size evidence`);
      assert.match(String(evidence.next_size), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing next_size evidence`);
      break;
    case v.AuditAlarmKind.ContiguousTileReplayFailed:
      assert.match(String(evidence.at_seq), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing at_seq evidence`);
      break;
    case v.AuditAlarmKind.CheckpointKeyRollbackBelowAudit:
      assert.match(String(evidence.rollback_size), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing rollback_size evidence`);
      assert.match(String(evidence.audit_size), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing audit_size evidence`);
      break;
    case v.AuditAlarmKind.StaleOpenEpochDeadline:
      assert.match(String(evidence.epoch), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing epoch evidence`);
      assert.match(String(evidence.deadline_secs), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing deadline_secs evidence`);
      assert.match(String(evidence.now_secs), /^(?:0|[1-9][0-9]*)$/u, `${label}: missing now_secs evidence`);
      break;
    case v.AuditAlarmKind.ConsistencyProofFailed:
      break;
    default:
      assert.fail(`${label}: unhandled alarm kind ${kind}`);
  }
}

test('WASM facade replays golden wire vectors, projections, multi-epoch handles, and sync verification', async () => {
  assert.equal(v.isWasmCoreInitialized(), true);

  let wireState = v.V2ClientState.fromGenesis(wire.replay.genesis, vectors.vkeys);
  for (const step of wire.replay.validSteps) {
    const raw = v.wireHex(step.leafWireHex);
    const blobs = new Map(Object.entries(step.companions.blobs ?? {}).map(([k, h]) => [k, v.wireHex(h)]));
    wireState = wireState.applyLeaf(null, raw, { blobs, aux_json: step.companions.aux_json ?? undefined });
  }
  assert.equal(String(wireState.treeSize), wire.replay.expected.treeSize);
  assert.equal(hex(wireState.rootHash), wire.replay.expected.rootHash);

  for (const neg of wire.replay.negatives) {
    const raw = v.wireHex(neg.leafWireHex);
    const blobs = new Map(Object.entries(neg.companions.blobs ?? {}).map(([k, h]) => [k, v.wireHex(h)]));
    assert.throws(
      () => wireState.applyLeaf(null, raw, { blobs, aux_json: neg.companions.aux_json ?? undefined }),
      err => {
        if (neg.expectedClass === 'Rejected') {
          return err instanceof Error && !(err instanceof v.V2AuditAlarm)
            && new RegExp(neg.expectedRustMessage, 'i').test(err.message);
        }
        assert.ok(err instanceof v.V2AuditAlarm, `${neg.name}: expected V2AuditAlarm`);
        assert.equal(err.kind, neg.expectedClass, `${neg.name}: alarm kind mismatch`);
        assertAlarmEvidence(err.kind, err.evidence, neg.name);
        return true;
      },
      neg.name,
    );
  }

  // Multi-epoch backchaining + projections via V2ClientState facade
  let state = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  const opened = state.applyLeaf(open(state).leaf, v.encodeStateLeaf(open(state).leaf), open(state).companions);
  const live = opened.applyLeaf(activate(opened).leaf, v.encodeStateLeaf(activate(opened).leaf), activate(opened).companions);
  const joins = proofs.extra.map(extraJoin);
  joins.splice(3, 0, standard);
  let enrolled = live;
  for (const join of joins) {
    const item = seal(enrolled, join);
    enrolled = enrolled.applyLeaf(item.leaf, v.encodeStateLeaf(item.leaf), item.companions);
  }
  const epRec = enrolled.epochRecord(e);
  assert.equal(epRec.lifecycle, 'activated');
  assert.equal(epRec.enrollmentMembers.length, joins.length);
  assert.ok(epRec.adminKeyWraps.length >= 1);
  assert.equal(typeof epRec.adminKeyWraps[0].publicKey, 'string');
  assert.deepEqual(enrolled.admissionRoster(e).map(String), keysRosterExpected());
  assert.equal(enrolled.readTokenWindow().length, 1);

  const claimItem = claim(enrolled);
  const claimed = enrolled.applyLeaf(claimItem.leaf, v.encodeStateLeaf(claimItem.leaf), claimItem.companions);
  const claimSeq = enrolled.treeSize;
  const ct42 = await v.sealPersonaName(
    v.derivePersonaLogKey(boardKey, d, e),
    'alice',
    d,
    e,
    claimSeq,
    v.wireHex(v.digest(ed25519.getPublicKey(persona))),
    fill(12, 1),
  );
  const nameItem = name(claimed, ct42, claimSeq);
  const named = claimed.applyLeaf(nameItem.leaf, v.encodeStateLeaf(nameItem.leaf), nameItem.companions);
  const boardKey43 = fill(32, 0x55);
  const prevWrap43 = await v.sealPrevKeyWrap(v.deriveBackchainWrapKey(boardKey43, d, e + 1n), boardKey, d, e + 1n, fill(12, 2));
  const open43Item = open(named, {
    epoch: String(e + 1n),
    epoch_key_commit: v.epochKeyCommitE(d, e + 1n, boardKey43),
    prev_key_wrap: hex(prevWrap43),
    opens_at_secs: '20',
  });
  const opened43 = named.applyLeaf(open43Item.leaf, v.encodeStateLeaf(open43Item.leaf), open43Item.companions);
  const act43Item = activate(opened43);
  const active43 = opened43.applyLeaf(act43Item.leaf, v.encodeStateLeaf(act43Item.leaf), act43Item.companions);
  const handles = await active43.resolveHandles(e + 1n, boardKey43, new Map([[claimed.treeSize, ct42]]));
  assert.equal(handles.owners.get('alice').ownerClaimSeq, claimSeq);

  // Sync pin round-trip & rootWithSuffix & migration authority projections
  const pin = v.pinFromState(active43);
  const anchor = { origin: genesis.origin, coordPk: ed25519.getPublicKey(coord), thresholdK: 0, witnesses: [] };
  const verifiedPin = v.verifyClientSync(pin, {
    state: active43,
    rawCheckpoint: checkpoint(active43),
    anchor,
    nowSecs: 25n,
  });
  assert.deepEqual(verifiedPin.rootHash, active43.rootHash);

  const mig = governance(active43, {
    kind: 'SetCheckpointKey',
    new_coord_checkpoint_pk: hex(ed25519.getPublicKey(fill(32, 9))),
    audited_prefix_size: String(active43.treeSize),
    audited_prefix_root: hex(active43.rootHash),
    migration_reason: 'rotation',
  }, { newOrigin: 'migrated-log' });
  const migRaw = v.encodeStateLeaf(mig.leaf);
  assert.equal(mig.leaf.header.logSeq, active43.treeSize);
  assert.ok(active43.rootWithSuffix([migRaw]) instanceof Uint8Array);
  const bootAuth = active43.bootstrapCheckpointAuthority([{
    leaf: mig.leaf,
    payload: mig.companions.blobs.get(hex(mig.leaf.payloadDigest)),
    aux: mig.companions.aux_json,
  }]);
  assert.equal(bootAuth.origin, 'migrated-log');
});

function keysRosterExpected() {
  return vectors.keys.directoryMembers;
}

test('WASM facade enforces strict typeof and byte-cap guards without hanging', () => {
  assert.equal(typeof v.resolveHandles, 'function');
  for (const [exportName, exportVal] of Object.entries(v)) {
    assert.notEqual(exportVal, undefined, `Ambiguous/undefined sdk export: ${exportName}`);
  }
  // Guard assertWasmString directly first so WF01 fails deterministically without passing BigInt to wasm-bindgen.
  for (const bad of [42, 42n, {}, [], null, undefined]) {
    assert.throws(() => w.assertWasmString(bad, 'arg', 64), TypeError);
    assert.throws(() => w.wasmCanonicalJson(bad), TypeError);
    assert.throws(() => w.wasmParseTilePath(bad), TypeError);
    assert.throws(() => w.wasmParseSignedNote(bad), TypeError);
    assert.throws(() => w.wasmVerifyConsistency('0', bad, '1', '00'.repeat(32), '[]'), TypeError);
  }
  // toWasmDecimalString accepts non-negative safe integers, u64 BigInts, and canonical decimal strings.
  const st = w.ManagedProtocolState.fromGenesis(JSON.stringify(genesis), vectors.vkeys);
  try {
    for (const badNonNum of [null, undefined, {}, []]) {
      assert.throws(() => w.wasmTilePath(badNonNum, '0', null), TypeError);
      assert.throws(() => w.wasmVerifyConsistency(badNonNum, '00'.repeat(32), '1', '00'.repeat(32), '[]'), TypeError);
      assert.throws(() => st.prefixRootHex(badNonNum), TypeError);
      assert.throws(() => st.headsAt(badNonNum), TypeError);
    }
    for (const badInt of [-1, -1n, 1.5, 1n << 64n, '01', 'abc', '18446744073709551616']) {
      assert.throws(() => w.wasmTilePath(badInt, '0', null), RangeError);
      assert.throws(() => w.wasmVerifyConsistency(badInt, '00'.repeat(32), '1', '00'.repeat(32), '[]'), RangeError);
      assert.throws(() => st.prefixRootHex(badInt), RangeError);
      assert.throws(() => st.headsAt(badInt), RangeError);
    }
    for (const validZero of [0, 0n, '0']) {
      assert.equal(w.wasmTilePath(validZero, validZero, null), 'tile/0/000');
      assert.ok(typeof st.prefixRootHex(validZero) === 'string');
      assert.ok(Array.isArray(st.headsAt(validZero)));
    }
    // Byte caps trigger RangeError before crossing WASM.
    assert.throws(() => st.applyLeaf(new Uint8Array(w.WASM_BYTE_CAPS.rawLeaf + 1), undefined, new Map()), RangeError);
    assert.throws(() => st.applyLeaf(new Uint8Array(10), '"'.repeat(w.WASM_BYTE_CAPS.aux + 1), new Map()), RangeError);
    assert.throws(() => w.wasmCanonicalJson(' '.repeat(w.WASM_BYTE_CAPS.json + 1)), RangeError);
    assert.throws(() => w.ManagedProtocolState.fromGenesis(' '.repeat(w.WASM_BYTE_CAPS.genesis + 1), null), RangeError);
    assert.throws(() => w.assertWasmString('é'.repeat(33), 'utf8', 64), RangeError);

    // Additional boundary & pinning guards (WF07..WF14).
    assert.throws(() => w.assertWasmBytes('not-bytes', 'bytes', 64), TypeError);
    assert.throws(() => w.assertWasmBytes([1, 2, 3], 'bytes', 64), TypeError);
    assert.throws(() => w.assertWasmBytes(new Uint8Array(65), 'bytes', 64), RangeError);
    assert.throws(() => w.assertWasmOptionalString(null, 'auxJson', 64), TypeError);
    assert.throws(() => w.assertWasmOptionalString('', 'auxJson', 64), TypeError);
    for (const badDec of ['01', '18446744073709551616', -1n, (1n << 64n), 1.5, 'abc']) {
      assert.throws(() => w.toWasmDecimalString(badDec, 'counter'), RangeError);
    }
    // Minimal 8-byte empty WASM module (0 imports) must fail import count check (WF29).
    const emptyWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    assert.throws(() => w.verifyWasmImports(new WebAssembly.Module(emptyWasm)), /Unexpected WASM import count/);

    // Minimal 29-byte WASM module importing ambient "env"."now" (WF11).
    const ambientWasm = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
      0x02, 0x0b, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x03, 0x6e, 0x6f, 0x77, 0x00, 0x00,
    ]);
    assert.throws(() => w.verifyWasmImports(new WebAssembly.Module(ambientWasm)), /Forbidden ambient WASM import/);
    assert.throws(
      () => w.verifyPinnedWasmSha256(new Uint8Array(4), 'not-hex', () => '00'.repeat(32)),
      RangeError,
    );
    assert.throws(
      () => w.verifyPinnedWasmSha256(new Uint8Array(4), 'ff'.repeat(32), () => '00'.repeat(32)),
      /Pinned WASM SHA-256 mismatch/,
    );
    const halfPlusLeafBlobs = Math.floor(w.WASM_BYTE_CAPS.leafBlobs / 2) + 1024;
    assert.throws(
      () => w.encodeBlobsBinary(new Map([
        ['00'.repeat(32), new Uint8Array(halfPlusLeafBlobs)],
        ['11'.repeat(32), new Uint8Array(halfPlusLeafBlobs)],
      ])),
      err => err instanceof RangeError && /companion blobs exceed/.test(err.message),
    );
    assert.throws(
      () => w.encodeBlobsBinary(new Map([
        ['00'.repeat(32), new Uint8Array(w.WASM_BYTE_CAPS.leafBlobs - 10)],
      ])),
      err => err instanceof RangeError && /blobs_bin exceeds/.test(err.message),
    );
    // Companion blob count cap (> 16) and digest hex format check (WF22, WF23).
    assert.throws(
      () => w.encodeBlobsBinary(new Map(Array.from({ length: 17 }, (_, i) => [i.toString(16).padStart(64, '0'), new Uint8Array(1)]))),
      err => err instanceof RangeError && /Companion blob count exceeds/.test(err.message),
    );
    assert.throws(
      () => w.encodeBlobsBinary(new Map([['zz'.repeat(32), new Uint8Array(1)]])),
      err => err instanceof RangeError && /Invalid companion blob digest hex/.test(err.message),
    );
    // Batch leaf count cap (> 512) and cumulative batch byte cap (WF20, WF21).
    assert.throws(
      () => w.encodeBatchBinary(Array.from({ length: 513 }, () => ({ rawLeaf: new Uint8Array(1), blobs: new Map() }))),
      err => err instanceof RangeError && /Batch leaf count exceeds/.test(err.message),
    );
    const largeBatchBlob = new Uint8Array(Math.floor(w.WASM_BYTE_CAPS.batch / 2) + 1024);
    assert.throws(
      () => w.encodeBatchBinary([
        { rawLeaf: new Uint8Array(1), blobs: new Map([['00'.repeat(32), largeBatchBlob]]) },
        { rawLeaf: new Uint8Array(1), blobs: new Map([['11'.repeat(32), largeBatchBlob]]) },
      ]),
      err => err instanceof RangeError && /batch_bin exceeds/.test(err.message),
    );
    // Handle ciphertexts binary byte cap (WF26).
    const oneMiB = new Uint8Array(1024 * 1024);
    assert.throws(
      () => w.encodeCiphertextsBinary(new Map(Array.from({ length: 17 }, (_, i) => [BigInt(i), oneMiB]))),
      err => err instanceof RangeError && /ciphertexts exceed/.test(err.message),
    );
    // Freed handle guard (WF18).
    const disposable = w.ManagedProtocolState.fromGenesis(JSON.stringify(genesis), null);
    disposable.free();
    assert.throws(() => disposable.summary(), /Protocol state handle was freed/);

    // Hot-swapping initWasmCore without allowReinit fails closed.
    assert.throws(() => w.initWasmCore(realBindings, wasmBytes), /already initialized/);

    // Strict GenesisDto rejects missing recovery_root_pk / initial_epoch / directory / bans.
    for (const omitted of ['recovery_root_pk', 'initial_epoch', 'directory', 'bans']) {
      const stripped = structuredClone(genesis);
      delete stripped[omitted];
      assert.throws(() => v.V2ClientState.fromGenesis(stripped), err => err.status === 400);
    }

    // Falsy non-nullish verifyingKeys must reject with TypeError instead of treating as omitted.
    for (const badVkeys of [0, 0n, false, '']) {
      assert.throws(() => w.getOrPrepareVkeysHandle(badVkeys), TypeError);
      assert.throws(() => w.ManagedProtocolState.fromGenesis(JSON.stringify(genesis), badVkeys), TypeError);
      assert.throws(() => st.applyLeaf(new Uint8Array(10), undefined, new Map(), badVkeys), TypeError);
    }

    // Binding keys on an offline genesis (without verifying_key_digests) must populate verifyingKeyDigests.
    const noDigestGenesis = { ...genesis };
    delete noDigestGenesis.verifying_key_digests;
    const unpinnedOnly = v.V2ClientState.fromGenesis(noDigestGenesis, null);
    assert.equal(unpinnedOnly.verifyingKeyDigests, null);
    const unpinnedOpen = open(unpinnedOnly);
    assert.throws(
      () => unpinnedOnly.applyLeaf(unpinnedOpen.leaf, v.encodeStateLeaf(unpinnedOpen.leaf), unpinnedOpen.companions, vectors.vkeys),
      err => !(err instanceof v.V2AuditAlarm) && /independently pinned verification keys/i.test(err.message) && err.status === 400,
    );

    const offlineState = v.V2ClientState.fromGenesis(noDigestGenesis, vectors.vkeys);
    assert.deepEqual(
      offlineState.verifyingKeyDigests,
      ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'].map(k => vectors.vkeyDigests[k]),
    );

    // Conflicting verifyingKeys must neither hit wrong vkeyCache entry nor bypass bind_replay_verifying_keys
    // across applyLeaf, applyLeafInPlace, and applyLeavesInPlace (WF06, WF12, WF24, WF25).
    const altVkeys = structuredClone(vectors.vkeys);
    altVkeys.join_gate.vk_alpha_1 = structuredClone(altVkeys.join_gate.IC[0]);
    assert.notEqual(w.getOrPrepareVkeysHandle(vectors.vkeys), w.getOrPrepareVkeysHandle(altVkeys));
    const altMemberVkeys = structuredClone(vectors.vkeys);
    altMemberVkeys.member_gate.vk_alpha_1 = structuredClone(altMemberVkeys.member_gate.IC[0]);
    assert.notEqual(w.getOrPrepareVkeysHandle(vectors.vkeys), w.getOrPrepareVkeysHandle(altMemberVkeys));
    const item = open(offlineState);
    const itemRaw = v.encodeStateLeaf(item.leaf);
    assert.throws(
      () => offlineState.applyLeaf(item.leaf, itemRaw, item.companions, altVkeys),
      /Verifying keys differ/i,
    );
    const inPlaceClone = offlineState.clone();
    try {
      assert.throws(
        () => inPlaceClone.applyLeafInPlace(item.leaf, itemRaw, item.companions, altVkeys),
        /Verifying keys differ/i,
      );
      assert.throws(
        () => inPlaceClone.applyLeavesInPlace([{ leaf: item.leaf, rawLeaf: itemRaw, companions: item.companions }], altVkeys),
        /Verifying keys differ/i,
      );
    } finally {
      inPlaceClone.free();
    }
    offlineState.free();
    unpinnedOnly.free();
  } finally {
    st.free();
  }
});

test('REAL WebAssembly.RuntimeError trap creates a fresh WebAssembly.Instance and fails old handles loudly', () => {
  const beforeGen = w.wasmGeneration();
  let armed = false;
  const trapBindings = {
    ...realBindings,
    canonical_json(input) {
      if (armed) {
        // Abort inside the instance: an allocation larger than isize::MAX makes
        // __wbindgen_malloc hit malloc_failure(), which aborts with an immediate
        // `unreachable` trap. Do not pass non-string arguments to the glue here:
        // passStringToWasm0 feeds NaN lengths to __wbindgen_realloc and spins forever.
        realBindings.initSync().__wbindgen_malloc(0xffff_fff0, 8);
        throw new Error('expected __wbindgen_malloc to trap');
      }
      return realBindings.canonical_json(input);
    },
  };

  try {
    w.initWasmCore(trapBindings, wasmBytes, { allowReinit: true });
    const preTrapGen = w.wasmGeneration();
    const preTrapMem = w.wasmCurrentMemory();
    assert.ok(preTrapMem instanceof WebAssembly.Memory);

    const s0 = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    const item = open(s0);
    const raw = v.encodeStateLeaf(item.leaf);

    // Trigger an actual WASM `unreachable` trap (allocator abort) inside canonical_json.
    armed = true;
    assert.throws(
      () => w.wasmCanonicalJson('{}'),
      err => err instanceof w.WasmTrapResetError && /WASM execution trapped: /u.test(err.message),
    );
    armed = false;

    const postTrapMem = w.wasmCurrentMemory();
    assert.equal(w.wasmGeneration(), preTrapGen + 1);
    assert.ok(postTrapMem instanceof WebAssembly.Memory);
    assert.notEqual(postTrapMem, preTrapMem, 'trap recovery must allocate a fresh WebAssembly.Instance');

    // Old surviving handles must fail closed instead of operating on stale generation.
    assert.throws(() => s0.applyLeaf(item.leaf, raw, item.companions), w.WasmTrapResetError);

    // Clean state constructed on the new instance works normally.
    const fresh = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
    const s1 = fresh.applyLeaf(item.leaf, raw, item.companions);
    assert.equal(s1.treeSize, 1n);
    assert.equal(hex(s1.prefixRoot(1n)), hex(s1.rootHash));
    s1.free();
    fresh.free();
  } finally {
    w.initWasmCore(realBindings, wasmBytes, { allowReinit: true });
    assert.ok(w.wasmGeneration() > beforeGen);
  }
});

test('committed parity corpus matches WASM core across all cases', async () => {
  const corpus = JSON.parse(await readFile(resolve(ROOT, 'interop/v2/parity-corpus.json'), 'utf8'));
  assert.ok(corpus.cases.length >= 150, `Expected >= 150 parity corpus cases, got ${corpus.cases.length}`);

  const resolveBlobs = blobRefs => {
    const out = new Map();
    for (const [claimedDigestHex, poolKey] of Object.entries(blobRefs ?? {})) {
      out.set(claimedDigestHex, v.wireHex(corpus.blobs[poolKey]));
    }
    return out;
  };

  const prefixStates = new Map();
  try {
    for (const p of corpus.prefixes) {
      let cur = p.base
        ? prefixStates.get(p.base).clone()
        : v.V2ClientState.fromGenesis(corpus.genesis, vectors.vkeys);
      try {
        for (const step of p.steps) {
          const next = cur.applyLeaf(null, v.wireHex(step.leafWireHex), {
            blobs: resolveBlobs(step.blobRefs),
            aux_json: step.auxJson ?? undefined,
          });
          cur.free();
          cur = next;
        }
        prefixStates.set(p.name, cur);
        cur = null;
      } finally {
        if (cur) cur.free();
      }
    }

    for (const c of corpus.cases) {
      const base = prefixStates.get(c.prefix);
      assert.ok(base, `Missing prefix ${c.prefix} for ${c.id}`);
      let next = null;
      try {
        next = base.applyLeaf(null, v.wireHex(c.leafWireHex), {
          blobs: resolveBlobs(c.blobRefs),
          aux_json: c.auxJson ?? undefined,
        });
        assert.equal(c.expected.verdict, 'ok', `${c.id}: expected ${c.expected.verdict}, got ok`);
        const summary = {
          treeSize: String(next.treeSize),
          rootHash: hex(next.rootHash),
          liveEpoch: next.liveEpoch === null ? null : String(next.liveEpoch),
          authSeq: String(next.authSeq),
          banCount: String(next.globalBans.length),
          moderationCount: String(next.moderationLog.size),
          gatewayConfigCount: String(next.gatewayConfigs.size),
        };
        assert.deepEqual(summary, c.expected.summary, `${c.id}: summary mismatch`);
      } catch (err) {
        if (err instanceof assert.AssertionError) throw err;
        if (c.expected.verdict === 'alarm') {
          assert.ok(err instanceof v.V2AuditAlarm, `${c.id}: expected V2AuditAlarm(${c.expected.alarm}), got ${err}`);
          assert.equal(err.kind, c.expected.alarm, `${c.id}: alarm kind mismatch`);
          assertAlarmEvidence(err.kind, err.evidence, c.id);
        } else {
          assert.equal(c.expected.verdict, 'rejected', `${c.id}: unexpected error ${err}`);
          assert.ok(!(err instanceof v.V2AuditAlarm), `${c.id}: expected non-alarm Rejection, got V2AuditAlarm(${err.kind})`);
        }
      } finally {
        if (next) next.free();
      }
    }
  } finally {
    for (const st of prefixStates.values()) {
      st.free();
    }
  }
});
