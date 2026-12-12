import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex, concatBytes } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { alarm, anchor, apply, checkpoint, coord, d, entry, fill, founding, genesis, governance, open, policy, sign } from './fixtures.mjs';

const A = v.AuditAlarmKind;
const start = founding();
const first = apply(start, policy(start));
const second = apply(first, open(first));
const pin = v.pinFromState(second);
const signed = checkpoint(second);
const witness = { name: 'witness', seed: fill(32, 6) };
const witnessed = { ...anchor, thresholdK: 1, witnesses: [{ name: witness.name, pubKey: ed25519.getPublicKey(witness.seed) }] };
const published = { threshold_k: '1', witnesses: [{ name: witness.name, pub_key: hex(witnessed.witnesses[0].pubKey) }] };

test('persisted pin round trip and malformed floor, digest, and threshold', () => {
  const raw = v.serializePin(pin);
  assert.deepEqual(v.parsePin(raw), pin);
  const wire = JSON.parse(raw);
  for (const [fields, message] of [[{ latestAuditTreeSize: '3' }, 'Invalid pinned audit floor'],
    [{ rootHash: '00' }, 'Invalid hex length'], [{ thresholdK: 1 }, 'Invalid witness threshold'],
    [{ treeSize: '02' }, 'Expected canonical decimal']]) {
    assert.throws(() => v.parsePin({ ...wire, ...fields }), { message });
  }
});
test('k=1 independent anchor rejects a legitimate k=0 checkpoint', async () => {
  await assert.rejects(v.syncStateLog({ state: start, anchor: witnessed, transport: { checkpoint: () => signed } }),
    { message: 'Insufficient witness cosignatures' });
  assert.throws(() => check(pin, second, { anchor: witnessed }), { message: 'Replay differs from trusted community anchor' });
});
test('reopened session verifies the bootstrap genesis before fetching the checkpoint', async () => {
  await assert.rejects(v.bootstrapAndSync({ genesis, pin: v.parsePin(v.serializePin(pin)), anchor,
    transport: { bootstrap: () => ({ genesis: { ...genesis, origin: 'different' } }) } }), { message: 'Bootstrap differs from trusted genesis' });
});
test('an in-memory state must agree with the pinned witness set', async () => {
  await assert.rejects(v.syncStateLog({ transport: {}, state: second, anchor, pin: { ...pin, ...witnessed } }),
    { message: 'State differs from pinned prefix' });
});
const check = (prior, state, options = {}) => v.verifyClientSync(prior, { state, rawCheckpoint: checkpoint(state), anchor, nowSecs: 100, ...options });
test('stale deadline is inclusive and bootstrap STH is cross-checked', () => {
  assert.deepEqual(check(pin, second, { bootstrapSth: signed }), pin);
  assert.throws(() => check(pin, second, { nowSecs: 101, bootstrapSth: signed }), alarm(A.StaleOpenEpochDeadline));
  assert.throws(() => check(pin, second, { bootstrapSth: checkpoint(second, { root: fill(32, 1) }) }),
    alarm(A.AuditCheckpointMismatch));
  assert.throws(() => check(pin, second, { rawCheckpoint: checkpoint(second, { root: fill(32, 1) }) }),
    alarm(A.AuditCheckpointMismatch));
});
const newSeed = fill(32, 7);
const newIdentity = { origin: 'migrated', coordPk: ed25519.getPublicKey(newSeed) };
function migration(state) {
  const payload = { kind: 'SetCheckpointKey', new_coord_checkpoint_pk: hex(newIdentity.coordPk),
    audited_prefix_size: String(state.treeSize), audited_prefix_root: hex(state.rootHash), migration_reason: 'fixture' };
  return governance(state, payload, { newOrigin: newIdentity.origin });
}
test('quorum key rotation can roll back to the audit floor, or above it, never below it', async () => {
  const latest = apply(second, policy(second));
  const persisted = v.parsePin(v.serializePin(v.pinFromState(latest)));
  assert.equal(persisted.latestAuditTreeSize, 1n);
  for (const [base, prefix] of [[first, [policy(start)]], [second, [policy(start), open(first)]], [start, []]]) {
    const rotation = migration(base);
    const candidate = apply(base, rotation);
    const records = [...prefix, rotation];
    const raws = records.map(({ leaf }) => v.encodeStateLeaf(leaf));
    const blobs = new Map(records.flatMap(({ companions }) => [...companions.blobs]));
    const transport = {
      checkpointHead: () => ({ raw: checkpoint(candidate, { seed: newSeed }) }),
      tile: path => { assert.equal(path, 'tile/data/000.p/' + records.length); return concatBytes(...raws); },
      blob: digest => blobs.get(digest),
      leafEvidence: seq => records[Number(seq)].companions.aux_json,
    };
    const sync = () => v.syncStateLog({ state: latest, pin: persisted, anchor: { ...anchor, ...newIdentity }, transport, nowSecs: 100 });
    if (base === start) {
      await assert.rejects(sync, alarm(A.CheckpointKeyRollbackBelowAudit));
    } else {
      const { pin: next } = await sync();
      assert.equal(next.origin, newIdentity.origin);
      assert.equal(next.latestAuditTreeSize, 1n);
      assert.deepEqual(next.rootHash, candidate.rootHash);
    }
  }
});
test('audit floor must be monotonic and match both the root and type heads', () => {
  assert.throws(() => check({ ...pin, latestAuditTreeSize: 2n, latestAuditRoot: second.rootHash, latestAuditTypeHeads: second.typeHeads }, second),
    alarm(A.NonMonotonicAuditCheckpoint));
  assert.throws(() => check({ ...pin, latestAuditRoot: fill(32, 2) }, second), alarm(A.AuditCheckpointMismatch));
  const heads = structuredClone(pin.latestAuditTypeHeads);
  heads[0].chainHash[0] ^= 1;
  assert.throws(() => check({ ...pin, latestAuditTypeHeads: heads }, second), alarm(A.TypeHeadsStepMismatch));
});
test('a witness change before the checkpoint-key migration cannot authorize the new witness set', () => {
  const state = apply(first, governance(first, { kind: 'SetWitnesses', new_witnesses: published,
    freeze_tree_size: String(first.treeSize), prev_checkpoint_root: hex(first.rootHash) }));
  const migrated = apply(state, migration(state));
  const options = { anchor: { ...witnessed, ...newIdentity }, rawCheckpoint: checkpoint(migrated, { seed: newSeed, witnesses: [witness] }) };
  // Non-forked pin at `first` fails witness-transition ordering (SetWitnesses preceded migration).
  assert.throws(() => check(v.pinFromState(first), migrated, options), { message: 'Missing witness transition after pin' });
  // Forked pin at `second` (different leaf at seq 1 before migration at seq 2) fails prefix consistency!
  assert.throws(() => check(pin, migrated, options), alarm(A.ConsistencyProofFailed));
});
test('checkpoint signature and Merkle root are authenticated before companion reads', async () => {
  let fetchCount = 0;
  const unexpected = () => { fetchCount++; throw new Error('Unexpected fetch'); };
  const transport = { tile: unexpected, blob: unexpected, leafEvidence: unexpected,
    checkpointHead: () => ({ raw: checkpoint(second, { seed: newSeed }) }) };
  await assert.rejects(v.syncStateLog({ state: start, anchor, transport }), { message: 'Missing valid Coordinator checkpoint signature' });
  assert.equal(fetchCount, 0);
  const item = policy(start);
  transport.tile = () => v.encodeStateLeaf(item.leaf);
  transport.checkpointHead = () => ({ raw: checkpoint(first, { root: fill(32, 1) }) });
  await assert.rejects(v.syncStateLog({ state: start, anchor, transport }), alarm(A.AuditCheckpointMismatch, 'Checkpoint root conflicts with replay'));
  assert.equal(fetchCount, 0);
  // Same-size no-op poll with conflicting root hash must also raise AuditCheckpointMismatch without cloning or reading tiles.
  transport.tile = unexpected;
  transport.checkpointHead = () => ({ raw: checkpoint(first, { root: fill(32, 2) }) });
  await assert.rejects(v.syncStateLog({ state: first, anchor, transport }), alarm(A.AuditCheckpointMismatch, 'Checkpoint root conflicts with replay'));
  assert.equal(fetchCount, 0);
});
test('incomplete data tile and missing detached evidence reject at the transport boundary', async () => {
  const item = policy(start);
  const raw = v.encodeStateLeaf(item.leaf);
  let calls = 0;
  const transport = { checkpointHead: () => ({ raw: signed }), tile: () => {
    assert.equal(++calls, 1);
    return raw;
  } };
  await assert.rejects(v.syncStateLog({ state: start, anchor, transport }), { message: 'Incomplete data tile' });
  transport.tile = () => raw;
  transport.checkpointHead = () => ({ raw: checkpoint(first) });
  transport.leafEvidence = () => null;
  await assert.rejects(v.syncStateLog({ state: start, anchor, transport }), { message: 'Missing detached evidence at 0' });
  transport.leafEvidence = () => item.companions.aux_json;
  transport.blob = () => fill(32, 0);
  await assert.rejects(v.syncStateLog({ state: start, anchor, transport }), { message: 'Companion blob digest mismatch' });
});
test('260-leaf sync replays a full tile and a four-leaf tail from genesis and from an unaligned pin', async () => {
  const raws = [], blobs = new Map();
  let state = start, at255;
  for (let i = 0; i < 260; i++) {
    const seq = BigInt(i);
    const keyId = fill(8, i % 256);
    const config = { key_id: hex(keyId), valid_from_seq: String(i), hpke_config: 'AQ==' };
    const item = entry(state, 'GatewayConfig', { validFromSeq: seq, keyId }, { hpkeConfigDigest: config });
    item.leaf.coordSig = sign(coord, v.gatewayConfigSigPreimage(d, seq, keyId, item.leaf.hpkeConfigDigest, seq));
    blobs.set(hex(item.leaf.hpkeConfigDigest), v.canonical(config));
    raws.push(v.encodeStateLeaf(item.leaf));
    state = apply(state, item);
    if (state.treeSize === 255n) at255 = state;
  }
  const root = v.rfc6962MerkleRoot(raws.map(v.rfc6962LeafHash));
  const head = checkpoint(state, { root });
  const full = 'tile/data/000', partial = 'tile/data/001.p/4';
  const tiles = new Map([[full, concatBytes(...raws.slice(0, 256))], [partial, concatBytes(...raws.slice(256))]]);
  for (const base of [start, at255]) {
    const paths = [];
    const transport = { checkpointHead: () => ({ raw: head }), blob: key => blobs.get(key),
      tile: path => { paths.push(path); return tiles.get(path); } };
    const result = await v.syncStateLog({ state: base, pin: v.pinFromState(base), anchor, transport, nowSecs: 100 });
    assert.deepEqual(paths, [full, partial]);
    assert.deepEqual(result.pin.rootHash, root);
    assert.equal(result.pin.treeSize, 260n);
    assert.equal(result.newLeaves.length, Number(260n - base.treeSize));
  }
});
test('verifyClientSync authenticates checkpoint signature and anchor extensions', async () => {
  assert.throws(() => v.verifyClientSync(pin, { state: second, rawCheckpoint: checkpoint(second, { seed: newSeed }), anchor, nowSecs: 100 }),
    { message: 'Missing valid Coordinator checkpoint signature' });
  const forked = apply(first, policy(first));
  assert.throws(() => check(pin, forked), alarm(A.ConsistencyProofFailed));
  const forked3 = apply(forked, open(forked));
  const forkItems = [policy(start), policy(first), open(forked)];
  const forkRaws = forkItems.map(({ leaf }) => v.encodeStateLeaf(leaf));
  const forkBlobs = new Map(forkItems.flatMap(({ companions }) => [...companions.blobs]));
  const forkTransport = {
    checkpointHead: () => ({ raw: checkpoint(forked3) }),
    tile: path => { assert.equal(path, 'tile/data/000.p/3'); return concatBytes(...forkRaws); },
    blob: key => forkBlobs.get(key),
    leafEvidence: seq => forkItems[Number(seq)].companions.aux_json,
  };
  await assert.rejects(v.syncStateLog({ state: start, pin: v.parsePin(v.serializePin(pin)), anchor, transport: forkTransport, nowSecs: 100 }),
    alarm(A.ConsistencyProofFailed));
});
test('verifyClientSync checks bootstrap STH, witness duplicates, migration origin, and transition window', async () => {
  assert.throws(() => check(v.pinFromState(first), first, { bootstrapSth: signed }),
    { message: 'Checkpoint predates the signed bootstrap checkpoint' });
  assert.throws(() => check(pin, second, { bootstrapSth: checkpoint(second, { seed: newSeed }) }),
    { message: 'Missing valid Coordinator checkpoint signature' });
  const firstPolicy = policy(start);
  const firstRaw = v.encodeStateLeaf(firstPolicy.leaf);
  await assert.rejects(v.bootstrapAndSync({
    genesis,
    anchor,
    transport: {
      bootstrap: () => ({ genesis, signed_checkpoint: signed, active_gateway: null, governance: [] }),
      checkpointHead: () => ({ raw: checkpoint(first) }),
      tile: () => firstRaw,
      blob: key => firstPolicy.companions.blobs.get(key),
      leafEvidence: () => firstPolicy.companions.aux_json,
    },
  }), { message: 'Checkpoint predates the signed bootstrap checkpoint' });
  const dupKey = witnessed.witnesses[0].pubKey;
  const otherKey = ed25519.getPublicKey(fill(32, 8));
  for (const badWitnesses of [
    [{ name: 'dup', pubKey: dupKey }, { name: 'dup', pubKey: otherKey }],
    [{ name: 'w1', pubKey: dupKey }, { name: 'w2', pubKey: dupKey }],
  ]) {
    assert.throws(() => check(pin, second, { anchor: { ...anchor, thresholdK: 0, witnesses: badWitnesses } }),
      { message: 'Duplicate witness' });
  }
  const migrated = apply(first, migration(first));
  assert.throws(() => v.verifyClientSync({ ...v.pinFromState(first), origin: 'different-origin' }, {
    state: migrated,
    rawCheckpoint: checkpoint(migrated, { seed: newSeed }),
    anchor: { ...anchor, ...newIdentity },
    nowSecs: 100,
  }), { message: 'Missing migration replacing pinned checkpoint key' });
  const item = policy(start);
  const raw = v.encodeStateLeaf(item.leaf);
  let blobReads = 0;
  await assert.rejects(v.syncStateLog({
    state: start,
    anchor: { ...anchor, ...newIdentity },
    transport: {
      checkpointHead: () => ({ raw: checkpoint(first, { seed: newSeed, origin: newIdentity.origin }) }),
      tile: () => raw,
      blob: () => { blobReads++; throw new Error('Unexpected blob read'); },
      leafEvidence: () => item.companions.aux_json,
    },
  }), { message: 'Missing authorized checkpoint transition' });
  assert.equal(blobReads, 0);
  const fillerLeaves = [];
  let cursor = start;
  for (let i = 0; i < 1030; i++) {
    const seq = BigInt(i);
    const keyId = fill(8, i % 256);
    const hpke = entry(cursor, 'GatewayConfig', { validFromSeq: seq, keyId }, { hpkeConfigDigest: { key_id: hex(keyId), valid_from_seq: String(i), hpke_config: 'AQ==' } });
    hpke.leaf.coordSig = sign(coord, v.gatewayConfigSigPreimage(d, seq, keyId, hpke.leaf.hpkeConfigDigest, seq));
    fillerLeaves.push(v.encodeStateLeaf(hpke.leaf));
    cursor = apply(cursor, hpke);
  }
  const requestedTiles = [];
  await assert.rejects(v.syncStateLog({
    state: start,
    anchor: { ...anchor, ...newIdentity },
    transport: {
      bootstrap: () => ({ genesis, signed_checkpoint: signed, active_gateway: null, governance: [] }),
      checkpointHead: () => ({ raw: checkpoint(cursor, { seed: newSeed, origin: newIdentity.origin }) }),
      tile: path => {
        requestedTiles.push(path);
        const idx = Number(path.slice('tile/data/'.length, 'tile/data/'.length + 3));
        assert.ok(idx < 4, `should stop within transition window, requested ${path}`);
        return concatBytes(...fillerLeaves.slice(idx * 256, (idx + 1) * 256));
      },
    },
  }), { message: 'Missing authorized checkpoint transition' });
  assert.equal(requestedTiles.length, 4);
});
