import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { concatBytes } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { anchor, coord, fill, inputs, padded, vectors } from './fixtures.mjs';

const utf8 = s => new TextEncoder().encode(s);
test('canonical JSON and the serde container-depth boundary', () => {
  for (const text of ['{"a":1 }', '{"b":0,"a":1}', '{"a":0,"a":1}', 'true ']) {
    assert.throws(() => v.parseCanonicalJson(utf8(text)), { message: 'Noncanonical JSON' });
  }
  assert.throws(() => v.parseCanonicalJson(utf8('true false')), SyntaxError);
  const nested = depth => utf8('['.repeat(depth) + '0' + ']'.repeat(depth));
  assert.deepEqual(v.parseCanonicalJson(nested(127)), JSON.parse(new TextDecoder().decode(nested(127))));
  assert.throws(() => v.parseCanonicalJson(nested(128)), { message: 'JSON container nesting exceeds 127' });
});
test('padded content pages enforce wire shape, size, padding and index', () => {
  const page = { page_index: '0', total_pages: '1', items: [] };
  const raw = padded(page);
  assert.deepEqual(v.unpackPaddedJsonPage(raw), page);
  assert.throws(() => v.unpackPaddedJsonPage(raw.slice(1)), { message: 'Invalid byte length' });
  assert.throws(() => v.unpackPaddedJsonPage(padded({ ...page, extra: null })),
    { message: 'Invalid bulk page' });
  assert.throws(() => v.unpackPaddedJsonPage(padded({ ...page, page_index: '1' })), { message: 'Invalid bulk page index' });
  raw[raw.length - 1] = 9;
  assert.throws(() => v.unpackPaddedJsonPage(raw), { message: 'Noncanonical JSON payload' });
});
test('bitmap size, space padding and spare bits', () => {
  const bucket = { epoch: '42', slot_count: '1', bitmap_hex: '01' };
  for (const n of [2047, 2049]) assert.throws(() => v.unpackPaddedBitmapBucket(padded(bucket, n)), { message: 'Incorrect bitmap bucket size' });
  assert.throws(() => v.unpackPaddedBitmapBucket(padded({ ...bucket, bitmap_hex: '81' }, 2048)), { message: 'Nonzero spare bitmap bits' });
  const raw = padded(bucket, 2048);
  assert.deepEqual(v.unpackPaddedBitmapBucket(raw), bucket);
  raw[2047] = 10;
  assert.throws(() => v.unpackPaddedBitmapBucket(raw), { message: 'Noncanonical JSON payload' });
});
test('wrap envelope validates records on read', () => {
  const record = vectors.blobDigests.wrapRecord.value;
  const page = r => padded({ epoch: record.epoch, page_index: '0', total_pages: '1', records: [r] });
  assert.deepEqual(v.unpackPaddedWrapPage(page(record)).records, [record]);
  for (const [change, message] of [[{ wrapper_role: 'other' }, 'Invalid typed payload'],
    [{ epoch: '1' }, 'Wrap page epoch mismatch'], [{ claim_seq: '01' }, 'Invalid typed payload'],
    [{ aead_nonce: '' }, 'Invalid typed payload'], [{ wrapped_board_key: '' }, 'Invalid typed payload'],
    [{ xwing_ct: '' }, 'Invalid typed payload']]) {
    assert.throws(() => v.unpackPaddedWrapPage(page({ ...record, ...change })), { message });
  }
});
test('data tile capacity and whole-hash boundaries', () => {
  const raw = v.wireHex(vectors.leaves[0].wire);
  assert.throws(() => v.parseDataTile(concatBytes(...Array(257).fill(raw))), { message: 'Too many leaves in data tile' });
  const a = fill(32, 1), b = fill(32, 2);
  assert.deepEqual(v.parseHashTile(concatBytes(a, b)), [a, b]);
  assert.equal(v.parseHashTile(fill(8192, 0)).length, 256);
  for (const n of [0, 31, 33, 8224]) assert.throws(() => v.parseHashTile(fill(n, 0)), { message: 'Invalid hash tile length' });
});
const body = new v.CheckpointBody(anchor.origin, 0n, v.EMPTY_TREE_ROOT);
const coordinator = v.signCheckpointEd25519(anchor.origin, coord, body);
const seed = v.wireHex(inputs.witnessSeed);
const witness = { name: 'witness', pubKey: ed25519.getPublicKey(seed) };
const line = v.signCosignatureV1(witness.name, seed, 100, body);
const verify = (lines, overrides = {}) => v.verifyWitnessedCheckpoint({ note: { body: body.formatBody(), signatures: lines },
  expectedOrigin: anchor.origin, coordPk: anchor.coordPk, witnesses: [witness], thresholdK: 1, ...overrides });
test('checkpoint origin, cosignature key ID and duplicate witness', () => {
  assert.equal(verify([coordinator, line]).cosignatures.length, 1);
  const other = 'second-log';
  assert.throws(() => verify([v.signCheckpointEd25519(other, coord, body), line], { expectedOrigin: other }), { message: 'Checkpoint origin mismatch' });
  const keyId = line.keyId.slice();
  keyId[0] ^= 1;
  assert.throws(() => verify([coordinator, { ...line, keyId }]), { message: 'Insufficient witness cosignatures' });
  assert.throws(() => v.verifyWitnessedCheckpoint({ note: { body: body.formatBody(), signatures: [coordinator, line, v.signCosignatureV1(witness.name, seed, 101, body)] },
    expectedOrigin: anchor.origin, coordPk: anchor.coordPk, witnesses: [witness], thresholdK: 1 }), { message: 'Duplicate signer in signed note' });
});
test('checkpoint verification enforces speccheck at both entry points', () => {
  for (const [name, expectedMessage] of [
    ['small_order_r_small_order_a', 'Invalid Ed25519 public key'],
    ['noncanonical_r', 'Missing valid Coordinator checkpoint signature'],
  ]) {
    const vector = vectors.speccheck.find(s => s.name === name);
    const pk = v.wireHex(vector.pubKey);
    const invalid = { name: anchor.origin, keyId: v.ed25519NoteKeyId(anchor.origin, pk), signature: v.wireHex(vector.sig) };
    assert.equal(v.verifyCheckpointEd25519(anchor.origin, pk, body, invalid), false);
    assert.throws(() => verify([invalid], { coordPk: pk, witnesses: [], thresholdK: 0 }), { message: expectedMessage });
  }
});
