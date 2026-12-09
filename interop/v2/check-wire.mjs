import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';

const w = JSON.parse(await readFile(new URL('./wire-vectors.json', import.meta.url), 'utf8'));
const vectors = JSON.parse(await readFile(new URL('./vectors.json', import.meta.url), 'utf8'));

function materializeSpec(spec) {
  const prefix = v.wireHex(spec.prefixHex);
  const suffix = v.wireHex(spec.suffixHex);
  const out = new Uint8Array(prefix.length + spec.fillCount + suffix.length);
  out.set(prefix, 0);
  out.fill(spec.fillByte, prefix.length, prefix.length + spec.fillCount);
  out.set(suffix, prefix.length + spec.fillCount);
  return out;
}

// 1. Padded JSON pages (512 KiB) + multi-page split (9 -> 10 width transition & boundary overflow)
{
  const { items, pages, emptySha256 } = w.jsonPages;
  const packed = v.packPaddedJsonPages(items);
  assert.equal(packed.length, pages.length);
  for (const [i, entry] of pages.entries()) {
    assert.equal(packed[i].length, v.WRAP_PAGE_BYTES);
    assert.equal(v.digest(packed[i]), entry.sha256);
    const unpacked = v.unpackPaddedJsonPage(packed[i]);
    assert.equal(unpacked.page_index, String(entry.pageIndex));
    assert.equal(unpacked.total_pages, String(entry.totalPages));
    assert.deepEqual(unpacked.items, items);
  }
  const empty = v.packPaddedJsonPages([]);
  assert.equal(empty.length, 1);
  assert.equal(v.digest(empty[0]), emptySha256);
  assert.deepEqual(v.unpackPaddedJsonPage(empty[0]).items, []);

  const { tenPageSpec, tenPageSha256s, boundary } = w.multiJsonPages;
  const tenItems = Array.from({ length: tenPageSpec.itemCount }, () => tenPageSpec.char.repeat(tenPageSpec.length));
  const tenPacked = v.packPaddedJsonPages(tenItems);
  assert.equal(tenPacked.length, 10);
  for (const [i, pageBytes] of tenPacked.entries()) {
    assert.equal(v.digest(pageBytes), tenPageSha256s[i]);
    const dec = v.unpackPaddedJsonPage(pageBytes);
    assert.equal(dec.page_index, String(i));
    assert.equal(dec.total_pages, '10');
  }
  const fitPacked = v.packPaddedJsonPages(['a'.repeat(boundary.halfA), 'b'.repeat(boundary.exactB)]);
  assert.equal(fitPacked.length, boundary.fitPageCount);
  assert.equal(v.digest(fitPacked[0]), boundary.fitSha256);
  const splitPacked = v.packPaddedJsonPages(['a'.repeat(boundary.halfA), 'b'.repeat(boundary.splitB)]);
  assert.deepEqual(splitPacked.map(v.digest), boundary.splitSha256s);
}

// 2. Padded wrap pages (single + 3-page multi-record split)
{
  const { epoch, records, pages, emptySha256, multi } = w.wrapPages;
  const packed = v.packPaddedWrapPages(epoch, records);
  assert.equal(packed.length, pages.length);
  for (const [i, entry] of pages.entries()) {
    assert.equal(packed[i].length, v.WRAP_PAGE_BYTES);
    assert.equal(v.digest(packed[i]), entry.sha256);
    const unpacked = v.unpackPaddedWrapPage(packed[i]);
    assert.equal(unpacked.epoch, epoch);
    assert.deepEqual(unpacked.records, records);
  }
  const empty = v.packPaddedWrapPages(epoch, []);
  assert.equal(v.digest(empty[0]), emptySha256);
  assert.deepEqual(v.unpackPaddedWrapPage(empty[0]).records, []);

  const multiRecords = Array.from({ length: multi.count }, (_, idx) => ({
    ...multi.baseRecord,
    claim_seq: String(multi.startSeq + idx),
  }));
  const multiPacked = v.packPaddedWrapPages(multi.epoch, multiRecords);
  assert.deepEqual(multiPacked.map(v.digest), multi.pageSha256s);
  const recovered = multiPacked.flatMap(raw => v.unpackPaddedWrapPage(raw).records);
  assert.equal(recovered.length, multi.count);
  assert.equal(recovered.at(-1).claim_seq, String(multi.startSeq + multi.count - 1));
}

// 3. Wrap bitmap buckets (2 KiB boundary, 8 KiB, 32 KiB, 65536 max slots)
{
  for (const entry of w.bitmaps) {
    const rawBitmap = v.wireHex(entry.bitmapHex);
    const packed = v.packPaddedBitmapBucket(entry.epoch, rawBitmap, entry.slotCount);
    assert.equal(packed.length, entry.expectedSize);
    assert.equal(v.digest(packed), entry.sha256);
    const unpacked = v.unpackPaddedBitmapBucket(packed);
    assert.equal(unpacked.epoch, entry.epoch);
    assert.equal(unpacked.slot_count, String(entry.slotCount));
    assert.equal(unpacked.bitmap_hex, entry.bitmapHex);
  }
}

// 4. Hash tiles & class-byte-framed data tiles (incl. full 256-leaf boundary)
{
  const { hashTile, dataTile } = w.tiles;
  const hashBytes = v.wireHex(hashTile.tileHex);
  assert.equal(v.digest(hashBytes), hashTile.sha256);
  assert.deepEqual(v.parseHashTile(hashBytes).map(hex), hashTile.hashesHex);
  assert.throws(() => v.parseHashTile(Uint8Array.of()));
  assert.throws(() => v.parseHashTile(hashBytes.subarray(0, 31)));

  const dataBytes = v.wireHex(dataTile.tileHex);
  assert.equal(v.digest(dataBytes), dataTile.sha256);
  const parsed = v.parseDataTile(dataBytes);
  assert.equal(parsed.length, dataTile.leavesHex.length);
  for (const [i, item] of parsed.entries()) {
    assert.equal(hex(v.encodeStateLeaf(item.leaf)), dataTile.leavesHex[i]);
  }
  const leaf0 = v.wireHex(dataTile.leaf0Hex);
  const full256 = new Uint8Array(256 * leaf0.length);
  for (let i = 0; i < 256; i++) full256.set(leaf0, i * leaf0.length);
  assert.equal(v.digest(full256), dataTile.full256Sha256);
  assert.equal(v.parseDataTile(full256).length, 256);
}

// 5. Shared raw must-reject byte corpus across JS and Rust
{
  for (const item of w.reject.jsonPages) {
    assert.throws(() => v.unpackPaddedJsonPage(materializeSpec(item.bytesSpec)), `reject.jsonPages.${item.name}`);
  }
  for (const item of w.reject.wrapPages) {
    assert.throws(() => v.unpackPaddedWrapPage(materializeSpec(item.bytesSpec)), `reject.wrapPages.${item.name}`);
  }
  for (const item of w.reject.bitmaps) {
    assert.throws(() => v.unpackPaddedBitmapBucket(materializeSpec(item.bytesSpec)), `reject.bitmaps.${item.name}`);
  }
  for (const item of w.reject.dataTiles) {
    const rawTile = item.rawHex !== undefined
      ? v.wireHex(item.rawHex)
      : (() => {
        const unit = v.wireHex(item.repeatHex);
        const buf = new Uint8Array(item.repeatCount * unit.length);
        for (let i = 0; i < item.repeatCount; i++) buf.set(unit, i * unit.length);
        return buf;
      })();
    assert.throws(() => v.parseDataTile(rawTile), `reject.dataTiles.${item.name}`);
  }
}

// 6. Hybrid signatures (Ed25519 + ML-DSA-65)
{
  const { publicKeys, value, signature } = w.hybridSig;
  assert.equal(v.verifyHybridValue(publicKeys, value, signature), true);
  assert.equal(v.verifyHybridValue(publicKeys, { ...value, ok: false }, signature), false);
  const badEd = { ...signature, ed25519: (signature.ed25519.startsWith('00') ? '01' : '00') + signature.ed25519.slice(2) };
  assert.equal(v.verifyHybridValue(publicKeys, value, badEd), false);
  const badPq = { ...signature, mldsa65: (signature.mldsa65.startsWith('00') ? '01' : '00') + signature.mldsa65.slice(2) };
  assert.equal(v.verifyHybridValue(publicKeys, value, badPq), false);
}

// 7. Operator control preimages + signatures (all 5 actions + negative action validation)
{
  const { coordSeed, coordPk, deployment, treeSize, rootHash, cases } = w.operatorControl;
  const seed = v.wireHex(coordSeed, 32);
  const pk = v.wireHex(coordPk, 32);
  assert.equal(hex(ed25519.getPublicKey(seed)), coordPk);
  for (const entry of cases) {
    const statement = ['proxeny-operator-control-v2', deployment, treeSize, rootHash, entry.action];
    assert.equal(v.hashValue(statement), entry.statementHash);
    const sig = v.signOperatorControl(seed, deployment, treeSize, rootHash, entry.action);
    assert.equal(sig, entry.signature);
    assert.equal(v.verifyEd25519StrictValue(pk, statement, v.wireHex(sig, 64)), true);
    assert.equal(v.verifyEd25519StrictValue(pk, ['proxeny-operator-control-v2', deployment, '43', rootHash, entry.action], v.wireHex(sig, 64)), false);
  }
  assert.throws(() => v.signOperatorControl(seed, deployment, treeSize, rootHash, ['freeze', 'wrong_target', '7']), /Invalid freeze action/);
  assert.throws(() => v.signOperatorControl(seed, deployment, treeSize, rootHash, ['unfreeze', 'witness_transition']), /Invalid freeze action/);
  assert.throws(() => v.signOperatorControl(seed, deployment, treeSize, rootHash, ['gateway-config', { key_id: 'bad' }]), /Unexpected or missing fields/);
}

// 8. Canonical JSON container depth limit (127 accepted, 128 rejected)
{
  const nested = depth => new TextEncoder().encode('['.repeat(depth) + '0' + ']'.repeat(depth));
  assert.doesNotThrow(() => v.parseCanonicalJson(nested(w.canonicalDepth.maxAcceptedDepth)));
  assert.throws(() => v.parseCanonicalJson(nested(w.canonicalDepth.rejectedDepth)), /nesting exceeds 127/);
}

// 9. All 10 leaf-class multi-step replay + strict non-bug negative parity
{
  const { genesis, validSteps, expected, negatives } = w.replay;
  const seenClasses = new Set();
  let state = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  const decodeCompanions = raw => ({
    blobs: new Map(Object.entries(raw.blobs ?? {}).map(([k, h]) => [k, v.wireHex(h)])),
    aux_json: raw.aux_json ?? undefined,
    verifyingKeys: vectors.vkeys,
  });
  for (const step of validSteps) {
    seenClasses.add(step.leafClass);
    const rawLeaf = v.wireHex(step.leafWireHex);
    const decoded = v.decodeStateLeaf(rawLeaf);
    state = state.applyLeaf(decoded, rawLeaf, decodeCompanions(step.companions));
  }
  assert.equal(seenClasses.size, 10, 'Replay must cover all 10 leaf classes');
  assert.equal(String(state.treeSize), expected.treeSize);
  assert.equal(hex(state.rootHash), expected.rootHash);
  assert.equal(String(state.liveEpoch), expected.liveEpoch);
  assert.equal(String(state.latestEpoch), expected.latestEpoch);
  assert.equal(String(state.authSeq), expected.authSeq);
  assert.equal(state.origin, expected.origin);
  assert.equal(hex(state.coordCheckpointPk), expected.coordCheckpointPk);
  assert.equal(state.witnesses.threshold_k, expected.witnessThreshold);
  assert.equal(String(state.globalBans.length), expected.banCount);
  assert.equal(String(state.moderationLog.size), expected.moderationCount);
  assert.equal(String(state.sealedPolls.size), expected.sealedPollCount);

  for (const neg of negatives) {
    const rawLeaf = v.wireHex(neg.leafWireHex);
    const decoded = v.decodeStateLeaf(rawLeaf);
    assert.throws(
      () => state.applyLeaf(decoded, rawLeaf, decodeCompanions(neg.companions)),
      err => {
        if (err instanceof TypeError || err instanceof RangeError) return false;
        if (neg.expectedClass === 'Rejected') {
          const pattern = neg.expectedRustMessage ?? neg.expectedMessagePattern;
          return !(err instanceof v.V2AuditAlarm) && new RegExp(pattern, 'i').test(err.message);
        }
        return err instanceof v.V2AuditAlarm && err.kind === neg.expectedClass;
      },
      neg.name,
    );
  }
}

console.log('v2 wire-vectors interop passed (JS)');
