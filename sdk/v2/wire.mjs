import { ed25519 } from '@noble/curves/ed25519.js';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { verifyEd25519StrictBytes } from './ed25519.mjs';
import { decodeStateLeaf } from './state-log.mjs';
import { decodeBase64 } from './tlog.mjs';
import { BN254_R, U64_MAX, bytes, canonical, deployment, epoch, unsigned } from './types.mjs';

export const WRAP_PAGE_BYTES = 512 * 1024;
export const WRAP_BITMAP_BUCKET_BYTES = 2048;
const bitmapSizes = [WRAP_BITMAP_BUCKET_BYTES, 8192, 32768];
const u32Max = 0xffffffffn;

export function wireDecimal(text, max = U64_MAX) {
  if (typeof text !== 'string' || text.length > String(max).length || !/^(0|[1-9][0-9]*)$/u.test(text)) {
    throw new Error('Expected canonical decimal');
  }
  return unsigned(BigInt(text), max);
}

export function wireHex(text, size) {
  if (typeof text !== 'string' || /[^0-9a-f]/u.test(text)) throw new Error('Expected lowercase hex');
  if (size !== undefined && text.length !== size * 2) throw new Error('Invalid hex length');
  return bytes(hexToBytes(text), size);
}

export function wireFields(value, ...keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected wire object');
  if (Object.keys(value).length !== keys.length || !keys.every(k => Object.hasOwn(value, k))) {
    throw new Error('Unexpected or missing fields, expected ' + keys.join(', '));
  }
}

function decimalArgument(value, max) {
  return typeof value === 'string' ? wireDecimal(value, max) : unsigned(value, max);
}

// serde_json accepts Unicode scalar strings and finite numbers. Reject JS-only
// values before JSON.stringify can silently omit a field or replace it with null.
function jsonDomain(value, depth = 0) {
  if (value === null) return;
  switch (typeof value) {
    case 'boolean': return;
    case 'number':
      if (!Number.isFinite(value)) throw new Error('Nonfinite JSON number');
      return;
    case 'string':
      if (!value.isWellFormed()) throw new Error('Unpaired surrogate in JSON');
      return;
    case 'object':
      if (depth >= 127) throw new Error('JSON container nesting exceeds 127');
      if (Array.isArray(value)) {
        for (const item of value) jsonDomain(item, depth + 1);
      } else {
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) throw new Error('Expected plain JSON object');
        for (const [key, item] of Object.entries(value)) {
          jsonDomain(key);
          jsonDomain(item, depth + 1);
        }
      }
      return;
    default: throw new Error('Expected JSON value');
  }
}

function jsonBytes(value) {
  jsonDomain(value);
  return canonical(value);
}

export function parseCanonicalJson(raw) {
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes(raw)));
  if (!equalBytes(raw, jsonBytes(value))) throw new Error('Noncanonical JSON');
  return value;
}

function padded(raw, size) {
  if (raw.length > size) throw new Error('Page exceeds padded size');
  const out = new Uint8Array(size).fill(32);
  out.set(raw);
  return out;
}

function unpad(raw, size) {
  bytes(raw, size);
  let end = size;
  while (end && raw[end - 1] === 32) end--;
  return parseCanonicalJson(raw.subarray(0, end));
}

function ranges(lengths, headerSize) {
  const result = [];
  if (!Array.isArray(lengths)) throw new Error('Expected item lengths');
  let start = 0;
  let available = WRAP_PAGE_BYTES - headerSize(0);
  for (const [i, length] of lengths.entries()) {
    if (!Number.isSafeInteger(length) || length < 0) throw new Error('Invalid item length');
    if (length + Number(i !== start) > available) {
      if (i === start) throw new Error('Item exceeds page size');
      result.push([start, i]);
      start = i;
      available = WRAP_PAGE_BYTES - headerSize(result.length);
    }
    available -= length + Number(i !== start);
    if (available < 0) throw new Error('Item exceeds page size');
  }
  result.push([start, lengths.length]);
  return result;
}

function pageHeader(i, n) {
  return { page_index: String(i), total_pages: String(n) };
}

function validatePage(page, items) {
  const index = wireDecimal(page.page_index, u32Max);
  if (index >= wireDecimal(page.total_pages, u32Max)) throw new Error('Page index out of range');
  if (!Array.isArray(items)) throw new Error('Expected page array');
}

export function paddedJsonPageRanges(lengths) {
  // Counter widths contribute to the header even when an item fits exactly.
  let estimate = 1;
  for (;;) {
    const result = ranges(lengths, i => jsonBytes({ ...pageHeader(i, estimate), items: [] }).length);
    if (String(estimate).length === String(result.length).length) return result;
    estimate = result.length;
  }
}

export function packPaddedJsonPage(pageIndex, totalPages, items) {
  const page = { ...pageHeader(decimalArgument(pageIndex, u32Max), decimalArgument(totalPages, u32Max)), items };
  validatePage(page, items);
  return padded(jsonBytes(page), WRAP_PAGE_BYTES);
}

export function packPaddedJsonPages(items) {
  const pages = paddedJsonPageRanges(items.map(item => jsonBytes(item).length));
  return pages.map(([start, end], i) => packPaddedJsonPage(i, pages.length, items.slice(start, end)));
}

export function unpackPaddedJsonPage(raw) {
  const page = unpad(raw, WRAP_PAGE_BYTES);
  wireFields(page, 'items', 'page_index', 'total_pages');
  validatePage(page, page.items);
  return page;
}

export function validateWrapRecord(record, e) {
  wireFields(record, 'epoch', 'claim_seq', 'kem_pub_field', 'wrapper_role', 'xwing_ct', 'aead_nonce', 'wrapped_board_key');
  if (record.epoch !== e) throw new Error('Wrap epoch mismatch');
  wireDecimal(record.claim_seq);
  wireDecimal(record.kem_pub_field, BN254_R - 1n);
  if (!['admin', 'member'].includes(record.wrapper_role)) throw new Error('Unknown wrapper role');
  bytes(decodeBase64(record.xwing_ct), 1120);
  wireHex(record.aead_nonce, 12);
  wireHex(record.wrapped_board_key, 48);
}

// Empty epochs need an explicit epoch. Nonempty record lists carry their own.
export function packPaddedWrapPages(epochOrRecords, records) {
  if (Array.isArray(epochOrRecords)) {
    records = epochOrRecords;
    epochOrRecords = records[0]?.epoch;
  }
  const e = String(epoch(decimalArgument(epochOrRecords)));
  const header = { epoch: e, ...pageHeader(u32Max - 1n, u32Max), records: [] };
  const headerSize = jsonBytes(header).length;
  const pages = ranges(records.map(record => {
    validateWrapRecord(record, e);
    return jsonBytes(record).length;
  }), () => headerSize);
  return pages.map(([start, end], i) => padded(jsonBytes({
    epoch: e, ...pageHeader(i, pages.length), records: records.slice(start, end),
  }), WRAP_PAGE_BYTES));
}

export function unpackWrapPageEnvelope(raw) {
  const page = unpad(raw, WRAP_PAGE_BYTES);
  wireFields(page, 'epoch', 'page_index', 'total_pages', 'records');
  epoch(wireDecimal(page.epoch));
  validatePage(page, page.records);
  return page;
}

export function unpackPaddedWrapPage(raw) {
  const page = unpackWrapPageEnvelope(raw);
  for (const record of page.records) validateWrapRecord(record, page.epoch);
  return page;
}

function validateBitmap(bucket) {
  wireFields(bucket, 'epoch', 'slot_count', 'bitmap_hex');
  epoch(wireDecimal(bucket.epoch));
  const slots = Number(wireDecimal(bucket.slot_count, 65536n));
  const bitmap = wireHex(bucket.bitmap_hex, Math.ceil(slots / 8));
  if (slots % 8 && bitmap.at(-1) >> (slots % 8)) throw new Error('Nonzero spare bitmap bits');
}

export function packPaddedBitmapBucket(e, bitmap, slotCount) {
  const bucket = { epoch: String(epoch(decimalArgument(e))), slot_count: String(decimalArgument(slotCount, 65536n)), bitmap_hex: bytesToHex(bytes(bitmap)) };
  validateBitmap(bucket);
  const raw = jsonBytes(bucket);
  return padded(raw, bitmapSizes.find(size => size >= raw.length));
}

export function unpackPaddedBitmapBucket(raw) {
  if (!bitmapSizes.includes(raw.length)) throw new Error('Incorrect bitmap bucket size');
  const bucket = unpad(raw, raw.length);
  validateBitmap(bucket);
  return bucket;
}

export function parseHashTile(raw) {
  bytes(raw);
  if (raw.length % 32 || raw.length < 32 || raw.length > 8192) throw new Error('Invalid hash tile length');
  return Array.from({ length: raw.length / 32 }, (_, i) => Uint8Array.from(raw.subarray(32 * i, 32 * (i + 1))));
}

export function parseDataTile(raw) {
  bytes(raw);
  if (raw.length === 0) throw new Error('Empty data tile');
  // Rust build_data_tile concatenates leaves. The class byte determines the entire width.
  const widths = [546, 546, 554, 629, 818, 633, 649, 601, 629, 561];
  const result = [];
  for (let offset = 0; offset < raw.length;) {
    if (result.length === 256) throw new Error('Too many leaves');
    const width = widths[raw[offset]];
    if (width === undefined) throw new Error('Unknown leaf class');
    const rawLeaf = Uint8Array.from(raw.subarray(offset, offset + width));
    result.push({ rawLeaf, leaf: decodeStateLeaf(rawLeaf) });
    offset += width;
  }
  return result;
}

// Both components sign the same canonical bytes. Explicit coins keep signing pure.
export function signHybridValue(secretKeys, value, coins = new Uint8Array(32)) {
  const message = jsonBytes(value);
  return {
    ed25519: bytesToHex(ed25519.sign(message, bytes(secretKeys.ed25519, 32))),
    mldsa65: bytesToHex(ml_dsa65.sign(message, secretKeys.mldsa65, { extraEntropy: bytes(coins, 32) })),
  };
}

export function verifyHybridValue(publicKeys, value, signature) {
  try {
    wireFields(publicKeys, 'ed25519', 'mldsa65');
    wireFields(signature, 'ed25519', 'mldsa65');
    const message = jsonBytes(value);
    if (!verifyEd25519StrictBytes(wireHex(publicKeys.ed25519, 32), message, wireHex(signature.ed25519, 64))) return false;
    return ml_dsa65.verify(wireHex(signature.mldsa65, 3309), message, wireHex(publicKeys.mldsa65, 1952));
  } catch {
    return false;
  }
}

function operatorAction(action) {
  if (!Array.isArray(action)) throw new Error('Expected operator action');
  switch (action[0]) {
    case 'freeze':
    case 'unfreeze':
      if (action.length !== 3 || action[1] !== 'witness_transition') throw new Error('Invalid freeze action');
      wireDecimal(action[2]);
      break;
    case 'seal':
    case 'activate':
      if (action.length !== 2) throw new Error('Invalid epoch action');
      epoch(wireDecimal(action[1]));
      break;
    case 'gateway-config': {
      if (action.length !== 2) throw new Error('Invalid gateway action');
      const config = action[1];
      wireFields(config, 'key_id', 'hpke_config', 'valid_from_seq');
      wireHex(config.key_id, 8);
      wireDecimal(config.valid_from_seq);
      if (decodeBase64(config.hpke_config).length === 0) throw new Error('Empty HPKE configuration');
      break;
    }
    default: throw new Error('Unknown operator action');
  }
  return action;
}

export function signOperatorControl(seed, deploymentId, treeSize, rootHash, action) {
  const root = typeof rootHash === 'string' ? wireHex(rootHash, 32) : bytes(rootHash, 32);
  const statement = ['proxeny-operator-control-v2', deployment(deploymentId),
    String(decimalArgument(treeSize)), bytesToHex(root), operatorAction(action)];
  return bytesToHex(ed25519.sign(jsonBytes(statement), bytes(seed, 32)));
}
