import { ed25519 } from '@noble/curves/ed25519.js';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { dtoToStateLeaf } from './state-log.mjs';
import { decodeBase64 } from './tlog.mjs';
import { BN254_R, U64_MAX, bytes, canonical, deployment, epoch, unsigned, validateJsonDomain } from './types.mjs';
import {
  wasmPackPaddedBitmapBucket,
  wasmPackPaddedJsonPageIndexed,
  wasmPackPaddedJsonPagesHex,
  wasmPackPaddedWrapPagesHex,
  wasmParseDataTile,
  wasmParseHashTile,
  wasmUnpackPaddedBitmapBucket,
  wasmUnpackPaddedJsonPage,
  wasmUnpackPaddedWrapPage,
  wasmUnpackWrapPageEnvelope,
  wasmValidateWrapRecord,
  wasmVerifyHybridValueJson,
} from './wasm.mjs';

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

function jsonBytes(value) {
  validateJsonDomain(value);
  return canonical(value);
}

export function parseCanonicalJson(raw) {
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes(raw)));
  if (!equalBytes(raw, jsonBytes(value))) throw new Error('Noncanonical JSON');
  return value;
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
  let estimate = 1;
  for (;;) {
    const result = ranges(lengths, i => jsonBytes({ ...pageHeader(i, estimate), items: [] }).length);
    if (String(estimate).length === String(result.length).length) return result;
    estimate = result.length;
  }
}

export function packPaddedJsonPage(pageIndex, totalPages, items) {
  validateJsonDomain(items);
  return wasmPackPaddedJsonPageIndexed(
    String(decimalArgument(pageIndex, u32Max)),
    String(decimalArgument(totalPages, u32Max)),
    JSON.stringify(items),
  );
}

export function packPaddedJsonPages(items) {
  validateJsonDomain(items);
  return wasmPackPaddedJsonPagesHex(JSON.stringify(items)).map(hexToBytes);
}

export function unpackPaddedJsonPage(raw) {
  bytes(raw, WRAP_PAGE_BYTES);
  const unpacked = wasmUnpackPaddedJsonPage(raw);
  return {
    page_index: unpacked.page_index,
    total_pages: unpacked.total_pages,
    items: unpacked.items,
  };
}

export function validateWrapRecord(record, e) {
  validateJsonDomain(record);
  wasmValidateWrapRecord(JSON.stringify(record), String(decimalArgument(e)));
}

// Empty epochs need an explicit epoch. Nonempty record lists carry their own.
export function packPaddedWrapPages(epochOrRecords, records) {
  if (Array.isArray(epochOrRecords)) {
    records = epochOrRecords;
    epochOrRecords = records[0]?.epoch;
  }
  const eStr = String(epoch(decimalArgument(epochOrRecords)));
  validateJsonDomain(records);
  return wasmPackPaddedWrapPagesHex(eStr, JSON.stringify(records)).map(hexToBytes);
}

export function unpackWrapPageEnvelope(raw) {
  bytes(raw, WRAP_PAGE_BYTES);
  return wasmUnpackWrapPageEnvelope(raw);
}

export function unpackPaddedWrapPage(raw) {
  bytes(raw, WRAP_PAGE_BYTES);
  return wasmUnpackPaddedWrapPage(raw);
}

export function packPaddedBitmapBucket(e, bitmap, slotCount) {
  const eNum = epoch(decimalArgument(e));
  const slots = Number(decimalArgument(slotCount, 65536n));
  const bitmapHex = bytesToHex(bytes(bitmap));
  return wasmPackPaddedBitmapBucket(JSON.stringify({
    epoch: String(eNum),
    bitmap_hex: bitmapHex,
    slot_count: slots,
  }));
}

export function unpackPaddedBitmapBucket(raw) {
  bytes(raw);
  if (!bitmapSizes.includes(raw.length)) throw new Error('Incorrect bitmap bucket size');
  return wasmUnpackPaddedBitmapBucket(raw);
}

export function parseHashTile(raw) {
  return wasmParseHashTile(bytes(raw)).map(hexToBytes);
}

export function parseDataTile(raw) {
  return wasmParseDataTile(bytes(raw)).map(entry => ({
    rawLeaf: hexToBytes(entry.raw_hex),
    leaf: dtoToStateLeaf(entry.leaf),
  }));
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
    validateJsonDomain(value);
    return wasmVerifyHybridValueJson(
      JSON.stringify(publicKeys),
      JSON.stringify(value),
      JSON.stringify(signature),
    );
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
