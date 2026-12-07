import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToNumberLE, equalBytes, numberToBytesLE } from '@noble/curves/utils.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { bytes, canonical } from './types.mjs';

const { Point } = ed25519;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

// --- Strict Cofactorless Ed25519 Primitives ---

function parsePoint(encoded) {
  const point = Point.fromBytes(bytes(encoded, 32));
  if (!equalBytes(point.toBytes(), encoded)) {
    throw new Error('Noncanonical Ed25519 point');
  }
  // Reject order-1/2/4/8 torsion keys and nonces; canonical mixed-order points
  // are allowed so cofactorless verification matches ed25519-dalek::verify_strict.
  if (point.isSmallOrder()) {
    throw new Error('Small-order Ed25519 point');
  }
  return point;
}

function parseSignature(sig) {
  bytes(sig, 64);
  const r = sig.subarray(0, 32);
  parsePoint(r);
  const s = bytesToNumberLE(sig.subarray(32));
  if (s >= L) {
    throw new Error('Noncanonical Ed25519 scalar');
  }
  return { r, s };
}

function scalarMultiply(point, scalar) {
  // noble's Point.multiply throws on zero, but valid Ed25519 checks can hit s == 0 or k == 0.
  if (scalar === 0n) {
    return Point.ZERO;
  }
  return point.multiply(scalar);
}

// Expects a raw 32-byte Uint8Array public key.
export function isValidV2Ed25519PubKey(key) {
  try {
    parsePoint(key);
    return true;
  } catch {
    return false;
  }
}

export function verifyEd25519StrictBytes(pubKey, msgBytes, sig) {
  try {
    const a = parsePoint(pubKey);
    const { r, s } = parseSignature(sig);
    const k = bytesToNumberLE(sha512(concatBytes(r, pubKey, bytes(msgBytes)))) % L;
    // Clearing the cofactor here would erase consensus-relevant torsion; compare [S]B - [k]A against R directly.
    const expectedR = scalarMultiply(Point.BASE, s).subtract(scalarMultiply(a, k)).toBytes();
    return equalBytes(expectedR, r);
  } catch {
    return false;
  }
}

export function verifyEd25519StrictValue(pubKey, value, sig) {
  try {
    return verifyEd25519StrictBytes(pubKey, canonical(value), sig);
  } catch {
    return false;
  }
}

// --- Startup WebCrypto Speccheck Gate ---

// Hex strings keep the startup oracle immutable. The two mixed-order vectors match
// counters 0 and 2 in the Rust cofactorless verification unit tests.
function speccheckVectors() {
  const msg = '5b2273706563636865636b2d7632225d';
  const pub = 'ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c';
  const sig = '8f6aa26744aeabd28e1762500dc99af8e4bde8ded4e912411102adf5271e8c82'
    + '29d991828188246517903399d5fc14cec34bd95124bc7baca4d5509dba26730c';
  const baselineS = bytesToNumberLE(hexToBytes(sig.slice(64)));
  const one = bytesToHex(numberToBytesLE(1n, 32));
  const base = '58' + '66'.repeat(31);
  const highY = bytesToHex(numberToBytesLE((1n << 255n) - 19n, 32));
  // y = p + 3 reduces mod p to y = 3, which is a valid non-small-order curve point;
  // rejecting this vector isolates canonical y < p checking from small-order rejection.
  const nonCanonNonSmallOrderY = 'f0' + 'ff'.repeat(30) + '7f';
  const mixedA = 'dac8fc953cd270cf2ba763c3e3a6a7ed31f000bf1c8390a56854dec0ce7d6f52';
  const mixedR = '34aae296fd9e017ccfa0bcc07dcfe7d10ba3292249a483ddb8bca5266ca5e7c0';
  const vector = (name, expected, pubKey, signature, message = msg) =>
    Object.freeze({ name, expected, pubKey, sig: signature, msg: message });
  return Object.freeze([
    vector('valid_baseline', true, pub, sig),
    // Each small-order case satisfies [S]B == R + [k]A so failure isolates the small-order guard.
    vector('small_order_r_valid_a', false, base, one + '4a686d2ea96b19cd478fd64231cded88dbc95af38d051e11838473bce2040d0b'),
    vector('small_order_a_valid_r', false, one, base + one),
    vector('small_order_r_small_order_a', false, one, one + '00'.repeat(32)),
    vector(
      'mixed_order_cofactor_mismatch_forgery',
      false,
      mixedA,
      mixedR + '96b385e8297ffc64d459b29008ebf9a595e34bac11788bc94460d1cd37b3fa0f',
      '00',
    ),
    vector(
      'mixed_order_torsion_cancelling_valid',
      true,
      mixedA,
      mixedR + 'a17d697205c4c217701e5acbf9179e73e35d178227b649b0e121b43f6e70cc0e',
      '02',
    ),
    vector('noncanonical_a_y_ge_p', false, highY, sig),
    vector('noncanonical_prime_a_y_ge_p', false, nonCanonNonSmallOrderY, sig),
    vector('noncanonical_a_neg_zero', false, one.slice(0, -2) + '80', sig),
    vector('noncanonical_r', false, pub, highY + sig.slice(64)),
    vector('noncanonical_prime_r_y_ge_p', false, pub, nonCanonNonSmallOrderY + sig.slice(64)),
    vector('s_eq_l', false, pub, sig.slice(0, 64) + bytesToHex(numberToBytesLE(L, 32))),
    vector('s_gt_l', false, pub, sig.slice(0, 64) + bytesToHex(numberToBytesLE(L + baselineS, 32))),
  ]);
}

export const SPECCHECK_VECTORS = speccheckVectors();

async function nativeVerify(pub, msg, sig) {
  const key = await crypto.subtle.importKey('raw', pub, 'Ed25519', false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, sig, msg);
}

async function probe() {
  let supported = false;
  const mismatches = [];
  for (const vector of SPECCHECK_VECTORS) {
    let actual = false;
    try {
      actual = await nativeVerify(
        hexToBytes(vector.pubKey),
        hexToBytes(vector.msg),
        hexToBytes(vector.sig),
      );
      supported = true;
    } catch {
      // Providers may reject noncanonical or small-order keys during importKey.
    }
    if (actual !== vector.expected) {
      mismatches.push(vector.name);
    }
  }
  return Object.freeze({
    supported,
    passed: supported && mismatches.length === 0,
    mismatches: Object.freeze(mismatches),
  });
}

let probePromise;

export function probeWebCryptoSpeccheck() {
  return probePromise ??= probe();
}

export async function verifyEd25519StrictAsync(pubKey, msgBytes, sig) {
  try {
    // Snapshot before any await so async callers cannot mutate inputs mid-verification.
    const pub = Uint8Array.from(bytes(pubKey, 32));
    const signature = Uint8Array.from(bytes(sig, 64));
    const msg = Uint8Array.from(bytes(msgBytes));
    const check = await probeWebCryptoSpeccheck();
    if (!check.passed) {
      return verifyEd25519StrictBytes(pub, msg, signature);
    }
    // Enforce v2 canonical point/scalar checks in JS even when WebCrypto passed speccheck,
    // guarding against runtime edge cases outside the static probe vector set.
    parsePoint(pub);
    parseSignature(signature);
    return await nativeVerify(pub, msg, signature);
  } catch {
    return false;
  }
}
