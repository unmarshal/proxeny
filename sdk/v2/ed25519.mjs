import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { bytes, validateJsonDomain } from './types.mjs';
import {
  wasmIsValidEd25519Pubkey,
  wasmVerifyEd25519Strict,
  wasmVerifyEd25519StrictValueJson,
} from './wasm.mjs';

// --- Strict Cofactorless Ed25519 Primitives (WASM Core) ---

export function isValidV2Ed25519PubKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    return false;
  }
  try {
    return wasmIsValidEd25519Pubkey(bytesToHex(key));
  } catch {
    return false;
  }
}

export function verifyEd25519StrictBytes(pubKey, msgBytes, sig) {
  if (!(pubKey instanceof Uint8Array) || pubKey.length !== 32
    || !(msgBytes instanceof Uint8Array)
    || !(sig instanceof Uint8Array) || sig.length !== 64) {
    return false;
  }
  try {
    return wasmVerifyEd25519Strict(bytesToHex(pubKey), msgBytes, bytesToHex(sig));
  } catch {
    return false;
  }
}

export function verifyEd25519StrictValue(pubKey, value, sig) {
  if (!(pubKey instanceof Uint8Array) || pubKey.length !== 32
    || !(sig instanceof Uint8Array) || sig.length !== 64) {
    return false;
  }
  try {
    validateJsonDomain(value);
    return wasmVerifyEd25519StrictValueJson(
      bytesToHex(pubKey),
      JSON.stringify(value),
      bytesToHex(sig),
    );
  } catch {
    return false;
  }
}

// --- Startup WebCrypto Speccheck Gate (WASM Ed25519 verification runs via ed25519-dalek strict) ---

function speccheckVectors() {
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const leHex = (n) => {
    const out = new Uint8Array(32);
    let rem = n;
    for (let i = 0; i < 32; i++) {
      out[i] = Number(rem & 0xffn);
      rem >>= 8n;
    }
    return bytesToHex(out);
  };
  const leBigInt = (hexStr) => {
    const raw = hexToBytes(hexStr);
    let n = 0n;
    for (let i = raw.length - 1; i >= 0; i--) {
      n = (n << 8n) + BigInt(raw[i]);
    }
    return n;
  };
  const msg = '5b2273706563636865636b2d7632225d';
  const pub = 'ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c';
  const sig = '8f6aa26744aeabd28e1762500dc99af8e4bde8ded4e912411102adf5271e8c82'
    + '29d991828188246517903399d5fc14cec34bd95124bc7baca4d5509dba26730c';
  const baselineS = leBigInt(sig.slice(64));
  const one = leHex(1n);
  const base = '58' + '66'.repeat(31);
  const highY = leHex((1n << 255n) - 19n);
  const nonCanonNonSmallOrderY = 'f0' + 'ff'.repeat(30) + '7f';
  const mixedA = 'dac8fc953cd270cf2ba763c3e3a6a7ed31f000bf1c8390a56854dec0ce7d6f52';
  const mixedR = '34aae296fd9e017ccfa0bcc07dcfe7d10ba3292249a483ddb8bca5266ca5e7c0';
  const vector = (name, expected, pubKey, signature, message = msg) =>
    Object.freeze({ name, expected, pubKey, sig: signature, msg: message });
  return Object.freeze([
    vector('valid_baseline', true, pub, sig),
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
    vector('s_eq_l', false, pub, sig.slice(0, 64) + leHex(L)),
    vector('s_gt_l', false, pub, sig.slice(0, 64) + leHex(L + baselineS)),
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
    const pub = Uint8Array.from(bytes(pubKey, 32));
    const signature = Uint8Array.from(bytes(sig, 64));
    const msg = Uint8Array.from(bytes(msgBytes));
    return verifyEd25519StrictBytes(pub, msg, signature);
  } catch {
    return false;
  }
}
