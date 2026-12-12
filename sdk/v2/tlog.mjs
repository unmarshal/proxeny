import { ed25519 } from '@noble/curves/ed25519.js';
import { numberToBytesBE } from '@noble/curves/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { bytes, unsigned } from './types.mjs';
import {
  wasmFormatSignedNote,
  wasmParseCheckpointBody,
  wasmParseSignedNote,
  wasmRfc6962RootHex,
  wasmTilePath,
  wasmVerifyCheckpoint,
  wasmVerifyCheckpointEd25519Sig,
  wasmVerifyConsistency,
  wasmVerifyCosignatureV1Sig,
  wasmVerifyInclusion,
} from './wasm.mjs';

export const MAX_WITNESSES = 64;
export const MAX_NOTE_SIGNATURES = MAX_WITNESSES + 1;

// RFC 6962 §2.1 & C2SP tlog-checkpoint / tlog-witness empty-tree hash (SHA-256("")).
export const EMPTY_TREE_ROOT = sha256(new Uint8Array(0));

const ConsistencySeed = Object.freeze({
  TrustedOldRoot: 'trusted',
  Proof: 'proof',
});

// --- Strict RFC 4648 Base64 ---

export function encodeBase64(data) {
  let binary = '';
  for (const byte of bytes(data)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function decodeBase64(text) {
  if (typeof text !== 'string') {
    throw new TypeError('Expected base64');
  }
  const data = Uint8Array.from(atob(text), ch => ch.charCodeAt(0));
  if (encodeBase64(data) !== text) {
    throw new Error('Noncanonical base64');
  }
  return data;
}

// --- RFC 6962 Merkle Tree & Verification (WASM Core) ---

export function rfc6962LeafHash(data) {
  return sha256(concatBytes(Uint8Array.of(0), bytes(data)));
}

export function rfc6962NodeHash(left, right) {
  return sha256(concatBytes(Uint8Array.of(1), bytes(left, 32), bytes(right, 32)));
}

function splitPowerOfTwo(size) {
  return 1n << BigInt((size - 1n).toString(2).length - 1);
}

function splitSubtrees(leaves) {
  const pivot = Number(splitPowerOfTwo(BigInt(leaves.length)));
  return [leaves.slice(0, pivot), leaves.slice(pivot)];
}

export function rfc6962MerkleRoot(leaves) {
  const hexes = leaves.map(leaf => bytesToHex(bytes(leaf, 32)));
  return hexToBytes(wasmRfc6962RootHex(JSON.stringify(hexes)));
}

export function proveInclusion(leaves, index) {
  const idx = Number(unsigned(index, BigInt(leaves.length - 1)));
  if (leaves.length === 1) {
    return [];
  }
  const [left, right] = splitSubtrees(leaves);
  if (idx < left.length) {
    return [...proveInclusion(left, idx), rfc6962MerkleRoot(right)];
  }
  return [...proveInclusion(right, idx - left.length), rfc6962MerkleRoot(left)];
}

export function verifyInclusion(leaf, index, size, root, proof) {
  try {
    if (!Array.isArray(proof)) {
      return false;
    }
    const proofHex = proof.map(item => bytesToHex(bytes(item, 32)));
    wasmVerifyInclusion(
      bytesToHex(bytes(leaf, 32)),
      String(unsigned(index)),
      String(unsigned(size)),
      bytesToHex(bytes(root, 32)),
      JSON.stringify(proofHex),
    );
    return true;
  } catch {
    return false;
  }
}

function buildConsistencyPath(leaves, oldSize, seed) {
  if (oldSize === leaves.length) {
    if (seed === ConsistencySeed.Proof) {
      return [rfc6962MerkleRoot(leaves)];
    }
    return [];
  }
  const pivot = Number(splitPowerOfTwo(BigInt(leaves.length)));
  const [left, right] = [leaves.slice(0, pivot), leaves.slice(pivot)];
  if (oldSize <= pivot) {
    return [...buildConsistencyPath(left, oldSize, seed), rfc6962MerkleRoot(right)];
  }
  return [...buildConsistencyPath(right, oldSize - pivot, ConsistencySeed.Proof), rfc6962MerkleRoot(left)];
}

export function proveConsistency(leaves, oldSize) {
  const prev = Number(unsigned(oldSize, BigInt(leaves.length)));
  if (prev === 0 || prev === leaves.length) {
    return [];
  }
  return buildConsistencyPath(leaves, prev, ConsistencySeed.TrustedOldRoot);
}

export function verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof) {
  try {
    if (!Array.isArray(proof)) {
      return false;
    }
    const proofHex = proof.map(item => bytesToHex(bytes(item, 32)));
    wasmVerifyConsistency(
      String(unsigned(oldSize)),
      bytesToHex(bytes(oldRoot, 32)),
      String(unsigned(newSize)),
      bytesToHex(bytes(newRoot, 32)),
      JSON.stringify(proofHex),
    );
    return true;
  } catch {
    return false;
  }
}

// --- C2SP Signed Notes, Checkpoint Headers & Witness Verification ---

function validateNoteName(value) {
  if (typeof value !== 'string' || value.length === 0 || /[\p{White_Space}\p{Cc}\p{Cs}+]/u.test(value)) {
    throw new Error('Invalid note name');
  }
  return value;
}

export class CheckpointBody {
  constructor(origin, treeSize, rootHash) {
    this.origin = validateNoteName(origin);
    if (utf8ToBytes(origin).length > 255) {
      throw new Error('Checkpoint origin too long');
    }
    this.treeSize = unsigned(treeSize);
    this.rootHash = Uint8Array.from(bytes(rootHash, 32));
  }

  formatBody() {
    return [this.origin, String(this.treeSize), encodeBase64(this.rootHash), ''].join('\n');
  }

  static parseBody(text) {
    if (typeof text !== 'string') {
      throw new TypeError('Expected checkpoint text');
    }
    const parsed = wasmParseCheckpointBody(text);
    return new CheckpointBody(parsed.origin, BigInt(parsed.tree_size), hexToBytes(parsed.root_hash));
  }
}

function computeNoteKeyId(name, algorithmByte, pub) {
  return sha256(concatBytes(utf8ToBytes(name), Uint8Array.of(10, algorithmByte), bytes(pub, 32))).slice(0, 4);
}

export function ed25519NoteKeyId(name, pub) {
  return computeNoteKeyId(name, 0x01, pub);
}

export function witnessV1KeyId(name, pub) {
  return computeNoteKeyId(name, 0x04, pub);
}

export function signCheckpointEd25519(name, seed, body) {
  return {
    name,
    keyId: ed25519NoteKeyId(name, ed25519.getPublicKey(seed)),
    signature: ed25519.sign(utf8ToBytes(body.formatBody()), seed),
  };
}

function cosignatureMessage(timestamp, body) {
  return utf8ToBytes(['cosignature/v1', 'time ' + timestamp, body.formatBody()].join('\n'));
}

export function signCosignatureV1(name, seed, timestamp, body) {
  const time = unsigned(timestamp);
  return {
    name,
    keyId: witnessV1KeyId(name, ed25519.getPublicKey(seed)),
    signature: concatBytes(numberToBytesBE(time, 8), ed25519.sign(cosignatureMessage(time, body), seed)),
  };
}

function formatSignatureLine(line) {
  return '— ' + validateNoteName(line.name) + ' ' + encodeBase64(concatBytes(bytes(line.keyId, 4), bytes(line.signature)));
}

export function verifyCheckpointEd25519(name, pub, body, line) {
  try {
    const bodyText = typeof body === 'string' ? body : body.formatBody();
    const sigLine = typeof line === 'string' ? line : formatSignatureLine(line);
    return wasmVerifyCheckpointEd25519Sig(name, bytesToHex(bytes(pub, 32)), bodyText, sigLine);
  } catch {
    return false;
  }
}

export function verifyCosignatureV1(name, pub, body, line) {
  try {
    const bodyText = typeof body === 'string' ? body : body.formatBody();
    const sigLine = typeof line === 'string' ? line : formatSignatureLine(line);
    const ts = wasmVerifyCosignatureV1Sig(name, bytesToHex(bytes(pub, 32)), bodyText, sigLine);
    return ts === null ? null : BigInt(ts);
  } catch {
    return null;
  }
}

export function formatSignedNote({ body, signatures }) {
  if (!Array.isArray(signatures)) {
    throw new TypeError('Expected signatures array');
  }
  const serialized = {
    body,
    signatures: signatures.map(sig => ({
      name: sig?.name,
      key_id_hex: bytesToHex(bytes(sig?.keyId, 4)),
      signature_hex: bytesToHex(bytes(sig?.signature)),
    })),
  };
  return wasmFormatSignedNote(JSON.stringify(serialized));
}

export function parseSignedNote(text) {
  if (typeof text !== 'string') {
    throw new TypeError('Expected signed note text');
  }
  const parsed = wasmParseSignedNote(text);
  return {
    body: parsed.body,
    signatures: parsed.signatures.map(sig => ({
      name: sig.name,
      keyId: hexToBytes(sig.key_id_hex),
      signature: hexToBytes(sig.signature_hex),
    })),
  };
}

export function verifyWitnessedCheckpoint({ note, expectedOrigin, coordPk, witnesses, thresholdK }) {
  const rawNote = typeof note === 'string' ? note : formatSignedNote(note);
  const witPayload = {
    threshold_k: String(unsigned(thresholdK, 255n)),
    witnesses: witnesses.map(w => ({ name: w.name, pub_key: bytesToHex(bytes(w.pubKey, 32)) })),
  };
  const verified = wasmVerifyCheckpoint(
    rawNote,
    expectedOrigin,
    bytesToHex(bytes(coordPk, 32)),
    JSON.stringify(witPayload),
  );
  return {
    body: new CheckpointBody(verified.origin, BigInt(verified.tree_size), hexToBytes(verified.root_hash)),
    cosignatures: verified.cosignatures.map(c => ({
      name: c.name,
      keyId: hexToBytes(c.key_id),
      timestamp: BigInt(c.timestamp),
    })),
  };
}

// --- C2SP tlog-tiles Path Formatting (WASM Core) ---

export function tilePath(level, index, partialWidth = null) {
  const partial = partialWidth === null ? null : String(unsigned(partialWidth, 255n));
  return wasmTilePath(String(unsigned(level, 63n)), String(unsigned(index)), partial);
}

export function dataTilePath(index, partialWidth = null) {
  const partial = partialWidth === null ? null : String(unsigned(partialWidth, 255n));
  return wasmTilePath('0', String(unsigned(index)), partial).replace(/^tile\/0\//u, 'tile/data/');
}
