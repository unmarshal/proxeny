import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToNumberBE, equalBytes, numberToBytesBE } from '@noble/curves/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { verifyEd25519StrictBytes } from './ed25519.mjs';
import { bytes, unsigned } from './types.mjs';

export const MAX_NOTE_SIGNATURES = 64;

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

// --- RFC 6962 Merkle Tree & Consistency / Inclusion Proofs ---

export function rfc6962LeafHash(data) {
  return sha256(concatBytes(Uint8Array.of(0), bytes(data)));
}

export function rfc6962NodeHash(left, right) {
  return sha256(concatBytes(Uint8Array.of(1), bytes(left, 32), bytes(right, 32)));
}

// Largest power of two strictly below size (works up to full u64 sizes).
function splitPowerOfTwo(size) {
  return 1n << BigInt((size - 1n).toString(2).length - 1);
}

function splitSubtrees(leaves) {
  const pivot = Number(splitPowerOfTwo(BigInt(leaves.length)));
  return [leaves.slice(0, pivot), leaves.slice(pivot)];
}

export function rfc6962MerkleRoot(leaves) {
  if (leaves.length === 0) {
    return EMPTY_TREE_ROOT.slice();
  }
  if (leaves.length === 1) {
    return Uint8Array.from(bytes(leaves[0], 32));
  }
  const [left, right] = splitSubtrees(leaves);
  return rfc6962NodeHash(rfc6962MerkleRoot(left), rfc6962MerkleRoot(right));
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
    const treeSize = unsigned(size);
    const leafIdx = unsigned(index, treeSize - 1n);
    const expectedRoot = bytes(root, 32);
    let used = 0;

    function rebuild(idx, subSize) {
      if (subSize === 1n) {
        return bytes(leaf, 32);
      }
      const pivot = splitPowerOfTwo(subSize);
      if (idx < pivot) {
        return rfc6962NodeHash(rebuild(idx, pivot), proof[used++]);
      }
      const right = rebuild(idx - pivot, subSize - pivot);
      return rfc6962NodeHash(proof[used++], right);
    }

    const computed = rebuild(leafIdx, treeSize);
    if (!equalBytes(computed, expectedRoot)) {
      return false;
    }
    return used === proof.length;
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
  const [left, right] = splitSubtrees(leaves);
  if (oldSize <= left.length) {
    return [
      ...buildConsistencyPath(left, oldSize, seed),
      rfc6962MerkleRoot(right),
    ];
  }
  return [
    ...buildConsistencyPath(right, oldSize - left.length, ConsistencySeed.Proof),
    rfc6962MerkleRoot(left),
  ];
}

export function proveConsistency(leaves, oldSize) {
  const size = Number(unsigned(oldSize, BigInt(leaves.length)));
  if (size === 0) {
    return [];
  }
  return buildConsistencyPath(leaves, size, ConsistencySeed.TrustedOldRoot);
}

export function verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof) {
  try {
    if (!Array.isArray(proof)) {
      return false;
    }
    const n = unsigned(newSize);
    const m = unsigned(oldSize, n);
    bytes(oldRoot, 32);
    bytes(newRoot, 32);

    if (m === 0n) {
      if (!equalBytes(oldRoot, EMPTY_TREE_ROOT)) {
        return false;
      }
      if (proof.length > 0) {
        return false;
      }
      if (n === 0n && !equalBytes(newRoot, EMPTY_TREE_ROOT)) {
        return false;
      }
      return true;
    }

    let used = 0;

    function rebuild(old, size, seed) {
      if (old === size) {
        const root = seed ?? bytes(proof[used++], 32);
        return [root, root];
      }
      const pivot = splitPowerOfTwo(size);
      if (old <= pivot) {
        const [before, left] = rebuild(old, pivot, seed);
        return [before, rfc6962NodeHash(left, proof[used++])];
      }
      const [before, after] = rebuild(old - pivot, size - pivot, null);
      const left = proof[used++];
      return [rfc6962NodeHash(left, before), rfc6962NodeHash(left, after)];
    }

    const [before, after] = rebuild(m, n, oldRoot);
    if (!equalBytes(before, oldRoot)) {
      return false;
    }
    if (!equalBytes(after, newRoot)) {
      return false;
    }
    return used === proof.length;
  } catch {
    return false;
  }
}

// --- C2SP tlog-checkpoint, Signed Notes & Cosignatures ---

function validateNoteName(value) {
  if (typeof value !== 'string') {
    throw new TypeError('Expected note key or origin name');
  }
  if (value.length === 0) {
    throw new Error('Empty note name');
  }
  if (/[\p{White_Space}\p{Cc}\p{Cs}+]/u.test(value)) {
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
    const fields = text.split('\n');
    if (fields.length !== 4 || fields[3] !== '') {
      throw new Error('Invalid checkpoint body');
    }
    const [origin, size, root] = fields;
    if (!/^(?:0|[1-9][0-9]{0,19})$/u.test(size)) {
      throw new Error('Invalid checkpoint size');
    }
    return new CheckpointBody(origin, BigInt(size), decodeBase64(root));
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

export function verifyCheckpointEd25519(name, pub, body, line) {
  try {
    if (line.name !== name) {
      return false;
    }
    if (!equalBytes(ed25519NoteKeyId(name, pub), bytes(line.keyId, 4))) {
      return false;
    }
    return verifyEd25519StrictBytes(pub, utf8ToBytes(body.formatBody()), line.signature);
  } catch {
    return false;
  }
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

export function verifyCosignatureV1(name, pub, body, line) {
  try {
    if (line.name !== name) {
      return null;
    }
    if (!equalBytes(witnessV1KeyId(name, pub), bytes(line.keyId, 4))) {
      return null;
    }
    const sig = bytes(line.signature, 72);
    const time = bytesToNumberBE(sig.subarray(0, 8));
    if (!verifyEd25519StrictBytes(pub, cosignatureMessage(time, body), sig.subarray(8))) {
      return null;
    }
    return time;
  } catch {
    return null;
  }
}

function parseNoteSignatureLine(line) {
  const match = /^— ([^ ]+) (.+)$/su.exec(line);
  if (!match) {
    throw new Error('Invalid signature line');
  }
  const signerName = validateNoteName(match[1]);
  const decoded = decodeBase64(match[2]);
  if (decoded.length <= 4) {
    throw new Error('Missing signature bytes');
  }
  return {
    name: signerName,
    keyId: decoded.slice(0, 4),
    signature: decoded.slice(4),
  };
}

export function formatSignedNote({ body, signatures }) {
  const lines = signatures.map(line =>
    '— ' + validateNoteName(line.name) + ' ' + encodeBase64(concatBytes(bytes(line.keyId, 4), bytes(line.signature))));
  return [body, ...lines, ''].join('\n');
}

export function parseSignedNote(text) {
  if (typeof text !== 'string') {
    throw new TypeError('Expected signed note text');
  }
  if (/(?!\n)[\p{Cc}\p{Cs}]/u.test(text)) {
    throw new Error('Invalid control character in signed note');
  }
  if (!text.endsWith('\n')) {
    throw new Error('Signed note must end with newline');
  }
  const separatorAt = text.lastIndexOf('\n\n');
  if (separatorAt <= 0) {
    throw new Error('Missing or empty signed note body');
  }
  const sigBlock = text.slice(separatorAt + 2, -1);
  if (sigBlock.length === 0) {
    throw new Error('Missing signature lines');
  }
  const rawLines = sigBlock.split('\n');
  if (rawLines.length > MAX_NOTE_SIGNATURES) {
    throw new Error('Too many signed note signatures');
  }
  const seenSigners = new Set();
  const signatures = rawLines.map(line => {
    const parsed = parseNoteSignatureLine(line);
    const signerKey = `${parsed.name}:${bytesToHex(parsed.keyId)}`;
    if (seenSigners.has(signerKey)) {
      throw new Error('Duplicate signer in signed note');
    }
    seenSigners.add(signerKey);
    return parsed;
  });
  return {
    body: text.slice(0, separatorAt + 1),
    signatures,
  };
}

export function verifyWitnessedCheckpoint({ note, expectedOrigin, coordPk, witnesses, thresholdK }) {
  const body = CheckpointBody.parseBody(note.body);
  if (body.origin !== expectedOrigin) {
    throw new Error('Checkpoint origin mismatch');
  }
  const hasCoordSig = note.signatures.some(line =>
    verifyCheckpointEd25519(expectedOrigin, coordPk, body, line),
  );
  if (!hasCoordSig) {
    throw new Error('Missing valid Coordinator checkpoint signature');
  }

  const seenPubKeys = new Set();
  for (const witness of witnesses) {
    const pkHex = bytesToHex(witness.pubKey);
    if (seenPubKeys.has(pkHex)) {
      throw new Error('Duplicate witness public key');
    }
    seenPubKeys.add(pkHex);
  }
  const seenWitnesses = new Set();
  const cosignatures = [];
  for (const line of note.signatures) {
    for (const witness of witnesses) {
      const timestamp = verifyCosignatureV1(witness.name, witness.pubKey, body, line);
      if (timestamp === null) {
        continue;
      }
      const witnessKey = `${witness.name}:${bytesToHex(line.keyId)}`;
      if (seenWitnesses.has(witnessKey)) {
        throw new Error('Duplicate witness cosignature');
      }
      seenWitnesses.add(witnessKey);
      cosignatures.push({ name: witness.name, keyId: line.keyId, timestamp });
      break;
    }
  }
  if (cosignatures.length < Number(unsigned(thresholdK))) {
    throw new Error('Insufficient witness cosignatures');
  }
  return { body, cosignatures };
}

// --- C2SP tlog-tiles Path Formatting ---

export function tilePath(level, index, partialWidth = null) {
  return formatTilePath(String(unsigned(level, 63n)), index, partialWidth);
}

export function dataTilePath(index, partialWidth = null) {
  return formatTilePath('data', index, partialWidth);
}

function formatTilePath(level, index, partialWidth) {
  const digits = String(unsigned(index));
  const paddedWidth = Math.ceil(digits.length / 3) * 3;
  const groups = digits.padStart(paddedWidth, '0').match(/.{3}/gu);
  const lastGroup = groups.pop();
  const basePath = [
    'tile',
    level,
    ...groups.map(group => 'x' + group),
    lastGroup,
  ].join('/');
  if (partialWidth === null) {
    return basePath;
  }
  const width = unsigned(partialWidth, 255n);
  if (width === 0n) {
    throw new Error('Empty partial tile');
  }
  return basePath + '.p/' + width;
}
