import { bytesToNumberBE, equalBytes, numberToBytesBE } from '@noble/curves/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { isValidV2Ed25519PubKey } from './ed25519.mjs';
import { rfc6962LeafHash } from './tlog.mjs';
import {
  AdmitKind,
  AuthorityGovKind,
  ModerationKind,
  PersonaSlot,
  StateLeafClass,
  U64_MAX,
  bytes,
  discriminant,
  epoch,
  field,
  unsigned,
} from './types.mjs';

export { AdmitKind, AuthorityGovKind, ModerationKind, PersonaSlot, StateLeafClass };

export const MAX_STATE_LEAF_BYTES = 818;
export const LEAF_HEADER_BYTES = 8 + 10 * (8 + 8 + 32);

// --- Per-Type Completeness Header ---

export class TypeHead {
  constructor(count, lastSeq, chainHash) {
    this.count = unsigned(count);
    this.lastSeq = unsigned(lastSeq);
    this.chainHash = Uint8Array.from(bytes(chainHash, 32));
    // Unused type slots have sentinel lastSeq = u64::MAX and zero chainHash until first step.
    if (this.count === 0n && this.lastSeq !== U64_MAX) {
      throw new Error('Invalid empty type head sequence');
    }
    if (this.count === 0n && this.chainHash.some(byte => byte !== 0)) {
      throw new Error('Invalid empty type head chain hash');
    }
  }

  static get GENESIS() {
    return new TypeHead(0n, U64_MAX, new Uint8Array(32));
  }

  static genesisArray() {
    return Array.from({ length: 10 }, () => TypeHead.GENESIS);
  }
}

export class LeafHeader {
  constructor(logSeq, typeHeadsPre) {
    this.logSeq = unsigned(logSeq);
    if (!Array.isArray(typeHeadsPre) || typeHeadsPre.length !== 10) {
      throw new Error('Expected ten type heads');
    }
    let totalCount = 0n;
    this.typeHeadsPre = Array.from(typeHeadsPre, rawHead => {
      const head = new TypeHead(rawHead.count, rawHead.lastSeq, rawHead.chainHash);
      if (head.count > 0n && head.lastSeq >= this.logSeq) {
        throw new Error('Invalid non-empty type head sequence');
      }
      totalCount += head.count;
      return head;
    });
    if (totalCount !== this.logSeq) {
      throw new Error('Type head counts do not sum to logSeq');
    }
  }
}

// --- Field Codecs & Canonical Variant Layouts ---

function rawCodec(size) {
  return {
    size,
    encode: value => bytes(value, size),
    decode: value => Uint8Array.from(value),
  };
}

function intCodec(size, parse, convert = value => value) {
  return {
    size,
    encode: value => numberToBytesBE(parse(value), size),
    decode: value => convert(parse(bytesToNumberBE(value))),
  };
}

function enumCodec(domain) {
  return {
    size: 1,
    encode: value => Uint8Array.of(discriminant(domain, value)),
    decode: value => discriminant(domain, value[0]),
  };
}

function parseStrictPublicKey(value) {
  if (!isValidV2Ed25519PubKey(value)) {
    throw new Error('Invalid Ed25519 public key');
  }
  return Uint8Array.from(value);
}

const u64 = intCodec(8, unsigned);
const u32 = intCodec(4, value => unsigned(value, 0xffffffffn), Number);
const epoch64 = intCodec(8, epoch);
const scalar = intCodec(32, field);
const hash = rawCodec(32);
const sig = rawCodec(64);
const pk = { size: 32, encode: parseStrictPublicKey, decode: parseStrictPublicKey };

// Explicitly keyed by StateLeafClass so wire order matches Rust enum fields verbatim.
const LEAF_LAYOUTS = new Map([
  [StateLeafClass.AuthorityGov, [
    ['authSeq', u64],
    ['kind', enumCodec(AuthorityGovKind)],
    ['payloadDigest', hash],
    ['nonce', rawCodec(16)],
  ]],
  [StateLeafClass.Moderation, [
    ['epoch', epoch64],
    ['kind', enumCodec(ModerationKind)],
    ['payloadDigest', hash],
    ['nonce', rawCodec(16)],
  ]],
  [StateLeafClass.Admission, [
    ['admitKind', enumCodec(AdmitKind)],
    ['directoryId', scalar],
    ['certDigest', hash],
  ]],
  [StateLeafClass.EnrollmentSeal, [
    ['epoch', epoch64],
    ['batchCount', u32],
    ['batchDigest', hash],
    ['merkleRootE', scalar],
    ['coordSig', sig],
  ]],
  [StateLeafClass.PersonaClaim, [
    ['epoch', epoch64],
    ['slot', enumCodec(PersonaSlot)],
    ['personaPk', pk],
    ['tagNonce', scalar],
    ['personaTag', scalar],
    ['kemPubField', scalar],
    ['nullifier', scalar],
    ['linkTagL', scalar],
    ['merkleRootE', scalar],
    ['claimProofDigest', hash],
    ['personaSig', sig],
  ]],
  [StateLeafClass.PersonaName, [
    ['personaPk', pk],
    ['claimSeq', u64],
    ['claimEpoch', epoch64],
    ['ciphertextDigest', hash],
    ['personaSig', sig],
  ]],
  [StateLeafClass.ModAccept, [
    ['personaPkHash', hash],
    ['modSigningPksDigest', hash],
    ['personaSig', sig],
    ['modSigsDigest', hash],
  ]],
  [StateLeafClass.GatewayConfig, [
    ['keyId', rawCodec(8)],
    ['hpkeConfigDigest', hash],
    ['validFromSeq', u64],
    ['coordSig', sig],
  ]],
  [StateLeafClass.PollSeal, [
    ['pollId', hash],
    ['epoch', epoch64],
    ['voteCount', u32],
    ['sortedVotesDigest', hash],
    ['coordSig', sig],
  ]],
  [StateLeafClass.EpochActivate, [
    ['epoch', epoch64],
    ['coordSig', sig],
  ]],
]);

function encodeTypeHead(head) {
  const validated = new TypeHead(head.count, head.lastSeq, head.chainHash);
  return concatBytes(
    u64.encode(validated.count),
    u64.encode(validated.lastSeq),
    validated.chainHash,
  );
}

function encodeTypeHeads(heads) {
  if (!Array.isArray(heads) || heads.length !== 10) {
    throw new Error('Expected ten type heads');
  }
  return concatBytes(...heads.map(encodeTypeHead));
}

function decodeTypeHead(read) {
  return new TypeHead(read(u64), read(u64), read(hash));
}

// --- Encode, Decode & Completeness Step ---

export function encodeStateLeaf(leaf) {
  const kind = discriminant(StateLeafClass, leaf.class);
  const layout = LEAF_LAYOUTS.get(kind);
  const { logSeq, typeHeadsPre } = leaf.header;
  return concatBytes(
    Uint8Array.of(kind),
    u64.encode(logSeq),
    encodeTypeHeads(typeHeadsPre),
    ...layout.map(([key, codec]) => codec.encode(leaf[key])),
  );
}

export function decodeStateLeaf(data) {
  bytes(data);
  if (data.length === 0) {
    throw new RangeError('Empty state leaf');
  }
  const kind = discriminant(StateLeafClass, data[0]);
  const layout = LEAF_LAYOUTS.get(kind);
  const expectedLength = 1 + LEAF_HEADER_BYTES + layout.reduce((sum, [, codec]) => sum + codec.size, 0);
  if (data.length !== expectedLength) {
    throw new RangeError('Invalid state leaf length');
  }

  let offset = 1;
  function read(codec) {
    const start = offset;
    offset += codec.size;
    return codec.decode(data.subarray(start, offset));
  }

  const logSeq = read(u64);
  const typeHeadsPre = Array.from({ length: 10 }, () => decodeTypeHead(read));
  const leaf = { class: kind, header: new LeafHeader(logSeq, typeHeadsPre) };
  for (const [key, codec] of layout) {
    leaf[key] = read(codec);
  }
  return leaf;
}

export function stateLeafHash(leaf) {
  return rfc6962LeafHash(encodeStateLeaf(leaf));
}

export function stepTypeHeads(prev, leaf) {
  const next = new LeafHeader(leaf.header.logSeq, prev).typeHeadsPre;
  const leafClass = discriminant(StateLeafClass, leaf.class);
  const hashDigest = stateLeafHash(leaf);
  const current = next[leafClass];
  next[leafClass] = new TypeHead(
    current.count + 1n,
    leaf.header.logSeq,
    sha256(concatBytes(current.chainHash, hashDigest)),
  );
  return next;
}

export function verifyAdjacentStep(prev, next) {
  try {
    const before = prev.header;
    const after = next.header;
    const prevSeq = unsigned(before.logSeq);
    if (prevSeq + 1n !== unsigned(after.logSeq)) {
      return false;
    }
    if (prevSeq === 0n) {
      const genesisBytes = encodeTypeHeads(TypeHead.genesisArray());
      if (!equalBytes(encodeTypeHeads(before.typeHeadsPre), genesisBytes)) {
        return false;
      }
    }
    const nextWire = encodeStateLeaf(next);
    const expectedHeads = stepTypeHeads(before.typeHeadsPre, prev);
    return equalBytes(
      encodeTypeHeads(expectedHeads),
      nextWire.subarray(9, 1 + LEAF_HEADER_BYTES),
    );
  } catch {
    return false;
  }
}
