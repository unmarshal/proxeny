import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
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
import {
  wasmDecodeStateLeaf,
  wasmEncodeStateLeaf,
  wasmStateLeafHashHex,
  wasmStepTypeHeads,
  wasmVerifyAdjacentStep,
} from './wasm.mjs';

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

const fU64 = { enc: v => String(unsigned(v)), dec: v => BigInt(v) };
const fEpoch = { enc: v => String(epoch(v)), dec: v => BigInt(v) };
const fU32 = { enc: v => Number(unsigned(v, 0xffffffffn)), dec: v => Number(v) };
const fScalar = { enc: v => String(field(v)), dec: v => BigInt(v) };
const fBytes = (len) => ({ enc: v => bytesToHex(bytes(v, len)), dec: v => hexToBytes(v) });
const fEnum = (domain) => ({ enc: v => discriminant(domain, v), dec: v => v });

const LEAF_SCHEMAS = new Map([
  [StateLeafClass.AuthorityGov, {
    leafType: 'AuthorityGov',
    fields: [
      ['authSeq', 'auth_seq', fU64],
      ['kind', 'kind', fEnum(AuthorityGovKind)],
      ['payloadDigest', 'payload_digest', fBytes(32)],
      ['nonce', 'nonce_hex', fBytes(16)],
    ],
  }],
  [StateLeafClass.Moderation, {
    leafType: 'Moderation',
    fields: [
      ['epoch', 'epoch', fEpoch],
      ['kind', 'kind', fEnum(ModerationKind)],
      ['payloadDigest', 'payload_digest', fBytes(32)],
      ['nonce', 'nonce_hex', fBytes(16)],
    ],
  }],
  [StateLeafClass.Admission, {
    leafType: 'Admission',
    fields: [
      ['admitKind', 'admit_kind', fEnum(AdmitKind)],
      ['directoryId', 'directory_id', fScalar],
      ['certDigest', 'cert_digest', fBytes(32)],
    ],
  }],
  [StateLeafClass.EnrollmentSeal, {
    leafType: 'EnrollmentSeal',
    fields: [
      ['epoch', 'epoch', fEpoch],
      ['batchCount', 'batch_count', fU32],
      ['batchDigest', 'batch_digest', fBytes(32)],
      ['merkleRootE', 'merkle_root_e', fScalar],
      ['coordSig', 'coord_sig', fBytes(64)],
    ],
  }],
  [StateLeafClass.PersonaClaim, {
    leafType: 'PersonaClaim',
    fields: [
      ['epoch', 'epoch', fEpoch],
      ['slot', 'slot', fEnum(PersonaSlot)],
      ['personaPk', 'persona_pk', fBytes(32)],
      ['tagNonce', 'tag_nonce', fScalar],
      ['personaTag', 'persona_tag', fScalar],
      ['kemPubField', 'kem_pub_field', fScalar],
      ['nullifier', 'nullifier', fScalar],
      ['linkTagL', 'link_tag_l', fScalar],
      ['merkleRootE', 'merkle_root_e', fScalar],
      ['claimProofDigest', 'claim_proof_digest', fBytes(32)],
      ['personaSig', 'persona_sig', fBytes(64)],
    ],
  }],
  [StateLeafClass.PersonaName, {
    leafType: 'PersonaName',
    fields: [
      ['personaPk', 'persona_pk', fBytes(32)],
      ['claimSeq', 'claim_seq', fU64],
      ['claimEpoch', 'claim_epoch', fEpoch],
      ['ciphertextDigest', 'ciphertext_digest', fBytes(32)],
      ['personaSig', 'persona_sig', fBytes(64)],
    ],
  }],
  [StateLeafClass.ModAccept, {
    leafType: 'ModAccept',
    fields: [
      ['personaPkHash', 'persona_pk_hash', fBytes(32)],
      ['modSigningPksDigest', 'mod_signing_pks_digest', fBytes(32)],
      ['personaSig', 'persona_sig', fBytes(64)],
      ['modSigsDigest', 'mod_sigs_digest', fBytes(32)],
    ],
  }],
  [StateLeafClass.GatewayConfig, {
    leafType: 'GatewayConfig',
    fields: [
      ['keyId', 'key_id_hex', fBytes(8)],
      ['hpkeConfigDigest', 'hpke_config_digest', fBytes(32)],
      ['validFromSeq', 'valid_from_seq', fU64],
      ['coordSig', 'coord_sig', fBytes(64)],
    ],
  }],
  [StateLeafClass.PollSeal, {
    leafType: 'PollSeal',
    fields: [
      ['pollId', 'poll_id', fBytes(32)],
      ['epoch', 'epoch', fEpoch],
      ['voteCount', 'vote_count', fU32],
      ['sortedVotesDigest', 'sorted_votes_digest', fBytes(32)],
      ['coordSig', 'coord_sig', fBytes(64)],
    ],
  }],
  [StateLeafClass.EpochActivate, {
    leafType: 'EpochActivate',
    fields: [
      ['epoch', 'epoch', fEpoch],
      ['coordSig', 'coord_sig', fBytes(64)],
    ],
  }],
]);

function headerToDto(header) {
  if (!header || !Array.isArray(header.typeHeadsPre) || header.typeHeadsPre.length !== 10) {
    throw new Error('Expected ten type heads');
  }
  return {
    log_seq: String(unsigned(header.logSeq)),
    type_heads_pre: header.typeHeadsPre.map(raw => {
      const head = new TypeHead(raw.count, raw.lastSeq, raw.chainHash);
      return {
        count: String(head.count),
        last_seq: String(head.lastSeq),
        chain_hash: bytesToHex(head.chainHash),
      };
    }),
  };
}

export function dtoTypeHeadsToJs(heads) {
  return heads.map(h => new TypeHead(BigInt(h.count), BigInt(h.last_seq), hexToBytes(h.chain_hash)));
}

export function dtoToStateLeaf(dto) {
  const schema = LEAF_SCHEMAS.get(dto.class_id);
  if (!schema || schema.leafType !== dto.leaf_type) {
    throw new RangeError('Unknown wire discriminant');
  }
  const header = new LeafHeader(BigInt(dto.header.log_seq), dtoTypeHeadsToJs(dto.header.type_heads_pre));
  const leaf = { class: dto.class_id, header };
  for (const [jsKey, dtoKey, codec] of schema.fields) {
    leaf[jsKey] = codec.dec(dto[dtoKey]);
  }
  return leaf;
}

// --- Encode, Decode & Completeness Step (WASM Core) ---

export function encodeStateLeaf(leaf) {
  const kind = discriminant(StateLeafClass, leaf.class);
  const schema = LEAF_SCHEMAS.get(kind);
  const validatedHeader = new LeafHeader(leaf.header.logSeq, leaf.header.typeHeadsPre);
  const dto = {
    leaf_type: schema.leafType,
    class_id: kind,
    header: headerToDto(validatedHeader),
  };
  for (const [jsKey, dtoKey, codec] of schema.fields) {
    dto[dtoKey] = codec.enc(leaf[jsKey]);
  }
  return wasmEncodeStateLeaf(JSON.stringify(dto));
}

export function decodeStateLeaf(data) {
  return dtoToStateLeaf(wasmDecodeStateLeaf(bytes(data)));
}

export function stateLeafHash(leaf) {
  return hexToBytes(wasmStateLeafHashHex(encodeStateLeaf(leaf)));
}

export function stepTypeHeads(prev, leaf) {
  const header = new LeafHeader(leaf.header.logSeq, prev);
  const rawLeaf = encodeStateLeaf(leaf);
  const headsDto = headerToDto({ logSeq: header.logSeq, typeHeadsPre: header.typeHeadsPre }).type_heads_pre;
  return dtoTypeHeadsToJs(wasmStepTypeHeads(JSON.stringify(headsDto), rawLeaf));
}

export function verifyAdjacentStep(prev, next) {
  try {
    wasmVerifyAdjacentStep(encodeStateLeaf(prev), encodeStateLeaf(next));
    return true;
  } catch {
    return false;
  }
}
