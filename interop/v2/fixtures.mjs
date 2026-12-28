import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import * as v from '../../sdk/v2/index.mjs';

const leanImt = members => new LeanIMT((a, b) => poseidon2([a, b]), members.map(BigInt));

// Only public test material lives here. Bytes on the JSON boundary are hex
// unless the protocol specifies base64. Field elements and u64s use decimal.
export function jsonText(value) {
  return JSON.stringify(
    value,
    (_key, item) => {
      if (item instanceof Uint8Array) return bytesToHex(item);
      if (typeof item === 'bigint') return String(item);
      return item;
    },
    2,
  ) + '\n';
}

export const inputs = {
  deployment: 'interop-v2.example',
  epoch: 42,
  entropy: '000102030405060708090a0b0c0d0e0f',
  boardKey: '09'.repeat(32),
  previousKey: '0b'.repeat(32),
  nonce: '05'.repeat(12),
  adminNonce: '0123456789abcdeffedcba9876543210',
  personaSeed: '33'.repeat(32),
  coordinatorSeed: '44'.repeat(32),
  witnessSeed: '55'.repeat(32),
  witness2Seed: '66'.repeat(32),
  joinLinkNonce: '6699123',
  claim0LinkNonce: '7788234',
  claim1LinkNonce: '8877345',
  tagNonce: '987654321',
  otherSecrets: ['1001', '1002', '1003', '1004'],
};

function buildTreeMembers(dHash, e, target, otherSecrets, deriveLeaf) {
  const others = otherSecrets.map(s => deriveLeaf(dHash, BigInt(s), e));
  // Place target at index 3 inside a 5-leaf LeanIMT (depth 3, non-trivial mixed index bits).
  return [others[0], others[1], others[2], target, others[3]];
}

export function hierarchy(i) {
  const { deployment: d, epoch: e } = i;
  const entropy = hexToBytes(i.entropy);
  const board = hexToBytes(i.boardKey);
  const epochKem = v.deriveEpochKemKeypair(entropy, d, e);
  const owner = v.deriveWrapOwnerKeypair(entropy, d, e);
  const adminKem = v.deriveAdminKemKeypair(entropy, d);
  const rootS = v.deriveRootSecretS(entropy, d);
  const dHash = v.deploymentHash(d);
  const [secretScalar, commitment] = v.deriveEpochCommitment(dHash, rootS, e);
  const directoryId = v.deriveDirectoryId(dHash, rootS);
  const directoryMembers = buildTreeMembers(
    dHash,
    e,
    directoryId,
    i.otherSecrets,
    (dh, sec) => v.deriveDirectoryId(dh, sec),
  );
  const commitmentMembers = buildTreeMembers(
    dHash,
    e,
    commitment,
    i.otherSecrets,
    (dh, sec, ep) => v.deriveEpochCommitment(dh, sec, ep)[1],
  );
  const directoryGroup = leanImt(directoryMembers);
  const commitmentGroup = leanImt(commitmentMembers);
  const personaPk = ed25519.getPublicKey(hexToBytes(i.personaSeed));
  const kemPub = v.encodeBase64(epochKem.publicKey);
  const adminKemPub = v.encodeBase64(adminKem.publicKey);
  const readToken = v.deriveReadToken(board, d, e);
  return {
    rootS,
    dHash,
    directoryId,
    directoryMembers,
    directoryTargetIndex: 3,
    directoryRoot: directoryGroup.root,
    secretScalar,
    commitment,
    commitmentMembers,
    commitmentTargetIndex: 3,
    commitmentRoot: commitmentGroup.root,
    epochKemSeed: epochKem.secretKey,
    kemPub,
    ownerSeed: owner.secretKey,
    ownerPk: owner.publicKey,
    personaSeeds: [0, 1].map(slot => v.derivePersonaSeed(entropy, d, e, slot)),
    adminKemSeed: adminKem.secretKey,
    adminKemPub,
    personaPk,
    personaPkField: v.personaPkField(personaPk),
    kemPubField: v.kemPubField(v.PersonaSlot.Primary, epochKem.publicKey, owner.publicKey),
    secondaryKemField: v.kemPubField(v.PersonaSlot.Secondary),
    tag: v.derivePersonaTag(dHash, rootS, BigInt(i.tagNonce)),
    joinL: v.deriveLinkTag(dHash, rootS, BigInt(i.joinLinkNonce)),
    claim0L: v.deriveLinkTag(dHash, rootS, BigInt(i.claim0LinkNonce)),
    claim1L: v.deriveLinkTag(dHash, rootS, BigInt(i.claim1LinkNonce)),
    nullifiers: [0, 1].map(slot => v.deriveClaimNullifier(dHash, rootS, e, slot)),
    banSentinel: v.banSentinel(),
    readToken,
    readTokenHash: v.readTokenHash(readToken),
    personaLogKey: v.derivePersonaLogKey(board, d, e),
    backchainKey: v.deriveBackchainWrapKey(board, d, e),
    sas: v.qrSas6Digit(d, directoryId, adminKem.publicKey, hexToBytes(i.adminNonce)),
  };
}

export function banCases(dHash) {
  const entries = Array.from({ length: 50 }, (_, j) => {
    if (j === 15) return [0n, v.BAN_SENTINEL];
    const nonce = BigInt(j + 1);
    return [nonce, v.derivePersonaTag(dHash, 987n, nonce)];
  });
  return [0, 16, 17, 50].map(n => {
    const list = entries.slice(0, n);
    return { entries: list, digest: v.banListDigest(list), chunks: v.packBanChunks(list) };
  });
}

function padMerkleProof(proof, maxDepth = 16) {
  const siblings = [...proof.siblings];
  while (siblings.length < maxDepth) siblings.push(0n);
  return { depth: BigInt(proof.siblings.length), index: BigInt(proof.index), siblings };
}

export function gateInputs(i, k, bans) {
  const [head, [tail]] = bans[2].chunks;
  const packed = chunk => ({
    packed_tag_nonce: chunk.map(p => p[0]),
    banned_tag: chunk.map(p => p[1]),
  });
  const rProof = padMerkleProof(leanImt(k.directoryMembers).generateProof(k.directoryTargetIndex));
  const cProof = padMerkleProof(leanImt(k.commitmentMembers).generateProof(k.commitmentTargetIndex));
  const primaryBans = packed(head);
  const join = {
    D_hash: k.dHash,
    e: i.epoch,
    R_e: k.directoryRoot,
    C_e: k.commitment,
    L: k.joinL,
    ...primaryBans,
    s: k.rootS,
    link_nonce: BigInt(i.joinLinkNonce),
    r_depth: rProof.depth,
    r_index: rProof.index,
    r_siblings: rProof.siblings,
  };
  const claimBase = {
    D_hash: k.dHash,
    e: i.epoch,
    merkle_root_e: k.commitmentRoot,
    tag_nonce: BigInt(i.tagNonce),
    persona_tag: k.tag,
    persona_pk_field: k.personaPkField,
    ...primaryBans,
    s: k.rootS,
    c_depth: cProof.depth,
    c_index: cProof.index,
    c_siblings: cProof.siblings,
  };
  return [
    ['join_gate', join],
    ['claim_gate', {
      ...claimBase,
      slot: 0,
      kem_pub_field: k.kemPubField,
      nullifier: k.nullifiers[0],
      L: k.claim0L,
      link_nonce: BigInt(i.claim0LinkNonce),
    }],
    ['claim_gate', {
      ...claimBase,
      slot: 1,
      kem_pub_field: k.secondaryKemField,
      nullifier: k.nullifiers[1],
      L: k.claim1L,
      link_nonce: BigInt(i.claim1LinkNonce),
    }],
    ['ban_chunk_gate', {
      D_hash: k.dHash,
      L: k.joinL,
      ...packed(tail),
      s: k.rootS,
      link_nonce: BigInt(i.joinLinkNonce),
    }],
  ];
}

export function compactProof({ pi_a: a, pi_b: b, pi_c: c }) {
  const hex = [a[0], a[1], ...b[0], ...b[1], c[0], c[1]]
    .map(n => BigInt(n).toString(16).padStart(64, '0'))
    .join('');
  return v.encodeBase64(hexToBytes(hex));
}

export function unpackCompactProof(encoded) {
  const hex = bytesToHex(v.decodeBase64(encoded));
  const [ax, ay, bx, bx1, by, by1, cx, cy] = hex.match(/.{64}/gu).map(n => BigInt('0x' + n).toString());
  return {
    protocol: 'groth16',
    curve: 'bn128',
    pi_a: [ax, ay, '1'],
    pi_b: [[bx, bx1], [by, by1], ['1', '0']],
    pi_c: [cx, cy, '1'],
  };
}

export function preimages(i, k) {
  const { deployment: d, epoch: e } = i;
  const pkHash = hexToBytes(v.digest(k.personaPk));
  const fill = (byte, size = 32) => new Uint8Array(size).fill(byte);
  const values = {
    admission: v.admissionCertPreimage(d, v.AdmitKind.DirectQr, new Uint8Array(32), k.directoryId, e, 2),
    claim: v.personaClaimSigPreimage(
      d, e, v.PersonaSlot.Primary, k.claim0L, k.nullifiers[0],
      k.tag, BigInt(i.tagNonce), k.personaPkField, k.kemPubField, k.commitmentRoot,
    ),
    name: v.personaNameSigPreimage(d, pkHash, 4, e, fill(0xa5)),
    modAccept: v.modAcceptSigPreimage(d, pkHash, fill(0xa6)),
    enrollment: v.enrollmentSealSigPreimage(d, 3, e, 2, fill(0xa3), k.commitmentRoot),
    gateway: v.gatewayConfigSigPreimage(d, 7, fill(0xa7, 8), fill(0xb7), 8),
    poll: v.pollSealSigPreimage(d, 8, fill(0xa8), e, 258, fill(0xb8)),
    activate: v.epochActivateSigPreimage(d, 9, e),
  };
  const persona = new Set(['claim', 'name', 'modAccept']);
  return Object.fromEntries(
    Object.entries(values).map(([name, value]) => {
      const seed = hexToBytes(persona.has(name) ? i.personaSeed : i.coordinatorSeed);
      return [name, { value, bytes: v.canonical(value), sig: ed25519.sign(v.canonical(value), seed) }];
    }),
  );
}

export function leafBodies(i, k, p, claimProof) {
  const fill = (byte, size = 32) => new Uint8Array(size).fill(byte);
  const e = i.epoch;
  const pkHash = hexToBytes(v.digest(k.personaPk));
  return [
    { authSeq: (1n << 63n) + 1n, kind: v.AuthorityGovKind.SetCheckpointKey, payloadDigest: fill(0xa0), nonce: fill(0xb0, 16) },
    { epoch: e, kind: v.ModerationKind.SetHandleBadge, payloadDigest: fill(0xa1), nonce: fill(0xb1, 16) },
    { admitKind: v.AdmitKind.DirectQr, directoryId: k.directoryId, certDigest: hexToBytes(v.hashValue(p.admission.value)) },
    { epoch: e, batchCount: 2, batchDigest: fill(0xa3), merkleRootE: k.commitmentRoot, coordSig: p.enrollment.sig },
    {
      epoch: e,
      slot: v.PersonaSlot.Primary,
      personaPk: k.personaPk,
      tagNonce: BigInt(i.tagNonce),
      personaTag: k.tag,
      kemPubField: k.kemPubField,
      nullifier: k.nullifiers[0],
      linkTagL: k.claim0L,
      merkleRootE: k.commitmentRoot,
      claimProofDigest: hexToBytes(v.digest(v.decodeBase64(claimProof))),
      personaSig: p.claim.sig,
    },
    { personaPk: k.personaPk, claimSeq: 4n, claimEpoch: e, ciphertextDigest: fill(0xa5), personaSig: p.name.sig },
    { personaPkHash: pkHash, modSigningPksDigest: fill(0xa6), personaSig: p.modAccept.sig, modSigsDigest: fill(0xb6) },
    { keyId: fill(0xa7, 8), hpkeConfigDigest: fill(0xb7), validFromSeq: 8n, coordSig: p.gateway.sig },
    { pollId: fill(0xa8), epoch: e, voteCount: 258, sortedVotesDigest: fill(0xb8), coordSig: p.poll.sig },
    { epoch: e, coordSig: p.activate.sig },
  ];
}
