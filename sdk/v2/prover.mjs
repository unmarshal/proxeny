import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToNumberBE, numberToBytesBE } from '@noble/curves/utils.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { poseidon2 } from 'poseidon-lite';
import { Group } from '@semaphore-protocol/group';
import { generateProof, unpackGroth16Proof } from '@semaphore-protocol/proof';
import { groth16 } from 'snarkjs';
import * as cryptoV2 from './crypto.mjs';
import { encodeBase64 } from './tlog.mjs';
import { BN254_R, PersonaSlot, discriminant, epoch, unsigned } from './types.mjs';
import { wireDecimal } from './wire.mjs';

function integer(value, max) {
  return typeof value === 'string' ? wireDecimal(value, max) : unsigned(value, max);
}

function scalar(value) {
  return integer(value, BN254_R - 1n);
}

function nonzero(value) {
  const n = scalar(value);
  if (n === 0n) throw new Error('Expected nonzero scalar');
  return n;
}

function identity(entropy, deploymentId, epochNumber) {
  const s = cryptoV2.deriveRootSecretS(entropy, deploymentId);
  const D_hash = cryptoV2.deploymentHash(deploymentId);
  const e = epoch(integer(epochNumber));
  return { s, D_hash, e, ...cryptoV2.semaphoreScalarAdapter(D_hash, s, e) };
}

function membership(leaves, member) {
  if (!Array.isArray(leaves) || !leaves.length || leaves.length > 65536) throw new Error('Invalid depth-16 roster');
  const members = leaves.map(nonzero);
  if (new Set(members).size !== members.length) throw new Error('Duplicate member');
  const index = members.indexOf(member);
  if (index < 0) throw new Error('Missing member');
  return new Group(members).generateMerkleProof(index);
}

function pathWitness(path, prefix) {
  const siblings = [...path.siblings];
  while (siblings.length < 16) siblings.push(0n);
  return { [prefix + '_depth']: path.siblings.length, [prefix + '_index']: path.index, [prefix + '_siblings']: siblings };
}

function banPairs(entries) {
  return entries.map(pair => {
    if (!Array.isArray(pair) || pair.length !== 2) throw new Error('Expected ban pair');
    const [nonce, tag] = pair.map(scalar);
    if (nonce === 0n && tag !== cryptoV2.BAN_SENTINEL) throw new Error('Invalid ban tombstone');
    return [nonce, tag];
  });
}

function columns(pairs) {
  return { packed_tag_nonce: pairs.map(([nonce]) => nonce), banned_tag: pairs.map(([, tag]) => tag) };
}

function wireProof({ pi_a, pi_b, pi_c }) {
  // Rust consumes eight 32-byte big-endian coordinates in snarkjs coefficient order.
  return [...pi_a.slice(0, 2), ...pi_b[0], ...pi_b[1], ...pi_c.slice(0, 2)]
    .map(n => BigInt(n).toString(16).padStart(64, '0')).join('');
}

export const DEFAULT_ARTIFACT_MANIFEST = Object.freeze({
  join_gate: Object.freeze({
    wasm: 'ec02105704ac712794b9138aaa83322a3347681c425d13bf0c762e186efc644b',
    zkey: '0b4ff64e78ff3f257c85dd540d5fd782b56716f755196e21afb701acab61fc6d',
  }),
  claim_gate: Object.freeze({
    wasm: 'b8c81aa057b1b7a5326b5a56037bf6032dd5694589345473c7a81579439ec74e',
    zkey: '7b3918ccb3c1cd900b08222d4a69a5c5da506532bba5baad910c8899efba2500',
  }),
  ban_chunk_gate: Object.freeze({
    wasm: '03cc2421fc3620485022b12c5561c16b070c336caf3046640361b4bea5581a63',
    zkey: '33ba625ddb989250e8dc512cb8794e5f484bbd126ca10455b652a6575ce1ecc0',
  }),
  'semaphore-16': Object.freeze({
    wasm: '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c',
    zkey: '948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5',
  }),
});

const verifiedArtifacts = new Map();

function defaultSource(circuit, kind) {
  let directory = globalThis.process?.env?.PROXENY_V2_CIRCUITS;
  let base = '../../circuits/build/';
  let file = kind === 'wasm' ? circuit + '_js/' + circuit + '.wasm' : circuit + '.zkey';
  if (circuit === 'semaphore-16') {
    directory = globalThis.process?.env?.PROXENY_ZK_ARTIFACTS;
    base = '../../pwa/artifacts/';
    file = circuit + '.' + kind;
  }
  return directory ? directory + '/' + file : new URL(base + file, import.meta.url);
}

async function readArtifact(circuit, kind, source, artifacts, sha256) {
  let data;
  if (source instanceof Uint8Array) {
    data = Uint8Array.from(source);
  } else if (globalThis.process?.versions?.node && (String(source).startsWith('file:')
    || (!artifacts?.fetch && !/^(?:https?|data|blob):/u.test(String(source))))) {
    // Node 24 exposes builtins at runtime, keeping node: imports out of browser bundles.
    const { readFile } = globalThis.process.getBuiltinModule('fs/promises');
    data = await readFile(String(source).startsWith('file:') ? new URL(source) : source);
  } else {
    const response = await (artifacts?.fetch ?? globalThis.fetch)(source);
    if (!response.ok) throw new Error('Could not fetch ' + circuit + ' ' + kind + ' (' + response.status + ')');
    data = new Uint8Array(await response.arrayBuffer());
  }
  if (cryptoV2.digest(data) !== sha256) throw new Error('Artifact digest mismatch');
  return data;
}

async function artifact(circuit, kind, artifacts) {
  const entry = artifacts?.[circuit]?.[kind];
  const expected = DEFAULT_ARTIFACT_MANIFEST[circuit][kind];
  const pin = entry === undefined ? expected : entry?.sha256;
  if (typeof pin !== 'string' || !/^[0-9a-f]{64}$/iu.test(pin)) throw new Error('Missing pinned artifact sha256 digest');
  const sha256 = pin.toLowerCase();
  if (sha256 !== expected) {
    throw new Error('Artifact digest differs from pinned SDK manifest');
  }
  if (!verifiedArtifacts.has(sha256)) {
    const source = entry?.source ?? defaultSource(circuit, kind);
    const pending = readArtifact(circuit, kind, source, artifacts, sha256).catch(error => {
      verifiedArtifacts.delete(sha256);
      throw error;
    });
    verifiedArtifacts.set(sha256, pending);
  }
  return verifiedArtifacts.get(sha256);
}

export async function prewarmV2Artifacts({ artifacts } = {}) {
  await Promise.all(Object.keys(DEFAULT_ARTIFACT_MANIFEST).map(name => loadArtifacts(name, artifacts)));
}

async function loadArtifacts(name, artifacts) {
  return Promise.all(['wasm', 'zkey'].map(kind => artifact(name, kind, artifacts)));
}

async function prove(name, witness, artifacts) {
  const [wasm, zkey] = await loadArtifacts(name, artifacts);
  const result = await groth16.fullProve(witness, wasm, zkey);
  return wireProof(result.proof);
}

function linkWitness(id, linkNonce) {
  const link_nonce = nonzero(linkNonce);
  return { s: id.s, D_hash: id.D_hash, link_nonce, L: cryptoV2.deriveLinkTag(id.D_hash, id.s, link_nonce) };
}

async function proveChunk(link, index, pairs, artifacts) {
  if (pairs.length !== 32) throw new Error('Expected 32 overflow slots');
  const proof = await prove('ban_chunk_gate', { ...link, ...columns(pairs) }, artifacts);
  return { chunk_index: String(index), entries: pairs.map(pair => pair.map(String)), proof };
}

async function overflow(link, chunks, artifacts) {
  const records = [];
  for (const [i, chunk] of chunks.entries()) records.push(await proveChunk(link, i + 1, chunk, artifacts));
  return records;
}

export async function proveJoinGate({ entropy, deploymentId, epoch, linkNonce, admissionLeafHash,
  admissionTreeLeaves, banEntries, artifacts }) {
  const id = identity(entropy, deploymentId, epoch);
  const member = cryptoV2.deriveDirectoryId(id.D_hash, id.s);
  if (nonzero(admissionLeafHash) !== member) throw new Error('Admission leaf differs from directory ID');
  const path = membership(admissionTreeLeaves, member);
  const link = linkWitness(id, linkNonce);
  const pairs = banPairs(banEntries);
  const [head, tail] = cryptoV2.packBanChunks(pairs);
  const proof = await prove('join_gate', { ...link, e: id.e, R_e: path.root, C_e: id.commitment,
    ...columns(head), ...pathWitness(path, 'r') }, artifacts);
  return { commitment_c: String(id.commitment), r_root: String(path.root), link_tag_l: String(link.L),
    ban_list_digest: cryptoV2.banListDigest(pairs), proof, ban_chunks: await overflow(link, tail, artifacts) };
}

function freshNonce() {
  return cryptoV2.randomLinkNonce(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

export async function proveClaimGate({ entropy, deploymentId, epoch, slot, kemPubField, personaPkField,
  enrollmentMembers, artifacts, linkNonce = freshNonce(), tagNonce = freshNonce(), banEntries = [] }) {
  const id = identity(entropy, deploymentId, epoch);
  const path = membership(enrollmentMembers, id.commitment);
  const link = linkWitness(id, linkNonce);
  const selected = discriminant(PersonaSlot, Number(integer(slot, 1n)));
  const tag = nonzero(tagNonce);
  const pk = scalar(personaPkField);
  let kem = null;
  let owner = null;
  if (selected === PersonaSlot.Primary) {
    kem = cryptoV2.deriveEpochKemKeypair(entropy, deploymentId, id.e).publicKey;
    owner = cryptoV2.deriveWrapOwnerKeypair(entropy, deploymentId, id.e).publicKey;
  }
  const kemField = cryptoV2.kemPubField(selected, kem, owner);
  if (kemField !== scalar(kemPubField)) throw new Error('Claim KEM field differs from published keys');
  const [head, tail] = cryptoV2.packBanChunks(banPairs(banEntries));
  const personaTag = cryptoV2.derivePersonaTag(id.D_hash, id.s, tag);
  const nullifier = cryptoV2.deriveClaimNullifier(id.D_hash, id.s, id.e, selected);
  const bans = columns(head);
  const proof = await prove('claim_gate', { ...link, e: id.e, slot: selected, merkle_root_e: path.root,
    tag_nonce: tag, persona_tag: personaTag, persona_pk_field: pk, kem_pub_field: kemField,
    nullifier, ...bans, ...pathWitness(path, 'c') }, artifacts);
  return {
    claim_gate_inputs: { d_hash: String(id.D_hash), epoch: String(id.e), slot: String(selected),
      merkle_root_e: String(path.root), tag_nonce: String(tag), persona_tag: String(personaTag),
      persona_pk_field: String(pk), kem_pub_field: String(kemField), nullifier: String(nullifier),
      link_tag_l: String(link.L), packed_tag_nonce: bans.packed_tag_nonce.map(String), banned_tag: bans.banned_tag.map(String) },
    kem_pub_e: kem && encodeBase64(kem), wrap_owner_pk_e: owner && bytesToHex(owner),
    proof, ban_chunks: await overflow(link, tail, artifacts),
  };
}

// The private nonce must be shared with the primary proof. It is never serialized in a blob.
export async function proveBanChunkGate({ entropy, deploymentId, epoch, chunkIndex, banChunk, artifacts,
  linkNonce = banChunk?.linkNonce }) {
  if (linkNonce == null) throw new Error('An overflow proof requires its primary proof linkNonce');
  const index = integer(chunkIndex, 0xffffffffn);
  if (index === 0n) throw new Error('Overflow chunks start at one');
  const link = linkWitness(identity(entropy, deploymentId, epoch), linkNonce);
  const pairs = banPairs(Array.isArray(banChunk) ? banChunk : banChunk.entries);
  return proveChunk(link, index, pairs, artifacts);
}

// Semaphore encodes nonnumeric text as a NUL-padded bytes32 string.
function semaphoreScope(scope) {
  if (scope instanceof Uint8Array) return bytesToNumberBE(scope);
  if (typeof scope === 'string' && !/^(?:[0-9]+|0x[0-9a-f]+)$/iu.test(scope)) {
    const text = utf8ToBytes(scope);
    if (text.length > 31) throw new Error('Semaphore scope exceeds 31 UTF-8 bytes');
    const padded = new Uint8Array(32);
    padded.set(text);
    return bytesToNumberBE(padded);
  }
  return BigInt(scope);
}

export async function proveSemaphoreMember({ entropy, deploymentId, epoch, enrollmentMembers, message, scope, artifacts }) {
  const id = identity(entropy, deploymentId, epoch);
  const path = membership(enrollmentMembers, id.commitment);
  const scopeField = bytesToNumberBE(keccak_256(numberToBytesBE(semaphoreScope(scope), 32))) >> 8n;
  const nullifier = String(poseidon2([scopeField, id.secretScalar]));
  const merkleTreeRoot = String(path.root);
  const [wasm, zkey] = await loadArtifacts('semaphore-16', artifacts);
  const proof = await generateProof(id, path, message, scope, 16, { wasm, zkey });
  if (proof.merkleTreeRoot !== merkleTreeRoot) throw new Error('Unexpected Semaphore membership root');
  if (proof.nullifier !== nullifier) throw new Error('Unexpected Semaphore nullifier');
  return { ...proof, nullifier, merkleTreeRoot, proof: wireProof(unpackGroth16Proof(proof.points)) };
}

export async function terminateProver() {
  await globalThis.curve_bn128?.terminate?.();
}
