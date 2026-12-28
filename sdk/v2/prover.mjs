import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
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
  const [secretScalar, commitment] = cryptoV2.deriveEpochCommitment(D_hash, s, e);
  return { s, D_hash, e, secretScalar, commitment };
}

function membership(leaves, member) {
  if (!Array.isArray(leaves) || !leaves.length || leaves.length > 65536) throw new Error('Invalid depth-16 roster');
  const members = leaves.map(nonzero);
  if (new Set(members).size !== members.length) throw new Error('Duplicate member');
  const index = members.indexOf(member);
  if (index < 0) throw new Error('Missing member');
  const tree = new LeanIMT((a, b) => poseidon2([a, b]));
  tree.insertMany(members);
  return tree.generateProof(index);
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
  // Length-agnostic ProofBytes wire format (padded base64 of 256-byte BN254 Groth16 coordinates).
  const hex = [...pi_a.slice(0, 2), ...pi_b[0], ...pi_b[1], ...pi_c.slice(0, 2)]
    .map(n => BigInt(n).toString(16).padStart(64, '0')).join('');
  return encodeBase64(hexToBytes(hex));
}

export const DEFAULT_ARTIFACT_MANIFEST = Object.freeze({
  join_gate: Object.freeze({
    wasm: '4f5e80323fb4d6843c753a75a9cac36cd1e819c4c78ead6281d5d4796fd66d1b',
    zkey: '3e3acd84c2d072ffdfa50d6c4618c98da47f9f9250ba09ca88362c32b7c721b7',
  }),
  claim_gate: Object.freeze({
    wasm: '958c18c0b12a21947ad9dfdbef62aab51a6fa8b9bbee110b63dcd676e2b6cdfe',
    zkey: '72c93dd4cff3f905c26a8588f916de1309152f897b3e77cf97c8dd9797ca8b5a',
  }),
  ban_chunk_gate: Object.freeze({
    wasm: '934556add3bd620fb3d7a0710564beeb642d300d1ae5ba414bc388d18300eef5',
    zkey: '5a48a100510f2aea8f0bc87917c716a7df697809ee2766bbc0a43348581d3636',
  }),
  member_gate: Object.freeze({
    wasm: '58110f4652bec9de2c2b46d5cf09148c85d777907533b37e12dac84b82de0477',
    zkey: '0a18024ec2427e24408edf52935b4330d02ed59b247a48449d77380bff0f5549',
  }),
});

const verifiedArtifacts = new Map();

function defaultSource(circuit, kind) {
  const directory = globalThis.process?.env?.PROXENY_V2_CIRCUITS;
  const base = '../../circuits/build/';
  const file = kind === 'wasm' ? circuit + '_js/' + circuit + '.wasm' : circuit + '.zkey';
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

export async function proveMemberGate({ entropy, deploymentId, epoch, enrollmentMembers, message, scope, artifacts }) {
  const id = identity(entropy, deploymentId, epoch);
  const path = membership(enrollmentMembers, id.commitment);
  const messageScalar = scalar(message);
  const scopeScalar = scalar(scope);
  const nullifierScalar = cryptoV2.deriveMemberNullifier(scopeScalar, id.secretScalar);
  const siblings = [...path.siblings];
  while (siblings.length < 16) siblings.push(0n);
  const [wasm, zkey] = await loadArtifacts('member_gate', artifacts);
  const { proof, publicSignals } = await groth16.fullProve(
    {
      merkle_tree_root: path.root,
      nullifier: nullifierScalar,
      message: messageScalar,
      scope: scopeScalar,
      sk_e: id.secretScalar,
      depth: path.siblings.length,
      index: path.index,
      siblings,
    },
    wasm,
    zkey,
  );
  const expectedSignals = [
    String(path.root),
    String(nullifierScalar),
    String(messageScalar),
    String(scopeScalar),
  ];
  if (
    !Array.isArray(publicSignals)
    || publicSignals.length !== expectedSignals.length
    || expectedSignals.some((expected, idx) => String(publicSignals[idx]) !== expected)
  ) {
    throw new Error('Unexpected member_gate public signals');
  }
  return {
    merkleTreeRoot: expectedSignals[0],
    nullifier: expectedSignals[1],
    message: expectedSignals[2],
    scope: expectedSignals[3],
    proof: wireProof(proof),
  };
}

export async function terminateProver() {
  await globalThis.curve_bn128?.terminate?.();
}
