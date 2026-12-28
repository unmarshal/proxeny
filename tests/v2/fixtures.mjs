import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import * as v from '../../sdk/v2/index.mjs';

export const leanImtRoot = members => new LeanIMT((a, b) => poseidon2([a, b]), members.map(BigInt)).root ?? 0n;

export const vectors = JSON.parse(await readFile(new URL('../../interop/v2/vectors.json', import.meta.url)));
export const { inputs, keys } = vectors;
export const d = inputs.deployment;
export const e = BigInt(inputs.epoch);
export const fill = (size, value) => new Uint8Array(size).fill(value);
export const coord = v.wireHex(inputs.coordinatorSeed);
export const boardKey = v.wireHex(inputs.boardKey);
export const sign = (seed, value) => ed25519.sign(v.canonical(value), seed);
export function signingKeys(byte) {
  const seed = fill(32, byte);
  const pq = ml_dsa65.keygen(seed);
  return { secret: { ed25519: seed, mldsa65: pq.secretKey },
    public: { ed25519: hex(ed25519.getPublicKey(seed)), mldsa65: hex(pq.publicKey) } };
}
export const admin = signingKeys(1);
export const genesis = {
  deployment_id: d, origin: 'fixture-log', proof_system: v.ProofSystem.Bn254Groth16,
  coord_checkpoint_pk: hex(ed25519.getPublicKey(coord)),
  admin_set: { members: [{ signing: admin.public, admin_kem_pub: keys.adminKemPub }],
    threshold_m: '1', admin_notes_key_version: '1', admin_notes_key_hash: '00'.repeat(32) },
  witnesses: { threshold_k: '0', witnesses: [] }, transport_mode: 'Direct', recovery_root_pk: null,
  policy: { mod_ban_cap: '1', mod_hide_cap: '1', mod_mute_cap: '1', mod_badge_cap: '1', pow_bits_default: '18',
    recovery_lock_secs: '86400', open_epoch_lead_secs_min: '0', open_epoch_lead_secs_max: '60' },
  initial_epoch: String(e), directory: keys.directoryMembers, bans: vectors.bans[2].entries,
  verifying_key_digests: ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'].map(k => vectors.vkeyDigests[k]),
};
export const founding = () => v.V2ClientState.fromGenesis(genesis);
export const anchor = { origin: genesis.origin, coordPk: ed25519.getPublicKey(coord), thresholdK: 0, witnesses: [] };
export const alarm = (kind, message) => err => {
  assert.ok(err instanceof v.V2AuditAlarm);
  assert.equal(err.kind, kind);
  assert.equal(typeof err.message, 'string');
  if (message !== undefined) {
    assert.equal(err.message, message);
  } else {
    assert.ok(err.message.length > 0);
  }
  return true;
};
export function entry(state, type, fields, payload, aux_json) {
  const leaf = { class: v.StateLeafClass[type], header: new v.LeafHeader(state.treeSize, state.typeHeads), ...fields };
  const blobs = new Map();
  for (const [field, value] of Object.entries(payload ?? {})) {
    const raw = value instanceof Uint8Array ? value : v.canonical(value);
    const key = v.digest(raw);
    leaf[field] = v.wireHex(key);
    blobs.set(key, raw);
  }
  return { leaf, companions: { blobs, aux_json } };
}
export function apply(state, { leaf, companions }) {
  return state.applyLeaf(leaf, v.encodeStateLeaf(leaf), companions);
}
export function governance(state, payload, { nonce = nonceAt(state), expected = state.authSeq, auditNote, newOrigin } = {}) {
  const record = { expected_auth_seq: String(expected), nonce: hex(nonce), payload };
  const kind = v.AuthorityGovKind[payload.kind];
  const authSeq = state.authSeq + 1n;
  const result = entry(state, 'AuthorityGov', { kind, authSeq, nonce }, { payloadDigest: record });
  const value = v.authorityGovSigPreimage(d, kind, authSeq, state.authSeq, result.leaf.payloadDigest);
  const quorum = msg => ({ signatures: [{ signer_index: '0', signature: v.signHybridValue(admin.secret, msg) }] });
  let auth = ['quorum', quorum(value)];
  if (auditNote) auth = ['open', quorum(value), ...auditNote];
  if (newOrigin) auth = ['migration', quorum(value), newOrigin, quorum(v.migrationOriginPreimage(value, newOrigin))];
  result.companions.aux_json = auth;
  return result;
}
export const nonceAt = state => v.wireHex(state.treeSize.toString(16).padStart(32, '0'));
export const policy = state => governance(state, { kind: 'SetPolicy', ...state.policy });
export function open(state, overrides = {}) {
  const epoch = state.latestEpoch === null ? e : state.latestEpoch + 1n;
  const base = leanImtRoot(state.admissionRoster(epoch));
  const heads = state.typeHeads;
  const auditNote = [heads.map(h => [String(h.count), String(h.lastSeq), hex(h.chainHash)]), String(base), '100', 'normal'];
  const payload = { kind: 'OpenEpoch', epoch: String(epoch), opens_at_secs: '10', audit_checkpoint_size: String(state.treeSize),
    audit_checkpoint_root: hex(state.rootHash), audit_note_digest: v.epochAuditNoteDigest(heads, base, 100, 'normal'),
    ban_list_digest: v.banListDigest(state.globalBans), ban_entries: state.globalBans.map(pair => pair.map(String)),
    read_token_hash: keys.readTokenHash, epoch_key_commit: v.epochKeyCommitE(d, epoch, boardKey),
    prev_key_wrap: state.latestEpoch === null ? null : '00'.repeat(60), admission_cutoff_seq: String(state.treeSize),
    admin_key_wraps: [{ member_index: '0', xwing_ct: v.encodeBase64(fill(1120, 0)), aead_nonce: '00'.repeat(12),
      wrapped_board_key: '00'.repeat(48) }], ...overrides };
  return governance(state, payload, { auditNote });
}
export function activate(state) {
  const epoch = state.latestEpoch;
  return entry(state, 'EpochActivate', { epoch, coordSig: sign(coord, v.epochActivateSigPreimage(d, state.treeSize, epoch)) });
}
export function checkpoint(state, { origin = state.origin, seed = coord, root = state.rootHash, size = state.treeSize, witnesses = [] } = {}) {
  const body = new v.CheckpointBody(origin, size, root);
  const signatures = [v.signCheckpointEd25519(origin, seed, body),
    ...witnesses.map(({ name, seed }) => v.signCosignatureV1(name, seed, 10, body))];
  return v.formatSignedNote({ body: body.formatBody(), signatures });
}
export function padded(value, size = v.WRAP_PAGE_BYTES) {
  const bytes = fill(size, 32);
  bytes.set(v.canonical(value));
  return bytes;
}
