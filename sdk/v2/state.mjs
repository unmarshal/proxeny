import { bn254 } from '@noble/curves/bn254.js';
import { bytesToNumberBE, equalBytes, numberToBytesBE } from '@noble/curves/utils.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { poseidon2 } from 'poseidon-lite';
import * as c from './crypto.mjs';
import { isValidV2Ed25519PubKey, verifyEd25519StrictValue } from './ed25519.mjs';
import { MAX_POW_BITS, MIN_POW_BITS } from './pow.mjs';
import { TypeHead, decodeStateLeaf, encodeStateLeaf, stepTypeHeads } from './state-log.mjs';
import { CheckpointBody, EMPTY_TREE_ROOT, decodeBase64, parseSignedNote, rfc6962LeafHash,
  rfc6962NodeHash, verifyWitnessedCheckpoint } from './tlog.mjs';
import { AdmitKind, AuthorityGovKind, BN254_R, ModerationKind, PersonaSlot, StateLeafClass as Class,
  bytes, deployment, epoch, unsigned } from './types.mjs';
import { parseCanonicalJson, verifyHybridValue, wireDecimal as decimal, wireFields as fields, wireHex as hex } from './wire.mjs';

const u32 = 0xffffffffn;
const scalar = text => decimal(text, BN254_R - 1n);
const wireEpoch = text => epoch(decimal(text));
const epochArgument = value => typeof value === 'string' ? wireEpoch(value) : epoch(value);
const sameJson = (a, b) => equalBytes(c.canonical(a), c.canonical(b));

export const AuditAlarmKind = Object.freeze({
  AuditCheckpointMismatch: 'AuditCheckpointMismatch',
  ConsistencyProofFailed: 'ConsistencyProofFailed',
  ContiguousTileReplayFailed: 'ContiguousTileReplayFailed',
  TypeHeadsStepMismatch: 'TypeHeadsStepMismatch',
  NonMonotonicAuditCheckpoint: 'NonMonotonicAuditCheckpoint',
  CheckpointKeyRollbackBelowAudit: 'CheckpointKeyRollbackBelowAudit',
  StaleOpenEpochDeadline: 'StaleOpenEpochDeadline',
  InvalidEpochActivate: 'InvalidEpochActivate',
  InvalidEnrollmentSeal: 'InvalidEnrollmentSeal',
  InvalidPollSeal: 'InvalidPollSeal',
});

export class V2AuditAlarm extends Error {
  constructor(kind, evidence, message = kind, options) {
    super(message, options);
    this.name = 'V2AuditAlarm';
    this.kind = kind;
    this.evidence = evidence;
  }
}

function requireValue(condition, message) {
  if (!condition) throw new Error(message);
}

function array(value) {
  requireValue(Array.isArray(value), 'Expected array');
  return value;
}

function unique(items, name) {
  requireValue(new Set(items).size === items.length, 'Duplicate ' + name);
}

function publicKey(text) {
  const key = hex(text, 32);
  requireValue(isValidV2Ed25519PubKey(key), 'Invalid Ed25519 key');
  return key;
}

function hybrid(key) {
  fields(key, 'ed25519', 'mldsa65');
  publicKey(key.ed25519);
  hex(key.mldsa65, 1952);
}

function checkEd(pk, value, sig) {
  requireValue(verifyEd25519StrictValue(pk, value, sig), 'Invalid Ed25519 signature');
}

function checkHybrid(key, value, sig) {
  requireValue(verifyHybridValue(key, value, sig), 'Invalid hybrid signature');
}

function adminSet(set) {
  fields(set, 'members', 'threshold_m', 'admin_notes_key_version', 'admin_notes_key_hash');
  const members = array(set.members);
  const m = Number(decimal(set.threshold_m, 65535n));
  requireValue(members.length <= 65535 && m > members.length / 2 && m <= members.length, 'Invalid admin threshold');
  requireValue(decimal(set.admin_notes_key_version) > 0n, 'Zero notes version');
  hex(set.admin_notes_key_hash, 32);
  for (const member of members) {
    fields(member, 'signing', 'admin_kem_pub');
    hybrid(member.signing);
    bytes(decodeBase64(member.admin_kem_pub), 1216);
  }
  unique(members.map(m => m.signing.ed25519), 'admin Ed25519 key');
  unique(members.map(m => m.signing.mldsa65), 'admin ML-DSA key');
  unique(members.map(m => m.admin_kem_pub), 'admin KEM key');
}

function indexed(set, value, entry) {
  fields(entry, 'signer_index', 'signature');
  const i = Number(decimal(entry.signer_index, 65535n));
  requireValue(i < set.members.length, 'Unknown admin index');
  const signer = set.members[i].signing;
  checkHybrid(signer, value, entry.signature);
  return signer.ed25519;
}

function quorum(set, value, cert) {
  fields(cert, 'signatures');
  const signatures = array(cert.signatures);
  requireValue(signatures.length >= Number(set.threshold_m), 'Insufficient admin quorum');
  requireValue(signatures.length <= set.members.length, 'Too many signatures');
  unique(signatures.map(s => s.signer_index), 'admin signer');
  for (const sig of signatures) indexed(set, value, sig);
}

function sameMembers(a, b) {
  const fingerprints = set => set.members.map(c.hashValue).sort();
  return sameJson(fingerprints(a), fingerprints(b));
}

function notesRotation(current, next) {
  const version = decimal(current.admin_notes_key_version);
  if (next.admin_notes_key_hash === current.admin_notes_key_hash) {
    requireValue(next.admin_notes_key_version === current.admin_notes_key_version, 'Unrotated notes version changed');
    requireValue(sameMembers(current, next), 'Admin changes require notes rotation');
  } else {
    requireValue(decimal(next.admin_notes_key_version) === version + 1n, 'Invalid notes rotation');
  }
}

function witnesses(set) {
  fields(set, 'threshold_k', 'witnesses');
  const entries = array(set.witnesses);
  requireValue(entries.length <= 64 && decimal(set.threshold_k, 255n) <= entries.length, 'Invalid witness threshold');
  for (const entry of entries) {
    fields(entry, 'name', 'pub_key');
    requireValue(typeof entry.name === 'string' && entry.name.length && !/[\p{White_Space}\p{Cc}\p{Cs}+]/u.test(entry.name), 'Invalid witness name');
    publicKey(entry.pub_key);
  }
  unique(entries.map(w => w.name), 'witness name');
  unique(entries.map(w => w.pub_key), 'witness key');
}

function policy(p) {
  const caps = ['mod_ban_cap', 'mod_hide_cap', 'mod_mute_cap', 'mod_badge_cap'];
  fields(p, ...caps, 'pow_bits_default', 'recovery_lock_secs', 'open_epoch_lead_secs_min', 'open_epoch_lead_secs_max');
  for (const key of caps) decimal(p[key], u32);
  const difficulty = decimal(p.pow_bits_default, 255n);
  requireValue(difficulty >= MIN_POW_BITS && difficulty <= MAX_POW_BITS, 'Invalid difficulty');
  requireValue(decimal(p.recovery_lock_secs) > 0n, 'Zero recovery lock');
  const max = decimal(p.open_epoch_lead_secs_max);
  requireValue(max > 0n && decimal(p.open_epoch_lead_secs_min) <= max, 'Invalid epoch lead interval');
}

function boundedText(text, limit) {
  requireValue(typeof text === 'string' && utf8ToBytes(text).length <= limit, 'Invalid bounded text');
  requireValue(/[^\p{White_Space}\p{Cc}\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufeff\uffa0]/u.test(text), 'Blank text');
}

function transport(mode) {
  requireValue(['Direct', 'Ohttp', 'Tor'].includes(mode), 'Invalid transport mode');
}

function relay(text) {
  const match = typeof text === 'string' && /^https:\/\/([A-Za-z0-9.-]+)(?::([0-9]+))?(?:\/(.*))?$/u.exec(text);
  requireValue(match && match[1].length <= 253, 'Invalid relay');
  for (const label of match[1].split('.')) {
    requireValue(label.length >= 1 && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-'), 'Invalid relay hostname');
  }
  if (match[2] !== undefined) requireValue(+match[2] > 0 && +match[2] < 65536, 'Invalid relay port');
  for (const segment of (match[3] ?? '').split('/')) {
    requireValue(segment !== '.' && segment !== '..' && !/[^A-Za-z0-9._~!$&'()*+,;=:-]/u.test(segment), 'Invalid relay path');
  }
}

function adminWrap(wrap) {
  fields(wrap, 'member_index', 'xwing_ct', 'aead_nonce', 'wrapped_board_key');
  decimal(wrap.member_index, 65535n);
  bytes(decodeBase64(wrap.xwing_ct), 1120);
  hex(wrap.aead_nonce, 12);
  hex(wrap.wrapped_board_key, 48);
}

function bans(entries) {
  return array(entries).map(pair => {
    requireValue(Array.isArray(pair) && pair.length === 2, 'Invalid ban pair');
    const [nonce, tag] = pair.map(scalar);
    requireValue(nonce !== 0n || tag === c.BAN_SENTINEL, 'Invalid ban tombstone');
    return [nonce, tag];
  });
}

// Peaks fold right-to-left so an unpaired LeanIMT node is promoted unchanged.
function appendMember(tree, member) {
  requireValue(member !== 0n && !tree.members.has(member), 'Zero or duplicate member');
  requireValue(tree.members.size < 65536, 'Depth-16 tree full');
  tree.members.add(member);
  let branch = member;
  for (let i = 0; i < tree.peaks.length; i++) {
    if (tree.peaks[i] === null) {
      tree.peaks[i] = branch;
      return;
    }
    branch = poseidon2([tree.peaks[i], branch]);
    tree.peaks[i] = null;
  }
  tree.peaks.push(branch);
}

function tree(members = []) {
  const result = { peaks: [], members: new Set() };
  for (const member of members) appendMember(result, member);
  return result;
}

function copyTree(tree) {
  return { members: new Set(tree.members), peaks: tree.peaks.slice() };
}

function root(tree) {
  return tree.peaks.filter(x => x !== null).reduce((right, left) =>
    right === null ? left : poseidon2([left, right]), null) ?? 0n;
}

// Each snapshot retains its predecessor and a logarithmic RFC 6962 frontier.
// Most audit requests name the current prefix, which requires no traversal.
function prefix(s, size) {
  requireValue(size <= s.treeSize, 'Unknown log prefix');
  let tip = s.tip;
  while (tip.size > size) tip = tip.previous;
  return tip;
}

function prefixRoot(s, size) {
  return bytesToHex(prefix(s, size).root);
}

function checkPrefix(s, size, rootHash) {
  const expected = prefixRoot(s, size);
  if (expected !== rootHash) {
    throw new V2AuditAlarm(AuditAlarmKind.AuditCheckpointMismatch, { size, expected, observed: rootHash });
  }
}

function appendPeak(peaks, size, node) {
  while (size & 1n) {
    node = rfc6962NodeHash(peaks.pop(), node);
    size >>= 1n;
  }
  peaks.push(node);
}

function frontierRoot(peaks) {
  return peaks.reduceRight((right, left) => rfc6962NodeHash(left, right));
}

function appendHistory(previous, leafHash, typeHeads) {
  const peaks = previous.peaks.slice();
  appendPeak(peaks, previous.size, leafHash);
  const root = frontierRoot(peaks);
  return { previous, size: previous.size + 1n, typeHeads, peaks, root };
}

function headsWire(heads) {
  return heads.map(h => [String(h.count), String(h.lastSeq), bytesToHex(h.chainHash)]);
}

function genesis(doc, trustedKeys) {
  const g = structuredClone(doc);
  const keys = ['deployment_id', 'origin', 'coord_checkpoint_pk', 'admin_set', 'policy', 'witnesses',
    'transport_mode', 'recovery_root_pk', 'initial_epoch', 'directory', 'bans'];
  if (Object.hasOwn(g, 'verifying_key_digests')) {
    keys.push('verifying_key_digests');
    requireValue(array(g.verifying_key_digests).length === 3, 'Expected three verification key pins');
    for (const pin of g.verifying_key_digests) hex(pin, 32);
  }
  fields(g, ...keys);
  new CheckpointBody(g.origin, 0n, EMPTY_TREE_ROOT);
  adminSet(g.admin_set);
  policy(g.policy);
  witnesses(g.witnesses);
  transport(g.transport_mode);
  if (g.recovery_root_pk !== null) hybrid(g.recovery_root_pk);
  const typeHeads = TypeHead.genesisArray();
  const verifyingKeyDigests = g.verifying_key_digests ?? (trustedKeys ? keyDigests(trustedKeys) : null);
  return {
    deploymentId: deployment(g.deployment_id), origin: g.origin, coordCheckpointPk: publicKey(g.coord_checkpoint_pk),
    adminSet: g.admin_set, witnesses: g.witnesses, policy: g.policy, transportMode: g.transport_mode,
    relayUrl: null, gatewayDigest: null, recoveryRootPk: g.recovery_root_pk, verifyingKeyDigests,
    proofKeys: trustedKeys ? prepareKeys(trustedKeys, verifyingKeyDigests) : null,
    firstEpoch: g.initial_epoch === null ? 1n : wireEpoch(g.initial_epoch),
    directory: tree(array(g.directory).map(scalar)).members, globalBans: bans(g.bans), banPersonas: new Map(),
    typeHeads, tip: { size: 0n, typeHeads, peaks: [], root: hex(c.digest(new Uint8Array())) }, treeSize: 0n, authSeq: 0n, auditSize: null,
    liveEpoch: null, highestEpoch: null, liveHistory: [], sealTail: null, epochs: new Map(), schedules: new Map(),
    govNonces: new Set(), modNonces: new Set(), links: new Set(), nullifiers: new Set(), claims: new Map(),
    names: new Map(), namedKeys: new Set(), acceptedMods: new Map(), activeMods: new Map(), usage: new Map(),
    moderationLog: new Map(), gatewayConfigs: new Map(), sealedPolls: new Map(), pendingRecovery: null,
    lastWitnessChange: null, migrations: new Map(),
  };
}

function blob(companions, expected) {
  const key = bytesToHex(expected);
  const source = companions.blobs;
  const raw = source instanceof Map ? source.get(key) : source?.[key];
  const data = typeof raw === 'string' ? hex(raw) : bytes(raw);
  requireValue(c.digest(data) === key, 'Companion digest mismatch');
  return data;
}

function revoked(s, id, e) {
  let latest = -1n;
  let status = 'admitted';
  for (const [at, change] of s.schedules.get(id) ?? []) {
    if (at <= e && at > latest) {
      latest = at;
      status = change;
    }
  }
  return status === 'revoked';
}

function available(s, e) {
  const record = s.epochs.get(e);
  requireValue(record && record.lifecycle !== 'superseded', 'Unavailable epoch');
  requireValue(s.liveEpoch === null || e >= s.liveEpoch, 'Closed epoch');
  return record;
}

function openEpoch(s, leaf, p, aux) {
  fields(p, 'kind', 'epoch', 'opens_at_secs', 'audit_checkpoint_size', 'audit_checkpoint_root', 'audit_note_digest',
    'ban_list_digest', 'ban_entries', 'read_token_hash', 'epoch_key_commit', 'prev_key_wrap', 'admin_key_wraps', 'admission_cutoff_seq');
  const e = wireEpoch(p.epoch);
  const prior = s.epochs.get(s.highestEpoch);
  requireValue(e === (prior ? s.highestEpoch + 1n : s.firstEpoch), 'Nonsequential epoch');
  const start = decimal(p.opens_at_secs);
  if (prior?.lifecycle === 'opened') requireValue(start <= prior.opensAtSecs, 'Superseding epoch opens too late');
  requireValue(decimal(p.admission_cutoff_seq) === s.treeSize, 'Wrong admission cutoff');
  const size = decimal(p.audit_checkpoint_size);
  if (s.auditSize !== null && size <= s.auditSize) {
    throw new V2AuditAlarm(AuditAlarmKind.NonMonotonicAuditCheckpoint, { previous: s.auditSize, size });
  }
  checkPrefix(s, size, p.audit_checkpoint_root);
  const heads = prefix(s, size).typeHeads;
  const [, , noteHeads, base, deadline, mode] = aux;
  const expires = decimal(deadline);
  requireValue(expires >= start, 'Deadline before opening');
  const signedHeads = array(noteHeads).map(entry => {
    requireValue(array(entry).length === 3, 'Invalid audit type head');
    return { count: decimal(entry[0]), lastSeq: decimal(entry[1]), chainHash: hex(entry[2], 32) };
  });
  requireValue(c.epochAuditNoteDigest(signedHeads, scalar(base), expires, mode) === p.audit_note_digest, 'Audit digest mismatch');
  if (!sameJson(headsWire(heads), noteHeads)) throw new V2AuditAlarm(AuditAlarmKind.TypeHeadsStepMismatch, { size });
  requireValue((p.prev_key_wrap !== null) === !!prior, 'Invalid previous key wrap presence');
  if (prior) hex(p.prev_key_wrap, 60);
  requireValue(array(p.admin_key_wraps).length === s.adminSet.members.length, 'Wrong admin wrap count');
  for (const [i, wrap] of p.admin_key_wraps.entries()) {
    adminWrap(wrap);
    requireValue(wrap.member_index === String(i), 'Unordered admin wraps');
  }
  const frozen = bans(p.ban_entries);
  requireValue(c.banListDigest(frozen) === p.ban_list_digest, 'Frozen ban digest mismatch');
  requireValue(sameJson(p.ban_entries, s.globalBans.map(pair => pair.map(String))), 'Frozen bans differ from log');
  const admissions = tree([...s.directory].filter(id => !revoked(s, id, e)));
  requireValue(root(admissions) === scalar(base), 'Admission base root mismatch');
  hex(p.epoch_key_commit, 32);
  hex(p.read_token_hash, 32);
  s.epochs = new Map(s.epochs);
  if (prior?.lifecycle === 'opened') s.epochs.set(s.highestEpoch, { ...prior, lifecycle: 'superseded' });
  s.epochs.set(e, { openSeq: leaf.header.logSeq, lifecycle: 'opened', opensAtSecs: start, nextOpenDeadlineSecs: expires,
    rBaseRoot: scalar(base), frozenBans: frozen, readTokenHash: p.read_token_hash, epochKeyCommit: p.epoch_key_commit,
    adminKeyWraps: p.admin_key_wraps.map((wrap, i) => ({ ...wrap, publicKey: s.adminSet.members[i].admin_kem_pub })),
    prevKeyWrap: p.prev_key_wrap, rRoots: new Set([root(admissions)]), admissions, enrollments: tree(), sealRoots: [] });
  s.highestEpoch = e;
  s.auditSize = size;
}

function changeAdmins(s, p) {
  fields(p, 'kind', 'new_admin_set', 'open_epoch_key_wraps');
  const next = p.new_admin_set;
  adminSet(next);
  notesRotation(s.adminSet, next);
  const expected = new Set();
  s.epochs = new Map(s.epochs);
  for (const [e, record] of s.epochs) {
    if (record.lifecycle === 'superseded' || e < s.liveEpoch) continue;
    next.members.forEach((member, i) => {
      if (!s.adminSet.members.some(old => sameJson(old, member))) expected.add(e + '/' + i);
    });
  }
  for (const entry of array(p.open_epoch_key_wraps)) {
    fields(entry, 'epoch', 'wrap');
    adminWrap(entry.wrap);
    requireValue(expected.delete(wireEpoch(entry.epoch) + '/' + entry.wrap.member_index), 'Unexpected epoch wrap');
    const e = wireEpoch(entry.epoch);
    const record = s.epochs.get(e);
    const publicKey = next.members[Number(entry.wrap.member_index)].admin_kem_pub;
    s.epochs.set(e, { ...record, adminKeyWraps: [...record.adminKeyWraps, { ...entry.wrap, publicKey }] });
  }
  requireValue(expected.size === 0, 'Missing epoch wrap');
  s.adminSet = next;
}

function rotate(s, p, value, aux) {
  fields(p, 'kind', 'new_coord_checkpoint_pk', 'audited_prefix_size', 'audited_prefix_root', 'migration_reason');
  boundedText(p.migration_reason, 1024);
  requireValue(decimal(p.audited_prefix_size) === s.treeSize, 'Incorrect migration prefix size');
  checkPrefix(s, s.treeSize, p.audited_prefix_root);
  replaceCheckpointIdentity(s, p, value, aux);
}

function replaceCheckpointIdentity(s, p, value, aux) {
  const origin = aux[0] === 'migration' ? aux[2] : s.origin;
  if (aux[0] === 'migration') {
    new CheckpointBody(origin, 0n, EMPTY_TREE_ROOT);
    quorum(s.adminSet, c.migrationOriginPreimage(value, origin), aux[3]);
  }
  const key = publicKey(p.new_coord_checkpoint_pk);
  requireValue(origin !== s.origin || !equalBytes(key, s.coordCheckpointPk), 'Unchanged checkpoint identity');
  s.migrations = new Map(s.migrations).set(s.treeSize, { origin: s.origin, coordPk: s.coordCheckpointPk });
  s.coordCheckpointPk = key;
  s.origin = origin;
}

function witnessed(s, text) {
  const set = s.witnesses;
  const verified = verifyWitnessedCheckpoint({ note: parseSignedNote(text), expectedOrigin: s.origin,
    coordPk: s.coordCheckpointPk, thresholdK: Number(set.threshold_k),
    witnesses: set.witnesses.map(w => ({ name: w.name, pubKey: publicKey(w.pub_key) })) });
  const size = verified.body.treeSize;
  requireValue(bytesToHex(verified.body.rootHash) === prefixRoot(s, size), 'Witnessed prefix mismatch');
  return { size, times: verified.cosignatures.map(sig => sig.timestamp) };
}

function recover(s, p, aux, value, leaf) {
  const pending = s.pendingRecovery;
  if (p.kind === 'RecoveryPropose') {
    fields(p, 'kind', 'proposed_admin_set', 'proposed_at_secs', 'recovery_sig');
    const next = p.proposed_admin_set;
    adminSet(next);
    requireValue(!pending && s.recoveryRootPk, 'Recovery unavailable');
    requireValue(next.threshold_m !== s.adminSet.threshold_m || !sameMembers(next, s.adminSet), 'Unchanged recovery admins');
    const at = decimal(p.proposed_at_secs);
    const msg = c.recoveryProposeSigPreimage(s.deploymentId, s.authSeq, leaf.nonce, hex(c.hashValue(next)), at);
    checkHybrid(s.recoveryRootPk, msg, p.recovery_sig);
    const lock = decimal(s.policy.recovery_lock_secs);
    s.pendingRecovery = { digest: bytesToHex(leaf.payloadDigest), seq: s.treeSize, at, next, lock: lock < 1209600n ? 1209600n : lock };
    return;
  }
  requireValue(pending && pending.digest === p.proposal_digest, 'Unknown recovery proposal');
  if (p.kind === 'RecoveryCancel') {
    fields(p, 'kind', 'proposal_digest', 'reason');
    boundedText(p.reason, 1024);
    indexed(s.adminSet, value, aux[1]);
  } else {
    fields(p, 'kind', 'proposal_digest', 'executed_at_secs', 'checkpoints');
    let start = pending.at;
    let end = decimal(p.executed_at_secs);
    if (s.witnesses.threshold_k === '0') {
      requireValue(p.checkpoints === null, 'Unexpected recovery checkpoints');
    } else {
      fields(p.checkpoints, 'covering_proposal', 'before_execution');
      const covering = witnessed(s, p.checkpoints.covering_proposal);
      const before = witnessed(s, p.checkpoints.before_execution);
      requireValue(covering.size > pending.seq && before.size === s.treeSize, 'Recovery checkpoint position mismatch');
      for (const seq of s.migrations.keys()) requireValue(covering.size > seq, 'Pre-migration recovery checkpoint');
      requireValue(s.lastWitnessChange === null || covering.size > s.lastWitnessChange, 'Stale recovery witnesses');
      start = covering.times.reduce((a, b) => a > b ? a : b);
      end = before.times.reduce((a, b) => a < b ? a : b);
    }
    requireValue(end - start >= pending.lock, 'Recovery lock has not elapsed');
    notesRotation(s.adminSet, pending.next);
    s.adminSet = pending.next;
  }
  s.pendingRecovery = null;
}

function authorizeGovernance(s, leaf, record, aux) {
  fields(record, 'expected_auth_seq', 'nonce', 'payload');
  const p = record.payload;
  requireValue(typeof p.kind === 'string' && Object.hasOwn(AuthorityGovKind, p.kind) && AuthorityGovKind[p.kind] === leaf.kind, 'Governance kind mismatch');
  requireValue(record.nonce === bytesToHex(leaf.nonce) && !s.govNonces.has(record.nonce), 'Invalid governance nonce');
  requireValue(decimal(record.expected_auth_seq) === s.authSeq, 'Stale authority sequence');
  const sequence = ['RecoveryPropose', 'RecoveryCancel'].includes(p.kind) ? s.authSeq : s.authSeq + 1n;
  requireValue(leaf.authSeq === sequence, 'Authority sequence mismatch');
  const value = c.authorityGovSigPreimage(s.deploymentId, leaf.kind, sequence, s.authSeq, leaf.payloadDigest);
  const modes = { OpenEpoch: 'open', RecoveryPropose: 'root', RecoveryCancel: 'cancel', RecoveryExecute: 'execute' };
  let mode = modes[p.kind] ?? 'quorum';
  if (p.kind === 'SetCheckpointKey' && aux?.[0] === 'migration') mode = 'migration';
  const widths = { open: 6, quorum: 2, migration: 4, root: 1, cancel: 2, execute: 1 };
  requireValue(array(aux)[0] === mode && aux.length === widths[mode], 'Incorrect governance authorization');
  if (['quorum', 'migration', 'open'].includes(mode)) quorum(s.adminSet, value, aux[1]);
  return { sequence, value };
}

function governance(s, leaf, record, aux) {
  const { sequence, value } = authorizeGovernance(s, leaf, record, aux);
  const p = record.payload;
  switch (p.kind) {
    case 'OpenEpoch': openEpoch(s, leaf, p, aux); break;
    case 'SetAdminSet': changeAdmins(s, p); break;
    case 'SetPolicy': {
      const { kind, ...next } = p;
      policy(next);
      s.policy = next;
      break;
    }
    case 'SetWitnesses':
      fields(p, 'kind', 'new_witnesses', 'freeze_tree_size', 'prev_checkpoint_root');
      witnesses(p.new_witnesses);
      requireValue(decimal(p.freeze_tree_size) === s.treeSize, 'Incorrect witness prefix size');
      checkPrefix(s, s.treeSize, p.prev_checkpoint_root);
      s.witnesses = p.new_witnesses;
      s.lastWitnessChange = s.treeSize;
      break;
    case 'SetCheckpointKey': rotate(s, p, value, aux); break;
    case 'SetRecoveryRoot':
      fields(p, 'kind', 'recovery_root_pk');
      if (p.recovery_root_pk !== null) hybrid(p.recovery_root_pk);
      s.recoveryRootPk = p.recovery_root_pk;
      s.pendingRecovery = null;
      break;
    case 'RecoveryPropose': case 'RecoveryCancel': case 'RecoveryExecute':
      recover(s, p, aux, value, leaf);
      break;
    case 'SetTransport':
      fields(p, 'kind', 'mode', 'ohttp_relay_url', 'ohttp_gateway_key_digest');
      transport(p.mode);
      if (p.mode === 'Ohttp') {
        relay(p.ohttp_relay_url);
        hex(p.ohttp_gateway_key_digest, 32);
      } else requireValue(p.ohttp_relay_url === null && p.ohttp_gateway_key_digest === null, 'Unexpected OHTTP config');
      s.transportMode = p.mode;
      s.relayUrl = p.ohttp_relay_url;
      s.gatewayDigest = p.ohttp_gateway_key_digest;
      break;
    case 'RevokeMember': case 'UnrevokeMember': {
      fields(p, 'kind', 'target_directory_id_hash', 'effective_epoch', 'reason');
      boundedText(p.reason, 1024);
      const e = wireEpoch(p.effective_epoch);
      const cutoff = s.highestEpoch === null ? s.firstEpoch : s.highestEpoch + 1n;
      requireValue(e >= cutoff && (s.liveEpoch === null || e >= s.liveEpoch + 2n), 'Change before admission cutoff');
      const id = scalar(p.target_directory_id_hash);
      const schedule = new Map(s.schedules.get(id));
      s.schedules = new Map(s.schedules).set(id, schedule);
      schedule.set(e, p.kind === 'RevokeMember' ? 'revoked' : 'admitted');
      break;
    }
    case 'RevokeBan': {
      fields(p, 'kind', 'target_ban_id', 'reason');
      boundedText(p.reason, 1024);
      const i = Number(decimal(p.target_ban_id));
      requireValue(s.globalBans[i]?.[0] > 0n, 'Unknown or revoked ban');
      s.globalBans = s.globalBans.slice();
      s.globalBans[i] = [0n, c.BAN_SENTINEL];
      s.banPersonas = new Map(s.banPersonas);
      s.banPersonas.delete(i);
      break;
    }
    case 'SetModeratorRoster': {
      fields(p, 'kind', 'moderators');
      unique(array(p.moderators), 'moderator');
      const roster = new Map();
      for (const pk of p.moderators) {
        const binding = [...s.acceptedMods].find(([, key]) => key.ed25519 === pk);
        requireValue(binding, 'Missing moderator acceptance');
        requireValue(![...s.banPersonas.values()].some(k => c.digest(hex(k)) === binding[0]), 'Banned moderator');
        roster.set(pk, binding[0]);
      }
      s.activeMods = roster;
      break;
    }
    default: throw new Error('Unsupported governance action');
  }
  s.govNonces = new Set(s.govNonces).add(record.nonce);
  s.authSeq = sequence;
}

function activate(s, leaf) {
  const e = leaf.epoch;
  const record = available(s, e);
  requireValue(record.lifecycle === 'opened' && e > s.liveEpoch, 'Epoch unavailable for activation');
  for (const [other, prior] of s.epochs) {
    if (other > s.liveEpoch && other < e) requireValue(prior.lifecycle === 'superseded', 'Skipped open epoch');
  }
  checkEd(s.coordCheckpointPk, c.epochActivateSigPreimage(s.deploymentId, s.treeSize, e), leaf.coordSig);
  s.epochs = new Map(s.epochs).set(e, { ...record, lifecycle: 'activated' });
  s.sealTail = s.liveEpoch;
  s.liveEpoch = e;
  s.liveHistory = [...s.liveHistory.slice(-3), e];
}

function admit(s, leaf, cert) {
  fields(cert, 'admit_kind', 'code_hash_or_zero', 'directory_id_hash', 'e_mint', 'valid_epochs', 'admin_pk', 'admin_sig');
  const current = s.liveEpoch ?? s.highestEpoch ?? s.firstEpoch;
  const minted = wireEpoch(cert.e_mint);
  const duration = decimal(cert.valid_epochs);
  requireValue(current >= minted && current - minted < duration, 'Admission outside validity window');
  requireValue(cert.admit_kind === String(leaf.admitKind), 'Admission kind mismatch');
  const code = hex(cert.code_hash_or_zero, 32);
  requireValue(code.every(b => b === 0) === (leaf.admitKind === AdmitKind.DirectQr), 'Admission code mismatch');
  const id = scalar(cert.directory_id_hash);
  requireValue(id !== 0n && id === leaf.directoryId && !s.directory.has(id), 'Invalid admission ID');
  requireValue(!revoked(s, id, current), 'Admission revoked');
  requireValue(s.adminSet.members.some(m => m.signing.ed25519 === cert.admin_pk), 'Inactive admission signer');
  checkEd(publicKey(cert.admin_pk), c.admissionCertPreimage(s.deploymentId, leaf.admitKind, code, id, minted, duration), hex(cert.admin_sig, 64));
  s.epochs = new Map(s.epochs);
  for (const [e, record] of s.epochs) {
    if (e < current || record.lifecycle === 'superseded' || revoked(s, id, e)) continue;
    const admissions = copyTree(record.admissions);
    appendMember(admissions, id);
    s.epochs.set(e, { ...record, admissions, rRoots: new Set(record.rRoots).add(root(admissions)) });
  }
  s.directory = new Set(s.directory).add(id);
}

// Arkworks and snarkjs both encode Fq2 as (real, imaginary). Validate affine
// markers, canonical coordinates and subgroup membership before the pairing.
const { G1, G2, fields: { Fp, Fp12 } } = bn254;
function g1(coords) {
  requireValue(array(coords).length === 3 && coords[2] === '1', 'Invalid G1 affine marker');
  const point = G1.Point.fromAffine({ x: decimal(coords[0], Fp.ORDER - 1n), y: decimal(coords[1], Fp.ORDER - 1n) });
  requireValue(!point.is0(), 'Invalid G1 infinity');
  point.assertValidity();
  return point;
}

function g2(coords) {
  requireValue(array(coords).length === 3 && sameJson(coords[2], ['1', '0']), 'Invalid G2 affine marker');
  const fq2 = pair => {
    requireValue(array(pair).length === 2, 'Invalid Fq2 coordinate');
    return { c0: decimal(pair[0], Fp.ORDER - 1n), c1: decimal(pair[1], Fp.ORDER - 1n) };
  };
  const point = G2.Point.fromAffine({ x: fq2(coords[0]), y: fq2(coords[1]) });
  requireValue(!point.is0(), 'Invalid G2 infinity');
  point.assertValidity();
  return point;
}

function prepareKey(vk, inputCount) {
  requireValue(vk.protocol === 'groth16' && vk.curve === 'bn128', 'Invalid Groth16 key');
  requireValue(array(vk.IC).length === inputCount + 1, 'Incorrect public input count');
  if (Object.hasOwn(vk, 'nPublic')) requireValue(vk.nPublic === inputCount, 'Invalid verification key input count');
  const gamma = g2(vk.vk_gamma_2);
  const delta = g2(vk.vk_delta_2);
  requireValue(!delta.equals(gamma) && !delta.equals(G2.Point.BASE), 'Degenerate verification key');
  return { alpha: g1(vk.vk_alpha_1), beta: g2(vk.vk_beta_2), gamma, delta, ic: vk.IC.map(g1) };
}

function verifyProof(key, raw, signals) {
  requireValue(key.ic.length === signals.length + 1, 'Incorrect public input count');
  let sum = key.ic[0];
  for (const [i, signal] of signals.entries()) {
    const point = key.ic[i + 1];
    const n = scalar(signal);
    if (n !== 0n) sum = sum.add(point.multiplyUnsafe(n));
  }
  const proof = hex(raw, 256);
  const words = Array.from({ length: 8 }, (_, i) => String(bytesToNumberBE(proof.subarray(32 * i, 32 * (i + 1)))));
  const [ax, ay, bx, bx1, by, by1, cx, cy] = words;
  const pairs = [
    { g1: g1([ax, ay, '1']).negate(), g2: g2([[bx, bx1], [by, by1], ['1', '0']]) },
    { g1: key.alpha, g2: key.beta },
    { g1: g1([cx, cy, '1']), g2: key.delta },
  ];
  if (!sum.is0()) pairs.push({ g1: sum, g2: key.gamma });
  requireValue(Fp12.eql(bn254.pairingBatch(pairs), Fp12.ONE), 'Invalid Groth16 proof');
}

const gateNames = ['join_gate', 'claim_gate', 'ban_chunk_gate'];

function keyDigests(keys) {
  return gateNames.map(name => c.hashValue(keys[name]));
}

function prepareKeys(keys, pins) {
  requireValue(sameJson(keyDigests(keys), pins), 'Verification keys differ from genesis pins');
  return { join_gate: prepareKey(keys.join_gate, 37), claim_gate: prepareKey(keys.claim_gate, 42),
    ban_chunk_gate: prepareKey(keys.ban_chunk_gate, 66) };
}

function replayKeys(s, supplied) {
  requireValue(s.verifyingKeyDigests, 'Replay requires independently pinned verification keys');
  if (!s.proofKeys) {
    requireValue(supplied, 'Missing pinned verification keys');
    s.proofKeys = prepareKeys(supplied, s.verifyingKeyDigests);
  } else if (supplied) {
    requireValue(sameJson(keyDigests(supplied), s.verifyingKeyDigests), 'Changed replay verification keys');
  }
  return s.proofKeys;
}

function banSignals(pairs) {
  return [...pairs.map(([n]) => String(n)), ...pairs.map(([, t]) => String(t))];
}

function verifyChunks(s, keys, chunks, tail, link) {
  requireValue(array(chunks).length === tail.length, 'Missing or extra ban chunk');
  for (const [i, chunk] of chunks.entries()) {
    fields(chunk, 'chunk_index', 'entries', 'proof');
    requireValue(chunk.chunk_index === String(i + 1), 'Incorrect chunk position');
    requireValue(sameJson(chunk.entries, tail[i].map(pair => pair.map(String))), 'Ban chunk differs from frozen list');
    verifyProof(keys.ban_chunk_gate, chunk.proof, [String(c.deploymentHash(s.deploymentId)), link, ...banSignals(tail[i])]);
  }
}

function seal(s, leaf, records, keys) {
  const record = available(s, leaf.epoch);
  requireValue(array(records).length === leaf.batchCount && leaf.batchCount > 0, 'Invalid enrollment count');
  checkEd(s.coordCheckpointPk, c.enrollmentSealSigPreimage(s.deploymentId, s.treeSize, leaf.epoch,
    leaf.batchCount, leaf.batchDigest, leaf.merkleRootE), leaf.coordSig);
  const [head, tail] = c.packBanChunks(record.frozenBans);
  const banDigest = c.banListDigest(record.frozenBans);
  const vk = keys.join_gate;
  const enrollments = copyTree(record.enrollments);
  s.links = new Set(s.links);
  for (const join of records) {
    fields(join, 'commitment_c', 'r_root', 'link_tag_l', 'ban_list_digest', 'proof', 'ban_chunks');
    const admissionRoot = scalar(join.r_root);
    requireValue(admissionRoot !== 0n && record.rRoots.has(admissionRoot), 'Unknown admission root');
    requireValue(join.ban_list_digest === banDigest, 'Join ban digest mismatch');
    const link = scalar(join.link_tag_l);
    requireValue(!s.links.has(link), 'Repeated enrollment link');
    const member = scalar(join.commitment_c);
    verifyProof(vk, join.proof, [String(c.deploymentHash(s.deploymentId)), String(leaf.epoch), join.r_root,
      join.commitment_c, join.link_tag_l, ...banSignals(head)]);
    verifyChunks(s, keys, join.ban_chunks, tail, join.link_tag_l);
    appendMember(enrollments, member);
    s.links.add(link);
  }
  requireValue(leaf.merkleRootE !== 0n && root(enrollments) === leaf.merkleRootE, 'Incorrect enrollment root');
  s.epochs = new Map(s.epochs).set(leaf.epoch, { ...record, enrollments, sealRoots: [...record.sealRoots, leaf.merkleRootE] });
}

function claim(s, leaf, proof, keys) {
  fields(proof, 'claim_gate_inputs', 'kem_pub_e', 'wrap_owner_pk_e', 'proof', 'ban_chunks');
  const record = available(s, leaf.epoch);
  requireValue(record.sealRoots.slice(-3).includes(leaf.merkleRootE), 'Claim outside enrollment root window');
  requireValue(leaf.tagNonce !== 0n && leaf.merkleRootE !== 0n, 'Zero claim nonce or root');
  requireValue(!s.links.has(leaf.linkTagL), 'Repeated claim link');
  const nullifierKey = leaf.epoch + '/' + leaf.nullifier;
  requireValue(!s.nullifiers.has(nullifierKey), 'Repeated epoch nullifier');
  const pkField = c.personaPkField(leaf.personaPk);
  const kem = proof.kem_pub_e === null ? null : decodeBase64(proof.kem_pub_e);
  const owner = proof.wrap_owner_pk_e === null ? null : publicKey(proof.wrap_owner_pk_e);
  requireValue(c.kemPubField(leaf.slot, kem, owner) === leaf.kemPubField, 'Claim wrap target mismatch');
  const [head, tail] = c.packBanChunks(record.frozenBans);
  const expected = { d_hash: String(c.deploymentHash(s.deploymentId)), epoch: String(leaf.epoch), slot: String(leaf.slot),
    merkle_root_e: String(leaf.merkleRootE), tag_nonce: String(leaf.tagNonce), persona_tag: String(leaf.personaTag),
    persona_pk_field: String(pkField), kem_pub_field: String(leaf.kemPubField), nullifier: String(leaf.nullifier),
    link_tag_l: String(leaf.linkTagL), packed_tag_nonce: head.map(([n]) => String(n)), banned_tag: head.map(([, t]) => String(t)) };
  requireValue(sameJson(expected, proof.claim_gate_inputs), 'Claim public inputs mismatch');
  checkEd(leaf.personaPk, c.personaClaimSigPreimage(s.deploymentId, leaf.epoch, leaf.slot, leaf.linkTagL, leaf.nullifier,
    leaf.personaTag, leaf.tagNonce, pkField, leaf.kemPubField, leaf.merkleRootE), leaf.personaSig);
  verifyProof(keys.claim_gate, proof.proof, Object.values(expected).flat());
  verifyChunks(s, keys, proof.ban_chunks, tail, String(leaf.linkTagL));
  s.links = new Set(s.links).add(leaf.linkTagL);
  s.nullifiers = new Set(s.nullifiers).add(nullifierKey);
  s.claims = new Map(s.claims).set(s.treeSize, { epoch: leaf.epoch, slot: leaf.slot, pk: bytesToHex(leaf.personaPk), pkHash: c.digest(leaf.personaPk),
    tagNonce: leaf.tagNonce, tag: leaf.personaTag, kemPubField: leaf.kemPubField, kemPubE: proof.kem_pub_e, wrapOwnerPkE: proof.wrap_owner_pk_e });
}

function suspended(s, claim) {
  return s.globalBans.some(([nonce, tag]) => nonce === claim.tagNonce && tag === claim.tag)
    || [...s.banPersonas.values()].includes(claim.pk);
}

function livePrimary(s, pkHash) {
  return [...s.claims.values()].some(claim => claim.epoch === s.liveEpoch && claim.slot === PersonaSlot.Primary
    && claim.pkHash === pkHash && !suspended(s, claim));
}

function personaName(s, leaf, raw) {
  requireValue(raw.length >= 28 && raw.length <= 256, 'Invalid name ciphertext length');
  requireValue(leaf.claimEpoch === s.liveEpoch, 'Name outside live epoch');
  const claim = s.claims.get(leaf.claimSeq);
  const pk = bytesToHex(leaf.personaPk);
  requireValue(claim?.slot === PersonaSlot.Primary && claim.epoch === leaf.claimEpoch && claim.pk === pk, 'Wrong naming claim');
  requireValue(!s.namedKeys.has(pk), 'Persona already named');
  checkEd(leaf.personaPk, c.personaNameSigPreimage(s.deploymentId, hex(claim.pkHash), leaf.claimSeq,
    leaf.claimEpoch, leaf.ciphertextDigest), leaf.personaSig);
  s.namedKeys = new Set(s.namedKeys).add(pk);
  s.names = new Map(s.names).set(s.treeSize, { claimSeq: leaf.claimSeq, epoch: claim.epoch, digest: bytesToHex(leaf.ciphertextDigest) });
}

function modAccept(s, leaf, companions) {
  const pk = publicKey(companions.aux_json);
  const hash = c.digest(pk);
  requireValue(hash === bytesToHex(leaf.personaPkHash) && livePrimary(s, hash), 'Invalid moderator persona');
  requireValue(!s.acceptedMods.has(hash), 'Persona already bound');
  const key = parseCanonicalJson(blob(companions, leaf.modSigningPksDigest));
  hybrid(key);
  requireValue(![...s.acceptedMods.values()].some(k => k.ed25519 === key.ed25519), 'Moderator key already bound');
  const value = c.modAcceptSigPreimage(s.deploymentId, leaf.personaPkHash, leaf.modSigningPksDigest);
  checkEd(pk, value, leaf.personaSig);
  checkHybrid(key, value, parseCanonicalJson(blob(companions, leaf.modSigsDigest)));
  s.acceptedMods = new Map(s.acceptedMods).set(hash, key);
}

function actor(s, aux, value) {
  const [mode, who, cert] = array(aux);
  switch (mode) {
    case 'admin':
      requireValue(aux.length === 2, 'Invalid admin authorization');
      return indexed(s.adminSet, value, who);
    case 'quorum':
      requireValue(aux.length === 3 && typeof who === 'number', 'Invalid quorum actor index');
      unsigned(who, 65535n);
      quorum(s.adminSet, value, cert);
      requireValue(cert.signatures.some(sig => sig.signer_index === String(who)), 'Actor outside quorum');
      return s.adminSet.members[who].signing.ed25519;
    case 'moderator': {
      requireValue(aux.length === 3, 'Invalid moderator authorization');
      const hash = s.activeMods.get(who);
      requireValue(hash && livePrimary(s, hash), 'Inactive moderator');
      checkHybrid(s.acceptedMods.get(hash), value, cert);
      return who;
    }
    default: throw new Error('Unknown moderation authorization');
  }
}

function moderate(s, leaf, p, aux) {
  requireValue(typeof p.kind === 'string' && Object.hasOwn(ModerationKind, p.kind) && ModerationKind[p.kind] === leaf.kind, 'Moderation kind mismatch');
  requireValue(wireEpoch(p.epoch) === leaf.epoch && leaf.epoch === s.liveEpoch, 'Moderation epoch mismatch');
  const nonce = bytesToHex(leaf.nonce);
  requireValue(!s.modNonces.has(nonce), 'Repeated moderation nonce');
  const mode = array(aux)[0];
  const role = mode === 'moderator' ? 'bound_moderator' : 'admin';
  const pk = actor(s, aux, c.moderationSigPreimage(s.deploymentId, leaf.epoch, leaf.kind, role, leaf.payloadDigest, leaf.nonce));
  let category;
  const common = ['kind', 'epoch'];
  if (p.kind !== 'SetHandleBadge') boundedText(p.reason, 1024);
  switch (p.kind) {
    case 'BanHandleTag': {
      category = 'ban';
      fields(p, ...common, 'target_claim_log_seq', 'target_tag', 'target_persona_pk_hash', 'ban_cert_sig', 'reason');
      const seq = decimal(p.target_claim_log_seq);
      const target = s.claims.get(seq);
      requireValue(target && target.tag === scalar(p.target_tag) && target.pkHash === p.target_persona_pk_hash, 'Invalid ban target');
      requireValue(!suspended(s, target), 'Already suspended');
      const index = s.globalBans.length;
      checkEd(publicKey(pk), c.banCertPreimage(s.deploymentId, leaf.epoch, seq, target.tag, hex(target.pkHash), index), hex(p.ban_cert_sig, 64));
      if (s.acceptedMods.has(target.pkHash)) {
        requireValue(mode === 'quorum' || (mode === 'admin' && s.adminSet.threshold_m === '1'), 'Moderator ban requires quorum');
        s.activeMods = new Map(s.activeMods);
        s.activeMods.delete(s.acceptedMods.get(target.pkHash).ed25519);
      }
      s.globalBans = [...s.globalBans, [target.tagNonce, target.tag]];
      s.banPersonas = new Map(s.banPersonas).set(index, target.pk);
      break;
    }
    case 'HideObject': case 'UnhideObject':
      category = 'hide';
      fields(p, ...common, 'object_kind', 'object_id', 'reason');
      requireValue(['Post', 'Comment', 'Poll'].includes(p.object_kind), 'Unknown object kind');
      hex(p.object_id, 32);
      break;
    case 'MutePersona': case 'UnmutePersona':
      category = 'mute';
      fields(p, ...common, 'target_claim_log_seq', 'target_persona_pk', 'reason');
      publicKey(p.target_persona_pk);
      requireValue(s.claims.get(decimal(p.target_claim_log_seq))?.pk === p.target_persona_pk, 'Mute target mismatch');
      break;
    case 'SetHandleBadge':
      category = 'badge';
      fields(p, ...common, 'target_claim_log_seq', 'badge_label');
      requireValue(s.claims.has(decimal(p.target_claim_log_seq)), 'Unknown badge target');
      if (p.badge_label !== 'Clear') {
        fields(p.badge_label, 'Set');
        boundedText(p.badge_label.Set, 64);
      }
      break;
    default: throw new Error('Unsupported moderation action');
  }
  if (mode === 'moderator') {
    const key = [pk, leaf.epoch, category].join('/');
    const count = s.usage.get(key) ?? 0;
    requireValue(count < Number(s.policy['mod_' + category + '_cap']), 'Moderation cap exceeded');
    s.usage = new Map(s.usage).set(key, count + 1);
  }
  s.modNonces = new Set(s.modNonces).add(nonce);
  s.moderationLog = new Map(s.moderationLog).set(s.treeSize, p);
}

function gateway(s, leaf, config) {
  fields(config, 'key_id', 'hpke_config', 'valid_from_seq');
  requireValue(decodeBase64(config.hpke_config).length > 0, 'Empty HPKE configuration');
  requireValue(config.key_id === bytesToHex(leaf.keyId), 'Gateway key ID mismatch');
  requireValue(decimal(config.valid_from_seq) === leaf.validFromSeq && leaf.validFromSeq >= s.treeSize, 'Invalid gateway validity');
  checkEd(s.coordCheckpointPk, c.gatewayConfigSigPreimage(s.deploymentId, s.treeSize, leaf.keyId,
    leaf.hpkeConfigDigest, leaf.validFromSeq), leaf.coordSig);
  s.gatewayConfigs = new Map(s.gatewayConfigs).set(s.treeSize, config);
}

// Fixed Semaphore-16 verification key, shared with proxeny_core::groth16.
const semaphoreKey = prepareKey({
  protocol: 'groth16', curve: 'bn128',
  vk_alpha_1: ['16428432848801857252194528405604668803277877773566238944394625302971855135431','16846502678714586896801519656441059708016666274385668027902869494772365009666','1'],
  vk_beta_2: [
    ['16348171800823588416173124589066524623406261996681292662100840445103873053252','3182164110458002340215786955198810119980427837186618912744689678939861918171'],
    ['19687132236965066906216944365591810874384658708175106803089633851114028275753','4920802715848186258981584729175884379674325733638798907835771393452862684714'],
    ['1','0'],
  ],
  vk_gamma_2: [
    ['10857046999023057135944570762232829481370756359578518086990519993285655852781','11559732032986387107991004021392285783925812861821192530917403151452391805634'],
    ['8495653923123431417604973247489272438418190587263600148770280649306958101930','4082367875863433681332203403145435568316851327593401208105741076214120093531'],
    ['1','0'],
  ],
  vk_delta_2: [
    ['15964849500928959236136513927877106396819701524466507680781856032238559291702','7548740869127800000959433269529906329291042176659702797114735805029076243809'],
    ['20366134800430281137974350328157690756475407434441379325123050644263700762747','1672355735830681474636413865943106063110582489546868908540192561642173045849'],
    ['1','0'],
  ],
  IC: [
    ['3624638597990987866439043527138609399282574931839111732520349676970533524606','14236936761283250778234019334558412751873709359224597955263556531824267650709','1'],
    ['14717053545436829239186736789281862595706603950074015239684300665070520085988','4398699996980151688448979712147333180928736671746256255845724299938993934401','1'],
    ['9121951808851238882905939573459074256110209849477240867905720726269149298559','15809106391454072697981815568917409495880348612385021895416683561074664132388','1'],
    ['1479894981852570981319280679783645342177957675807091617539882446030285030418','2066718119703195952042994511671840965753119388606016445955708783208764348174','1'],
    ['19815986748593651909773648188678999554716182264453939299802477950629866047557','16407092264459598098369257259699714753226103312109848688250781384407758831863','1'],
  ],
}, 4);

function signalHash(decimalText) {
  const raw = numberToBytesBE(BigInt(decimalText), 32);
  return String(bytesToNumberBE(keccak_256(raw).subarray(0, 31)));
}

function pollSeal(s, leaf, votes) {
  const id = bytesToHex(leaf.pollId);
  requireValue(s.sealTail === leaf.epoch && s.liveEpoch > leaf.epoch, 'Poll outside close boundary');
  const record = s.epochs.get(leaf.epoch);
  requireValue(record.lifecycle === 'activated' && !s.sealedPolls.has(id), 'Unavailable poll');
  requireValue(array(votes).length === leaf.voteCount, 'Vote count mismatch');
  let prior = -1n;
  for (const vote of votes) {
    fields(vote, 'poll_id', 'epoch', 'merkle_root_e_p', 'nullifier', 'encrypted_choice', 'semaphore_proof');
    requireValue(vote.poll_id === id && wireEpoch(vote.epoch) === leaf.epoch, 'Vote targets wrong poll');
    requireValue(record.sealRoots.includes(scalar(vote.merkle_root_e_p)), 'Unknown vote root');
    const n = scalar(vote.nullifier);
    requireValue(n > prior, 'Unsorted or duplicate vote');
    prior = n;
    const choice = decodeBase64(vote.encrypted_choice);
    requireValue(choice.length > 0, 'Empty encrypted vote');
    const signals = c.pollVoteStatement(s.deploymentId, leaf.epoch, leaf.pollId, choice).map(signalHash);
    verifyProof(semaphoreKey, vote.semaphore_proof, [vote.merkle_root_e_p, vote.nullifier, ...signals]);
  }
  checkEd(s.coordCheckpointPk, c.pollSealSigPreimage(s.deploymentId, s.treeSize, leaf.pollId, leaf.epoch,
    leaf.voteCount, leaf.sortedVotesDigest), leaf.coordSig);
  s.sealedPolls = new Map(s.sealedPolls).set(id, votes);
}

function transition(s, leaf, companions, keys) {
  const json = hash => parseCanonicalJson(blob(companions, hash));
  const aux = companions.aux_json ?? null;
  if (![Class.AuthorityGov, Class.Moderation, Class.ModAccept, Class.PollSeal].includes(leaf.class)) {
    requireValue(aux === null, 'Unexpected detached evidence');
  }
  switch (leaf.class) {
    case Class.AuthorityGov: governance(s, leaf, json(leaf.payloadDigest), aux); break;
    case Class.Moderation: moderate(s, leaf, json(leaf.payloadDigest), aux); break;
    case Class.Admission: admit(s, leaf, json(leaf.certDigest)); break;
    case Class.EnrollmentSeal: seal(s, leaf, json(leaf.batchDigest), keys); break;
    case Class.PersonaClaim: claim(s, leaf, json(leaf.claimProofDigest), keys); break;
    case Class.PersonaName: personaName(s, leaf, blob(companions, leaf.ciphertextDigest)); break;
    case Class.ModAccept: modAccept(s, leaf, companions); break;
    case Class.GatewayConfig: gateway(s, leaf, json(leaf.hpkeConfigDigest)); break;
    case Class.PollSeal: pollSeal(s, leaf, json(leaf.sortedVotesDigest)); break;
    case Class.EpochActivate: activate(s, leaf); break;
    default: throw new Error('Unknown leaf class');
  }
  if (leaf.class !== Class.EpochActivate && leaf.class !== Class.PollSeal) s.sealTail = null;
}

const coordinatorAlarms = new Map([
  [Class.EpochActivate, AuditAlarmKind.InvalidEpochActivate],
  [Class.EnrollmentSeal, AuditAlarmKind.InvalidEnrollmentSeal],
  [Class.PollSeal, AuditAlarmKind.InvalidPollSeal],
]);

const internal = Symbol('verified state');

export class V2ClientState {
  #state;
  #founding;
  constructor(token, state, founding) {
    requireValue(token === internal, 'Use V2ClientState.fromGenesis');
    this.#state = state;
    this.#founding = founding ?? this;
  }

  // An offline genesis without key digests needs independently trusted keys at bootstrap.
  static fromGenesis(genesisDoc, trustedVerifyingKeys) {
    return new V2ClientState(internal, genesis(genesisDoc, trustedVerifyingKeys));
  }

  // Historical replay returns a new snapshot. Every rejection preserves the input state.
  // companions.blobs maps lowercase digest to bytes (or hex), aux_json is the retained
  // coordinator evidence, and verifyingKeys supplies the three genesis-pinned snarkjs keys.
  applyLeaf(leaf, rawLeaf, companions = {}) {
    const raw = Uint8Array.from(bytes(rawLeaf));
    const decoded = decodeStateLeaf(raw);
    requireValue(equalBytes(encodeStateLeaf(leaf), raw), 'Leaf differs from authenticated bytes');
    const s = this.#state;
    const evidence = { logSeq: decoded.header.logSeq };
    if (decoded.header.logSeq !== s.treeSize) {
      throw new V2AuditAlarm(AuditAlarmKind.TypeHeadsStepMismatch, evidence, 'Log sequence mismatch');
    }
    if (!sameJson(headsWire(decoded.header.typeHeadsPre), headsWire(s.typeHeads))) {
      throw new V2AuditAlarm(AuditAlarmKind.TypeHeadsStepMismatch, evidence);
    }
    const keys = decoded.class === Class.EnrollmentSeal || decoded.class === Class.PersonaClaim
      ? replayKeys(s, companions.verifyingKeys) : null;
    // Transitions copy only the collections they change, preserving prior snapshots.
    const next = { ...s };
    try {
      transition(next, decoded, companions, keys);
    } catch (error) {
      const kind = coordinatorAlarms.get(decoded.class);
      if (!kind) throw error;
      throw new V2AuditAlarm(kind, evidence, error.message, { cause: error });
    }
    next.typeHeads = stepTypeHeads(s.typeHeads, decoded);
    next.tip = appendHistory(s.tip, rfc6962LeafHash(raw), next.typeHeads);
    next.treeSize++;
    return new V2ClientState(internal, next, this.#founding);
  }

  // A public chain of quorum certificates can authorize a download across a long
  // gap. The signed prefix roots and administrator wraps are checked by
  // contiguous replay before the caller can persist anything.
  bootstrapCheckpointAuthority(records) {
    const s = { ...this.#state };
    let previous = s.treeSize - 1n;
    for (const { leaf, payload, aux } of records) {
      const seq = leaf.header.logSeq;
      if (seq < this.treeSize) continue;
      requireValue(seq > previous, 'Unordered bootstrap certificates');
      previous = seq;
      // Recovery also depends on witnessed prefixes and time locks. Use the
      // contiguous transition window for that case.
      if (leaf.kind === AuthorityGovKind.RecoveryExecute) return null;
      if (![AuthorityGovKind.SetCheckpointKey, AuthorityGovKind.SetWitnesses, AuthorityGovKind.SetAdminSet].includes(leaf.kind)) continue;
      const record = parseCanonicalJson(payload);
      requireValue(c.digest(payload) === bytesToHex(leaf.payloadDigest), 'Governance payload digest mismatch');
      const authSeq = decimal(record.expected_auth_seq);
      // A gap might conceal an admin replacement. Only a contiguous authority
      // sequence can authorize additional downloads without the intervening tiles.
      if (authSeq !== s.authSeq) return null;
      s.treeSize = seq;
      const { sequence, value } = authorizeGovernance(s, leaf, record, aux);
      const p = record.payload;
      switch (leaf.kind) {
        case AuthorityGovKind.SetAdminSet:
          adminSet(p.new_admin_set);
          notesRotation(s.adminSet, p.new_admin_set);
          s.adminSet = p.new_admin_set;
          break;
        case AuthorityGovKind.SetWitnesses:
          requireValue(decimal(p.freeze_tree_size) === seq, 'Incorrect witness prefix size');
          witnesses(p.new_witnesses);
          s.witnesses = p.new_witnesses;
          break;
        case AuthorityGovKind.SetCheckpointKey:
          requireValue(decimal(p.audited_prefix_size) === seq, 'Incorrect migration prefix size');
          replaceCheckpointIdentity(s, p, value, aux);
          break;
      }
      s.authSeq = sequence;
      s.govNonces = new Set(s.govNonces).add(record.nonce);
    }
    return { origin: s.origin, coordCheckpointPk: s.coordCheckpointPk.slice(), witnesses: structuredClone(s.witnesses) };
  }

  // Verify public trust-change certificates before sync requests protected companions.
  // This projection can authorize a download only. Full replay commits the pin.
  verifyCheckpointTransitions(entries, records) {
    const s = { ...this.#state };
    for (const { leaf, rawLeaf } of entries) {
      const seq = leaf.header.logSeq;
      requireValue(seq === s.treeSize, 'Noncontiguous transition window');
      const evidence = records.get(seq);
      if (evidence) {
        const record = parseCanonicalJson(evidence.payload);
        requireValue(c.digest(evidence.payload) === bytesToHex(leaf.payloadDigest), 'Governance payload digest mismatch');
        if (leaf.kind === AuthorityGovKind.SetAdminSet) {
          const { sequence } = authorizeGovernance(s, leaf, record, evidence.aux);
          adminSet(record.payload.new_admin_set);
          notesRotation(s.adminSet, record.payload.new_admin_set);
          s.adminSet = record.payload.new_admin_set;
          s.authSeq = sequence;
        } else {
          governance(s, leaf, record, evidence.aux);
        }
      } else if (leaf.class === Class.AuthorityGov) {
        s.authSeq = leaf.authSeq;
      }
      s.tip = appendHistory(s.tip, rfc6962LeafHash(rawLeaf), stepTypeHeads(leaf.header.typeHeadsPre, leaf));
      s.treeSize++;
    }
    return { origin: s.origin, coordCheckpointPk: s.coordCheckpointPk.slice(), witnesses: structuredClone(s.witnesses) };
  }

  // Extend a copy of the authenticated frontier before requesting any proof blobs.
  rootWithSuffix(rawLeaves) {
    const peaks = this.#state.tip.peaks.slice();
    let size = this.treeSize;
    for (const raw of rawLeaves) appendPeak(peaks, size++, rfc6962LeafHash(raw));
    return peaks.length ? frontierRoot(peaks).slice() : this.rootHash;
  }

  foundingState() { return this.#founding; }
  prefixRoot(size) { return prefix(this.#state, unsigned(size)).root.slice(); }
  headsAt(size) { return structuredClone(prefix(this.#state, unsigned(size)).typeHeads); }
  auditFloor() { return this.#state.auditSize; }
  witnessChangeAfter(size) {
    const seq = this.#state.lastWitnessChange;
    return seq !== null && seq >= unsigned(size);
  }
  get migrations() { return structuredClone(this.#state.migrations); }
  get deploymentId() { return this.#state.deploymentId; }
  get origin() { return this.#state.origin; }
  get coordCheckpointPk() { return this.#state.coordCheckpointPk.slice(); }
  get adminSet() { return structuredClone(this.#state.adminSet); }
  get witnesses() { return structuredClone(this.#state.witnesses); }
  get policy() { return structuredClone(this.#state.policy); }
  get transportMode() { return this.#state.transportMode; }
  get relayUrl() { return this.#state.relayUrl; }
  get gatewayDigest() { return this.#state.gatewayDigest; }
  get recoveryRootPk() { return structuredClone(this.#state.recoveryRootPk); }
  get verifyingKeyDigests() { return structuredClone(this.#state.verifyingKeyDigests); }
  get treeSize() { return this.#state.treeSize; }
  get rootHash() { return this.#state.tip.root.slice(); }
  get typeHeads() { return structuredClone(this.#state.typeHeads); }
  get authSeq() { return this.#state.authSeq; }
  get liveEpoch() { return this.#state.liveEpoch; }
  get latestEpoch() { return this.#state.highestEpoch; }

  admissionRoster(e) {
    const at = epochArgument(e);
    return this.directory.filter(id => !revoked(this.#state, id, at));
  }

  get directory() { return [...this.#state.directory]; }
  get globalBans() { return structuredClone(this.#state.globalBans); }
  get claims() { return structuredClone(this.#state.claims); }
  get names() { return structuredClone(this.#state.names); }
  get activeModerators() { return new Map(this.#state.activeMods); }
  get moderationLog() { return structuredClone(this.#state.moderationLog); }
  get gatewayConfigs() { return structuredClone(this.#state.gatewayConfigs); }
  get sealedPolls() { return structuredClone(this.#state.sealedPolls); }
  get auditSize() { return this.#state.auditSize; }
  get pendingRecovery() { return structuredClone(this.#state.pendingRecovery); }

  epochRecord(e) {
    const record = this.#state.epochs.get(epochArgument(e));
    requireValue(record, 'Unknown epoch');
    const { admissions, enrollments, ...metadata } = record;
    return { ...structuredClone(metadata), admissionTreeLeaves: [...admissions.members], enrollmentMembers: [...enrollments.members] };
  }

  readTokenWindow() {
    requireValue(this.liveEpoch !== null, 'No live epoch');
    return this.#state.liveHistory.slice(-4).reverse().map(epoch => ({
      epoch, tokenHash: this.#state.epochs.get(epoch).readTokenHash,
    }));
  }

  async resolveHandles(e, boardKey, nameBlobs) {
    const s = this.#state;
    const latest = epochArgument(e);
    requireValue(s.epochs.has(latest), 'Unknown naming epoch');
    const entries = [...s.names].filter(([, name]) => name.epoch <= latest);
    // Copy ciphertexts before the first await. Incomplete or substituted evidence
    // must never silently award a handle to a later claimant.
    const rawNames = new Map();
    for (const [seq, name] of entries) {
      const raw = nameBlobs instanceof Map ? nameBlobs.get(seq) : nameBlobs?.[String(seq)];
      requireValue(raw !== undefined, 'Missing name ciphertext');
      const copy = Uint8Array.from(typeof raw === 'string' ? hex(raw) : bytes(raw));
      requireValue(c.digest(copy) === name.digest, 'Name ciphertext digest mismatch');
      rawNames.set(seq, copy);
    }
    requireValue((nameBlobs instanceof Map ? nameBlobs.size : Object.keys(nameBlobs).length) === entries.length, 'Incorrect name coverage');
    const oldest = entries.reduce((min, [, name]) => name.epoch < min ? name.epoch : min, latest);
    const keys = new Map();
    let key = Uint8Array.from(bytes(boardKey, 32));
    for (let at = latest; at >= oldest; at--) {
      keys.set(at, c.derivePersonaLogKey(key, s.deploymentId, at));
      if (at === oldest) break;
      const wrap = hex(s.epochs.get(at).prevKeyWrap, 60);
      key = await c.openPrevKeyWrap(c.deriveBackchainWrapKey(key, s.deploymentId, at), wrap, s.deploymentId, at);
      requireValue(c.epochKeyCommitE(s.deploymentId, at - 1n, key) === s.epochs.get(at - 1n).epochKeyCommit, 'Previous key commitment mismatch');
    }
    const owners = new Map();
    const byNameLeaf = new Map();
    for (const [seq, name] of entries) {
      const claim = s.claims.get(name.claimSeq);
      const outcome = await c.openPersonaName(keys.get(name.epoch), rawNames.get(seq), hex(name.digest),
        s.deploymentId, name.epoch, name.claimSeq, hex(claim.pkHash));
      byNameLeaf.set(seq, outcome);
      if (outcome.status !== 'valid' || owners.has(outcome.handle)) continue;
      owners.set(outcome.handle, { status: suspended(s, claim) ? 'suspended_by_ban' : 'active',
        ownerNameSeq: seq, ownerClaimSeq: name.claimSeq, personaPk: hex(claim.pk) });
    }
    return { owners, byNameLeaf };
  }
}

export function readTokenWindow(state) { return state.readTokenWindow(); }
export function liveEpoch(state) { return state.liveEpoch; }
export function epochRecord(state, epoch) { return state.epochRecord(epoch); }
export function activeEnrollmentMembers(state, epoch) { return state.epochRecord(epoch).enrollmentMembers; }
export function frozenBanEntries(state, epoch) { return state.epochRecord(epoch).frozenBans; }
export function resolveHandles({ state, epoch, boardKey, nameBlobs }) { return state.resolveHandles(epoch, boardKey, nameBlobs); }
