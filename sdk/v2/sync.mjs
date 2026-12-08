import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { digest } from './crypto.mjs';
import { isValidV2Ed25519PubKey } from './ed25519.mjs';
import { AuditAlarmKind as Alarm, V2AuditAlarm } from './state.mjs';
import { LeafHeader, decodeStateLeaf } from './state-log.mjs';
import { AuthorityGovKind as Gov, StateLeafClass as Class, bytes, unsigned } from './types.mjs';
import { CheckpointBody, EMPTY_TREE_ROOT, dataTilePath, parseSignedNote, verifyWitnessedCheckpoint } from './tlog.mjs';
import { parseDataTile, wireDecimal, wireHex } from './wire.mjs';

const index = n => typeof n === 'string' ? wireDecimal(n) : unsigned(n);
const digestBytes = value => typeof value === 'string' ? wireHex(value, 32) : Uint8Array.from(bytes(value, 32));

function publicKey(value) {
  const pk = digestBytes(value);
  if (!isValidV2Ed25519PubKey(pk)) throw new Error('Invalid checkpoint or witness key');
  return pk;
}

function trustTuple(anchor) {
  if (!anchor) throw new Error('Missing trusted community anchor');
  const { origin, witnesses } = anchor;
  new CheckpointBody(origin, 0n, EMPTY_TREE_ROOT);
  const thresholdK = Number(index(anchor.thresholdK));
  if (!Array.isArray(witnesses) || witnesses.length > 64 || thresholdK > witnesses.length) throw new Error('Invalid witness threshold');
  const names = new Set();
  const keys = new Set();
  const parsed = witnesses.map(({ name, pubKey, pub_key }) => {
    if (typeof name !== 'string' || !name || /[\p{White_Space}\p{Cc}\p{Cs}+]/u.test(name)) throw new Error('Invalid witness name');
    const key = publicKey(pubKey ?? pub_key);
    if (names.has(name) || keys.has(bytesToHex(key))) throw new Error('Duplicate witness');
    names.add(name);
    keys.add(bytesToHex(key));
    return { name, pubKey: key };
  });
  return { origin, coordPk: publicKey(anchor.coordPk), witnesses: parsed, thresholdK };
}

function stateTrust(state) {
  const set = state.witnesses;
  return trustTuple({ origin: state.origin, coordPk: state.coordCheckpointPk, witnesses: set.witnesses, thresholdK: set.threshold_k });
}

function sameIdentity(a, b) {
  return a.origin === b.origin && equalBytes(a.coordPk, b.coordPk);
}

function sameWitnesses(a, b) {
  return a.thresholdK === b.thresholdK && a.witnesses.length === b.witnesses.length &&
    a.witnesses.every((w, i) => w.name === b.witnesses[i].name && equalBytes(w.pubKey, b.witnesses[i].pubKey));
}

function sameTrust(a, b) {
  return sameIdentity(a, b) && sameWitnesses(a, b);
}

function verifyNote(note, { origin, coordPk, witnesses, thresholdK }) {
  return verifyWitnessedCheckpoint({ note, expectedOrigin: origin, coordPk, witnesses, thresholdK }).body;
}

function headsWire(heads) {
  return heads.map(h => [String(h.count), String(h.lastSeq), bytesToHex(h.chainHash)]);
}

/** @typedef {{ origin: string, coordPk: Uint8Array, treeSize: bigint, rootHash: Uint8Array,
 * latestAuditTreeSize: bigint, latestAuditRoot: Uint8Array, latestAuditTypeHeads: Array,
 * witnesses: Array<{name: string, pubKey: Uint8Array}>, thresholdK: number }} ClientSyncPin */

/** @returns {ClientSyncPin} */
export function pinFromState(state) {
  const size = state.auditFloor() ?? 0n;
  return { ...stateTrust(state), treeSize: state.treeSize, rootHash: state.rootHash, latestAuditTreeSize: size,
    latestAuditRoot: state.prefixRoot(size), latestAuditTypeHeads: state.headsAt(size) };
}

export function serializePin(pin) {
  return JSON.stringify({ ...pin, coordPk: bytesToHex(pin.coordPk), treeSize: String(pin.treeSize),
    rootHash: bytesToHex(pin.rootHash), latestAuditTreeSize: String(pin.latestAuditTreeSize),
    latestAuditRoot: bytesToHex(pin.latestAuditRoot), latestAuditTypeHeads: headsWire(pin.latestAuditTypeHeads),
    witnesses: pin.witnesses.map(w => ({ name: w.name, pubKey: bytesToHex(w.pubKey) })) });
}

export function parsePin(raw) {
  const value = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const treeSize = index(value.treeSize);
  const size = index(value.latestAuditTreeSize);
  if (size > treeSize || value.latestAuditTypeHeads.length !== 10) throw new Error('Invalid pinned audit floor');
  const heads = value.latestAuditTypeHeads.map(head => {
    const [count, seq, hash] = Array.isArray(head) ? head : [head.count, head.lastSeq, head.chainHash];
    return { count: index(count), lastSeq: index(seq), chainHash: digestBytes(hash) };
  });
  new LeafHeader(size, heads);
  return { ...trustTuple(value), treeSize, rootHash: digestBytes(value.rootHash), latestAuditTreeSize: size,
    latestAuditRoot: digestBytes(value.latestAuditRoot), latestAuditTypeHeads: heads };
}

function alarm(kind, rawCheckpoint, pin, message) {
  return new V2AuditAlarm(kind, { rawCheckpoint, localSize: pin.treeSize, localRoot: pin.rootHash.slice() }, message);
}

function auditFloor(state, pin, migrations, rawCheckpoint) {
  const previous = pin.latestAuditTreeSize;
  let size = state.auditFloor() ?? 0n;
  const last = [...migrations.keys()].at(-1);
  const latest = state.latestEpoch;
  if (last !== undefined && last >= previous && (latest === null || state.epochRecord(latest).openSeq < last)) {
    if (previous > size) size = previous;
  }
  if (size < previous) throw alarm(Alarm.NonMonotonicAuditCheckpoint, rawCheckpoint, pin);
  if (!equalBytes(state.prefixRoot(previous), pin.latestAuditRoot)) throw alarm(Alarm.AuditCheckpointMismatch, rawCheckpoint, pin);
  if (JSON.stringify(headsWire(state.headsAt(previous))) !== JSON.stringify(headsWire(pin.latestAuditTypeHeads))) {
    throw alarm(Alarm.TypeHeadsStepMismatch, rawCheckpoint, pin);
  }
  return size;
}

// Full canonical replay supplies every prefix root and every adjacent type-head step.
export function verifyClientSync(pin, { state, rawCheckpoint, anchor, nowSecs, bootstrapSth }) {
  const next = stateTrust(state);
  if (!sameTrust(next, trustTuple(anchor))) throw new Error('Replay differs from trusted community anchor');
  const checkpoint = verifyNote(parseSignedNote(rawCheckpoint), next);
  if (checkpoint.treeSize !== state.treeSize) throw alarm(Alarm.ContiguousTileReplayFailed, rawCheckpoint, pin);
  if (!equalBytes(checkpoint.rootHash, state.rootHash)) throw alarm(Alarm.AuditCheckpointMismatch, rawCheckpoint, pin, 'Checkpoint root conflicts with replay');
  const migrations = state.migrations;
  let base = pin.treeSize;
  if (!sameIdentity(next, pin)) {
    const migration = [...migrations].findLast(([, replaced]) => sameIdentity(replaced, pin));
    if (!migration) throw new Error('Missing migration replacing pinned checkpoint key');
    base = migration[0];
    if (base < pin.latestAuditTreeSize) throw alarm(Alarm.CheckpointKeyRollbackBelowAudit, rawCheckpoint, pin);
  } else if (base > state.treeSize || !equalBytes(state.prefixRoot(base), pin.rootHash)) {
    throw alarm(Alarm.ConsistencyProofFailed, rawCheckpoint, pin, 'Checkpoint rollback or inconsistent pinned prefix');
  }
  if (!sameWitnesses(next, pin) && !state.witnessChangeAfter(base)) throw new Error('Missing witness transition after consistency base');
  const size = auditFloor(state, pin, migrations, rawCheckpoint);
  const deadline = state.latestEpoch === null ? null : state.epochRecord(state.latestEpoch).nextOpenDeadlineSecs;
  const stale = next.thresholdK === 0 && deadline !== null && unsigned(nowSecs) > deadline;
  if (next.thresholdK === 0 && bootstrapSth != null) {
    let published;
    try {
      published = verifyNote(parseSignedNote(bootstrapSth), next);
    } catch (error) {
      if (stale) throw alarm(Alarm.StaleOpenEpochDeadline, rawCheckpoint, pin, 'Stale OpenEpoch deadline');
      throw error;
    }
    if (published.treeSize <= state.treeSize && !equalBytes(state.prefixRoot(published.treeSize), published.rootHash)) {
      throw alarm(Alarm.AuditCheckpointMismatch, bootstrapSth, pin, 'Bootstrap checkpoint conflicts with replay');
    }
    if (published.treeSize > state.treeSize && !stale) {
      throw new Error('Checkpoint predates the signed bootstrap checkpoint');
    }
  }
  if (stale) throw alarm(Alarm.StaleOpenEpochDeadline, rawCheckpoint, pin, 'Stale OpenEpoch deadline');
  return { ...next, treeSize: state.treeSize, rootHash: state.rootHash, latestAuditTreeSize: size,
    latestAuditRoot: state.prefixRoot(size), latestAuditTypeHeads: state.headsAt(size) };
}

async function dataTile(transport, offset, size) {
  const base = offset / 256n * 256n;
  const width = size - base >= 256n ? 256n : size - base;
  const path = dataTilePath(base / 256n, width === 256n ? null : width);
  const entries = parseDataTile(await transport.tile(path));
  if (entries.length !== Number(width)) throw new Error('Incomplete data tile');
  return entries.slice(Number(offset - base));
}

async function readTail(transport, start, end, snapshotSize = end) {
  const entries = [];
  for (let offset = start; offset < end;) {
    const tile = await dataTile(transport, offset, snapshotSize);
    entries.push(...tile);
    offset += BigInt(tile.length);
  }
  return entries;
}

async function migrationReplayBase(transport, state, size) {
  if (state.treeSize === 0n || size <= state.treeSize) return state.foundingState();
  // All ten class chains commit to their leaves and global sequence positions.
  // A matching boundary lets a forward migration reuse the verified snapshot.
  const [first] = await dataTile(transport, state.treeSize, size);
  const pre = first.leaf.header.typeHeadsPre;
  if (JSON.stringify(headsWire(pre)) === JSON.stringify(headsWire(state.typeHeads))) return state;
  return state.foundingState();
}

function blobDigests(leaf) {
  switch (leaf.class) {
    case Class.AuthorityGov: case Class.Moderation: return [leaf.payloadDigest];
    case Class.Admission: return [leaf.certDigest];
    case Class.EnrollmentSeal: return [leaf.batchDigest];
    case Class.PersonaClaim: return [leaf.claimProofDigest];
    case Class.PersonaName: return [leaf.ciphertextDigest];
    case Class.ModAccept: return [leaf.modSigningPksDigest, leaf.modSigsDigest];
    case Class.GatewayConfig: return [leaf.hpkeConfigDigest];
    case Class.PollSeal: return [leaf.sortedVotesDigest];
    case Class.EpochActivate: return [];
    default: throw new Error('Unknown state leaf');
  }
}

function companions(transport, bootstrap, evidence, blobCredential) {
  let governance;
  const bundle = () => bootstrap ??= transport.bootstrap?.();
  const publicBlobs = new Map();
  async function retained({ leaf, rawLeaf }) {
    if (leaf.class !== Class.AuthorityGov) return;
    if (!governance) {
      const published = await bundle();
      governance = new Map((published?.governance ?? []).map(r => [r.leaf.raw_leaf, r]));
    }
    const record = governance.get(bytesToHex(rawLeaf));
    if (record?.payload !== undefined) publicBlobs.set(bytesToHex(leaf.payloadDigest), wireHex(record.payload));
    return record?.leaf.aux_json;
  }
  async function aux(entry) {
    const { leaf } = entry;
    if (![Class.AuthorityGov, Class.Moderation, Class.ModAccept].includes(leaf.class)) return null;
    const seq = leaf.header.logSeq;
    const supplied = typeof evidence === 'function' ? await evidence(seq, leaf) : evidence?.get(seq);
    const value = supplied ?? await retained(entry) ?? await transport.leafEvidence(seq);
    if (value == null) throw new Error('Missing detached evidence at ' + seq);
    return value;
  }
  async function blob(key, credentialFactory) {
    let raw = publicBlobs.get(key);
    if (!raw) {
      const cred = typeof credentialFactory === 'function' ? await credentialFactory(key) : credentialFactory;
      raw = await transport.blob(key, cred);
    }
    if (digest(raw) !== key) throw new Error('Companion blob digest mismatch');
    return raw;
  }
  return {
    async bootstrapChain(end) {
      const published = await bundle();
      const chain = [];
      for (const record of published?.governance ?? []) {
        const rawLeaf = wireHex(record.leaf.raw_leaf);
        const leaf = decodeStateLeaf(rawLeaf);
        if (leaf.class !== Class.AuthorityGov) throw new Error('Invalid bootstrap governance class');
        if (leaf.header.logSeq >= end) continue;
        chain.push({ leaf, payload: wireHex(record.payload), aux: await aux({ leaf, rawLeaf }) });
      }
      return chain;
    },
    async publicRecord(entry) {
      await retained(entry);
      const key = bytesToHex(entry.leaf.payloadDigest);
      const payload = await blob(key);
      publicBlobs.set(key, payload);
      return { payload, aux: await aux(entry) };
    },
    async replay(state, entry, verifyingKeys) {
      const aux_json = await aux(entry);
      const blobs = new Map();
      for (const expected of blobDigests(entry.leaf)) {
        const key = bytesToHex(expected);
        blobs.set(key, await blob(key, blobCredential));
      }
      return state.applyLeaf(entry.leaf, entry.rawLeaf, { aux_json, blobs, verifyingKeys });
    },
  };
}

const trustKinds = new Set([Gov.SetCheckpointKey, Gov.SetWitnesses, Gov.SetAdminSet, Gov.SetRecoveryRoot,
  Gov.RecoveryPropose, Gov.RecoveryCancel, Gov.RecoveryExecute]);

async function authenticateTransition(state, entries, reads, anchor) {
  const records = new Map();
  for (const entry of entries) {
    const { leaf } = entry;
    if (leaf.class === Class.AuthorityGov && trustKinds.has(leaf.kind)) {
      records.set(leaf.header.logSeq, await reads.publicRecord(entry));
    }
  }
  const next = state.verifyCheckpointTransitions(entries, records);
  if (!sameTrust(stateTrust(next), anchor)) throw new Error('Missing authorized checkpoint transition');
}

// Only the first four tiles may be used to find a rotation. Once its public
// quorum certificates authorize the trust tuple, normal authenticated sync resumes.
const TRANSITION_TILES = 4n;

async function candidateEntries(transport, state, checkpoint, reads, rotation) {
  if (!rotation) return readTail(transport, state.treeSize, checkpoint.treeSize);
  const limit = (state.treeSize / 256n + TRANSITION_TILES) * 256n;
  if (limit < checkpoint.treeSize) {
    const chain = await reads.bootstrapChain(checkpoint.treeSize);
    const next = state.bootstrapCheckpointAuthority(chain);
    if (next && chain.length && sameTrust(stateTrust(next), rotation)) {
      return readTail(transport, state.treeSize, checkpoint.treeSize);
    }
  }
  const end = limit < checkpoint.treeSize ? limit : checkpoint.treeSize;
  const window = await readTail(transport, state.treeSize, end, checkpoint.treeSize);
  await authenticateTransition(state, window, reads, rotation);
  return window.concat(await readTail(transport, end, checkpoint.treeSize));
}

function authenticateHead(note, current, trusted) {
  let currentHead;
  try {
    currentHead = verifyNote(note, current);
  } catch (error) {
    if (sameTrust(current, trusted)) throw error;
    if (!['Checkpoint origin mismatch', 'Missing valid Coordinator checkpoint signature',
      'Insufficient witness cosignatures'].includes(error.message)) throw error;
    // The independent community anchor authenticates a candidate before transition discovery.
    return { checkpoint: verifyNote(note, trusted), rotation: trusted };
  }
  return { checkpoint: sameTrust(current, trusted) ? currentHead : verifyNote(note, trusted) };
}

export async function syncStateLog({ transport, pin, state, anchor, bootstrap, blobCredential, evidence,
  nowSecs, bootstrapSth, verifyingKeys }) {
  const trusted = trustTuple(anchor);
  const readAuthority = pin == null && state.treeSize === 0n ? trusted : null;
  pin = pin == null ? pinFromState(state) : parsePin(pin);
  if (state.treeSize !== 0n && (state.treeSize !== pin.treeSize || !equalBytes(state.rootHash, pin.rootHash) ||
      !sameTrust(stateTrust(state), pin))) throw new Error('State differs from pinned prefix');
  const { raw: rawCheckpoint, controlSeq } = (readAuthority ?? pin).thresholdK === 0 ? await transport.checkpointHead()
    : { raw: await transport.checkpoint(), controlSeq: null };
  const note = parseSignedNote(rawCheckpoint);
  const { checkpoint, rotation } = authenticateHead(note, pin, trusted);
  const identityChanged = !sameIdentity(pin, trusted);
  if (!identityChanged && checkpoint.treeSize < pin.treeSize) {
    throw alarm(Alarm.ConsistencyProofFailed, rawCheckpoint, pin, 'Checkpoint rollback');
  }
  if (identityChanged) state = await migrationReplayBase(transport, state, checkpoint.treeSize);
  const reads = companions(transport, bootstrap, evidence, blobCredential);
  let entries;
  try {
    entries = await candidateEntries(transport, state, checkpoint, reads, rotation);
    if (!equalBytes(state.rootWithSuffix(entries.map(e => e.rawLeaf)), checkpoint.rootHash)) {
      throw alarm(Alarm.AuditCheckpointMismatch, rawCheckpoint, pin, 'Checkpoint root conflicts with replay');
    }
    for (const entry of entries) state = await reads.replay(state, entry, verifyingKeys);
  } catch (error) {
    if (error instanceof V2AuditAlarm) throw alarm(error.kind, rawCheckpoint, pin, error.message);
    throw error;
  }
  const next = verifyClientSync(pin, { state, rawCheckpoint, anchor: trusted, bootstrapSth,
    nowSecs: nowSecs ?? Math.floor(Date.now() / 1000) });
  return { state, checkpoint, rawCheckpoint, controlSeq, anchor: trusted, pin: next, newLeaves: entries.map(e => e.leaf) };
}
