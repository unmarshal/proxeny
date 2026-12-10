import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { digest } from './crypto.mjs';
import { AuditAlarmKind as Alarm, V2AuditAlarm } from './state.mjs';
import { decodeStateLeaf } from './state-log.mjs';
import { dataTilePath } from './tlog.mjs';
import { AuthorityGovKind as Gov, StateLeafClass as Class, bytes, unsigned } from './types.mjs';
import { wasmAuthenticateCheckpointHead, wasmParseClientSyncPin } from './wasm.mjs';
import { parseDataTile, wireHex } from './wire.mjs';

function alarm(kind, rawCheckpoint, pin, message = kind, extra = {}) {
  return new V2AuditAlarm(
    kind,
    { ...extra, rawCheckpoint, localSize: pin.treeSize, localRoot: pin.rootHash.slice() },
    message,
  );
}

function pinDtoToJs(dto) {
  return {
    origin: dto.origin,
    coordPk: hexToBytes(dto.coordPk),
    treeSize: BigInt(dto.treeSize),
    rootHash: hexToBytes(dto.rootHash),
    latestAuditTreeSize: BigInt(dto.latestAuditTreeSize),
    latestAuditRoot: hexToBytes(dto.latestAuditRoot),
    latestAuditTypeHeads: dto.latestAuditTypeHeads.map(
      ([count, lastSeq, chainHash]) => ({
        count: BigInt(count),
        lastSeq: BigInt(lastSeq),
        chainHash: hexToBytes(chainHash),
      }),
    ),
    thresholdK: dto.thresholdK,
    witnesses: dto.witnesses.map(w => ({ name: w.name, pubKey: hexToBytes(w.pubKey) })),
  };
}

function hexOrBytesToHex(val, expectedLen, label) {
  if (typeof val === 'string') return val;
  return bytesToHex(bytes(val, expectedLen, label));
}

function serializeHeads(heads) {
  if (!Array.isArray(heads)) return heads;
  return heads.map(h => {
    if (Array.isArray(h)) {
      return [
        String(typeof h[0] === 'bigint' ? h[0] : h[0]),
        String(typeof h[1] === 'bigint' ? h[1] : h[1]),
        h[2] instanceof Uint8Array ? bytesToHex(h[2]) : h[2],
      ];
    }
    return [
      String(h.count),
      String(h.lastSeq ?? h.last_seq),
      h.chainHash instanceof Uint8Array
        ? bytesToHex(h.chainHash)
        : (h.chainHash ?? h.chain_hash),
    ];
  });
}

function pinInputToWireObject(raw) {
  const value = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('Expected pin object or JSON string');
  }
  return {
    origin: value.origin,
    coordPk: value.coordPk instanceof Uint8Array ? bytesToHex(value.coordPk) : value.coordPk,
    treeSize: typeof value.treeSize === 'bigint' ? String(value.treeSize) : value.treeSize,
    rootHash: value.rootHash instanceof Uint8Array ? bytesToHex(value.rootHash) : value.rootHash,
    latestAuditTreeSize: typeof value.latestAuditTreeSize === 'bigint'
      ? String(value.latestAuditTreeSize)
      : value.latestAuditTreeSize,
    latestAuditRoot: value.latestAuditRoot instanceof Uint8Array
      ? bytesToHex(value.latestAuditRoot)
      : value.latestAuditRoot,
    latestAuditTypeHeads: serializeHeads(value.latestAuditTypeHeads),
    thresholdK: typeof value.thresholdK === 'bigint' ? Number(value.thresholdK) : value.thresholdK,
    witnesses: Array.isArray(value.witnesses)
      ? value.witnesses.map(w => ({
        name: w?.name,
        pubKey: (w?.pubKey ?? w?.pub_key) instanceof Uint8Array
          ? bytesToHex(w.pubKey ?? w.pub_key)
          : (w?.pubKey ?? w?.pub_key),
      }))
      : value.witnesses,
  };
}

function anchorToJson(anchor) {
  if (!anchor || typeof anchor !== 'object') {
    throw new Error('Missing trusted community anchor');
  }
  return JSON.stringify({
    origin: anchor.origin,
    coordPk: hexOrBytesToHex(anchor.coordPk, 32),
    thresholdK: typeof anchor.thresholdK === 'bigint' ? Number(anchor.thresholdK) : anchor.thresholdK,
    witnesses: (anchor.witnesses ?? []).map(w => ({
      name: w?.name,
      pubKey: hexOrBytesToHex(w?.pubKey ?? w?.pub_key, 32),
    })),
  });
}

function trustTuple(anchor) {
  const parsed = JSON.parse(anchorToJson(anchor));
  return {
    origin: parsed.origin,
    coordPk: hexToBytes(parsed.coordPk),
    thresholdK: Number(unsigned(BigInt(parsed.thresholdK), 255n)),
    witnesses: parsed.witnesses.map(w => ({ name: w.name, pubKey: hexToBytes(w.pubKey) })),
  };
}

function sameIdentity(a, b) {
  return a.origin === b.origin && equalBytes(a.coordPk, b.coordPk);
}

function sameWitnesses(a, b) {
  return a.thresholdK === b.thresholdK && a.witnesses.length === b.witnesses.length
    && a.witnesses.every((w, i) => w.name === b.witnesses[i].name && equalBytes(w.pubKey, b.witnesses[i].pubKey));
}

function sameTrust(a, b) {
  return sameIdentity(a, b) && sameWitnesses(a, b);
}

function stateTrust(state) {
  const set = state.witnesses;
  return trustTuple({
    origin: state.origin,
    coordPk: state.coordCheckpointPk,
    witnesses: set.witnesses,
    thresholdK: set.threshold_k,
  });
}

/** @typedef {{ origin: string, coordPk: Uint8Array, treeSize: bigint, rootHash: Uint8Array,
 * latestAuditTreeSize: bigint, latestAuditRoot: Uint8Array, latestAuditTypeHeads: Array,
 * witnesses: Array<{name: string, pubKey: Uint8Array}>, thresholdK: number }} ClientSyncPin */

/** @returns {ClientSyncPin} */
export function pinFromState(state) {
  return pinDtoToJs(state._pinJson());
}

export function serializePin(pin) {
  return JSON.stringify(pinInputToWireObject(pin));
}

export function parsePin(raw) {
  const obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const wireStr = JSON.stringify(pinInputToWireObject(obj));
  return pinDtoToJs(wasmParseClientSyncPin(wireStr));
}

export function verifyClientSync(pin, { state, rawCheckpoint, anchor, nowSecs, bootstrapSth }) {
  const parsedPin = parsePin(pin);
  const nowStr = String(unsigned(nowSecs));
  const pinStr = serializePin(parsedPin);
  const anchorStr = anchorToJson(anchor);
  try {
    const updatedDto = state._verifySyncReplay(pinStr, rawCheckpoint, anchorStr, nowStr, bootstrapSth);
    return pinDtoToJs(updatedDto);
  } catch (err) {
    if (err instanceof V2AuditAlarm) {
      throw alarm(err.kind, rawCheckpoint, parsedPin, err.message, err.evidence ?? {});
    }
    throw err;
  }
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

function headsKey(heads) {
  return JSON.stringify(serializeHeads(heads));
}

async function migrationReplayBase(transport, state, size) {
  if (state.treeSize === 0n || size <= state.treeSize) return state.foundingState();
  const [first] = await dataTile(transport, state.treeSize, size);
  if (headsKey(first.leaf.header.typeHeadsPre) === headsKey(state.typeHeads)) return state;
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
  async function blob(key, credentialFactory, context) {
    let raw = publicBlobs.get(key);
    if (!raw) {
      const cred = typeof credentialFactory === 'function' ? await credentialFactory(key, context) : credentialFactory;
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
    async fetchCompanions(entry, context) {
      const aux_json = await aux(entry);
      const blobs = new Map();
      for (const expected of blobDigests(entry.leaf)) {
        const key = bytesToHex(expected);
        blobs.set(key, await blob(key, blobCredential, { ...context, leaf: entry.leaf }));
      }
      return { aux_json, blobs };
    },
  };
}

const utf8Encoder = new TextEncoder();

function companionByteSize(entryCompanions) {
  let total = 0;
  for (const raw of entryCompanions.blobs.values()) total += raw.byteLength;
  if (entryCompanions.aux_json != null) {
    total += utf8Encoder.encode(JSON.stringify(entryCompanions.aux_json)).byteLength;
  }
  return total;
}

const MAX_REPLAY_BATCH_LEAVES = 256;
const MAX_REPLAY_BATCH_BYTES = 16 * 1024 * 1024;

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

// Only the first four tiles may be used to find a rotation.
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

export const StateOwnership = Object.freeze({
  RetainCallerState: 'retain-caller-state',
  DisposeSupersededState: 'dispose-superseded-state',
});

export async function syncStateLog({ transport, pin, state, anchor, bootstrap, blobCredential, evidence,
  nowSecs, bootstrapSth, verifyingKeys, ownership = StateOwnership.RetainCallerState, onProgress = null }) {
  if (
    ownership !== StateOwnership.RetainCallerState
    && ownership !== StateOwnership.DisposeSupersededState
  ) {
    throw new TypeError('Invalid syncStateLog ownership mode');
  }
  const trusted = trustTuple(anchor);
  const readAuthority = pin == null && state.treeSize === 0n ? trusted : null;
  pin = pin == null ? pinFromState(state) : parsePin(pin);
  if (state.treeSize !== 0n && (state.treeSize !== pin.treeSize || !equalBytes(state.rootHash, pin.rootHash)
    || !sameTrust(stateTrust(state), pin))) throw new Error('State differs from pinned prefix');
  const { raw: rawCheckpoint, controlSeq } = (readAuthority ?? pin).thresholdK === 0 ? await transport.checkpointHead()
    : { raw: await transport.checkpoint(), controlSeq: null };
  const headAuth = wasmAuthenticateCheckpointHead(rawCheckpoint, anchorToJson(pin), anchorToJson(trusted));
  const checkpoint = {
    origin: headAuth.checkpoint.origin,
    treeSize: BigInt(headAuth.checkpoint.tree_size),
    rootHash: hexToBytes(headAuth.checkpoint.root_hash),
  };
  const rotation = headAuth.rotation ? trusted : undefined;
  const identityChanged = !sameIdentity(pin, trusted);
  if (!identityChanged && checkpoint.treeSize < pin.treeSize) {
    throw alarm(Alarm.ConsistencyProofFailed, rawCheckpoint, pin, 'Checkpoint rollback');
  }
  const effectiveNow = nowSecs ?? Math.floor(Date.now() / 1000);
  // No-op poll: checkpoint matches local tree size with unchanged identity and trust tuple.
  // Verify root and audit invariants directly on `state` without cloning WASM protocol state.
  if (!identityChanged && !rotation && checkpoint.treeSize === state.treeSize) {
    if (!equalBytes(state.rootHash, checkpoint.rootHash)) {
      throw alarm(Alarm.AuditCheckpointMismatch, rawCheckpoint, pin, 'Checkpoint root conflicts with replay');
    }
    const next = verifyClientSync(pin, { state, rawCheckpoint, anchor: trusted, bootstrapSth, nowSecs: effectiveNow });
    return { state, checkpoint, rawCheckpoint, controlSeq, anchor: trusted, pin: next, newLeaves: [] };
  }
  const baseState = identityChanged ? await migrationReplayBase(transport, state, checkpoint.treeSize) : state;
  const reads = companions(transport, bootstrap, evidence, blobCredential);
  const working = baseState === state ? baseState.clone() : baseState;
  let entries;
  try {
    entries = await candidateEntries(transport, working, checkpoint, reads, rotation);
    onProgress?.({ phase: 'checkpoint', completed: 0, total: entries.length, treeSize: String(checkpoint.treeSize) });
    if (!equalBytes(working.rootWithSuffix(entries.map(e => e.rawLeaf)), checkpoint.rootHash)) {
      throw alarm(Alarm.AuditCheckpointMismatch, rawCheckpoint, pin, 'Checkpoint root conflicts with replay');
    }
    let headEpoch = working.liveEpoch ?? working.latestEpoch ?? null;
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      if (entries[i].leaf.class === Class.EpochActivate) {
        headEpoch = entries[i].leaf.epoch;
        break;
      }
    }
    if (headEpoch === null) {
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        if (entries[i].leaf.epoch != null) {
          headEpoch = entries[i].leaf.epoch;
          break;
        }
      }
    }
    let batch = [];
    let batchBytes = 0;
    for (let idx = 0; idx < entries.length; idx += 1) {
      const entry = entries[idx];
      onProgress?.({ phase: 'leaf', completed: idx, total: entries.length, treeSize: String(checkpoint.treeSize) });
      const entryCompanions = await reads.fetchCompanions(entry, { epoch: headEpoch, state: working });
      const entryBytes = companionByteSize(entryCompanions);
      if (batch.length > 0 && (batch.length >= MAX_REPLAY_BATCH_LEAVES || batchBytes + entryBytes > MAX_REPLAY_BATCH_BYTES)) {
        working.applyLeavesInPlace(batch, verifyingKeys);
        batch = [];
        batchBytes = 0;
      }
      batch.push({ leaf: entry.leaf, rawLeaf: entry.rawLeaf, companions: entryCompanions });
      batchBytes += entryBytes;
      onProgress?.({ phase: 'leaf', completed: idx + 1, total: entries.length, treeSize: String(checkpoint.treeSize) });
    }
    if (batch.length > 0) {
      onProgress?.({ phase: 'verify', completed: entries.length, total: entries.length, treeSize: String(checkpoint.treeSize) });
      working.applyLeavesInPlace(batch, verifyingKeys);
    }
    const next = verifyClientSync(pin, { state: working, rawCheckpoint, anchor: trusted, bootstrapSth,
      nowSecs: effectiveNow });
    if (ownership === StateOwnership.DisposeSupersededState && working !== state) {
      state.free();
    }
    return { state: working, checkpoint, rawCheckpoint, controlSeq, anchor: trusted, pin: next, newLeaves: entries.map(e => e.leaf) };
  } catch (error) {
    working.free();
    if (error instanceof V2AuditAlarm) throw alarm(error.kind, rawCheckpoint, pin, error.message, error.evidence ?? {});
    throw error;
  }
}
