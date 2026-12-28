import { equalBytes } from '@noble/curves/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { TypeHead, encodeStateLeaf } from './state-log.mjs';
import { bytes, epoch, unsigned } from './types.mjs';
import { AuditAlarmKind, ManagedProtocolState, V2AuditAlarm, toWasmDecimalString } from './wasm.mjs';

export { AuditAlarmKind, V2AuditAlarm };

const internal = Symbol('V2ClientState');

function epochArgument(value) {
  return epoch(typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/u.test(value) ? BigInt(value) : value);
}

function normalizeBlobs(blobs) {
  if (!blobs) return new Map();
  const out = new Map();
  const entries = blobs instanceof Map
    ? blobs.entries()
    : (typeof blobs === 'object' && !Array.isArray(blobs) ? Object.entries(blobs) : null);
  if (!entries) {
    throw new TypeError('Expected companion blobs map or object');
  }
  for (const [k, v] of entries) {
    if (typeof v === 'string') {
      if (v.length % 2 !== 0 || /[^0-9a-f]/u.test(v)) {
        throw new Error('Expected lowercase hex');
      }
      out.set(k, hexToBytes(v));
    } else {
      out.set(k, bytes(v));
    }
  }
  return out;
}

function serializeAux(companions) {
  if (!companions || companions.aux_json === undefined || companions.aux_json === null) {
    return undefined;
  }
  return JSON.stringify(companions.aux_json);
}

function anchorDtoToJs(dto) {
  if (!dto) return null;
  return {
    origin: dto.origin,
    coordCheckpointPk: hexToBytes(dto.coordPk),
    witnesses: {
      threshold_k: String(dto.thresholdK),
      witnesses: dto.witnesses.map(w => ({ name: w.name, pub_key: w.pubKey })),
    },
  };
}

function dtoHeadsToJs(heads) {
  return heads.map(h => new TypeHead(BigInt(h.count), BigInt(h.last_seq), hexToBytes(h.chain_hash)));
}

export class V2ClientState {
  #wasm;
  #foundingSpec;

  constructor(token, wasmHandle, foundingSpec) {
    if (token !== internal) {
      throw new TypeError('Use V2ClientState.fromGenesis');
    }
    this.#wasm = wasmHandle;
    this.#foundingSpec = foundingSpec;
  }

  static fromGenesis(raw, verifyingKeys = null) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new TypeError('Expected genesis configuration object');
    }
    const genesisJson = JSON.stringify(raw);
    const handle = ManagedProtocolState.fromGenesis(genesisJson, verifyingKeys);
    return new V2ClientState(internal, handle, { genesisJson, verifyingKeys });
  }

  clone() {
    return new V2ClientState(internal, this.#wasm.clone(), this.#foundingSpec);
  }

  free() {
    this.#wasm.free();
  }

  #prepareLeafInput(leaf, rawLeaf, companions = {}) {
    const raw = rawLeaf !== undefined ? bytes(rawLeaf) : encodeStateLeaf(leaf);
    if (leaf != null && rawLeaf !== undefined && !equalBytes(encodeStateLeaf(leaf), raw)) {
      throw new Error('Leaf differs from authenticated bytes');
    }
    return {
      rawLeaf: raw,
      auxJson: serializeAux(companions),
      blobs: normalizeBlobs(companions?.blobs),
    };
  }

  applyLeaf(leaf, rawLeaf, companions = {}, verifyingKeys = null) {
    const prepared = this.#prepareLeafInput(leaf, rawLeaf, companions);
    const nextWasm = this.#wasm.applyLeaf(prepared.rawLeaf, prepared.auxJson, prepared.blobs, verifyingKeys);
    return new V2ClientState(internal, nextWasm, this.#foundingSpec);
  }

  applyLeafInPlace(leaf, rawLeaf, companions = {}, verifyingKeys = null) {
    const prepared = this.#prepareLeafInput(leaf, rawLeaf, companions);
    this.#wasm.applyLeafInPlace(prepared.rawLeaf, prepared.auxJson, prepared.blobs, verifyingKeys);
  }

  applyLeavesInPlace(items, verifyingKeys = null) {
    const prepared = Array.from(items, ({ leaf, rawLeaf, companions }) =>
      this.#prepareLeafInput(leaf, rawLeaf, companions));
    this.#wasm.applyLeavesBatchInPlace(prepared, verifyingKeys);
  }

  bootstrapCheckpointAuthority(records) {
    const serialized = Array.from(records, ({ leaf, payload, aux }) => ({
      leaf_wire_hex: bytesToHex(encodeStateLeaf(leaf)),
      payload_hex: typeof payload === 'string' ? payload : bytesToHex(bytes(payload)),
      aux_json: aux ?? null,
    }));
    return anchorDtoToJs(this.#wasm.bootstrapCheckpointAuthority(JSON.stringify(serialized)));
  }

  verifyCheckpointTransitions(entries, records) {
    const serialized = Array.from(entries, ({ leaf, rawLeaf }) => {
      const rec = records?.get(leaf.header.logSeq);
      return {
        raw_leaf_hex: bytesToHex(bytes(rawLeaf)),
        payload_hex: rec
          ? (typeof rec.payload === 'string' ? rec.payload : bytesToHex(bytes(rec.payload)))
          : undefined,
        aux_json: rec ? (rec.aux ?? null) : undefined,
      };
    });
    return anchorDtoToJs(this.#wasm.verifyCheckpointTransitions(JSON.stringify(serialized)));
  }

  rootWithSuffix(rawLeaves) {
    return hexToBytes(this.#wasm.rootWithSuffixHex(Array.from(rawLeaves, raw => bytes(raw))));
  }

  foundingState() {
    const { genesisJson, verifyingKeys } = this.#foundingSpec;
    return new V2ClientState(
      internal,
      ManagedProtocolState.fromGenesis(genesisJson, verifyingKeys),
      this.#foundingSpec,
    );
  }

  prefixRoot(size) {
    return hexToBytes(this.#wasm.prefixRootHex(toWasmDecimalString(unsigned(size), 'treeSize')));
  }

  headsAt(size) {
    const raw = this.#wasm.headsAt(toWasmDecimalString(unsigned(size), 'treeSize'));
    if (raw === null) {
      throw new RangeError('Tree size out of range');
    }
    return dtoHeadsToJs(raw);
  }

  auditFloor() {
    const v = this.#wasm.summary().audit_floor;
    return v === null ? null : BigInt(v);
  }

  witnessChangeAfter(size) {
    const seq = this.#wasm.summary().last_witness_change;
    return seq !== null && BigInt(seq) >= unsigned(size);
  }

  get migrations() {
    return new Map(
      this.#wasm.summary().migrations.map(m => [
        BigInt(m.seq),
        { origin: m.origin, coordPk: hexToBytes(m.coord_pk) },
      ]),
    );
  }

  get deploymentId() { return this.#wasm.summary().deployment_id; }
  get origin() { return this.#wasm.summary().origin; }
  get coordCheckpointPk() { return hexToBytes(this.#wasm.summary().coord_checkpoint_pk); }
  get adminSet() { return structuredClone(this.#wasm.summary().admin_set); }
  get witnesses() { return structuredClone(this.#wasm.summary().witnesses); }
  get policy() { return structuredClone(this.#wasm.summary().policy); }
  get transportMode() { return this.#wasm.summary().transport_mode; }
  get relayUrl() { return this.#wasm.summary().relay_url; }
  get gatewayDigest() { return this.#wasm.summary().gateway_digest; }
  get recoveryRootPk() { return structuredClone(this.#wasm.summary().recovery_root_pk); }
  get proofSystem() { return this.#wasm.summary().proof_system; }
  get verifyingKeyDigests() { return structuredClone(this.#wasm.summary().verifying_key_digests); }
  get treeSize() { return BigInt(this.#wasm.summary().tree_size); }
  get rootHash() { return hexToBytes(this.#wasm.summary().root_hash); }
  get typeHeads() { return dtoHeadsToJs(this.#wasm.summary().type_heads); }
  get authSeq() { return BigInt(this.#wasm.summary().auth_seq); }

  get liveEpoch() {
    const v = this.#wasm.summary().live_epoch;
    return v === null ? null : BigInt(v);
  }

  get latestEpoch() {
    const v = this.#wasm.summary().latest_epoch;
    return v === null ? null : BigInt(v);
  }

  admissionRoster(e) {
    return this.#wasm.admissionRoster(String(epochArgument(e))).map(BigInt);
  }

  get directory() { return this.#wasm.summary().directory.map(BigInt); }

  get globalBans() {
    return this.#wasm.summary().global_bans.map(([nonce, tag]) => [BigInt(nonce), BigInt(tag)]);
  }

  get claims() {
    const entries = Object.entries(this.#wasm.summary().claims).map(([seq, claim]) => [
      BigInt(seq),
      {
        epoch: BigInt(claim.epoch),
        slot: claim.slot,
        pk: claim.persona_pk,
        pkHash: bytesToHex(sha256(hexToBytes(claim.persona_pk))),
        tagNonce: BigInt(claim.ban_entry[0]),
        tag: BigInt(claim.ban_entry[1]),
        kemPubField: BigInt(claim.kem_pub_field),
        kemPubE: claim.kem_pub_e,
        wrapOwnerPkE: claim.wrap_owner_pk_e,
      },
    ]);
    return new Map(entries);
  }

  get names() {
    const entries = Object.entries(this.#wasm.summary().names).map(([seq, name]) => [
      BigInt(seq),
      {
        claimSeq: BigInt(name.claim_seq),
        epoch: BigInt(name.claim_epoch),
        digest: name.ciphertext_digest,
      },
    ]);
    return new Map(entries);
  }

  get acceptedModerators() {
    return new Map(Object.entries(this.#wasm.summary().accepted_moderators ?? {}));
  }

  get activeModerators() {
    return new Map(Object.entries(this.#wasm.summary().active_moderators));
  }

  get moderationLog() {
    return new Map(
      Object.entries(this.#wasm.summary().moderation_log).map(([seq, payload]) => [
        BigInt(seq),
        structuredClone(payload),
      ]),
    );
  }

  get gatewayConfigs() {
    return new Map(
      Object.entries(this.#wasm.summary().gateway_configs).map(([seq, config]) => [
        BigInt(seq),
        structuredClone(config),
      ]),
    );
  }

  get sealedPolls() {
    return new Map(
      Object.entries(this.#wasm.summary().sealed_polls).map(([id, votes]) => [
        id,
        structuredClone(votes),
      ]),
    );
  }

  get auditSize() {
    return this.auditFloor();
  }

  get pendingRecovery() {
    const p = this.#wasm.summary().pending_recovery;
    if (!p) return null;
    return {
      digest: p.digest,
      seq: BigInt(p.seq),
      at: BigInt(p.at),
      next: structuredClone(p.next),
      lock: BigInt(p.lock),
    };
  }

  epochRecord(e) {
    const rec = this.#wasm.epochRecord(String(epochArgument(e)));
    return {
      openSeq: BigInt(rec.open_seq),
      lifecycle: rec.lifecycle,
      opensAtSecs: BigInt(rec.opens_at_secs),
      nextOpenDeadlineSecs: BigInt(rec.next_open_deadline_secs),
      rBaseRoot: BigInt(rec.r_base_root),
      frozenBans: rec.frozen_bans.map(([nonce, tag]) => [BigInt(nonce), BigInt(tag)]),
      readTokenHash: rec.read_token_hash,
      epochKeyCommit: rec.epoch_key_commit,
      adminKeyWraps: rec.admin_key_wraps.map(({ public_key, ...rest }) => ({
        ...rest,
        publicKey: public_key,
      })),
      prevKeyWrap: rec.prev_key_wrap,
      rRoots: new Set(rec.r_roots.map(BigInt)),
      sealRoots: rec.seal_roots.map(BigInt),
      admissionTreeLeaves: rec.admission_tree_leaves.map(BigInt),
      enrollmentMembers: rec.enrollment_members.map(BigInt),
    };
  }

  readTokenWindow() {
    return this.#wasm.readTokenWindow().map(entry => ({
      epoch: BigInt(entry.epoch),
      tokenHash: entry.token_hash,
    }));
  }

  async resolveHandles(e, boardKey, nameBlobs) {
    const epStr = String(epochArgument(e));
    const bkHex = bytesToHex(bytes(boardKey, 32));
    const ctMap = normalizeBlobs(nameBlobs);
    const res = this.#wasm.resolveHandlesFromBoardKey(epStr, bkHex, ctMap);
    const owners = new Map();
    for (const [handle, owner] of Object.entries(res.owners)) {
      owners.set(handle, {
        status: owner.status,
        ownerNameSeq: BigInt(owner.owner_name_seq),
        ownerClaimSeq: BigInt(owner.owner_claim_seq),
        personaPk: hexToBytes(owner.persona_pk),
      });
    }
    const byNameLeaf = new Map();
    for (const [seq, entry] of Object.entries(res.by_name_leaf)) {
      const mapped = entry.outcome === 'valid'
        ? { status: 'valid', handle: entry.handle }
        : { status: entry.outcome };
      byNameLeaf.set(BigInt(seq), mapped);
    }
    return { owners, byNameLeaf };
  }

  verifyEpochBoardKey(e, boardKey) {
    this.#wasm.verifyEpochBoardKey(String(epochArgument(e)), bytesToHex(bytes(boardKey, 32)));
  }

  unwrapBackchainKeys(e, boardKey) {
    const rawMap = this.#wasm.unwrapBackchainKeys(String(epochArgument(e)), bytesToHex(bytes(boardKey, 32)));
    const out = new Map();
    for (const [epStr, hexKey] of Object.entries(rawMap)) {
      out.set(BigInt(epStr), hexToBytes(hexKey));
    }
    return out;
  }

  // Internal bridge accessor for sync.mjs (prefer public methods on V2ClientState).
  _verifySyncReplay(pinJson, rawCheckpoint, anchorJson, nowSecsStr, bootstrapSth) {
    return this.#wasm.verifySyncReplay(pinJson, rawCheckpoint, anchorJson, nowSecsStr, bootstrapSth);
  }

  _pinJson() {
    return this.#wasm.pinJson();
  }
}

export function readTokenWindow(state) { return state.readTokenWindow(); }
export function liveEpoch(state) { return state.liveEpoch; }
export function epochRecord(state, epochVal) { return state.epochRecord(epochVal); }
export function activeEnrollmentMembers(state, epochVal) { return state.epochRecord(epochVal).enrollmentMembers; }
export function frozenBanEntries(state, epochVal) { return state.epochRecord(epochVal).frozenBans; }
export function resolveHandles({ state, epoch: epochVal, boardKey, nameBlobs }) {
  return state.resolveHandles(epochVal, boardKey, nameBlobs);
}
