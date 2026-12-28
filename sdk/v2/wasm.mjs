import { parsePinnedWasmSha256, resolveHostNixSystem } from './wasm_pin.mjs';

export { parsePinnedWasmSha256, resolveHostNixSystem };

const ALLOWED_WASM_IMPORTS = Object.freeze([
  /^__wbg_Error_/u,
  /^__wbg___wbindgen_throw_/u,
  /^__wbindgen_init_externref_table$/u,
]);

export const STANDARD_BODY_CAP_BYTES = 32 * 1024;
export const MAX_ENROLLMENT_SEAL_RECORDS = 1024;
export const MAX_ENROLLMENT_SEAL_BLOB_BYTES =
  MAX_ENROLLMENT_SEAL_RECORDS * (STANDARD_BODY_CAP_BYTES + 1) + 1;
export const MAX_POLL_SEAL_VOTES = 1 << 16;
export const MAX_VOTE_ENCRYPTED_CHOICE_BYTES = 256;
// Matches `max_vote_record_json_bytes(ProofSystem::Bn254Groth16)` in `proxeny-core::v2::payloads`:
// 104 B keys/framing + 20 B epoch + 2×78 B field decimals + 64 B poll_id hex
// + padded base64 of 256-byte BN254 Groth16 proof (344 B) + padded base64 of 256-byte choice (344 B).
const BN254_GROTH16_PROOF_BASE64_BYTES = Math.ceil(256 / 3) * 4;
export const MAX_VOTE_RECORD_JSON_BYTES =
  104 + 20 + 78 + 78 + 64 + BN254_GROTH16_PROOF_BASE64_BYTES + Math.ceil(MAX_VOTE_ENCRYPTED_CHOICE_BYTES / 3) * 4;
export const MAX_POLL_SEAL_BLOB_BYTES =
  MAX_POLL_SEAL_VOTES * (MAX_VOTE_RECORD_JSON_BYTES + 1) + 1;
export const MAX_COMPANION_BLOB_BYTES = Math.max(
  MAX_ENROLLMENT_SEAL_BLOB_BYTES,
  MAX_POLL_SEAL_BLOB_BYTES,
);

const MAX_BLOBS_PER_LEAF = 16;
const BLOB_MAP_HEADER_BYTES = 4;
const BLOB_ENTRY_HEADER_BYTES = 32 + 4;
const MAX_RAW_LEAF_BYTES = 1024;
const MAX_AUX_JSON_BYTES = 1024 * 1024;
const MAX_BATCH_LEAVES = 512;

// Derived from the largest valid companion blob across every blob-carrying `StateLeaf` class
// (`MAX_COMPANION_BLOB_BYTES = max(PollSeal, EnrollmentSeal)`) plus binary map/batch framing
// overhead, matching `crates/proxeny-core-wasm/src/dto.rs`.
const MAX_LEAF_BLOBS_BYTES = MAX_COMPANION_BLOB_BYTES
  + BLOB_MAP_HEADER_BYTES
  + MAX_BLOBS_PER_LEAF * BLOB_ENTRY_HEADER_BYTES;
const MAX_BATCH_BYTES = MAX_LEAF_BLOBS_BYTES
  + 4
  + MAX_BATCH_LEAVES * (4 + MAX_RAW_LEAF_BYTES + 1 + 4)
  + MAX_AUX_JSON_BYTES;

export const WASM_BYTE_CAPS = Object.freeze({
  genesis: 2 * 1024 * 1024,
  vkey: 256 * 1024,
  rawLeaf: MAX_RAW_LEAF_BYTES,
  aux: MAX_AUX_JSON_BYTES,
  blobs: 8 * 1024 * 1024,
  leafBlobs: MAX_LEAF_BLOBS_BYTES,
  batch: MAX_BATCH_BYTES,
  suffixChunk: 4 * 1024 * 1024,
  handleCiphertexts: 16 * 1024 * 1024,
  checkpoint: 64 * 1024,
  tile: 512 * 1024,
  page: 1024 * 1024,
  json: 8 * 1024 * 1024,
});

const SUFFIX_CHUNK_LEAVES = 1024;
const U64_MAX = (1n << 64n) - 1n;
const CANONICAL_DECIMAL_RE = /^(?:0|[1-9][0-9]*)$/u;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;

export const AuditAlarmKind = Object.freeze({
  AuditCheckpointMismatch: 'AuditCheckpointMismatch',
  ConsistencyProofFailed: 'ConsistencyProofFailed',
  ContiguousTileReplayFailed: 'ContiguousTileReplayFailed',
  TypeHeadsStepMismatch: 'TypeHeadsStepMismatch',
  NonMonotonicAuditCheckpoint: 'NonMonotonicAuditCheckpoint',
  CheckpointKeyRollbackBelowAudit: 'CheckpointKeyRollbackBelowAudit',
  BelowCheckpointWalkFailed: 'BelowCheckpointWalkFailed',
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

export class WasmTrapResetError extends Error {
  constructor(message = 'WASM execution trapped and was reset', options) {
    super(message, options);
    this.name = 'WasmTrapResetError';
  }
}

const utf8Encoder = new TextEncoder();

export function assertWasmString(value, label = 'string', maxBytes = WASM_BYTE_CAPS.json) {
  if (typeof value !== 'string') {
    throw new TypeError(`Expected ${label} string`);
  }
  const encodedLength = value.length > maxBytes
    ? value.length
    : utf8Encoder.encode(value).byteLength;
  if (encodedLength > maxBytes) {
    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);
  }
  return value;
}

export function assertWasmOptionalString(value, label = 'optional string', maxBytes = WASM_BYTE_CAPS.json) {
  if (value === undefined) return undefined;
  if (value === null || value === '') {
    throw new TypeError(`Expected non-empty ${label} string or undefined`);
  }
  return assertWasmString(value, label, maxBytes);
}

export function assertWasmBytes(value, label = 'bytes', maxBytes = WASM_BYTE_CAPS.page) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`Expected ${label} Uint8Array`);
  }
  if (value.byteLength > maxBytes) {
    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);
  }
  return value;
}

export function toWasmDecimalString(value, label = 'integer') {
  if (typeof value === 'bigint') {
    if (value < 0n || value > U64_MAX) {
      throw new RangeError(`${label} must be in u64 range`);
    }
    return value.toString();
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer`);
    }
    return String(value);
  }
  const text = assertWasmString(value, label, 64);
  if (!CANONICAL_DECIMAL_RE.test(text) || BigInt(text) > U64_MAX) {
    throw new RangeError(`${label} must be a canonical u64 decimal string`);
  }
  return text;
}

export function verifyPinnedWasmSha256(wasmBytes, expectedHex, computeSha256Hex = null) {
  const bytes = assertWasmBytes(wasmBytes, 'wasm module bytes', 16 * 1024 * 1024);
  const expected = assertWasmString(expectedHex, 'expected WASM SHA-256', 128).trim();
  if (!SHA256_HEX_RE.test(expected)) {
    throw new RangeError('Invalid pinned WASM SHA-256 format');
  }
  const hasher = computeSha256Hex
    ?? (data => {
      const cryptoMod = globalThis.process?.getBuiltinModule?.('node:crypto');
      if (!cryptoMod) {
        throw new Error('SHA-256 verification helper unavailable in this runtime');
      }
      return cryptoMod.createHash('sha256').update(data).digest('hex');
    });
  const actual = hasher(bytes);
  if (actual !== expected) {
    throw new Error(`Pinned WASM SHA-256 mismatch: expected ${expected}, got ${actual}`);
  }
  return actual;
}

let wasmBindings = null;
let wasmModule = null;
let generation = 0;
const MAX_VKEY_CACHE_ENTRIES = 16;
const vkeyCache = new Map();

const handleRegistry = new FinalizationRegistry(entry => {
  if (entry.gen === generation && entry.handle.__wbg_ptr !== 0) {
    try {
      entry.handle.free();
    } catch {
      // Handle may already have been freed explicitly or after a trap reset.
    }
  }
});

export function verifyWasmImports(mod) {
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length < 1 || imports.length > 3) {
    throw new Error(`Unexpected WASM import count: ${imports.length}`);
  }
  for (const imp of imports) {
    if (imp.module !== './proxeny_core_wasm_bg.js' || !ALLOWED_WASM_IMPORTS.some(re => re.test(imp.name))) {
      throw new Error(`Forbidden ambient WASM import: ${imp.module}.${imp.name}`);
    }
  }
}

export function isWasmCoreInitialized() {
  return wasmBindings !== null && wasmModule !== null;
}

export function wasmGeneration() {
  return generation;
}

export function wasmCurrentMemory() {
  return wasmBindings?.currentWasmMemory?.() ?? null;
}

export function initWasmCore(bindings, wasmModuleOrBytes, { allowReinit = false } = {}) {
  if (isWasmCoreInitialized() && !allowReinit) {
    throw new Error('WASM core already initialized');
  }
  if (
    !bindings
    || typeof bindings.initSync !== 'function'
    || typeof bindings.forceInitSync !== 'function'
    || typeof bindings.WasmProtocolState !== 'function'
  ) {
    throw new TypeError('Expected generated proxeny-core-wasm bindings module');
  }
  const mod = wasmModuleOrBytes instanceof WebAssembly.Module
    ? wasmModuleOrBytes
    : new WebAssembly.Module(assertWasmBytes(
      wasmModuleOrBytes instanceof ArrayBuffer ? new Uint8Array(wasmModuleOrBytes) : wasmModuleOrBytes,
      'wasm module bytes',
      16 * 1024 * 1024,
    ));
  verifyWasmImports(mod);
  if (wasmBindings) {
    bindings.forceInitSync({ module: mod });
  } else {
    bindings.initSync({ module: mod });
  }
  wasmBindings = bindings;
  wasmModule = mod;
  generation += 1;
  vkeyCache.clear();
  return generation;
}

function recoverFromTrap() {
  if (!wasmBindings || !wasmModule) return;
  try {
    wasmBindings.forceInitSync({ module: wasmModule });
  } catch {
    // Re-init best-effort; caller will still receive the cleaned trap error.
  }
  generation += 1;
  vkeyCache.clear();
}

function requireBindings() {
  if (!wasmBindings || !wasmModule) {
    throw new Error('WASM core not initialized; call initWasmCore() first');
  }
  return wasmBindings;
}

function translateBridgeError(err) {
  if (typeof WebAssembly !== 'undefined' && err instanceof WebAssembly.RuntimeError) {
    recoverFromTrap();
    throw new WasmTrapResetError(`WASM execution trapped: ${err.message}`);
  }
  if (err instanceof Error && typeof err.message === 'string' && err.message.startsWith('{')) {
    let parsed = null;
    try {
      parsed = JSON.parse(err.message);
    } catch {
      parsed = null;
    }
    if (parsed && parsed.kind === 'alarm') {
      throw new V2AuditAlarm(parsed.alarm, parsed.evidence ?? {}, parsed.message || parsed.alarm);
    }
    if (parsed && parsed.kind === 'rejected') {
      const rejErr = new Error(parsed.message || 'Protocol rejection');
      if (Number.isInteger(parsed.status)) {
        rejErr.status = parsed.status;
      }
      throw rejErr;
    }
  }
  throw err;
}

function withWasm(fn) {
  const bindings = requireBindings();
  try {
    return fn(bindings);
  } catch (err) {
    translateBridgeError(err);
  }
}

export function getOrPrepareVkeysHandle(vkeysObj) {
  if (vkeysObj === null || vkeysObj === undefined) return null;
  if (typeof vkeysObj !== 'object' || Array.isArray(vkeysObj)) {
    throw new TypeError('Expected verifyingKeys object');
  }
  const joinStr = assertWasmString(
    typeof vkeysObj.join_gate === 'string' ? vkeysObj.join_gate : JSON.stringify(vkeysObj.join_gate),
    'join_gate vkey',
    WASM_BYTE_CAPS.vkey,
  );
  const claimStr = assertWasmString(
    typeof vkeysObj.claim_gate === 'string' ? vkeysObj.claim_gate : JSON.stringify(vkeysObj.claim_gate),
    'claim_gate vkey',
    WASM_BYTE_CAPS.vkey,
  );
  const banStr = assertWasmString(
    typeof vkeysObj.ban_chunk_gate === 'string' ? vkeysObj.ban_chunk_gate : JSON.stringify(vkeysObj.ban_chunk_gate),
    'ban_chunk_gate vkey',
    WASM_BYTE_CAPS.vkey,
  );
  const memberStr = assertWasmString(
    typeof vkeysObj.member_gate === 'string' ? vkeysObj.member_gate : JSON.stringify(vkeysObj.member_gate),
    'member_gate vkey',
    WASM_BYTE_CAPS.vkey,
  );
  const cacheKey = `${joinStr}\n${claimStr}\n${banStr}\n${memberStr}`;
  const cached = vkeyCache.get(cacheKey);
  if (cached) {
    if (cached.gen === generation && cached.handle.__wbg_ptr !== 0) {
      return cached.handle;
    }
    vkeyCache.delete(cacheKey);
  }
  return withWasm(bindings => {
    const handle = new bindings.WasmVerifyingKeys(joinStr, claimStr, banStr, memberStr);
    if (vkeyCache.size >= MAX_VKEY_CACHE_ENTRIES) {
      const oldestKey = vkeyCache.keys().next().value;
      const evicted = vkeyCache.get(oldestKey);
      vkeyCache.delete(oldestKey);
      if (evicted && evicted.gen === generation && evicted.handle.__wbg_ptr !== 0) {
        try {
          evicted.handle.free();
        } catch {
          // Ignore if already freed or invalidated by a trap reset.
        }
      }
    }
    vkeyCache.set(cacheKey, { gen: generation, handle });
    return handle;
  });
}

function digestHexTo32Bytes(hexStr, label = 'blob digest') {
  const s = assertWasmString(hexStr, label, 64);
  if (!SHA256_HEX_RE.test(s)) {
    throw new RangeError(`Invalid ${label} hex`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function collectBlobEntries(blobs) {
  if (blobs === undefined || blobs === null) {
    return [];
  }
  const rawEntries = blobs instanceof Map
    ? [...blobs.entries()]
    : (typeof blobs === 'object' && !Array.isArray(blobs) ? Object.entries(blobs) : null);
  if (!rawEntries) {
    throw new TypeError('Expected companion blobs Map or plain object');
  }
  if (rawEntries.length > MAX_BLOBS_PER_LEAF) {
    throw new RangeError(`Companion blob count exceeds ${MAX_BLOBS_PER_LEAF}`);
  }
  let totalBlobBytes = 0;
  const entries = [];
  for (const [digestHex, value] of rawEntries) {
    const digest = digestHexTo32Bytes(digestHex, 'companion blob digest');
    const bytes = assertWasmBytes(value, 'companion blob', WASM_BYTE_CAPS.leafBlobs);
    totalBlobBytes += bytes.byteLength;
    if (totalBlobBytes > WASM_BYTE_CAPS.leafBlobs) {
      throw new RangeError(`companion blobs exceed ${WASM_BYTE_CAPS.leafBlobs} byte cap`);
    }
    entries.push({ digest, bytes });
  }
  return entries;
}

export function encodeBlobsBinary(blobs) {
  const entries = collectBlobEntries(blobs);
  let totalSize = 4;
  for (const entry of entries) {
    totalSize += 32 + 4 + entry.bytes.byteLength;
  }
  if (totalSize > WASM_BYTE_CAPS.leafBlobs) {
    throw new RangeError(`blobs_bin exceeds ${WASM_BYTE_CAPS.leafBlobs} byte cap`);
  }
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setUint32(0, entries.length, true);
  let offset = 4;
  for (const entry of entries) {
    buf.set(entry.digest, offset);
    offset += 32;
    view.setUint32(offset, entry.bytes.byteLength, true);
    offset += 4;
    buf.set(entry.bytes, offset);
    offset += entry.bytes.byteLength;
  }
  return buf;
}

export function encodeBatchBinary(items) {
  if (!Array.isArray(items)) {
    throw new TypeError('Expected leaf batch array');
  }
  if (items.length > MAX_BATCH_LEAVES) {
    throw new RangeError(`Batch leaf count exceeds ${MAX_BATCH_LEAVES}`);
  }
  let totalSize = 4;
  const encodedItems = [];
  for (const item of items) {
    const rawLeaf = assertWasmBytes(item?.rawLeaf, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
    const auxStr = assertWasmOptionalString(item?.auxJson, 'auxJson', WASM_BYTE_CAPS.aux);
    const auxBytes = auxStr === undefined ? null : utf8Encoder.encode(auxStr);
    if (auxBytes && auxBytes.byteLength > WASM_BYTE_CAPS.aux) {
      throw new RangeError(`auxJson exceeds ${WASM_BYTE_CAPS.aux} byte cap`);
    }
    const blobs = collectBlobEntries(item?.blobs);
    totalSize += 4 + rawLeaf.byteLength + 1 + (auxBytes ? 4 + auxBytes.byteLength : 0) + 4;
    for (const entry of blobs) {
      totalSize += 32 + 4 + entry.bytes.byteLength;
    }
    if (totalSize > WASM_BYTE_CAPS.batch) {
      throw new RangeError(`batch_bin exceeds ${WASM_BYTE_CAPS.batch} byte cap`);
    }
    encodedItems.push({ rawLeaf, auxBytes, blobs });
  }
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setUint32(0, encodedItems.length, true);
  let offset = 4;
  for (const item of encodedItems) {
    view.setUint32(offset, item.rawLeaf.byteLength, true);
    offset += 4;
    buf.set(item.rawLeaf, offset);
    offset += item.rawLeaf.byteLength;
    if (item.auxBytes) {
      buf[offset] = 1;
      offset += 1;
      view.setUint32(offset, item.auxBytes.byteLength, true);
      offset += 4;
      buf.set(item.auxBytes, offset);
      offset += item.auxBytes.byteLength;
    } else {
      buf[offset] = 0;
      offset += 1;
    }
    view.setUint32(offset, item.blobs.length, true);
    offset += 4;
    for (const blob of item.blobs) {
      buf.set(blob.digest, offset);
      offset += 32;
      view.setUint32(offset, blob.bytes.byteLength, true);
      offset += 4;
      buf.set(blob.bytes, offset);
      offset += blob.bytes.byteLength;
    }
  }
  return buf;
}

function encodeRawLeavesChunk(rawLeaves, start, end) {
  let totalSize = 0;
  for (let i = start; i < end; i++) {
    const raw = assertWasmBytes(rawLeaves[i], 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
    totalSize += 4 + raw.byteLength;
  }
  if (totalSize > WASM_BYTE_CAPS.suffixChunk) {
    throw new RangeError(`suffixChunk exceeds ${WASM_BYTE_CAPS.suffixChunk} byte cap`);
  }
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let offset = 0;
  for (let i = start; i < end; i++) {
    const raw = rawLeaves[i];
    view.setUint32(offset, raw.byteLength, true);
    offset += 4;
    buf.set(raw, offset);
    offset += raw.byteLength;
  }
  return buf;
}

export function encodeCiphertextsBinary(nameBlobs) {
  const entries = nameBlobs instanceof Map
    ? [...nameBlobs.entries()]
    : (nameBlobs && typeof nameBlobs === 'object' && !Array.isArray(nameBlobs)
      ? Object.entries(nameBlobs)
      : null);
  if (!entries) {
    throw new TypeError('Expected nameBlobs Map or plain object');
  }
  let totalSize = 4;
  const parsed = [];
  for (const [seqKey, rawBytes] of entries) {
    const seqBig = BigInt(toWasmDecimalString(seqKey, 'name log_seq'));
    const bytes = assertWasmBytes(rawBytes, 'name ciphertext', WASM_BYTE_CAPS.page);
    totalSize += 8 + 4 + bytes.byteLength;
    if (totalSize > WASM_BYTE_CAPS.handleCiphertexts) {
      throw new RangeError(`ciphertexts exceed ${WASM_BYTE_CAPS.handleCiphertexts} byte cap`);
    }
    parsed.push({ seqBig, bytes });
  }
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setUint32(0, parsed.length, true);
  let offset = 4;
  for (const entry of parsed) {
    view.setBigUint64(offset, entry.seqBig, true);
    offset += 8;
    view.setUint32(offset, entry.bytes.byteLength, true);
    offset += 4;
    buf.set(entry.bytes, offset);
    offset += entry.bytes.byteLength;
  }
  return buf;
}

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
  }
  return value;
}

const managedStateToken = Symbol('ManagedProtocolState');

export class ManagedProtocolState {
  #handle;
  #gen;
  #summary;
  #token;

  constructor(token, handle) {
    if (token !== managedStateToken) {
      throw new TypeError('Use ManagedProtocolState.fromGenesis');
    }
    this.#handle = handle;
    this.#gen = generation;
    this.#summary = null;
    this.#token = {};
    handleRegistry.register(this, { handle, gen: this.#gen }, this.#token);
  }

  static fromGenesis(genesisJson, vkeysSpec = null) {
    const genesis = assertWasmString(genesisJson, 'genesisJson', WASM_BYTE_CAPS.genesis);
    const vkHandle = vkeysSpec === null || vkeysSpec === undefined
      ? null
      : getOrPrepareVkeysHandle(vkeysSpec);
    return withWasm(bindings => {
      const handle = vkHandle
        ? new bindings.WasmProtocolState(genesis, vkHandle)
        : bindings.WasmProtocolState.from_genesis_only(genesis);
      return new ManagedProtocolState(managedStateToken, handle);
    });
  }

  #ensureLiveHandle() {
    if (!this.#handle) {
      throw new Error('Protocol state handle was freed');
    }
    if (this.#gen !== generation) {
      throw new WasmTrapResetError('WASM instance reset after trap; re-sync from persisted pin');
    }
    return this.#handle;
  }

  clone() {
    const base = this.#ensureLiveHandle();
    return withWasm(() => new ManagedProtocolState(managedStateToken, base.clone_state()));
  }

  applyLeafInPlace(rawLeaf, auxJson, blobs, vkeysSpec = null) {
    const raw = assertWasmBytes(rawLeaf, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
    const auxStr = assertWasmOptionalString(auxJson, 'auxJson', WASM_BYTE_CAPS.aux);
    const blobsBin = encodeBlobsBinary(blobs);
    const suppliedVkHandle = vkeysSpec === null || vkeysSpec === undefined
      ? null
      : getOrPrepareVkeysHandle(vkeysSpec);
    const handle = this.#ensureLiveHandle();
    withWasm(() => {
      if (suppliedVkHandle) {
        handle.bind_replay_verifying_keys(suppliedVkHandle);
      }
      handle.apply_leaf_bin(raw, auxStr, blobsBin);
    });
    this.#summary = null;
  }

  applyLeavesBatchInPlace(items, vkeysSpec = null) {
    const batchBin = encodeBatchBinary(items);
    const suppliedVkHandle = vkeysSpec === null || vkeysSpec === undefined
      ? null
      : getOrPrepareVkeysHandle(vkeysSpec);
    const handle = this.#ensureLiveHandle();
    withWasm(() => {
      if (suppliedVkHandle) {
        handle.bind_replay_verifying_keys(suppliedVkHandle);
      }
      handle.apply_leaves_batch_bin(batchBin);
    });
    this.#summary = null;
  }

  applyLeaf(rawLeaf, auxJson, blobs, vkeysSpec = null) {
    const raw = assertWasmBytes(rawLeaf, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
    const auxStr = assertWasmOptionalString(auxJson, 'auxJson', WASM_BYTE_CAPS.aux);
    const blobsBin = encodeBlobsBinary(blobs);
    const suppliedVkHandle = vkeysSpec === null || vkeysSpec === undefined
      ? null
      : getOrPrepareVkeysHandle(vkeysSpec);
    const base = this.#ensureLiveHandle();
    return withWasm(() => {
      const next = base.clone_state();
      const createdGen = generation;
      try {
        if (suppliedVkHandle) {
          next.bind_replay_verifying_keys(suppliedVkHandle);
        }
        next.apply_leaf_bin(raw, auxStr, blobsBin);
      } catch (err) {
        if (createdGen === generation && next.__wbg_ptr !== 0) {
          try {
            next.free();
          } catch {
            // Already invalidated if a trap triggered reset.
          }
        }
        throw err;
      }
      return new ManagedProtocolState(managedStateToken, next);
    });
  }

  summary() {
    const handle = this.#ensureLiveHandle();
    if (!this.#summary) {
      this.#summary = deepFreeze(JSON.parse(withWasm(() => handle.summary_json())));
    }
    return this.#summary;
  }

  pinJson() {
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.pin_json()));
  }

  prefixRootHex(sizeStr) {
    const size = toWasmDecimalString(sizeStr, 'tree_size');
    const handle = this.#ensureLiveHandle();
    return withWasm(() => handle.prefix_root_hex(size));
  }

  headsAt(sizeStr) {
    const size = toWasmDecimalString(sizeStr, 'tree_size');
    const handle = this.#ensureLiveHandle();
    const raw = withWasm(() => handle.heads_at_json(size));
    return raw == null ? null : JSON.parse(raw);
  }

  epochRecord(epochStr) {
    const epoch = toWasmDecimalString(epochStr, 'epoch');
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.epoch_record_json(epoch)));
  }

  readTokenWindow() {
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.read_token_window_json()));
  }

  admissionRoster(epochStr) {
    const epoch = toWasmDecimalString(epochStr, 'epoch');
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.admission_roster_json(epoch)));
  }

  rootWithSuffixHex(rawLeaves) {
    if (!Array.isArray(rawLeaves)) {
      throw new TypeError('Expected rawLeaves array');
    }
    const handle = this.#ensureLiveHandle();
    const builder = withWasm(() => handle.suffix_root_builder());
    const builderGen = generation;
    try {
      for (let i = 0; i < rawLeaves.length; i += SUFFIX_CHUNK_LEAVES) {
        const end = Math.min(i + SUFFIX_CHUNK_LEAVES, rawLeaves.length);
        const chunk = encodeRawLeavesChunk(rawLeaves, i, end);
        withWasm(() => builder.push_leaves_framed(chunk));
      }
      return withWasm(() => builder.root_hex());
    } finally {
      if (builderGen === generation && builder.__wbg_ptr !== 0) {
        try {
          builder.free();
        } catch {
          // Ignore if already invalidated by trap reset.
        }
      }
    }
  }

  bootstrapCheckpointAuthority(recordsJson) {
    const records = assertWasmString(recordsJson, 'recordsJson', WASM_BYTE_CAPS.json);
    const handle = this.#ensureLiveHandle();
    const out = withWasm(() => handle.bootstrap_checkpoint_authority_json(records));
    return out === 'null' ? null : JSON.parse(out);
  }

  verifyCheckpointTransitions(entriesJson) {
    const entries = assertWasmString(entriesJson, 'entriesJson', WASM_BYTE_CAPS.json);
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.verify_checkpoint_transitions_json(entries)));
  }

  verifySyncReplay(pinJson, rawCheckpoint, anchorJson, nowSecsStr, bootstrapSth) {
    const pin = assertWasmString(pinJson, 'pinJson', WASM_BYTE_CAPS.json);
    const cp = assertWasmString(rawCheckpoint, 'rawCheckpoint', WASM_BYTE_CAPS.checkpoint);
    const anchor = assertWasmString(anchorJson, 'anchorJson', WASM_BYTE_CAPS.json);
    const now = toWasmDecimalString(nowSecsStr, 'nowSecs');
    const boot = bootstrapSth == null
      ? undefined
      : assertWasmString(bootstrapSth, 'bootstrapSth', WASM_BYTE_CAPS.checkpoint);
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.verify_sync_replay_json(pin, cp, anchor, now, boot)));
  }

  resolveHandles(ciphertextsJson, keysJson) {
    const cts = assertWasmString(ciphertextsJson, 'ciphertextsJson', WASM_BYTE_CAPS.blobs);
    const keys = assertWasmString(keysJson, 'keysJson', WASM_BYTE_CAPS.json);
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.resolve_handles_json(cts, keys)));
  }

  resolveHandlesFromBoardKey(epochStr, boardKeyHex, nameBlobs) {
    const ep = toWasmDecimalString(epochStr, 'epoch');
    const key = assertWasmString(boardKeyHex, 'boardKeyHex', 128);
    const ctsBin = encodeCiphertextsBinary(nameBlobs);
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.resolve_handles_from_board_key_bin(ep, key, ctsBin)));
  }

  verifyEpochBoardKey(epochStr, boardKeyHex) {
    const ep = toWasmDecimalString(epochStr, 'epoch');
    const key = assertWasmString(boardKeyHex, 'boardKeyHex', 128);
    const handle = this.#ensureLiveHandle();
    return withWasm(() => handle.verify_epoch_board_key(ep, key));
  }

  unwrapBackchainKeys(epochStr, boardKeyHex) {
    const ep = toWasmDecimalString(epochStr, 'epoch');
    const key = assertWasmString(boardKeyHex, 'boardKeyHex', 128);
    const handle = this.#ensureLiveHandle();
    return JSON.parse(withWasm(() => handle.unwrap_backchain_keys_json(ep, key)));
  }

  free() {
    if (this.#handle) {
      try {
        handleRegistry.unregister(this.#token);
      } catch {
        // Ignore cleanup failures.
      }
      if (this.#gen === generation && this.#handle.__wbg_ptr !== 0) {
        try {
          this.#handle.free();
        } catch {
          // Ignore double-free / trap cleanup.
        }
      }
      this.#handle = null;
      this.#summary = null;
    }
  }
}

export function wasmCanonicalJson(inputJson) {
  const s = assertWasmString(inputJson, 'json', WASM_BYTE_CAPS.json);
  return withWasm(b => b.canonical_json(s));
}

export function wasmNormalizeHandle(raw) {
  const s = assertWasmString(raw, 'handle', 256);
  return withWasm(b => b.normalize_handle(s));
}

export function wasmValidateHandle(raw) {
  const s = assertWasmString(raw, 'handle', 256);
  return withWasm(b => b.validate_handle(s));
}

export function wasmDecodeStateLeaf(raw) {
  const bytes = assertWasmBytes(raw, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
  return JSON.parse(withWasm(b => b.decode_state_leaf_json(bytes)));
}

export function wasmEncodeStateLeaf(leafJson) {
  const s = assertWasmString(leafJson, 'leafJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.encode_state_leaf(s));
}

export function wasmStateLeafHashHex(raw) {
  const bytes = assertWasmBytes(raw, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
  return withWasm(b => b.state_leaf_hash_hex(bytes));
}

export function wasmStepTypeHeads(headsJson, rawLeaf) {
  const heads = assertWasmString(headsJson, 'headsJson', WASM_BYTE_CAPS.json);
  const bytes = assertWasmBytes(rawLeaf, 'rawLeaf', WASM_BYTE_CAPS.rawLeaf);
  return JSON.parse(withWasm(b => b.step_type_heads_json(heads, bytes)));
}

export function wasmVerifyAdjacentStep(prevRaw, nextRaw) {
  const prev = assertWasmBytes(prevRaw, 'prevRaw', WASM_BYTE_CAPS.rawLeaf);
  const next = assertWasmBytes(nextRaw, 'nextRaw', WASM_BYTE_CAPS.rawLeaf);
  return withWasm(b => b.verify_adjacent_step_wasm(prev, next));
}

export function wasmParseHashTile(tile) {
  const bytes = assertWasmBytes(tile, 'hashTile', WASM_BYTE_CAPS.tile);
  return JSON.parse(withWasm(b => b.parse_hash_tile_json(bytes)));
}

export function wasmParseDataTile(tile) {
  const bytes = assertWasmBytes(tile, 'dataTile', WASM_BYTE_CAPS.tile);
  return JSON.parse(withWasm(b => b.parse_data_tile_json(bytes)));
}

export function wasmVerifyCheckpoint(rawNote, origin, coordPkHex, witnessesJson) {
  const note = assertWasmString(rawNote, 'rawNote', WASM_BYTE_CAPS.checkpoint);
  const orig = assertWasmString(origin, 'origin', 1024);
  const pk = assertWasmString(coordPkHex, 'coordPkHex', 128);
  const wit = assertWasmString(witnessesJson, 'witnessesJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.verify_checkpoint_json(note, orig, pk, wit)));
}

export function wasmVerifyConsistency(oldSizeStr, oldRootHex, newSizeStr, newRootHex, proofJson) {
  const oSize = toWasmDecimalString(oldSizeStr, 'oldSize');
  const oRoot = assertWasmString(oldRootHex, 'oldRootHex', 128);
  const nSize = toWasmDecimalString(newSizeStr, 'newSize');
  const nRoot = assertWasmString(newRootHex, 'newRootHex', 128);
  const proof = assertWasmString(proofJson, 'proofHexJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.verify_consistency(oSize, oRoot, nSize, nRoot, proof));
}

export function wasmVerifyInclusion(leafHashHex, indexStr, sizeStr, rootHex, proofJson) {
  const leaf = assertWasmString(leafHashHex, 'leafHashHex', 128);
  const idx = toWasmDecimalString(indexStr, 'leafIndex');
  const size = toWasmDecimalString(sizeStr, 'treeSize');
  const root = assertWasmString(rootHex, 'rootHex', 128);
  const proof = assertWasmString(proofJson, 'proofHexJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.verify_inclusion(leaf, idx, size, root, proof));
}

export function wasmRfc6962RootHex(leafHashesJson) {
  const json = assertWasmString(leafHashesJson, 'leafHashesJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.rfc6962_root_hex(json));
}

export function wasmTilePath(levelStr, indexStr, partialWidthStr) {
  const lvl = toWasmDecimalString(levelStr, 'level');
  const idx = toWasmDecimalString(indexStr, 'index');
  const width = partialWidthStr == null
    ? undefined
    : toWasmDecimalString(partialWidthStr, 'partialWidth');
  return withWasm(b => b.tile_path_wasm(lvl, idx, width));
}

export function wasmParseTilePath(pathStr) {
  const path = assertWasmString(pathStr, 'tilePath', 1024);
  return JSON.parse(withWasm(b => b.parse_tile_path_json(path)));
}

export function wasmPackPaddedJsonPage(itemsJson) {
  const s = assertWasmString(itemsJson, 'itemsJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.pack_padded_json_page_wasm(s));
}

export function wasmPackPaddedJsonPageIndexed(pageIndexStr, totalPagesStr, itemsJson) {
  const idx = toWasmDecimalString(pageIndexStr, 'pageIndex');
  const total = toWasmDecimalString(totalPagesStr, 'totalPages');
  const s = assertWasmString(itemsJson, 'itemsJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.pack_padded_json_page_indexed_wasm(idx, total, s));
}

export function wasmPackPaddedJsonPagesHex(itemsJson) {
  const s = assertWasmString(itemsJson, 'itemsJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.pack_padded_json_pages_hex_json(s)));
}

export function wasmUnpackPaddedJsonPage(pageBytes) {
  const bytes = assertWasmBytes(pageBytes, 'page', WASM_BYTE_CAPS.page);
  return JSON.parse(withWasm(b => b.unpack_padded_json_page_wasm(bytes)));
}

export function wasmPackPaddedWrapPagesHex(epochStr, recordsJson) {
  const ep = toWasmDecimalString(epochStr, 'epoch');
  const s = assertWasmString(recordsJson, 'recordsJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.pack_padded_wrap_pages_hex_json(ep, s)));
}

export function wasmUnpackPaddedWrapPage(pageBytes) {
  const bytes = assertWasmBytes(pageBytes, 'page', WASM_BYTE_CAPS.page);
  return JSON.parse(withWasm(b => b.unpack_padded_wrap_page_json(bytes)));
}

export function wasmUnpackWrapPageEnvelope(pageBytes) {
  const bytes = assertWasmBytes(pageBytes, 'page', WASM_BYTE_CAPS.page);
  return JSON.parse(withWasm(b => b.unpack_padded_wrap_page_envelope_json(bytes)));
}

export function wasmValidateWrapRecord(recordJson, epochStr) {
  const s = assertWasmString(recordJson, 'recordJson', WASM_BYTE_CAPS.json);
  const ep = toWasmDecimalString(epochStr, 'epoch');
  return withWasm(b => b.validate_wrap_record_wasm(s, ep));
}

export function wasmPackPaddedBitmapBucket(inputJson) {
  const s = assertWasmString(inputJson, 'inputJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.pack_padded_bitmap_bucket_wasm(s));
}

export function wasmUnpackPaddedBitmapBucket(bucketBytes) {
  const bytes = assertWasmBytes(bucketBytes, 'bucket', WASM_BYTE_CAPS.page);
  return JSON.parse(withWasm(b => b.unpack_padded_bitmap_bucket_wasm(bytes)));
}

export function wasmVerifyPowSubmission(subJson, deploymentId, epochStr, scopeJson, reqBitsStr, nowSecsStr) {
  const sub = assertWasmString(subJson, 'submissionJson', WASM_BYTE_CAPS.json);
  const dep = assertWasmString(deploymentId, 'deploymentId', 256);
  const ep = toWasmDecimalString(epochStr, 'epoch');
  const scope = assertWasmString(scopeJson, 'scopeJson', 128);
  const bits = toWasmDecimalString(reqBitsStr, 'requiredBits');
  const now = toWasmDecimalString(nowSecsStr, 'nowSecs');
  return JSON.parse(withWasm(b => b.verify_pow_submission_wasm(sub, dep, ep, scope, bits, now)));
}

export function wasmSolvePow(templateJson) {
  const tpl = assertWasmString(templateJson, 'powTemplateJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.solve_pow_wasm(tpl)));
}

export function wasmVerifyEd25519Strict(pkHex, msgBytes, sigHex) {
  const pk = assertWasmString(pkHex, 'pkHex', 128);
  const msg = assertWasmBytes(msgBytes, 'msg', WASM_BYTE_CAPS.json);
  const sig = assertWasmString(sigHex, 'sigHex', 256);
  return withWasm(b => b.verify_ed25519_strict(pk, msg, sig));
}

export function wasmVerifyEd25519StrictValueJson(pkHex, valueJson, sigHex) {
  const pk = assertWasmString(pkHex, 'pkHex', 128);
  const val = assertWasmString(valueJson, 'valueJson', WASM_BYTE_CAPS.json);
  const sig = assertWasmString(sigHex, 'sigHex', 256);
  return withWasm(b => b.verify_ed25519_strict_value_json(pk, val, sig));
}

export function wasmVerifyHybridValueJson(pkJson, valueJson, sigJson) {
  const pk = assertWasmString(pkJson, 'pkJson', WASM_BYTE_CAPS.json);
  const val = assertWasmString(valueJson, 'valueJson', WASM_BYTE_CAPS.json);
  const sig = assertWasmString(sigJson, 'sigJson', WASM_BYTE_CAPS.json);
  return withWasm(b => b.verify_hybrid_value_json(pk, val, sig));
}

export function wasmIsValidEd25519Pubkey(pkHex) {
  const pk = assertWasmString(pkHex, 'pkHex', 128);
  return withWasm(b => b.is_valid_ed25519_pubkey(pk));
}

export function wasmParseClientSyncPin(pinJson) {
  const s = assertWasmString(pinJson, 'pinJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.parse_client_sync_pin_json(s)));
}

export function wasmVerifyCheckpointEd25519Sig(name, pkHex, bodyText, sigLine) {
  const n = assertWasmString(name, 'name', 1024);
  const pk = assertWasmString(pkHex, 'pkHex', 128);
  const body = assertWasmString(bodyText, 'bodyText', WASM_BYTE_CAPS.checkpoint);
  const line = assertWasmString(sigLine, 'sigLine', WASM_BYTE_CAPS.checkpoint);
  return withWasm(b => b.verify_checkpoint_ed25519_sig(n, pk, body, line));
}

export function wasmVerifyCosignatureV1Sig(name, pkHex, bodyText, sigLine) {
  const n = assertWasmString(name, 'name', 1024);
  const pk = assertWasmString(pkHex, 'pkHex', 128);
  const body = assertWasmString(bodyText, 'bodyText', WASM_BYTE_CAPS.checkpoint);
  const line = assertWasmString(sigLine, 'sigLine', WASM_BYTE_CAPS.checkpoint);
  const out = withWasm(b => b.verify_cosignature_v1_sig(n, pk, body, line));
  return out === 'null' ? null : out;
}

export function wasmParseSignedNote(rawNote) {
  const note = assertWasmString(rawNote, 'rawNote', WASM_BYTE_CAPS.checkpoint);
  return JSON.parse(withWasm(b => b.parse_signed_note_json(note)));
}

export function wasmFormatSignedNote(noteJson) {
  const s = assertWasmString(noteJson, 'noteJson', WASM_BYTE_CAPS.checkpoint);
  return withWasm(b => b.format_signed_note_wasm(s));
}

export function wasmParseCheckpointBody(bodyText) {
  const body = assertWasmString(bodyText, 'checkpointBody', WASM_BYTE_CAPS.checkpoint);
  return JSON.parse(withWasm(b => b.parse_checkpoint_body_json(body)));
}

export function wasmAuthenticateCheckpointHead(rawNote, currentAnchorJson, trustedAnchorJson) {
  const note = assertWasmString(rawNote, 'rawNote', WASM_BYTE_CAPS.checkpoint);
  const cur = assertWasmString(currentAnchorJson, 'currentAnchorJson', WASM_BYTE_CAPS.json);
  const trusted = assertWasmString(trustedAnchorJson, 'trustedAnchorJson', WASM_BYTE_CAPS.json);
  return JSON.parse(withWasm(b => b.authenticate_checkpoint_head_json(note, cur, trusted)));
}

export function wasmDerivePersonaSeed(entropyBytes, deploymentId, epochStr, slot) {
  const ent = assertWasmBytes(entropyBytes, 'entropy', 16);
  if (ent.length !== 16) {
    throw new RangeError('Expected 16-byte entropy');
  }
  const dep = assertWasmString(deploymentId, 'deploymentId', 256);
  const ep = toWasmDecimalString(epochStr, 'epoch');
  const slotNum = Number(slot);
  if (!Number.isSafeInteger(slotNum) || (slotNum !== 0 && slotNum !== 1)) {
    throw new Error('Persona slot must be 0 or 1');
  }
  return withWasm(b => b.derive_persona_seed_wasm(ent, dep, ep, slotNum));
}

const isNodeRuntime = typeof globalThis.process?.getBuiltinModule === 'function'
  && Boolean(globalThis.process?.versions?.node);

if (isNodeRuntime && !isWasmCoreInitialized()) {
  const fs = globalThis.process.getBuiltinModule('node:fs');
  const path = globalThis.process.getBuiltinModule('node:path');
  const url = globalThis.process.getBuiltinModule('node:url');
  const root = path.resolve(new URL('../..', import.meta.url).pathname);
  const targetDir = globalThis.process.env.CARGO_TARGET_DIR
    ? path.resolve(root, globalThis.process.env.CARGO_TARGET_DIR)
    : path.resolve(root, 'target');
  const pkgDir = globalThis.process.env.PROXENY_WASM_PKG_DIR
    ? path.resolve(globalThis.process.env.PROXENY_WASM_PKG_DIR)
    : path.resolve(targetDir, 'wasm-pkg');
  const bindingsPath = path.join(pkgDir, 'proxeny_core_wasm.js');
  const wasmPath = path.join(pkgDir, 'proxeny_core_wasm_bg.wasm');
  if (fs.existsSync(bindingsPath) && fs.existsSync(wasmPath)) {
    const [bindings, wasmBytes] = await Promise.all([
      import(url.pathToFileURL(bindingsPath).href),
      fs.promises.readFile(wasmPath),
    ]);
    if (globalThis.process.env.PROXENY_ALLOW_UNPINNED_WASM !== '1') {
      const pinPath = path.join(root, 'nix', 'wasm-core.sha256');
      const expectedHex = globalThis.process.env.PROXENY_EXPECTED_WASM_SHA256
        ? globalThis.process.env.PROXENY_EXPECTED_WASM_SHA256.trim()
        : parsePinnedWasmSha256(fs.readFileSync(pinPath, 'utf8'), {
          hostSystem: resolveHostNixSystem(globalThis.process),
        });
      verifyPinnedWasmSha256(wasmBytes, expectedHex);
    }
    initWasmCore(bindings, wasmBytes);
  }
}
