#![warn(clippy::pedantic, clippy::nursery)]

mod dto;

use std::sync::Arc;

use dto::{
    BridgeError, ClientSyncPinDto, canonicalize_json_str, deserialize_json,
    normalize_or_validate_handle, pack_padded_bitmap_bucket_json, pack_padded_json_page_from_str,
    pack_padded_wrap_pages_to_vec, parse_blobs_map, parse_decimal_u8, parse_decimal_u16,
    parse_decimal_u64, parse_ed25519_pk_hex, parse_ed25519_sig_hex, parse_fixed_hex,
    parse_genesis_json, parse_hash_tile_to_json, parse_hex_digest_list,
    parse_name_ciphertexts_json, parse_optional_aux, parse_persona_log_keys_json, parse_sha256_hex,
    parse_signed_note_checked, parse_state_leaf_json, parse_trust_anchor_json, parse_vkeys_json,
    resolved_handles_to_json, serialize_json, state_leaf_to_json, state_summary_to_json,
    type_heads_to_dto, unpack_padded_bitmap_bucket_to_json, unpack_padded_json_page_to_json,
    unpack_padded_wrap_page_to_json, verify_checkpoint_to_json, verify_pow_json,
};
use proxeny_core::v2::{
    audit::{resolve_handles, verify_client_sync_replay},
    crypto::{verify_ed25519_strict_bytes, verify_ed25519_strict_value},
    groth16::PreparedV2VerifyingKeys,
    payloads::{HybridPubKey, HybridSignature},
    state::{TimeCheck, V2ProtocolState},
    state_log::{
        decode_state_leaf, encode_state_leaf as core_encode_state_leaf, parse_data_tile,
        state_leaf_hash,
    },
    tlog::{
        parse_tile_path as core_parse_tile_path, rfc6962_merkle_root, tile_path as core_tile_path,
        verify_consistency as core_verify_consistency, verify_inclusion as core_verify_inclusion,
    },
};
use serde::Serialize;
use serde_json::Value;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn to_js_err(err: &BridgeError) -> JsError {
    JsError::new(&err.to_json())
}

/// Opaque prepared Groth16 verifying keys held inside WASM memory.
#[wasm_bindgen]
pub struct WasmVerifyingKeys {
    inner: Arc<PreparedV2VerifyingKeys>,
}

impl WasmVerifyingKeys {
    /// Parses snarkjs verifying key JSON documents in pure Rust.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if any key JSON or curve/protocol is invalid.
    pub fn from_json_strs(
        join_json: &str,
        claim_json: &str,
        ban_chunk_json: &str,
    ) -> Result<Self, BridgeError> {
        Ok(Self {
            inner: Arc::new(parse_vkeys_json(join_json, claim_json, ban_chunk_json)?),
        })
    }

    /// Serializes the three canonical SHA-256 digests of the verifying keys as a JSON array.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if JSON serialization fails.
    pub fn digests_to_json(&self) -> Result<String, BridgeError> {
        let hexes: Vec<String> = self
            .inner
            .digests()
            .into_iter()
            .map(|d| d.to_hex())
            .collect();
        serialize_json(&hexes)
    }
}

#[wasm_bindgen]
impl WasmVerifyingKeys {
    /// Parses the three snarkjs Groth16 verifying keys (`join_gate`, `claim_gate`, `ban_chunk_gate`).
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[wasm_bindgen(constructor)]
    pub fn new(join_json: &str, claim_json: &str, ban_chunk_json: &str) -> Result<Self, JsError> {
        Self::from_json_strs(join_json, claim_json, ban_chunk_json).map_err(|e| to_js_err(&e))
    }

    /// Returns a JSON array of the three verifying-key SHA-256 hex digests.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn digests_json(&self) -> Result<String, JsError> {
        self.digests_to_json().map_err(|e| to_js_err(&e))
    }
}

/// Opaque verified `V2ProtocolState` handle backed directly by `proxeny_core`.
#[wasm_bindgen]
pub struct WasmProtocolState {
    inner: V2ProtocolState,
    vkeys: Arc<PreparedV2VerifyingKeys>,
}

impl WasmProtocolState {
    /// Constructs a new protocol state from `GenesisConfig` JSON and binds verifying keys at genesis.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if the genesis configuration or verifying-key pins are invalid.
    pub fn from_genesis_json_str(
        genesis_json: &str,
        vkeys: &WasmVerifyingKeys,
    ) -> Result<Self, BridgeError> {
        let genesis = parse_genesis_json(genesis_json)?;
        let mut inner = V2ProtocolState::new(genesis)?;
        inner.bind_verifying_keys(&vkeys.inner)?;
        Ok(Self {
            inner,
            vkeys: Arc::clone(&vkeys.inner),
        })
    }

    /// Applies one serialized state leaf with its companion blobs and detached aux evidence.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` (`alarm` or `rejected`) without mutating state.
    pub fn apply_leaf_raw(
        &mut self,
        raw_leaf: &[u8],
        aux_json: Option<&str>,
        blobs_json: &str,
    ) -> Result<(), BridgeError> {
        let blobs = parse_blobs_map(blobs_json)?;
        let aux = parse_optional_aux(aux_json)?;
        self.inner.apply_wire(
            raw_leaf,
            &blobs,
            &aux,
            TimeCheck::HistoricalReplay,
            &self.vkeys.as_v2_keys(),
        )?;
        Ok(())
    }

    /// Authenticates this full replay against `pin_json`, `raw_checkpoint`, `anchor_json`, and optional `bootstrap_sth`.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` (`alarm` or `rejected`) on any verification failure.
    pub fn verify_sync_replay_str(
        &self,
        pin_json: &str,
        raw_checkpoint: &str,
        anchor_json: &str,
        now_secs: &str,
        bootstrap_sth: Option<&str>,
    ) -> Result<String, BridgeError> {
        let pin_dto: ClientSyncPinDto = deserialize_json(pin_json)?;
        let pin = pin_dto.into_core()?;
        let note = parse_signed_note_checked(raw_checkpoint)?;
        let anchor = parse_trust_anchor_json(anchor_json)?;
        let now = parse_decimal_u64(now_secs, "now_secs")?;
        let bootstrap = bootstrap_sth.map(parse_signed_note_checked).transpose()?;
        let updated =
            verify_client_sync_replay(&pin, &self.inner, &note, &anchor, now, bootstrap.as_ref())?;
        serialize_json(&ClientSyncPinDto::from_core(&updated))
    }

    /// Resolves handles across all committed `PersonaName` leaves and zeroizes decrypted key buffers.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if keys are missing or ciphertext digests mismatch.
    pub fn resolve_handles_str(
        &self,
        name_ciphertexts_json: &str,
        persona_log_keys_json: &str,
    ) -> Result<String, BridgeError> {
        let ciphertexts = parse_name_ciphertexts_json(name_ciphertexts_json)?;
        let mut keys = parse_persona_log_keys_json(persona_log_keys_json)?;
        let res = resolve_handles(&self.inner, &ciphertexts, &keys);
        for key in keys.values_mut() {
            key.zeroize();
        }
        let resolved = res?;
        resolved_handles_to_json(&resolved)
    }
}

#[wasm_bindgen]
impl WasmProtocolState {
    /// Initializes protocol state from a `GenesisConfig` JSON string and binds `vkeys`.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[wasm_bindgen(constructor)]
    pub fn new(genesis_json: &str, vkeys: &WasmVerifyingKeys) -> Result<Self, JsError> {
        Self::from_genesis_json_str(genesis_json, vkeys).map_err(|e| to_js_err(&e))
    }

    /// Clones this protocol state into an independent handle sharing the immutable prepared keys.
    #[must_use]
    pub fn clone_state(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            vkeys: Arc::clone(&self.vkeys),
        }
    }

    /// Applies one raw binary state leaf, optional `aux_json`, and a JSON object mapping digest hex to blob hex.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "wasm-bindgen requires owned Option<String> across the JS ABI"
    )]
    pub fn apply_leaf(
        &mut self,
        raw_leaf: &[u8],
        aux_json: Option<String>,
        blobs_json: &str,
    ) -> Result<(), JsError> {
        self.apply_leaf_raw(raw_leaf, aux_json.as_deref(), blobs_json)
            .map_err(|e| to_js_err(&e))
    }

    /// Serializes a read-only summary snapshot of the current protocol state as JSON.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn summary_json(&self) -> Result<String, JsError> {
        state_summary_to_json(&self.inner).map_err(|e| to_js_err(&e))
    }

    /// Computes the RFC 6962 prefix root hex for canonical decimal `size` leaves in the replayed log.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn prefix_root_hex(&self, size: &str) -> Result<String, JsError> {
        let n = parse_decimal_u64(size, "tree_size").map_err(|e| to_js_err(&e))?;
        self.inner
            .prefix_root(n)
            .map(|d| d.to_hex())
            .map_err(|rej| to_js_err(&BridgeError::from(rej)))
    }

    /// Returns the serialized `[TypeHead; 10]` snapshot at canonical decimal `size`, or `None` if out of range.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn heads_at_json(&self, size: &str) -> Result<Option<String>, JsError> {
        let n = parse_decimal_u64(size, "tree_size").map_err(|e| to_js_err(&e))?;
        self.inner
            .heads_at(n)
            .map(|heads| serialize_json(&type_heads_to_dto(&heads)))
            .transpose()
            .map_err(|e| to_js_err(&e))
    }

    /// Verifies this replayed state against the pinned checkpoint, trust anchor, freshness deadline, and optional bootstrap STH.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "wasm-bindgen requires owned Option<String> across the JS ABI"
    )]
    pub fn verify_sync_replay_json(
        &self,
        pin_json: &str,
        raw_checkpoint: &str,
        anchor_json: &str,
        now_secs: &str,
        bootstrap_sth: Option<String>,
    ) -> Result<String, JsError> {
        self.verify_sync_replay_str(
            pin_json,
            raw_checkpoint,
            anchor_json,
            now_secs,
            bootstrap_sth.as_deref(),
        )
        .map_err(|e| to_js_err(&e))
    }

    /// Resolves handles across all committed `PersonaName` leaves using JSON maps of ciphertexts and epoch keys.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn resolve_handles_json(
        &self,
        name_ciphertexts_json: &str,
        persona_log_keys_json: &str,
    ) -> Result<String, JsError> {
        self.resolve_handles_str(name_ciphertexts_json, persona_log_keys_json)
            .map_err(|e| to_js_err(&e))
    }
}

/// Canonicalizes a JSON string according to v2 UTF-8 key-order rules.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn canonical_json(input: &str) -> Result<String, JsError> {
    canonicalize_json_str(input).map_err(|e| to_js_err(&e))
}

/// Decodes a binary state leaf and returns its DTO JSON representation.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn decode_state_leaf_json(raw: &[u8]) -> Result<String, JsError> {
    let leaf = decode_state_leaf(raw).map_err(|r| to_js_err(&BridgeError::from(r)))?;
    state_leaf_to_json(&leaf).map_err(|e| to_js_err(&e))
}

/// Encodes a state leaf DTO JSON string back into canonical fixed-width wire bytes.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn encode_state_leaf(leaf_json: &str) -> Result<Vec<u8>, JsError> {
    let leaf = parse_state_leaf_json(leaf_json).map_err(|e| to_js_err(&e))?;
    Ok(core_encode_state_leaf(&leaf))
}

/// Computes the RFC 6962 leaf hash (`0x00 || raw`) as lowercase hex after decoding validation.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn state_leaf_hash_hex(raw: &[u8]) -> Result<String, JsError> {
    let leaf = decode_state_leaf(raw).map_err(|r| to_js_err(&BridgeError::from(r)))?;
    Ok(state_leaf_hash(&leaf).to_hex())
}

/// Parses a C2SP hash tile (`1..=256` 32-byte hashes) into a JSON array of lowercase hex strings.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn parse_hash_tile_json(tile: &[u8]) -> Result<String, JsError> {
    parse_hash_tile_to_json(tile).map_err(|e| to_js_err(&e))
}

/// Parses a C2SP class-framed data tile (`1..=256` leaves) into a JSON array of `{ raw_hex, leaf_hash_hex, leaf }` objects.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn parse_data_tile_json(tile: &[u8]) -> Result<String, JsError> {
    #[derive(Serialize)]
    struct DataTileEntryDto {
        raw_hex: String,
        leaf_hash_hex: String,
        leaf: Value,
    }
    let leaves = parse_data_tile(tile).map_err(|r| to_js_err(&BridgeError::from(r)))?;
    let mut entries = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        let raw_hex = hex::encode(core_encode_state_leaf(&leaf));
        let leaf_hash_hex = state_leaf_hash(&leaf).to_hex();
        let leaf_str = state_leaf_to_json(&leaf).map_err(|e| to_js_err(&e))?;
        let leaf_val: Value = deserialize_json(&leaf_str).map_err(|e| to_js_err(&e))?;
        entries.push(DataTileEntryDto {
            raw_hex,
            leaf_hash_hex,
            leaf: leaf_val,
        });
    }
    serialize_json(&entries).map_err(|e| to_js_err(&e))
}

/// Verifies a signed C2SP checkpoint note and witness quorum threshold.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn verify_checkpoint_json(
    raw_note: &str,
    origin: &str,
    coord_pk_hex: &str,
    witnesses_json: &str,
) -> Result<String, JsError> {
    verify_checkpoint_to_json(raw_note, origin, coord_pk_hex, witnesses_json)
        .map_err(|e| to_js_err(&e))
}

/// Verifies an RFC 6962 consistency proof from canonical decimal tree sizes, hex roots, and proof hash JSON array.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn verify_consistency(
    old_size: &str,
    old_root_hex: &str,
    new_size: &str,
    new_root_hex: &str,
    proof_hex_json: &str,
) -> Result<(), JsError> {
    let old_n = parse_decimal_u64(old_size, "old_size").map_err(|e| to_js_err(&e))?;
    let new_n = parse_decimal_u64(new_size, "new_size").map_err(|e| to_js_err(&e))?;
    let old_root = parse_sha256_hex(old_root_hex).map_err(|e| to_js_err(&e))?;
    let new_root = parse_sha256_hex(new_root_hex).map_err(|e| to_js_err(&e))?;
    let proof = parse_hex_digest_list(proof_hex_json).map_err(|e| to_js_err(&e))?;
    core_verify_consistency(old_n, &old_root, new_n, &new_root, &proof)
        .map_err(|r| to_js_err(&BridgeError::from(r)))
}

/// Verifies an RFC 6962 inclusion proof from canonical decimal indices/sizes, hex hashes, and proof hash JSON array.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn verify_inclusion(
    leaf_hash_hex: &str,
    leaf_index: &str,
    tree_size: &str,
    root_hex: &str,
    proof_hex_json: &str,
) -> Result<(), JsError> {
    let idx = parse_decimal_u64(leaf_index, "leaf_index").map_err(|e| to_js_err(&e))?;
    let size = parse_decimal_u64(tree_size, "tree_size").map_err(|e| to_js_err(&e))?;
    let leaf_hash = parse_sha256_hex(leaf_hash_hex).map_err(|e| to_js_err(&e))?;
    let root = parse_sha256_hex(root_hex).map_err(|e| to_js_err(&e))?;
    let proof = parse_hex_digest_list(proof_hex_json).map_err(|e| to_js_err(&e))?;
    core_verify_inclusion(&leaf_hash, idx, size, &root, &proof)
        .map_err(|r| to_js_err(&BridgeError::from(r)))
}

/// Computes the RFC 6962 Merkle root hex from a JSON array of 32-byte lowercase hex leaf hashes.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn rfc6962_root_hex(leaf_hashes_hex_json: &str) -> Result<String, JsError> {
    let leaves = parse_hex_digest_list(leaf_hashes_hex_json).map_err(|e| to_js_err(&e))?;
    Ok(rfc6962_merkle_root(&leaves).to_hex())
}

/// Formats a C2SP hash tile path (`tile/<level>/...`) from canonical decimal strings.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
#[expect(
    clippy::needless_pass_by_value,
    reason = "wasm-bindgen requires owned Option<String> across the JS ABI"
)]
pub fn tile_path_wasm(
    level: &str,
    index: &str,
    partial_width: Option<String>,
) -> Result<String, JsError> {
    let lvl = parse_decimal_u8(level, "tile level").map_err(|e| to_js_err(&e))?;
    let idx = parse_decimal_u64(index, "tile index").map_err(|e| to_js_err(&e))?;
    let width = partial_width
        .as_deref()
        .map(|w| parse_decimal_u16(w, "partial_width"))
        .transpose()
        .map_err(|e| to_js_err(&e))?;
    core_tile_path(lvl, idx, width).map_err(|r| to_js_err(&BridgeError::from(r)))
}

/// Parses and canonicalizes a C2SP tile path (`tile/<level|data>/...`) into JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn parse_tile_path_json(path: &str) -> Result<String, JsError> {
    #[derive(Serialize)]
    struct TilePathDto {
        kind: String,
        index: String,
        partial_width: Option<u16>,
    }
    let req = core_parse_tile_path(path).map_err(|r| to_js_err(&BridgeError::from(r)))?;
    let kind = match req.kind {
        proxeny_core::v2::tlog::TileKind::Data => String::from("data"),
        proxeny_core::v2::tlog::TileKind::Hash(level) => level.to_string(),
    };
    serialize_json(&TilePathDto {
        kind,
        index: req.index.to_string(),
        partial_width: req.partial_width,
    })
    .map_err(|e| to_js_err(&e))
}

/// Packs a JSON array into a single 512 KiB canonical padded page (`page_index = 0`, `total_pages = 1`).
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn pack_padded_json_page_wasm(items_json: &str) -> Result<Vec<u8>, JsError> {
    pack_padded_json_page_from_str(items_json).map_err(|e| to_js_err(&e))
}

/// Packs a JSON array into one or more 512 KiB canonical padded pages, returning a JSON array of hex strings.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn pack_padded_json_pages_hex_json(items_json: &str) -> Result<String, JsError> {
    let items: Vec<Value> = deserialize_json(items_json).map_err(|e| to_js_err(&e))?;
    let pages = proxeny_core::v2::payloads::pack_padded_json_pages(&items)
        .map_err(|r| to_js_err(&BridgeError::from(r)))?;
    let hex_pages: Vec<String> = pages.into_iter().map(hex::encode).collect();
    serialize_json(&hex_pages).map_err(|e| to_js_err(&e))
}

/// Unpacks a 512 KiB canonical padded JSON page into `{ page_index, total_pages, items }`.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn unpack_padded_json_page_wasm(page: &[u8]) -> Result<String, JsError> {
    unpack_padded_json_page_to_json(page).map_err(|e| to_js_err(&e))
}

/// Packs padded wrap pages for an epoch and records JSON array, returning a JSON array of hex pages.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn pack_padded_wrap_pages_hex_json(
    epoch_str: &str,
    records_json: &str,
) -> Result<String, JsError> {
    let pages =
        pack_padded_wrap_pages_to_vec(epoch_str, records_json).map_err(|e| to_js_err(&e))?;
    let hex_pages: Vec<String> = pages.into_iter().map(hex::encode).collect();
    serialize_json(&hex_pages).map_err(|e| to_js_err(&e))
}

/// Unpacks a 512 KiB canonical padded wrap page into JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn unpack_padded_wrap_page_json(page: &[u8]) -> Result<String, JsError> {
    unpack_padded_wrap_page_to_json(page).map_err(|e| to_js_err(&e))
}

/// Packs `{ epoch, bitmap_hex, slot_count }` JSON into a fixed-size padded bitmap bucket.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn pack_padded_bitmap_bucket_wasm(input_json: &str) -> Result<Vec<u8>, JsError> {
    pack_padded_bitmap_bucket_json(input_json).map_err(|e| to_js_err(&e))
}

/// Unpacks a fixed-size padded bitmap bucket into `{ epoch, slot_count, bitmap_hex }` JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn unpack_padded_bitmap_bucket_wasm(bucket: &[u8]) -> Result<String, JsError> {
    unpack_padded_bitmap_bucket_to_json(bucket).map_err(|e| to_js_err(&e))
}

/// Verifies a `PoW` submission JSON against expected deployment, epoch, scope, minimum difficulty, and time.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn verify_pow_submission_wasm(
    submission_json: &str,
    expected_deployment: &str,
    expected_epoch_str: &str,
    expected_scope_json: &str,
    required_bits: &str,
    now_secs: &str,
) -> Result<String, JsError> {
    verify_pow_json(
        submission_json,
        expected_deployment,
        expected_epoch_str,
        expected_scope_json,
        required_bits,
        now_secs,
    )
    .map_err(|e| to_js_err(&e))
}

/// Performs strict cofactorless Ed25519 verification matching ZIP-215 / RFC 8032 canonical rules.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if hex inputs have invalid format/length.
#[wasm_bindgen]
pub fn verify_ed25519_strict(pk_hex: &str, msg: &[u8], sig_hex: &str) -> Result<bool, JsError> {
    let pk = parse_fixed_hex::<32>(pk_hex, "ed25519_pk").map_err(|e| to_js_err(&e))?;
    let sig = parse_fixed_hex::<64>(sig_hex, "ed25519_sig").map_err(|e| to_js_err(&e))?;
    Ok(verify_ed25519_strict_bytes(pk, msg, sig))
}

/// Performs strict cofactorless Ed25519 verification over canonical UTF-8 JSON bytes of `value_json`.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if hex or JSON inputs are invalid.
#[wasm_bindgen]
pub fn verify_ed25519_strict_value_json(
    pk_hex: &str,
    value_json: &str,
    sig_hex: &str,
) -> Result<bool, JsError> {
    let pk = parse_ed25519_pk_hex(pk_hex).map_err(|e| to_js_err(&e))?;
    let sig = parse_ed25519_sig_hex(sig_hex).map_err(|e| to_js_err(&e))?;
    let value: Value = deserialize_json(value_json).map_err(|e| to_js_err(&e))?;
    Ok(verify_ed25519_strict_value(
        *pk.as_bytes(),
        &value,
        *sig.as_bytes(),
    ))
}

/// Verifies a hybrid (Ed25519 + ML-DSA-65) signature over a JSON value encoded in v2 canonical JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if inputs are malformed or verification fails.
#[wasm_bindgen]
pub fn verify_hybrid_value_json(
    pk_json: &str,
    value_json: &str,
    sig_json: &str,
) -> Result<bool, JsError> {
    let pk: HybridPubKey = deserialize_json(pk_json).map_err(|e| to_js_err(&e))?;
    let sig: HybridSignature = deserialize_json(sig_json).map_err(|e| to_js_err(&e))?;
    let value: Value = deserialize_json(value_json).map_err(|e| to_js_err(&e))?;
    Ok(sig.verify(&pk, &value).is_ok())
}

/// Validates and normalizes a v2 handle (trimming ASCII whitespace and lowercasing).
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if invalid.
#[wasm_bindgen]
pub fn normalize_handle(input: &str) -> Result<String, JsError> {
    normalize_or_validate_handle(input).map_err(|e| to_js_err(&e))
}

/// Validates whether a handle matches the v2 grammar without throwing on handle rejections.
#[wasm_bindgen]
#[must_use]
pub fn validate_handle(input: &str) -> bool {
    normalize_or_validate_handle(input).is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use dto::{alarm_kind, parse_decimal_u64, parse_epoch_decimal};
    use proxeny_core::{
        Rejection,
        v2::{
            state::{ApplyError, AuditAlarm},
            types::{Epoch, LogSeq, Sha256Digest},
        },
    };
    use serde_json::json;

    #[test]
    fn bridge_error_maps_all_eleven_audit_alarms_and_rejections() {
        let cases: Vec<(AuditAlarm, &str)> = vec![
            (
                AuditAlarm::TypeHeadsStepMismatch {
                    log_seq: LogSeq::new(1),
                },
                "TypeHeadsStepMismatch",
            ),
            (
                AuditAlarm::InvalidEpochActivate {
                    log_seq: LogSeq::new(2),
                    epoch: Epoch::new(1).unwrap(),
                },
                "InvalidEpochActivate",
            ),
            (
                AuditAlarm::InvalidEnrollmentSeal {
                    log_seq: LogSeq::new(3),
                    epoch: Epoch::new(1).unwrap(),
                },
                "InvalidEnrollmentSeal",
            ),
            (
                AuditAlarm::InvalidPollSeal {
                    log_seq: LogSeq::new(4),
                    poll_id: Sha256Digest::ZERO,
                    epoch: Epoch::new(1).unwrap(),
                },
                "InvalidPollSeal",
            ),
            (
                AuditAlarm::AuditCheckpointMismatch {
                    expected: Sha256Digest::ZERO,
                    observed: Sha256Digest::ZERO,
                },
                "AuditCheckpointMismatch",
            ),
            (
                AuditAlarm::NonMonotonicAuditCheckpoint {
                    prev_size: 5,
                    next_size: 3,
                },
                "NonMonotonicAuditCheckpoint",
            ),
            (AuditAlarm::ConsistencyProofFailed, "ConsistencyProofFailed"),
            (
                AuditAlarm::ContiguousTileReplayFailed { at_seq: 9 },
                "ContiguousTileReplayFailed",
            ),
            (
                AuditAlarm::BelowCheckpointWalkFailed {
                    log_seq: LogSeq::new(0),
                },
                "BelowCheckpointWalkFailed",
            ),
            (
                AuditAlarm::CheckpointKeyRollbackBelowAudit {
                    rollback_size: 1,
                    audit_size: 2,
                },
                "CheckpointKeyRollbackBelowAudit",
            ),
            (
                AuditAlarm::StaleOpenEpochDeadline {
                    epoch: Epoch::new(1).unwrap(),
                    deadline_secs: 10,
                    now_secs: 20,
                },
                "StaleOpenEpochDeadline",
            ),
        ];
        assert_eq!(cases.len(), 11);
        for (alarm, expected_name) in cases {
            assert_eq!(alarm_kind(&alarm), expected_name);
            let err = BridgeError::from(ApplyError::from(alarm));
            let parsed: Value = serde_json::from_str(&err.to_json()).unwrap();
            assert_eq!(parsed["kind"], "alarm");
            assert_eq!(parsed["alarm"], expected_name);
        }

        let rej = BridgeError::from(ApplyError::from(Rejection::new(403, "Forbidden action")));
        let parsed: Value = serde_json::from_str(&rej.to_json()).unwrap();
        assert_eq!(parsed["kind"], "rejected");
        assert_eq!(parsed["status"], 403);
        assert_eq!(parsed["message"], "Forbidden action");
    }

    #[test]
    fn dto_parsers_fail_closed_on_malformed_and_wrapping_inputs() {
        assert!(parse_sha256_hex("00").is_err());
        assert!(parse_sha256_hex(&"AB".repeat(32)).is_err());
        assert!(parse_ed25519_pk_hex("short").is_err());
        assert!(parse_decimal_u64("01", "counter").is_err());
        assert!(parse_decimal_u64("18446744073709551616", "u64_overflow").is_err());
        assert!(parse_decimal_u8("256", "u8_overflow").is_err());
        assert!(parse_decimal_u16("65536", "u16_overflow").is_err());
        assert!(parse_epoch_decimal("0").is_err());
        assert!(parse_genesis_json("{}").is_err());
        assert!(parse_hash_tile_to_json(&[]).is_err());
        assert!(parse_hash_tile_to_json(&[0_u8; 31]).is_err());
        assert!(parse_hash_tile_to_json(&[0_u8; 257 * 32]).is_err());
        assert!(parse_hash_tile_to_json(&[0_u8; 64]).is_ok());

        assert_eq!(
            normalize_or_validate_handle(" Alice-1 ").unwrap(),
            "alice-1"
        );
        assert!(normalize_or_validate_handle("a--b").is_err());
        assert!(normalize_or_validate_handle("ab").is_err());
    }

    fn load_wire_vectors() -> (Value, WasmVerifyingKeys, String) {
        let wire: Value =
            serde_json::from_str(include_str!("../../../interop/v2/wire-vectors.json")).unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../../../interop/v2/vectors.json")).unwrap();
        let genesis_str = serde_json::to_string(&wire["replay"]["genesis"]).unwrap();
        let vkeys = WasmVerifyingKeys::from_json_strs(
            &serde_json::to_string(&vectors["vkeys"]["join_gate"]).unwrap(),
            &serde_json::to_string(&vectors["vkeys"]["claim_gate"]).unwrap(),
            &serde_json::to_string(&vectors["vkeys"]["ban_chunk_gate"]).unwrap(),
        )
        .unwrap();
        (wire, vkeys, genesis_str)
    }

    #[test]
    fn wire_replay_and_vkey_pinning_work_in_pure_rust() {
        let ok_depth = format!("{}0{}", "[".repeat(127), "]".repeat(127));
        assert!(canonicalize_json_str(&ok_depth).is_ok());
        let bad_depth = format!("{}0{}", "[".repeat(128), "]".repeat(128));
        assert!(canonicalize_json_str(&bad_depth).is_err());

        let (wire, vkeys, genesis_str) = load_wire_vectors();
        let mut bad_genesis = wire["replay"]["genesis"].clone();
        bad_genesis["verifying_key_digests"][0] = json!("ff".repeat(32));
        let pin_err = WasmProtocolState::from_genesis_json_str(
            &serde_json::to_string(&bad_genesis).unwrap(),
            &vkeys,
        )
        .err()
        .unwrap();
        assert!(matches!(pin_err, BridgeError::Rejected { status: 400, .. }));

        let mut state = WasmProtocolState::from_genesis_json_str(&genesis_str, &vkeys).unwrap();
        let steps = wire["replay"]["validSteps"].as_array().unwrap();
        for step in steps {
            let raw_leaf = hex::decode(step["leafWireHex"].as_str().unwrap()).unwrap();
            let aux_str = if step["companions"]["aux_json"].is_null() {
                None
            } else {
                Some(serde_json::to_string(&step["companions"]["aux_json"]).unwrap())
            };
            let blobs_str = serde_json::to_string(&step["companions"]["blobs"]).unwrap();
            state
                .apply_leaf_raw(&raw_leaf, aux_str.as_deref(), &blobs_str)
                .unwrap_or_else(|err| panic!("step {} failed: {err:?}", step["name"]));
        }

        let summary: Value =
            serde_json::from_str(&state_summary_to_json(&state.inner).unwrap()).unwrap();
        assert_eq!(summary["tree_size"], wire["replay"]["expected"]["treeSize"]);
        assert_eq!(summary["root_hash"], wire["replay"]["expected"]["rootHash"]);

        // Tampered non-coordinator blob raises Rejected.
        let first_step = &steps[0];
        let mut tampered = WasmProtocolState::from_genesis_json_str(&genesis_str, &vkeys).unwrap();
        let mut bad_blobs: BTreeMap<String, String> =
            serde_json::from_value(first_step["companions"]["blobs"].clone()).unwrap();
        let first_key = bad_blobs.keys().next().unwrap().clone();
        bad_blobs.insert(first_key, "00".repeat(32));
        let err = tampered
            .apply_leaf_raw(
                &hex::decode(first_step["leafWireHex"].as_str().unwrap()).unwrap(),
                Some(&serde_json::to_string(&first_step["companions"]["aux_json"]).unwrap()),
                &serde_json::to_string(&bad_blobs).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(err, BridgeError::Rejected { status: 400, .. }));
    }

    #[test]
    fn wire_replay_coordinator_leaf_alarm_parity_works_in_pure_rust() {
        let (wire, vkeys, genesis_str) = load_wire_vectors();
        let mut state = WasmProtocolState::from_genesis_json_str(&genesis_str, &vkeys).unwrap();
        let steps = wire["replay"]["validSteps"].as_array().unwrap();
        let mut after_open = None;
        let mut before_poll = None;
        for step in steps {
            let raw_leaf = hex::decode(step["leafWireHex"].as_str().unwrap()).unwrap();
            let aux_str = if step["companions"]["aux_json"].is_null() {
                None
            } else {
                Some(serde_json::to_string(&step["companions"]["aux_json"]).unwrap())
            };
            let blobs_str = serde_json::to_string(&step["companions"]["blobs"]).unwrap();
            state
                .apply_leaf_raw(&raw_leaf, aux_str.as_deref(), &blobs_str)
                .unwrap();
            if step["name"] == "open_epoch_first" {
                after_open = Some(state.clone_state());
            }
            if step["name"] == "activate_epoch_next" {
                before_poll = Some(state.clone_state());
            }
        }

        // Coordinator-signed leaves must convert missing/corrupt blobs and stray aux into alarms.
        let activate_step = steps
            .iter()
            .find(|s| s["name"] == "activate_epoch_first")
            .unwrap();
        let mut activate_probe = after_open.unwrap();
        let err = activate_probe
            .apply_leaf_raw(
                &hex::decode(activate_step["leafWireHex"].as_str().unwrap()).unwrap(),
                Some(r#"["stray"]"#),
                "{}",
            )
            .unwrap_err();
        assert!(matches!(
            err,
            BridgeError::Alarm {
                alarm: "InvalidEpochActivate",
                ..
            }
        ));

        let poll_step = steps.iter().find(|s| s["name"] == "poll_seal").unwrap();
        let poll_leaf = hex::decode(poll_step["leafWireHex"].as_str().unwrap()).unwrap();
        let mut poll_missing_blob = before_poll.as_ref().unwrap().clone_state();
        let err = poll_missing_blob
            .apply_leaf_raw(&poll_leaf, None, "{}")
            .unwrap_err();
        assert!(matches!(
            err,
            BridgeError::Alarm {
                alarm: "InvalidPollSeal",
                ..
            }
        ));

        let mut poll_stray_aux = before_poll.unwrap();
        let poll_blobs = serde_json::to_string(&poll_step["companions"]["blobs"]).unwrap();
        let err = poll_stray_aux
            .apply_leaf_raw(&poll_leaf, Some(r#"["stray"]"#), &poll_blobs)
            .unwrap_err();
        assert!(matches!(
            err,
            BridgeError::Alarm {
                alarm: "InvalidPollSeal",
                ..
            }
        ));

        // Bad sequence on any leaf raises TypeHeadsStepMismatch even if blobs are absent.
        let err = activate_probe
            .apply_leaf_raw(&poll_leaf, None, "{}")
            .unwrap_err();
        assert!(matches!(
            err,
            BridgeError::Alarm {
                alarm: "TypeHeadsStepMismatch",
                ..
            }
        ));
    }
}
