#![warn(clippy::pedantic, clippy::nursery)]

mod dto;
mod projections;

use std::{collections::BTreeMap, sync::Arc};

use dto::{
    BridgeError, ClientSyncPinOutDto, MAX_RAW_LEAF_BYTES, MAX_SUFFIX_CHUNK_BYTES, MAX_TILE_BYTES,
    canonicalize_json_str, check_byte_cap, deserialize_json, normalize_or_validate_handle,
    pack_padded_bitmap_bucket_json, pack_padded_json_page_from_str, pack_padded_wrap_pages_to_vec,
    parse_blobs_binary, parse_blobs_map, parse_client_sync_pin, parse_decimal_u8,
    parse_decimal_u16, parse_decimal_u64, parse_ed25519_pk_hex, parse_ed25519_sig_hex,
    parse_epoch_decimal, parse_fixed_hex, parse_genesis_json, parse_hash_tile_to_json,
    parse_hex_digest_list, parse_leaves_batch_binary, parse_name_ciphertexts_binary,
    parse_name_ciphertexts_json, parse_optional_aux, parse_persona_log_keys_json, parse_sha256_hex,
    parse_signed_note_checked, parse_state_leaf_json, parse_trust_anchor_json, parse_vkeys_json,
    read_exact_slice, read_u32_le, resolved_handles_to_json, serialize_json, state_leaf_to_json,
    state_summary_to_json, type_heads_to_dto, unpack_padded_bitmap_bucket_to_json,
    unpack_padded_json_page_to_json, unpack_padded_wrap_page_to_json, verify_checkpoint_to_json,
    verify_pow_json,
};
use projections::{
    admission_roster_to_json, authenticate_checkpoint_head_to_json,
    bootstrap_checkpoint_authority_to_json, epoch_record_to_json, format_signed_note_from_json,
    pack_padded_json_page_indexed, parse_checkpoint_body_to_json, parse_client_sync_pin_to_json,
    parse_signed_note_to_json, pin_from_state_json, read_token_window_to_json,
    root_with_suffix_to_hex, solve_pow_to_json, step_type_heads_bytes,
    unpack_padded_wrap_page_envelope_to_json, validate_wrap_record_str, verify_adjacent_step_bytes,
    verify_checkpoint_ed25519_str, verify_checkpoint_transitions_to_json,
    verify_cosignature_v1_str,
};
use proxeny_core::v2::{
    audit::{resolve_handles, resolve_handles_from_board_key, verify_client_sync_replay},
    crypto::{verify_ed25519_strict_bytes, verify_ed25519_strict_value},
    groth16::PreparedV2VerifyingKeys,
    payloads::{HybridPubKey, HybridSignature},
    state::{TimeCheck, V2ProtocolState},
    state_log::{
        decode_state_leaf, encode_state_leaf as core_encode_state_leaf, parse_data_tile,
        state_leaf_hash,
    },
    tlog::{
        IncrementalMerkleTree, parse_tile_path as core_parse_tile_path, rfc6962_leaf_hash,
        rfc6962_merkle_root, tile_path as core_tile_path,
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
        member_json: &str,
    ) -> Result<Self, BridgeError> {
        Ok(Self {
            inner: Arc::new(parse_vkeys_json(
                join_json,
                claim_json,
                ban_chunk_json,
                member_json,
            )?),
        })
    }

    /// Serializes the four canonical SHA-256 digests of the verifying keys as a JSON array.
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
    /// Parses the four snarkjs verifying keys (`join_gate`, `claim_gate`, `ban_chunk_gate`, `member_gate`).
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[wasm_bindgen(constructor)]
    pub fn new(
        join_json: &str,
        claim_json: &str,
        ban_chunk_json: &str,
        member_json: &str,
    ) -> Result<Self, JsError> {
        Self::from_json_strs(join_json, claim_json, ban_chunk_json, member_json)
            .map_err(|e| to_js_err(&e))
    }

    /// Returns a JSON array of the three verifying-key SHA-256 hex digests.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn digests_json(&self) -> Result<String, JsError> {
        self.digests_to_json().map_err(|e| to_js_err(&e))
    }
}

/// Streaming incremental RFC 6962 suffix root builder cloned from a state's frontier.
#[wasm_bindgen]
pub struct WasmSuffixRootBuilder {
    tree: IncrementalMerkleTree,
}

impl WasmSuffixRootBuilder {
    /// Appends length-prefixed raw leaves (`[u32_le len][raw_leaf]*`) into the suffix tree.
    ///
    /// # Errors
    /// Rejects oversized chunks, malformed framing, oversized leaves, or tree capacity overflow.
    pub fn push_framed_slice(&mut self, framed: &[u8]) -> Result<(), BridgeError> {
        check_byte_cap(framed, MAX_SUFFIX_CHUNK_BYTES, "suffix chunk")?;
        let mut cursor = framed;
        while !cursor.is_empty() {
            let leaf_len = read_u32_le(&mut cursor, "suffix leaf length")?;
            if leaf_len > MAX_RAW_LEAF_BYTES {
                return Err(BridgeError::bad(format!(
                    "raw_leaf exceeds maximum byte cap ({MAX_RAW_LEAF_BYTES} bytes)"
                )));
            }
            let raw_leaf = read_exact_slice(&mut cursor, leaf_len, "suffix raw_leaf")?;
            self.tree
                .push(rfc6962_leaf_hash(raw_leaf))
                .map_err(BridgeError::from)?;
        }
        Ok(())
    }
}

#[wasm_bindgen]
impl WasmSuffixRootBuilder {
    /// Feeds a binary chunk of `[u32_le len][raw_leaf]*` frames into the Merkle frontier.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn push_leaves_framed(&mut self, framed: &[u8]) -> Result<(), JsError> {
        self.push_framed_slice(framed).map_err(|e| to_js_err(&e))
    }

    /// Returns the lowercase 64-hex RFC 6962 root of all leaves pushed so far.
    #[must_use]
    pub fn root_hex(&self) -> String {
        self.tree.root().to_hex()
    }
}

/// Opaque verified `V2ProtocolState` handle backed directly by `proxeny_core`.
#[wasm_bindgen]
pub struct WasmProtocolState {
    inner: V2ProtocolState,
    vkeys: Option<Arc<PreparedV2VerifyingKeys>>,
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
            vkeys: Some(Arc::clone(&vkeys.inner)),
        })
    }

    /// Constructs a new protocol state from `GenesisConfig` JSON without binding proof verifying keys yet.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if the genesis configuration is invalid.
    pub fn from_genesis_only_str(genesis_json: &str) -> Result<Self, BridgeError> {
        let genesis = parse_genesis_json(genesis_json)?;
        let inner = V2ProtocolState::new(genesis)?;
        Ok(Self { inner, vkeys: None })
    }

    /// Binds Groth16 verifying keys onto an existing state, verifying against any genesis digest pins.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if the keys differ from genesis or prior bound keys.
    pub fn bind_verifying_keys_inner(
        &mut self,
        vkeys: &WasmVerifyingKeys,
    ) -> Result<(), BridgeError> {
        self.inner.bind_verifying_keys(&vkeys.inner)?;
        self.vkeys = Some(Arc::clone(&vkeys.inner));
        Ok(())
    }

    /// Binds Groth16 verifying keys for replay only when the genesis already carries digest pins.
    ///
    /// # Errors
    /// Rejects unpinned genesis configurations or mismatched keys.
    pub fn bind_replay_verifying_keys_inner(
        &mut self,
        vkeys: &WasmVerifyingKeys,
    ) -> Result<(), BridgeError> {
        self.inner.bind_replay_verifying_keys(&vkeys.inner)?;
        self.vkeys = Some(Arc::clone(&vkeys.inner));
        Ok(())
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
        check_byte_cap(raw_leaf, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
        let blobs = parse_blobs_map(blobs_json)?;
        let aux = parse_optional_aux(aux_json)?;
        let bound_keys = self
            .vkeys
            .as_deref()
            .map(PreparedV2VerifyingKeys::as_v2_keys);
        self.inner.apply_wire(
            raw_leaf,
            &blobs,
            &aux,
            TimeCheck::HistoricalReplay,
            bound_keys.as_ref(),
        )?;
        Ok(())
    }

    /// Applies one serialized state leaf with binary-framed companion blobs.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` (`alarm` or `rejected`) without mutating state.
    pub fn apply_leaf_bin_raw(
        &mut self,
        raw_leaf: &[u8],
        aux_json: Option<&str>,
        blobs_bin: &[u8],
    ) -> Result<(), BridgeError> {
        check_byte_cap(raw_leaf, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
        let blobs = parse_blobs_binary(blobs_bin)?;
        let aux = parse_optional_aux(aux_json)?;
        let bound_keys = self
            .vkeys
            .as_deref()
            .map(PreparedV2VerifyingKeys::as_v2_keys);
        self.inner.apply_wire(
            raw_leaf,
            &blobs,
            &aux,
            TimeCheck::HistoricalReplay,
            bound_keys.as_ref(),
        )?;
        Ok(())
    }

    /// Applies a binary-framed batch of leaves sequentially in place.
    ///
    /// # Errors
    /// Stops at the first invalid leaf (leaving prior leaves applied) and returns `BridgeError`.
    pub fn apply_leaves_batch_raw(&mut self, batch_bin: &[u8]) -> Result<(), BridgeError> {
        let items = parse_leaves_batch_binary(batch_bin)?;
        let bound_keys = self
            .vkeys
            .as_deref()
            .map(PreparedV2VerifyingKeys::as_v2_keys);
        for (raw_leaf, aux, blobs) in items {
            self.inner.apply_wire(
                &raw_leaf,
                &blobs,
                &aux,
                TimeCheck::HistoricalReplay,
                bound_keys.as_ref(),
            )?;
        }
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
        let pin = parse_client_sync_pin(pin_json)?;
        let note = parse_signed_note_checked(raw_checkpoint)?;
        let anchor = parse_trust_anchor_json(anchor_json)?;
        let now = parse_decimal_u64(now_secs, "now_secs")?;
        let bootstrap = bootstrap_sth.map(parse_signed_note_checked).transpose()?;
        let updated =
            verify_client_sync_replay(&pin, &self.inner, &note, &anchor, now, bootstrap.as_ref())?;
        serialize_json(&ClientSyncPinOutDto::from_core(&updated))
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

    /// Resolves handles up to `through_epoch` by unwrapping back-chained epoch keys from `board_key_hex`.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if epoch/wraps/ciphertexts fail verification.
    pub fn resolve_handles_from_board_key_str(
        &self,
        through_epoch: &str,
        board_key_hex: &str,
        name_ciphertexts_json: &str,
    ) -> Result<String, BridgeError> {
        let epoch = parse_epoch_decimal(through_epoch)?;
        let mut board_key = parse_fixed_hex::<32>(board_key_hex, "board_key")?;
        let ciphertexts = parse_name_ciphertexts_json(name_ciphertexts_json)?;
        let res = resolve_handles_from_board_key(&self.inner, epoch, &board_key, &ciphertexts);
        board_key.zeroize();
        let resolved = res?;
        resolved_handles_to_json(&resolved)
    }

    /// Resolves handles from binary-framed `name_ciphertexts_bin` (`[u32 count]([u64 seq][u32 len][bytes])*`).
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if epoch/wraps/ciphertexts fail verification.
    pub fn resolve_handles_from_board_key_bin_str(
        &self,
        through_epoch: &str,
        board_key_hex: &str,
        ciphertexts_bin: &[u8],
    ) -> Result<String, BridgeError> {
        let epoch = parse_epoch_decimal(through_epoch)?;
        let mut board_key = parse_fixed_hex::<32>(board_key_hex, "board_key")?;
        let ciphertexts = parse_name_ciphertexts_binary(ciphertexts_bin)?;
        let res = resolve_handles_from_board_key(&self.inner, epoch, &board_key, &ciphertexts);
        board_key.zeroize();
        let resolved = res?;
        resolved_handles_to_json(&resolved)
    }

    /// Verifies that `board_key_hex` commits to `epoch_str` and derives its committed read-token hash.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` on commitment mismatch or invalid epoch.
    pub fn verify_epoch_board_key_str(
        &self,
        epoch_str: &str,
        board_key_hex: &str,
    ) -> Result<(), BridgeError> {
        let epoch = parse_epoch_decimal(epoch_str)?;
        let mut board_key = parse_fixed_hex::<32>(board_key_hex, "board_key")?;
        let res = self.inner.verify_epoch_board_key(epoch, &board_key);
        board_key.zeroize();
        res.map_err(BridgeError::from)
    }

    /// Verifies and unwraps all back-chained prior epoch board keys starting from `epoch_str`, zeroizing stack copies.
    ///
    /// # Errors
    /// Returns a structured `BridgeError` if any commitment or back-chain wrap is invalid.
    pub fn unwrap_backchain_keys_str(
        &self,
        epoch_str: &str,
        board_key_hex: &str,
    ) -> Result<String, BridgeError> {
        let epoch = parse_epoch_decimal(epoch_str)?;
        let mut board_key = parse_fixed_hex::<32>(board_key_hex, "board_key")?;
        let res = self.inner.unwrap_backchain_board_keys(epoch, &board_key);
        board_key.zeroize();
        let unwrapped = res?;
        let mut dto: BTreeMap<String, String> = BTreeMap::new();
        for (ep, mut key) in unwrapped {
            dto.insert(ep.get().to_string(), hex::encode(key));
            key.zeroize();
        }
        serialize_json(&dto)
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

    /// Initializes protocol state from a `GenesisConfig` JSON string without verifying keys yet.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn from_genesis_only(genesis_json: &str) -> Result<Self, JsError> {
        Self::from_genesis_only_str(genesis_json).map_err(|e| to_js_err(&e))
    }

    /// Binds Groth16 verifying keys onto an already-constructed state handle.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn bind_verifying_keys(&mut self, vkeys: &WasmVerifyingKeys) -> Result<(), JsError> {
        self.bind_verifying_keys_inner(vkeys)
            .map_err(|e| to_js_err(&e))
    }

    /// Binds Groth16 verifying keys only when genesis already carries pinned digests.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn bind_replay_verifying_keys(&mut self, vkeys: &WasmVerifyingKeys) -> Result<(), JsError> {
        self.bind_replay_verifying_keys_inner(vkeys)
            .map_err(|e| to_js_err(&e))
    }

    /// Clones this protocol state into an independent handle sharing immutable history and keys.
    #[must_use]
    pub fn clone_state(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            vkeys: self.vkeys.clone(),
        }
    }

    /// Clones this state's compact Merkle frontier for streaming suffix root computation.
    #[must_use]
    pub fn suffix_root_builder(&self) -> WasmSuffixRootBuilder {
        WasmSuffixRootBuilder {
            tree: self.inner.merkle_frontier(),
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

    /// Applies one raw binary state leaf, optional `aux_json`, and binary-framed companion blobs.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "wasm-bindgen requires owned Option<String> across the JS ABI"
    )]
    pub fn apply_leaf_bin(
        &mut self,
        raw_leaf: &[u8],
        aux_json: Option<String>,
        blobs_bin: &[u8],
    ) -> Result<(), JsError> {
        self.apply_leaf_bin_raw(raw_leaf, aux_json.as_deref(), blobs_bin)
            .map_err(|e| to_js_err(&e))
    }

    /// Applies a binary-framed batch of leaves sequentially in place.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn apply_leaves_batch_bin(&mut self, batch_bin: &[u8]) -> Result<(), JsError> {
        self.apply_leaves_batch_raw(batch_bin)
            .map_err(|e| to_js_err(&e))
    }

    /// Serializes a read-only summary snapshot of the current protocol state as JSON.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn summary_json(&self) -> Result<String, JsError> {
        state_summary_to_json(&self.inner).map_err(|e| to_js_err(&e))
    }

    /// Derives and serializes the camelCase `ClientSyncPin` snapshot from the current state.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn pin_json(&self) -> Result<String, JsError> {
        pin_from_state_json(&self.inner).map_err(|e| to_js_err(&e))
    }

    /// Serializes the full record for `epoch_str` (including admin wraps and member lists).
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn epoch_record_json(&self, epoch_str: &str) -> Result<String, JsError> {
        epoch_record_to_json(&self.inner, epoch_str).map_err(|e| to_js_err(&e))
    }

    /// Returns the active 4-epoch read-token hash window starting at `live_epoch`.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn read_token_window_json(&self) -> Result<String, JsError> {
        read_token_window_to_json(&self.inner).map_err(|e| to_js_err(&e))
    }

    /// Returns the unrevoked directory member scalar roster for `epoch_str`.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn admission_roster_json(&self, epoch_str: &str) -> Result<String, JsError> {
        admission_roster_to_json(&self.inner, epoch_str).map_err(|e| to_js_err(&e))
    }

    /// Predicts the RFC 6962 root hex after appending a JSON array of raw leaf hex strings without mutating state.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn root_with_suffix_hex(&self, raw_leaves_hex_json: &str) -> Result<String, JsError> {
        root_with_suffix_to_hex(&self.inner, raw_leaves_hex_json).map_err(|e| to_js_err(&e))
    }

    /// Evaluates public checkpoint-authority bootstrap certificates, returning `"null"` or camelCase `ClientTrustAnchor` JSON.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn bootstrap_checkpoint_authority_json(
        &self,
        records_json: &str,
    ) -> Result<String, JsError> {
        bootstrap_checkpoint_authority_to_json(&self.inner, records_json).map_err(|e| to_js_err(&e))
    }

    /// Verifies a contiguous transition window of public trust changes, returning camelCase `ClientTrustAnchor` JSON.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn verify_checkpoint_transitions_json(
        &self,
        entries_json: &str,
    ) -> Result<String, JsError> {
        verify_checkpoint_transitions_to_json(&self.inner, entries_json).map_err(|e| to_js_err(&e))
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

    /// Resolves handles through `through_epoch` by back-chaining epoch keys starting from `board_key_hex`.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn resolve_handles_from_board_key_json(
        &self,
        through_epoch: &str,
        board_key_hex: &str,
        name_ciphertexts_json: &str,
    ) -> Result<String, JsError> {
        self.resolve_handles_from_board_key_str(through_epoch, board_key_hex, name_ciphertexts_json)
            .map_err(|e| to_js_err(&e))
    }

    /// Resolves handles through `through_epoch` from binary-framed name ciphertexts.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn resolve_handles_from_board_key_bin(
        &self,
        through_epoch: &str,
        board_key_hex: &str,
        ciphertexts_bin: &[u8],
    ) -> Result<String, JsError> {
        self.resolve_handles_from_board_key_bin_str(through_epoch, board_key_hex, ciphertexts_bin)
            .map_err(|e| to_js_err(&e))
    }

    /// Verifies that `board_key_hex` matches the epoch key commitment and read-token hash.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn verify_epoch_board_key(
        &self,
        epoch_str: &str,
        board_key_hex: &str,
    ) -> Result<(), JsError> {
        self.verify_epoch_board_key_str(epoch_str, board_key_hex)
            .map_err(|e| to_js_err(&e))
    }

    /// Verifies and unwraps all back-chained epoch keys through `epoch_str` as a JSON map of epoch -> key hex.
    ///
    /// # Errors
    /// Throws a JS Error whose message is serialized `BridgeError` JSON.
    pub fn unwrap_backchain_keys_json(
        &self,
        epoch_str: &str,
        board_key_hex: &str,
    ) -> Result<String, JsError> {
        self.unwrap_backchain_keys_str(epoch_str, board_key_hex)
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
    check_byte_cap(raw, MAX_RAW_LEAF_BYTES, "raw_leaf").map_err(|e| to_js_err(&e))?;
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
    check_byte_cap(raw, MAX_RAW_LEAF_BYTES, "raw_leaf").map_err(|e| to_js_err(&e))?;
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
    check_byte_cap(tile, MAX_TILE_BYTES, "data tile").map_err(|e| to_js_err(&e))?;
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

/// Validates and canonicalizes a serialized camelCase `ClientSyncPin` JSON object.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if any pin field or floor invariant is invalid.
#[wasm_bindgen]
pub fn parse_client_sync_pin_json(raw_json: &str) -> Result<String, JsError> {
    parse_client_sync_pin_to_json(raw_json).map_err(|e| to_js_err(&e))
}

/// Validates whether a 64-character lowercase hex string encodes a canonical cofactorless Ed25519 public key.
#[wasm_bindgen]
#[must_use]
pub fn is_valid_ed25519_pubkey(pk_hex: &str) -> bool {
    parse_ed25519_pk_hex(pk_hex).is_ok()
}

/// Packs a JSON array into one 512 KiB canonical padded page at explicit decimal `page_index` and `total_pages`.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn pack_padded_json_page_indexed_wasm(
    page_index: &str,
    total_pages: &str,
    items_json: &str,
) -> Result<Vec<u8>, JsError> {
    pack_padded_json_page_indexed(page_index, total_pages, items_json).map_err(|e| to_js_err(&e))
}

/// Validates a serialized `WrapRecord` JSON object against the expected decimal `epoch_str`.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if invalid.
#[wasm_bindgen]
pub fn validate_wrap_record_wasm(record_json: &str, epoch_str: &str) -> Result<(), JsError> {
    validate_wrap_record_str(record_json, epoch_str).map_err(|e| to_js_err(&e))
}

/// Verifies a single C2SP Ed25519 checkpoint signature line against `body_text` using strict Ed25519.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if inputs exceed caps or `pk_hex` is invalid.
#[wasm_bindgen]
pub fn verify_checkpoint_ed25519_sig(
    name: &str,
    pk_hex: &str,
    body_text: &str,
    sig_line: &str,
) -> Result<bool, JsError> {
    verify_checkpoint_ed25519_str(name, pk_hex, body_text, sig_line).map_err(|e| to_js_err(&e))
}

/// Verifies a C2SP `cosignature/v1` line, returning its decimal timestamp string or `"null"` if invalid.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if inputs exceed caps or `pk_hex` is invalid.
#[wasm_bindgen]
pub fn verify_cosignature_v1_sig(
    name: &str,
    pk_hex: &str,
    body_text: &str,
    sig_line: &str,
) -> Result<String, JsError> {
    verify_cosignature_v1_str(name, pk_hex, body_text, sig_line)
        .map(|opt| opt.unwrap_or_else(|| String::from("null")))
        .map_err(|e| to_js_err(&e))
}

/// Advances a `[TypeHead; 10]` JSON array across one encoded wire `StateLeaf`.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn step_type_heads_json(heads_json: &str, raw_leaf: &[u8]) -> Result<String, JsError> {
    step_type_heads_bytes(heads_json, raw_leaf).map_err(|e| to_js_err(&e))
}

/// Verifies adjacent sequence and type-head linkage between two raw encoded state leaves.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON if non-adjacent or invalid.
#[wasm_bindgen]
pub fn verify_adjacent_step_wasm(prev_raw: &[u8], next_raw: &[u8]) -> Result<(), JsError> {
    verify_adjacent_step_bytes(prev_raw, next_raw).map_err(|e| to_js_err(&e))
}

/// Parses a C2SP signed note into `{ body, signatures: [{ name, key_id_hex, signature_hex }] }` JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn parse_signed_note_json(raw_note: &str) -> Result<String, JsError> {
    parse_signed_note_to_json(raw_note).map_err(|e| to_js_err(&e))
}

/// Formats and validates a C2SP signed note from `{ body, signatures: [{ name, key_id_hex, signature_hex }] }` JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn format_signed_note_wasm(note_json: &str) -> Result<String, JsError> {
    format_signed_note_from_json(note_json).map_err(|e| to_js_err(&e))
}

/// Parses a C2SP checkpoint body into `{ origin, tree_size, root_hash }` JSON.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn parse_checkpoint_body_json(body: &str) -> Result<String, JsError> {
    parse_checkpoint_body_to_json(body).map_err(|e| to_js_err(&e))
}

/// Unpacks a 512 KiB padded wrap page envelope without validating individual records.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn unpack_padded_wrap_page_envelope_json(page: &[u8]) -> Result<String, JsError> {
    unpack_padded_wrap_page_envelope_to_json(page).map_err(|e| to_js_err(&e))
}

/// Authenticates a signed checkpoint note against the current pin trust anchor and optional migration anchor.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn authenticate_checkpoint_head_json(
    raw_note: &str,
    current_anchor_json: &str,
    trusted_anchor_json: &str,
) -> Result<String, JsError> {
    authenticate_checkpoint_head_to_json(raw_note, current_anchor_json, trusted_anchor_json)
        .map_err(|e| to_js_err(&e))
}

/// Mines a `PoW` solution from a `PowSubmission` JSON template inside WASM.
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON.
#[wasm_bindgen]
pub fn solve_pow_wasm(template_json: &str) -> Result<String, JsError> {
    solve_pow_to_json(template_json).map_err(|e| to_js_err(&e))
}

/// Derives the deterministic 32-byte Ed25519 persona signing seed for `(entropy, deployment_id, epoch, slot)`
/// via HKDF-SHA256 (`['proxeny-persona-seed-v2', D, String(e), String(slot)]`).
///
/// # Errors
/// Throws a JS Error whose message is serialized `BridgeError` JSON on invalid entropy, deployment ID, epoch, or slot.
#[wasm_bindgen]
pub fn derive_persona_seed_wasm(
    entropy: &[u8],
    deployment_id: &str,
    epoch_str: &str,
    slot: u8,
) -> Result<Vec<u8>, JsError> {
    let entropy_arr: [u8; 16] = entropy.try_into().map_err(|_| {
        to_js_err(&BridgeError::from(proxeny_core::Rejection::bad(
            "Expected 16-byte entropy",
        )))
    })?;
    let d = <proxeny_core::crypto::DeploymentId as core::str::FromStr>::from_str(deployment_id)
        .map_err(|e| to_js_err(&BridgeError::from(e)))?;
    let epoch = parse_epoch_decimal(epoch_str).map_err(|e| to_js_err(&e))?;
    let persona_slot = proxeny_core::v2::types::PersonaSlot::try_from(slot)
        .map_err(|e| to_js_err(&BridgeError::from(e)))?;
    let seed = proxeny_core::v2::crypto::derive_persona_seed(&entropy_arr, &d, epoch, persona_slot)
        .map_err(|e| to_js_err(&BridgeError::from(e)))?;
    Ok(seed.to_vec())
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
            assert!(parsed["evidence"].is_object());
        }
        let poll_err = BridgeError::from(ApplyError::from(AuditAlarm::InvalidPollSeal {
            log_seq: LogSeq::new(4),
            poll_id: Sha256Digest::from_bytes([0x11; 32]),
            epoch: Epoch::new(7).unwrap(),
        }));
        let poll_json: Value = serde_json::from_str(&poll_err.to_json()).unwrap();
        assert_eq!(poll_json["evidence"]["log_seq"], "4");
        assert_eq!(poll_json["evidence"]["epoch"], "7");
        assert_eq!(poll_json["evidence"]["poll_id"], "11".repeat(32));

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
            &serde_json::to_string(&vectors["vkeys"]["member_gate"]).unwrap(),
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

    #[test]
    fn poll_seal_without_bound_vkeys_rejects_instead_of_raising_alarm() {
        let (wire, vkeys, genesis_str) = load_wire_vectors();
        let mut state = WasmProtocolState::from_genesis_json_str(&genesis_str, &vkeys).unwrap();
        let steps = wire["replay"]["validSteps"].as_array().unwrap();
        let mut before_poll = None;
        for step in steps {
            if step["name"] == "poll_seal" {
                before_poll = Some(state.clone_state());
                break;
            }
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
        }
        let poll_step = steps.iter().find(|s| s["name"] == "poll_seal").unwrap();
        let poll_leaf = hex::decode(poll_step["leafWireHex"].as_str().unwrap()).unwrap();
        let poll_blobs = serde_json::to_string(&poll_step["companions"]["blobs"]).unwrap();

        // Drop bound keys to simulate a state opened via from_genesis_only reaching a PollSeal leaf:
        // must fail closed with Rejected (NOT a false InvalidPollSeal compromise alarm).
        let mut unbound = before_poll.unwrap();
        unbound.vkeys = None;
        let err = unbound
            .apply_leaf_raw(&poll_leaf, None, &poll_blobs)
            .unwrap_err();
        assert_eq!(
            err,
            BridgeError::bad(String::from("Missing pinned verification keys"))
        );
    }

    #[test]
    fn genesis_rejects_missing_and_unknown_proof_system() {
        let (wire, _, _) = load_wire_vectors();
        let mut bad_ps = wire["replay"]["genesis"].clone();
        bad_ps["proof_system"] = json!("unknown-proof-system");
        let bad_ps_err = parse_genesis_json(&serde_json::to_string(&bad_ps).unwrap())
            .err()
            .unwrap();
        assert!(
            matches!(
                &bad_ps_err,
                BridgeError::Rejected { status: 400, message, .. }
                    if message.contains("unknown variant `unknown-proof-system`")
                        && message.contains("expected `bn254-groth16`")
            ),
            "unexpected error on unknown proof_system: {bad_ps_err:?}"
        );
        let mut missing_ps = wire["replay"]["genesis"].clone();
        missing_ps.as_object_mut().unwrap().remove("proof_system");
        let missing_err = parse_genesis_json(&serde_json::to_string(&missing_ps).unwrap())
            .err()
            .unwrap();
        assert_eq!(
            missing_err,
            BridgeError::bad(String::from("Missing required genesis field: proof_system"))
        );
    }

    #[test]
    fn slice_b_boundary_guards_pins_and_projections() {
        // Explicit null verifying_key_digests and empty/null aux_json must fail closed.
        let (wire, vkeys, genesis_str) = load_wire_vectors();
        let mut null_vk_genesis = wire["replay"]["genesis"].clone();
        null_vk_genesis["verifying_key_digests"] = Value::Null;
        assert_eq!(
            parse_genesis_json(&serde_json::to_string(&null_vk_genesis).unwrap())
                .err()
                .unwrap(),
            BridgeError::bad(String::from("verifying_key_digests cannot be null"))
        );
        assert!(parse_optional_aux(Some("")).is_err());
        assert!(parse_optional_aux(Some("null")).is_err());

        // Byte caps trigger before decoding.
        let big_leaf = vec![0_u8; MAX_RAW_LEAF_BYTES + 1];
        let mut state = WasmProtocolState::from_genesis_only_str(&genesis_str).unwrap();
        assert!(matches!(
            state.apply_leaf_raw(&big_leaf, None, "{}"),
            Err(BridgeError::Rejected { status: 400, .. })
        ));
        let big_genesis = " ".repeat(dto::MAX_GENESIS_JSON_BYTES + 1);
        assert!(matches!(
            parse_genesis_json(&big_genesis),
            Err(BridgeError::Rejected { status: 400, .. })
        ));

        // Optional vkeys allow non-proof leaves before bind, then bind once for proof replay.
        let steps = wire["replay"]["validSteps"].as_array().unwrap();
        let open_step = &steps[0];
        let open_wire = hex::decode(open_step["leafWireHex"].as_str().unwrap()).unwrap();
        let open_aux = serde_json::to_string(&open_step["companions"]["aux_json"]).unwrap();
        let open_blobs = serde_json::to_string(&open_step["companions"]["blobs"]).unwrap();
        state
            .apply_leaf_raw(&open_wire, Some(&open_aux), &open_blobs)
            .unwrap();
        state.bind_verifying_keys_inner(&vkeys).unwrap();
        for step in &steps[1..] {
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
        }

        // Projections and camelCase ClientSyncPin validation.
        let pin_json = pin_from_state_json(&state.inner).unwrap();
        let pin_val: Value = serde_json::from_str(&pin_json).unwrap();
        assert!(pin_val.get("coordPk").is_some());
        assert!(pin_val["latestAuditTypeHeads"].as_array().unwrap()[0].is_array());
        assert_eq!(parse_client_sync_pin_to_json(&pin_json).unwrap(), pin_json);

        let mut bad_floor = pin_val.clone();
        bad_floor["latestAuditTreeSize"] = Value::String(String::from("999"));
        assert_eq!(
            parse_client_sync_pin(&serde_json::to_string(&bad_floor).unwrap()).unwrap_err(),
            BridgeError::bad(String::from("Invalid pinned audit floor"))
        );
        let mut bad_hex = pin_val.clone();
        bad_hex["rootHash"] = Value::String(String::from("00"));
        assert_eq!(
            parse_client_sync_pin(&serde_json::to_string(&bad_hex).unwrap()).unwrap_err(),
            BridgeError::bad(String::from("Invalid hex length"))
        );
        let mut bad_thresh = pin_val.clone();
        bad_thresh["thresholdK"] = json!(5);
        assert_eq!(
            parse_client_sync_pin(&serde_json::to_string(&bad_thresh).unwrap()).unwrap_err(),
            BridgeError::bad(String::from("Invalid witness threshold"))
        );
        let mut bad_dec = pin_val;
        bad_dec["treeSize"] = Value::String(String::from("02"));
        assert_eq!(
            parse_client_sync_pin(&serde_json::to_string(&bad_dec).unwrap()).unwrap_err(),
            BridgeError::bad(String::from("Expected canonical decimal"))
        );

        let summary: Value =
            serde_json::from_str(&state_summary_to_json(&state.inner).unwrap()).unwrap();
        let live = summary["live_epoch"].as_str().unwrap();
        let rec: Value =
            serde_json::from_str(&epoch_record_to_json(&state.inner, live).unwrap()).unwrap();
        assert_eq!(rec["lifecycle"], "activated");
        assert!(!rec["admin_key_wraps"].as_array().unwrap().is_empty());
        let window: Value =
            serde_json::from_str(&read_token_window_to_json(&state.inner).unwrap()).unwrap();
        assert!(!window.as_array().unwrap().is_empty());
        let roster: Value =
            serde_json::from_str(&admission_roster_to_json(&state.inner, live).unwrap()).unwrap();
        assert!(roster.is_array());
        assert_eq!(
            root_with_suffix_to_hex(&state.inner, "[]").unwrap(),
            summary["root_hash"].as_str().unwrap()
        );
        let auth: Value = serde_json::from_str(
            &bootstrap_checkpoint_authority_to_json(&state.inner, "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(auth["origin"], summary["origin"]);
    }

    #[test]
    fn binary_framing_streaming_suffix_and_codecs_work_in_pure_rust() {
        let (wire, vkeys, genesis_str) = load_wire_vectors();
        let steps = wire["replay"]["validSteps"].as_array().unwrap();

        // Alarm messages are stable human strings (never Debug format with braces).
        for sample_alarm in [
            AuditAlarm::TypeHeadsStepMismatch {
                log_seq: LogSeq::new(3),
            },
            AuditAlarm::ConsistencyProofFailed,
            AuditAlarm::StaleOpenEpochDeadline {
                epoch: Epoch::new(1).unwrap(),
                deadline_secs: 5,
                now_secs: 6,
            },
        ] {
            let err = BridgeError::from(ApplyError::from(sample_alarm));
            if let BridgeError::Alarm { message, .. } = err {
                assert!(
                    !message.contains('{') && !message.contains('}'),
                    "{message}"
                );
            } else {
                panic!("expected alarm");
            }
        }

        // Strict GenesisDto rejects missing required fields even if null/empty previously defaulted.
        for missing_key in ["recovery_root_pk", "initial_epoch", "directory", "bans"] {
            let mut stripped = wire["replay"]["genesis"].clone();
            stripped.as_object_mut().unwrap().remove(missing_key);
            let err = parse_genesis_json(&serde_json::to_string(&stripped).unwrap())
                .err()
                .unwrap();
            assert!(matches!(err, BridgeError::Rejected { status: 400, .. }));
        }

        // bind_replay_verifying_keys rejects unpinned genesis.
        let mut unpinned_g = wire["replay"]["genesis"].clone();
        unpinned_g
            .as_object_mut()
            .unwrap()
            .remove("verifying_key_digests");
        let mut unpinned =
            WasmProtocolState::from_genesis_only_str(&serde_json::to_string(&unpinned_g).unwrap())
                .unwrap();
        assert_eq!(
            unpinned
                .bind_replay_verifying_keys_inner(&vkeys)
                .unwrap_err(),
            BridgeError::bad(String::from(
                "Replay requires independently pinned verification keys"
            ))
        );

        // Streaming suffix builder & binary batch apply + binary blob/ciphertext decoders.
        let mut batch_bin = Vec::new();
        let step_count = u32::try_from(steps.len()).unwrap();
        batch_bin.extend_from_slice(&step_count.to_le_bytes());
        let mut framed_leaves = Vec::new();
        for step in steps {
            let raw_leaf = hex::decode(step["leafWireHex"].as_str().unwrap()).unwrap();
            framed_leaves.extend_from_slice(&u32::try_from(raw_leaf.len()).unwrap().to_le_bytes());
            framed_leaves.extend_from_slice(&raw_leaf);

            batch_bin.extend_from_slice(&u32::try_from(raw_leaf.len()).unwrap().to_le_bytes());
            batch_bin.extend_from_slice(&raw_leaf);
            if step["companions"]["aux_json"].is_null() {
                batch_bin.push(0);
            } else {
                let aux_bytes = serde_json::to_vec(&step["companions"]["aux_json"]).unwrap();
                batch_bin.push(1);
                batch_bin.extend_from_slice(&u32::try_from(aux_bytes.len()).unwrap().to_le_bytes());
                batch_bin.extend_from_slice(&aux_bytes);
            }
            let blobs_map: BTreeMap<String, String> =
                serde_json::from_value(step["companions"]["blobs"].clone()).unwrap();
            batch_bin.extend_from_slice(&u32::try_from(blobs_map.len()).unwrap().to_le_bytes());
            for (k, v) in blobs_map {
                let digest = hex::decode(&k).unwrap();
                let body = hex::decode(&v).unwrap();
                batch_bin.extend_from_slice(&digest);
                batch_bin.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
                batch_bin.extend_from_slice(&body);
            }
        }
        let mut batch_state =
            WasmProtocolState::from_genesis_json_str(&genesis_str, &vkeys).unwrap();
        let mut suffix_builder = WasmSuffixRootBuilder {
            tree: batch_state.inner.merkle_frontier(),
        };
        suffix_builder.push_framed_slice(&framed_leaves).unwrap();
        assert_eq!(
            suffix_builder.root_hex(),
            wire["replay"]["expected"]["rootHash"].as_str().unwrap()
        );
        batch_state.apply_leaves_batch_raw(&batch_bin).unwrap();
        assert_eq!(
            batch_state.inner.root_hash().to_hex(),
            wire["replay"]["expected"]["rootHash"].as_str().unwrap()
        );
    }

    #[test]
    fn signed_note_envelope_and_binary_rejections_work_in_pure_rust() {
        // Malformed binary inputs fail closed.
        assert!(parse_blobs_binary(&[1, 0, 0, 0]).is_err());
        assert!(parse_leaves_batch_binary(&[0, 0, 0, 0, 99]).is_err());
        assert!(parse_name_ciphertexts_binary(&[1, 0, 0, 0]).is_err());

        // Signed note, checkpoint body & wrap-page envelope codecs.
        let vectors: Value =
            serde_json::from_str(include_str!("../../../interop/v2/vectors.json")).unwrap();
        let note_text = vectors["checkpoint"]["text"].as_str().unwrap();
        let parsed_note_json = parse_signed_note_to_json(note_text).unwrap();
        assert_eq!(
            format_signed_note_from_json(&parsed_note_json).unwrap(),
            note_text
        );
        let parsed_note: Value = serde_json::from_str(&parsed_note_json).unwrap();
        let body_json: Value = serde_json::from_str(
            &parse_checkpoint_body_to_json(parsed_note["body"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(body_json["tree_size"], "10");

        let mut env_page = proxeny_core::v2::payloads::canonical_json_bytes(&json!({
            "epoch": "42",
            "page_index": "0",
            "total_pages": "1",
            "records": [{"arbitrary": true}],
        }))
        .unwrap();
        env_page.resize(proxeny_core::v2::payloads::WRAP_PAGE_BYTES, b' ');
        let env_out: Value =
            serde_json::from_str(&unpack_padded_wrap_page_envelope_to_json(&env_page).unwrap())
                .unwrap();
        assert_eq!(env_out["epoch"], "42");
        assert_eq!(env_out["records"].as_array().unwrap().len(), 1);
    }
}
