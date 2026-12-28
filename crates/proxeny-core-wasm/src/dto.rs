use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use proxeny_core::{
    Rejection,
    crypto::DeploymentId,
    v2::{
        audit::{ClientSyncPin, ClientTrustAnchor, HandleStatus, ResolvedHandles},
        crypto::NameDecryption,
        groth16::PreparedV2VerifyingKeys,
        payloads::{
            AdminSetConfig, GatewayConfigPayload, MAX_COMPANION_BLOB_BYTES, ModerationPayload,
            PaddedJsonPage, PaddedWrapBitmap, PaddedWrapPage, Policy, PollSealBlob, TransportMode,
            WitnessEntry, WitnessSetPayload, WrapRecord, canonical_json_bytes,
            pack_padded_bitmap_bucket, pack_padded_json_page, unpack_padded_bitmap_bucket,
            unpack_padded_json_page, unpack_padded_wrap_page,
        },
        pow::{PowScope, PowSubmission},
        state::{ApplyError, AuditAlarm, EpochLifecycle, GenesisConfig, V2ProtocolState},
        state_log::{LeafHeader, StateLeaf, TypeHead},
        tlog::{CheckpointBody, SignedNote, VerifiedCheckpoint, WitnessKey},
        types::{
            AdmitKind, AuthSeq, AuthorityGovKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes,
            Ed25519SigBytes, Epoch, LogSeq, ModerationKind, PersonaSlot, ProofSystem, Sha256Digest,
        },
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_GENESIS_JSON_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_VKEY_JSON_BYTES: usize = 256 * 1024;
pub const MAX_RAW_LEAF_BYTES: usize = 1024;
pub const MAX_AUX_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_BLOBS_JSON_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;
pub const MAX_TILE_BYTES: usize = 512 * 1024;
pub const MAX_PAGE_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_ARG_BYTES: usize = 8 * 1024 * 1024;

// Binary boundary caps derived from the largest valid companion blob across every
// blob-carrying `StateLeaf` class (`MAX_COMPANION_BLOB_BYTES = max(PollSeal, EnrollmentSeal)`)
// plus binary map/batch framing overhead.
pub const MAX_BLOBS_PER_LEAF: usize = 16;
pub const BLOB_MAP_HEADER_BYTES: usize = 4;
pub const BLOB_ENTRY_HEADER_BYTES: usize = 32 + 4;
pub const MAX_LEAF_BLOBS_BYTES: usize =
    MAX_COMPANION_BLOB_BYTES + BLOB_MAP_HEADER_BYTES + MAX_BLOBS_PER_LEAF * BLOB_ENTRY_HEADER_BYTES;
pub const MAX_BATCH_LEAVES: usize = 512;
pub const MAX_BATCH_BYTES: usize = MAX_LEAF_BLOBS_BYTES
    + 4
    + MAX_BATCH_LEAVES * (4 + MAX_RAW_LEAF_BYTES + 1 + 4)
    + MAX_AUX_JSON_BYTES;
pub const MAX_SUFFIX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_HANDLE_CIPHERTEXTS_BYTES: usize = 16 * 1024 * 1024;

pub fn check_byte_cap(bytes: &[u8], cap: usize, label: &str) -> Result<(), BridgeError> {
    if bytes.len() > cap {
        return Err(BridgeError::bad(format!(
            "{label} exceeds maximum byte cap ({cap} bytes)"
        )));
    }
    Ok(())
}

pub fn check_str_cap(text: &str, cap: usize, label: &str) -> Result<(), BridgeError> {
    check_byte_cap(text.as_bytes(), cap, label)
}

pub fn deserialize_bounded_json<'a, T: Deserialize<'a>>(
    input: &'a str,
    cap: usize,
    label: &str,
) -> Result<T, BridgeError> {
    check_str_cap(input, cap, label)?;
    serde_json::from_str(input).map_err(BridgeError::from)
}

/// Structured boundary error serialized into `JsError.message` JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BridgeError {
    Alarm {
        alarm: &'static str,
        message: String,
        evidence: Value,
    },
    Rejected {
        status: u16,
        message: String,
    },
}

impl BridgeError {
    #[must_use]
    pub const fn bad(message: String) -> Self {
        Self::Rejected {
            status: 400,
            message,
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            String::from(r#"{"kind":"rejected","status":500,"message":"Serialization error"}"#)
        })
    }
}

impl From<Rejection> for BridgeError {
    fn from(rejection: Rejection) -> Self {
        Self::Rejected {
            status: rejection.status,
            message: rejection.message.to_owned(),
        }
    }
}

impl From<AuditAlarm> for BridgeError {
    fn from(alarm: AuditAlarm) -> Self {
        let kind = alarm_kind(&alarm);
        let message = alarm_message(&alarm).to_owned();
        let evidence = alarm_evidence(&alarm);
        Self::Alarm {
            alarm: kind,
            message,
            evidence,
        }
    }
}

/// Stable human-readable summary message for every `AuditAlarm` variant.
#[must_use]
pub const fn alarm_message(alarm: &AuditAlarm) -> &'static str {
    match alarm {
        AuditAlarm::AuditCheckpointMismatch { .. } => "Audit checkpoint root conflicts with replay",
        AuditAlarm::ConsistencyProofFailed => "Checkpoint rollback or inconsistent pinned prefix",
        AuditAlarm::ContiguousTileReplayFailed { .. } => "Contiguous tile replay failed",
        AuditAlarm::TypeHeadsStepMismatch { .. } => "Type head completeness chain mismatch",
        AuditAlarm::NonMonotonicAuditCheckpoint { .. } => "Non-monotonic audit checkpoint",
        AuditAlarm::CheckpointKeyRollbackBelowAudit { .. } => {
            "Checkpoint key rollback below latest audit"
        }
        AuditAlarm::BelowCheckpointWalkFailed { .. } => "Below-checkpoint per-type walk failed",
        AuditAlarm::StaleOpenEpochDeadline { .. } => "Stale OpenEpoch deadline",
        AuditAlarm::InvalidEpochActivate { .. } => "Invalid EpochActivate leaf",
        AuditAlarm::InvalidEnrollmentSeal { .. } => "Invalid EnrollmentSeal leaf",
        AuditAlarm::InvalidPollSeal { .. } => "Invalid PollSeal leaf",
    }
}

impl From<ApplyError> for BridgeError {
    fn from(err: ApplyError) -> Self {
        match err {
            ApplyError::Rejected(rejection) => rejection.into(),
            ApplyError::CompromiseAlarm(alarm) => alarm.into(),
        }
    }
}

impl From<serde_json::Error> for BridgeError {
    fn from(err: serde_json::Error) -> Self {
        Self::bad(format!("Invalid JSON input: {err}"))
    }
}

/// Maps every `AuditAlarm` variant to the canonical `AuditAlarmKind` string used by `sdk/v2`.
#[must_use]
pub const fn alarm_kind(alarm: &AuditAlarm) -> &'static str {
    match alarm {
        AuditAlarm::TypeHeadsStepMismatch { .. } => "TypeHeadsStepMismatch",
        AuditAlarm::InvalidEpochActivate { .. } => "InvalidEpochActivate",
        AuditAlarm::InvalidEnrollmentSeal { .. } => "InvalidEnrollmentSeal",
        AuditAlarm::InvalidPollSeal { .. } => "InvalidPollSeal",
        AuditAlarm::AuditCheckpointMismatch { .. } => "AuditCheckpointMismatch",
        AuditAlarm::NonMonotonicAuditCheckpoint { .. } => "NonMonotonicAuditCheckpoint",
        AuditAlarm::ConsistencyProofFailed => "ConsistencyProofFailed",
        AuditAlarm::ContiguousTileReplayFailed { .. } => "ContiguousTileReplayFailed",
        AuditAlarm::BelowCheckpointWalkFailed { .. } => "BelowCheckpointWalkFailed",
        AuditAlarm::CheckpointKeyRollbackBelowAudit { .. } => "CheckpointKeyRollbackBelowAudit",
        AuditAlarm::StaleOpenEpochDeadline { .. } => "StaleOpenEpochDeadline",
    }
}

/// Maps every `AuditAlarm` variant into structured JSON evidence for telemetry and alarm persistence.
#[must_use]
pub fn alarm_evidence(alarm: &AuditAlarm) -> Value {
    match alarm {
        AuditAlarm::TypeHeadsStepMismatch { log_seq }
        | AuditAlarm::BelowCheckpointWalkFailed { log_seq } => json!({
            "log_seq": log_seq.get().to_string(),
        }),
        AuditAlarm::InvalidEpochActivate { log_seq, epoch }
        | AuditAlarm::InvalidEnrollmentSeal { log_seq, epoch } => json!({
            "log_seq": log_seq.get().to_string(),
            "epoch": epoch.get().to_string(),
        }),
        AuditAlarm::InvalidPollSeal {
            log_seq,
            poll_id,
            epoch,
        } => json!({
            "log_seq": log_seq.get().to_string(),
            "poll_id": poll_id.to_hex(),
            "epoch": epoch.get().to_string(),
        }),
        AuditAlarm::AuditCheckpointMismatch { expected, observed } => json!({
            "expected": expected.to_hex(),
            "observed": observed.to_hex(),
        }),
        AuditAlarm::NonMonotonicAuditCheckpoint {
            prev_size,
            next_size,
        } => json!({
            "prev_size": prev_size.to_string(),
            "next_size": next_size.to_string(),
        }),
        AuditAlarm::ConsistencyProofFailed => json!({}),
        AuditAlarm::ContiguousTileReplayFailed { at_seq } => json!({
            "at_seq": at_seq.to_string(),
        }),
        AuditAlarm::CheckpointKeyRollbackBelowAudit {
            rollback_size,
            audit_size,
        } => json!({
            "rollback_size": rollback_size.to_string(),
            "audit_size": audit_size.to_string(),
        }),
        AuditAlarm::StaleOpenEpochDeadline {
            epoch,
            deadline_secs,
            now_secs,
        } => json!({
            "epoch": epoch.get().to_string(),
            "deadline_secs": deadline_secs.to_string(),
            "now_secs": now_secs.to_string(),
        }),
    }
}

pub fn serialize_json<T: Serialize>(value: &T) -> Result<String, BridgeError> {
    serde_json::to_string(value).map_err(BridgeError::from)
}

pub fn deserialize_json<'a, T: Deserialize<'a>>(input: &'a str) -> Result<T, BridgeError> {
    deserialize_bounded_json(input, MAX_JSON_ARG_BYTES, "JSON input")
}

pub fn parse_sha256_hex(hex_str: &str) -> Result<Sha256Digest, BridgeError> {
    if hex_str.len() != 64 {
        return Err(BridgeError::bad(String::from("Invalid hex length")));
    }
    Sha256Digest::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_ed25519_pk_hex(hex_str: &str) -> Result<Ed25519PubKeyBytes, BridgeError> {
    if hex_str.len() != 64 {
        return Err(BridgeError::bad(String::from("Invalid hex length")));
    }
    Ed25519PubKeyBytes::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_ed25519_sig_hex(hex_str: &str) -> Result<Ed25519SigBytes, BridgeError> {
    if hex_str.len() != 128 {
        return Err(BridgeError::bad(String::from("Invalid hex length")));
    }
    Ed25519SigBytes::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_hex_digest_list(json: &str) -> Result<Vec<Sha256Digest>, BridgeError> {
    let items: Vec<String> = deserialize_json(json)?;
    items.iter().map(|s| parse_sha256_hex(s)).collect()
}

pub fn parse_decimal_u64(s: &str, _label: &str) -> Result<u64, BridgeError> {
    if !proxeny_core::crypto::canonical_decimal(s) {
        return Err(BridgeError::bad(String::from("Expected canonical decimal")));
    }
    s.parse()
        .map_err(|_| BridgeError::bad(String::from("Expected canonical decimal")))
}

pub fn parse_decimal_u16(s: &str, label: &str) -> Result<u16, BridgeError> {
    let n = parse_decimal_u64(s, label)?;
    u16::try_from(n).map_err(|_| BridgeError::bad(format!("{label} out of u16 range")))
}

pub fn parse_decimal_u8(s: &str, label: &str) -> Result<u8, BridgeError> {
    let n = parse_decimal_u64(s, label)?;
    u8::try_from(n).map_err(|_| BridgeError::bad(format!("{label} out of u8 range")))
}

pub fn parse_blobs_binary(
    blobs_bin: &[u8],
) -> Result<BTreeMap<Sha256Digest, Vec<u8>>, BridgeError> {
    check_byte_cap(blobs_bin, MAX_LEAF_BLOBS_BYTES, "blobs_bin")?;
    let mut cursor = blobs_bin;
    let map = parse_blobs_from_cursor(&mut cursor, MAX_LEAF_BLOBS_BYTES)?;
    if !cursor.is_empty() {
        return Err(BridgeError::bad(String::from(
            "Trailing bytes in binary blob map",
        )));
    }
    Ok(map)
}

pub type DecodedBatchLeaf = (Vec<u8>, Value, BTreeMap<Sha256Digest, Vec<u8>>);

pub fn parse_leaves_batch_binary(batch_bin: &[u8]) -> Result<Vec<DecodedBatchLeaf>, BridgeError> {
    check_byte_cap(batch_bin, MAX_BATCH_BYTES, "batch_bin")?;
    let mut cursor = batch_bin;
    let leaf_count = read_u32_le(&mut cursor, "batch leaf count")?;
    if leaf_count > MAX_BATCH_LEAVES {
        return Err(BridgeError::bad(format!(
            "Batch leaf count {leaf_count} exceeds {MAX_BATCH_LEAVES}"
        )));
    }
    let mut out = Vec::with_capacity(leaf_count);
    for _ in 0..leaf_count {
        let leaf_len = read_u32_le(&mut cursor, "raw_leaf length")?;
        if leaf_len > MAX_RAW_LEAF_BYTES {
            return Err(BridgeError::bad(format!(
                "raw_leaf exceeds maximum byte cap ({MAX_RAW_LEAF_BYTES} bytes)"
            )));
        }
        let raw_leaf = read_exact_slice(&mut cursor, leaf_len, "raw_leaf")?.to_vec();
        let has_aux = read_u8(&mut cursor, "aux presence flag")?;
        let aux = match has_aux {
            0 => Value::Null,
            1 => {
                let aux_len = read_u32_le(&mut cursor, "aux_json length")?;
                if aux_len > MAX_AUX_JSON_BYTES {
                    return Err(BridgeError::bad(format!(
                        "aux_json exceeds maximum byte cap ({MAX_AUX_JSON_BYTES} bytes)"
                    )));
                }
                let aux_bytes = read_exact_slice(&mut cursor, aux_len, "aux_json")?;
                let aux_str = std::str::from_utf8(aux_bytes)
                    .map_err(|_| BridgeError::bad(String::from("Invalid UTF-8 in aux_json")))?;
                parse_optional_aux(Some(aux_str))?
            }
            _ => {
                return Err(BridgeError::bad(String::from("Invalid aux presence flag")));
            }
        };
        let blobs = parse_blobs_from_cursor(&mut cursor, MAX_LEAF_BLOBS_BYTES)?;
        out.push((raw_leaf, aux, blobs));
    }
    if !cursor.is_empty() {
        return Err(BridgeError::bad(String::from(
            "Trailing bytes in leaf batch",
        )));
    }
    Ok(out)
}

pub fn parse_name_ciphertexts_binary(bin: &[u8]) -> Result<BTreeMap<LogSeq, Vec<u8>>, BridgeError> {
    check_byte_cap(bin, MAX_HANDLE_CIPHERTEXTS_BYTES, "ciphertexts_bin")?;
    let mut cursor = bin;
    let count = read_u32_le(&mut cursor, "ciphertext count")?;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let seq = LogSeq::new(read_u64_le(&mut cursor, "name log_seq")?);
        let len = read_u32_le(&mut cursor, "ciphertext length")?;
        let bytes = read_exact_slice(&mut cursor, len, "ciphertext")?.to_vec();
        if out.insert(seq, bytes).is_some() {
            return Err(BridgeError::bad(String::from(
                "Duplicate name leaf sequence",
            )));
        }
    }
    if !cursor.is_empty() {
        return Err(BridgeError::bad(String::from(
            "Trailing bytes in ciphertexts input",
        )));
    }
    Ok(out)
}

pub fn parse_blobs_from_cursor(
    cursor: &mut &[u8],
    max_total_bytes: usize,
) -> Result<BTreeMap<Sha256Digest, Vec<u8>>, BridgeError> {
    let count = read_u32_le(cursor, "blob count")?;
    if count > MAX_BLOBS_PER_LEAF {
        return Err(BridgeError::bad(format!(
            "Companion blob count {count} exceeds {MAX_BLOBS_PER_LEAF}"
        )));
    }
    let mut map = BTreeMap::new();
    let mut total_bytes = 0_usize;
    for _ in 0..count {
        let digest_bytes = read_exact_slice(cursor, 32, "blob digest")?;
        let digest = Sha256Digest::from_bytes(
            digest_bytes
                .try_into()
                .map_err(|_| BridgeError::bad(String::from("Invalid blob digest length")))?,
        );
        let blob_len = read_u32_le(cursor, "blob length")?;
        total_bytes = total_bytes.checked_add(blob_len).ok_or_else(|| {
            BridgeError::bad(format!(
                "companion blobs exceed maximum byte cap ({max_total_bytes} bytes)"
            ))
        })?;
        if total_bytes > max_total_bytes {
            return Err(BridgeError::bad(format!(
                "companion blobs exceed maximum byte cap ({max_total_bytes} bytes)"
            )));
        }
        let body = read_exact_slice(cursor, blob_len, "companion blob")?.to_vec();
        if map.insert(digest, body).is_some() {
            return Err(BridgeError::bad(String::from(
                "Duplicate companion blob digest",
            )));
        }
    }
    Ok(map)
}

pub fn read_u8(cursor: &mut &[u8], label: &str) -> Result<u8, BridgeError> {
    let Some((&first, rest)) = cursor.split_first() else {
        return Err(BridgeError::bad(format!("Truncated binary {label}")));
    };
    *cursor = rest;
    Ok(first)
}

pub fn read_u32_le(cursor: &mut &[u8], label: &str) -> Result<usize, BridgeError> {
    let raw = read_exact_slice(cursor, 4, label)?;
    let arr: [u8; 4] = raw
        .try_into()
        .map_err(|_| BridgeError::bad(format!("Truncated binary {label}")))?;
    let val = u32::from_le_bytes(arr);
    usize::try_from(val).map_err(|_| BridgeError::bad(format!("{label} exceeds address space")))
}

pub fn read_u64_le(cursor: &mut &[u8], label: &str) -> Result<u64, BridgeError> {
    let raw = read_exact_slice(cursor, 8, label)?;
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| BridgeError::bad(format!("Truncated binary {label}")))?;
    Ok(u64::from_le_bytes(arr))
}

pub fn read_exact_slice<'a>(
    cursor: &mut &'a [u8],
    len: usize,
    label: &str,
) -> Result<&'a [u8], BridgeError> {
    if cursor.len() < len {
        return Err(BridgeError::bad(format!("Truncated binary {label}")));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

pub fn parse_blobs_map(blobs_json: &str) -> Result<BTreeMap<Sha256Digest, Vec<u8>>, BridgeError> {
    let raw_map: BTreeMap<String, String> =
        deserialize_bounded_json(blobs_json, MAX_BLOBS_JSON_BYTES, "blobs_json")?;
    raw_map
        .into_iter()
        .map(|(digest_hex, body_hex)| {
            let digest = parse_sha256_hex(&digest_hex)?;
            let bytes = decode_lowercase_hex(&body_hex, "companion blob")?;
            Ok((digest, bytes))
        })
        .collect()
}

pub fn parse_optional_aux(aux_json: Option<&str>) -> Result<Value, BridgeError> {
    let Some(raw) = aux_json else {
        return Ok(Value::Null);
    };
    let value: Value = deserialize_bounded_json(raw, MAX_AUX_JSON_BYTES, "aux_json")?;
    if value.is_null() {
        return Err(BridgeError::bad(String::from(
            "aux_json cannot be empty or null",
        )));
    }
    Ok(value)
}

pub fn parse_epoch_decimal(s: &str) -> Result<Epoch, BridgeError> {
    let n = parse_decimal_u64(s, "epoch")?;
    Epoch::new(n).map_err(BridgeError::from)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisDto {
    deployment_id: DeploymentId,
    origin: String,
    coord_checkpoint_pk: Ed25519PubKeyBytes,
    admin_set: AdminSetConfig,
    policy: Policy,
    witnesses: WitnessSetPayload,
    transport_mode: TransportMode,
    recovery_root_pk: Option<proxeny_core::v2::payloads::HybridPubKey>,
    initial_epoch: Option<Epoch>,
    directory: Vec<Bn254Scalar>,
    bans: Vec<BanEntry>,
    proof_system: ProofSystem,
    #[serde(default)]
    verifying_key_digests: Option<[Sha256Digest; 4]>,
}

pub fn parse_genesis_json(json: &str) -> Result<GenesisConfig, BridgeError> {
    let raw: Value = deserialize_bounded_json(json, MAX_GENESIS_JSON_BYTES, "genesis JSON")?;
    let Some(obj) = raw.as_object() else {
        return Err(BridgeError::bad(String::from(
            "Expected genesis JSON object",
        )));
    };
    for required in [
        "recovery_root_pk",
        "initial_epoch",
        "directory",
        "bans",
        "proof_system",
    ] {
        if !obj.contains_key(required) {
            return Err(BridgeError::bad(format!(
                "Missing required genesis field: {required}"
            )));
        }
    }
    if obj.get("verifying_key_digests").is_some_and(Value::is_null) {
        return Err(BridgeError::bad(String::from(
            "verifying_key_digests cannot be null",
        )));
    }
    let dto: GenesisDto = serde_json::from_value(raw)?;
    Ok(GenesisConfig {
        deployment_id: dto.deployment_id,
        origin: dto.origin,
        coord_checkpoint_pk: dto.coord_checkpoint_pk,
        admin_set: dto.admin_set,
        policy: dto.policy,
        witnesses: dto.witnesses,
        transport_mode: dto.transport_mode,
        recovery_root_pk: dto.recovery_root_pk,
        initial_epoch: dto.initial_epoch,
        directory: dto.directory,
        bans: dto.bans,
        proof_system: dto.proof_system,
        verifying_key_digests: dto.verifying_key_digests,
    })
}

pub fn parse_vkeys_json(
    join_json: &str,
    claim_json: &str,
    ban_chunk_json: &str,
    member_json: &str,
) -> Result<PreparedV2VerifyingKeys, BridgeError> {
    let join: Value = deserialize_bounded_json(join_json, MAX_VKEY_JSON_BYTES, "join_gate vkey")?;
    let claim: Value =
        deserialize_bounded_json(claim_json, MAX_VKEY_JSON_BYTES, "claim_gate vkey")?;
    let ban_chunk: Value =
        deserialize_bounded_json(ban_chunk_json, MAX_VKEY_JSON_BYTES, "ban_chunk_gate vkey")?;
    let member: Value =
        deserialize_bounded_json(member_json, MAX_VKEY_JSON_BYTES, "member_gate vkey")?;
    PreparedV2VerifyingKeys::from_snarkjs_values(&join, &claim, &ban_chunk, &member)
        .map_err(BridgeError::from)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeHeadDto {
    pub count: String,
    pub last_seq: String,
    pub chain_hash: String,
}

impl TypeHeadDto {
    #[must_use]
    pub fn from_core(head: TypeHead) -> Self {
        Self {
            count: head.count.to_string(),
            last_seq: head.last_seq.to_string(),
            chain_hash: head.chain_hash.to_hex(),
        }
    }

    pub fn into_core(self) -> Result<TypeHead, BridgeError> {
        Ok(TypeHead {
            count: parse_decimal_u64(&self.count, "type head count")?,
            last_seq: parse_decimal_u64(&self.last_seq, "type head last_seq")?,
            chain_hash: parse_sha256_hex(&self.chain_hash)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TypeHeadCamelDto {
    count: Value,
    last_seq: Value,
    chain_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum PinTypeHeadInput {
    Tuple([Value; 3]),
    Camel(TypeHeadCamelDto),
    Snake(TypeHeadDto),
}

fn parse_pin_counter(value: &Value, label: &str) -> Result<u64, BridgeError> {
    match value {
        Value::String(s) => parse_decimal_u64(s, label),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| BridgeError::bad(String::from("Expected canonical decimal"))),
        _ => Err(BridgeError::bad(String::from("Expected canonical decimal"))),
    }
}

impl PinTypeHeadInput {
    fn into_core(self) -> Result<TypeHead, BridgeError> {
        match self {
            Self::Tuple([count, last_seq, chain_hash]) => {
                let hash_str = chain_hash
                    .as_str()
                    .ok_or_else(|| BridgeError::bad(String::from("Invalid hex length")))?;
                Ok(TypeHead {
                    count: parse_pin_counter(&count, "type head count")?,
                    last_seq: parse_pin_counter(&last_seq, "type head lastSeq")?,
                    chain_hash: parse_sha256_hex(hash_str)?,
                })
            }
            Self::Camel(dto) => Ok(TypeHead {
                count: parse_pin_counter(&dto.count, "type head count")?,
                last_seq: parse_pin_counter(&dto.last_seq, "type head lastSeq")?,
                chain_hash: parse_sha256_hex(&dto.chain_hash)?,
            }),
            Self::Snake(dto) => dto.into_core(),
        }
    }
}

pub fn type_heads_to_dto(heads: &[TypeHead; 10]) -> Vec<TypeHeadDto> {
    heads.iter().copied().map(TypeHeadDto::from_core).collect()
}

pub fn parse_type_heads_vec(items: Vec<TypeHeadDto>) -> Result<[TypeHead; 10], BridgeError> {
    if items.len() != 10 {
        return Err(BridgeError::bad(String::from(
            "Expected exactly 10 type heads",
        )));
    }
    let mut out = TypeHead::genesis_array();
    for (slot, item) in out.iter_mut().zip(items) {
        *slot = item.into_core()?;
    }
    Ok(out)
}

fn validate_origin(origin: &str) -> Result<(), BridgeError> {
    const EMPTY_ROOT_B64: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let probe = format!("{origin}\n0\n{EMPTY_ROOT_B64}\n");
    CheckpointBody::parse_body(&probe)
        .map(|_| ())
        .map_err(BridgeError::from)
}

fn parse_threshold_k(value: &Value, witness_len: usize) -> Result<u8, BridgeError> {
    let raw = match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => Some(parse_decimal_u64(s, "thresholdK")?),
        _ => None,
    }
    .ok_or_else(|| BridgeError::bad(String::from("Invalid witness threshold")))?;
    let k = u8::try_from(raw)
        .map_err(|_| BridgeError::bad(String::from("Invalid witness threshold")))?;
    if usize::from(k) > witness_len || witness_len > 64 {
        return Err(BridgeError::bad(String::from("Invalid witness threshold")));
    }
    Ok(k)
}

fn build_witness_set(
    witnesses: Vec<WitnessEntryDto>,
    threshold_k: &Value,
) -> Result<WitnessSetPayload, BridgeError> {
    let k = parse_threshold_k(threshold_k, witnesses.len())?;
    let mut seen_names = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    let mut entries = Vec::with_capacity(witnesses.len());
    for entry in witnesses {
        let pub_key = parse_ed25519_pk_hex(&entry.pub_key)?;
        if !seen_names.insert(entry.name.clone()) || !seen_keys.insert(pub_key) {
            return Err(BridgeError::bad(String::from("Duplicate witness")));
        }
        entries.push(WitnessEntry {
            name: entry.name,
            pub_key,
        });
    }
    WitnessSetPayload::new(entries, k).map_err(BridgeError::from)
}

fn validate_pin_headers(size: u64, heads: &[TypeHead; 10]) -> Result<(), BridgeError> {
    let mut total = 0_u64;
    for head in heads {
        if head.count == 0 {
            if head.last_seq != u64::MAX || head.chain_hash != Sha256Digest::ZERO {
                return Err(BridgeError::bad(String::from("Invalid empty type head")));
            }
        } else if head.last_seq >= size {
            return Err(BridgeError::bad(String::from(
                "Invalid non-empty type head sequence",
            )));
        }
        total = total
            .checked_add(head.count)
            .ok_or_else(|| BridgeError::bad(String::from("Invalid pinned audit floor")))?;
    }
    if total != size {
        return Err(BridgeError::bad(String::from(
            "Type head counts do not sum to logSeq",
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WitnessEntryDto {
    pub name: String,
    #[serde(alias = "pub_key")]
    pub pub_key: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSyncPinOutDto {
    pub origin: String,
    pub coord_pk: String,
    pub tree_size: String,
    pub root_hash: String,
    pub latest_audit_tree_size: String,
    pub latest_audit_root: String,
    pub latest_audit_type_heads: Vec<[String; 3]>,
    pub threshold_k: u8,
    pub witnesses: Vec<WitnessEntryDto>,
}

impl ClientSyncPinOutDto {
    #[must_use]
    pub fn from_core(pin: &ClientSyncPin) -> Self {
        Self {
            origin: pin.origin.clone(),
            coord_pk: pin.coord_pk.to_hex(),
            tree_size: pin.tree_size.to_string(),
            root_hash: pin.root_hash.to_hex(),
            latest_audit_tree_size: pin.latest_audit_tree_size.to_string(),
            latest_audit_root: pin.latest_audit_root.to_hex(),
            latest_audit_type_heads: pin
                .latest_audit_type_heads
                .iter()
                .map(|h| {
                    [
                        h.count.to_string(),
                        h.last_seq.to_string(),
                        h.chain_hash.to_hex(),
                    ]
                })
                .collect(),
            threshold_k: pin.witnesses.threshold_k(),
            witnesses: pin
                .witnesses
                .witnesses()
                .iter()
                .map(|w| WitnessEntryDto {
                    name: w.name.clone(),
                    pub_key: w.pub_key.to_hex(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ClientSyncPinInDto {
    origin: String,
    coord_pk: String,
    tree_size: Value,
    root_hash: String,
    latest_audit_tree_size: Value,
    latest_audit_root: String,
    latest_audit_type_heads: Vec<PinTypeHeadInput>,
    threshold_k: Value,
    witnesses: Vec<WitnessEntryDto>,
}

pub fn parse_client_sync_pin(json: &str) -> Result<ClientSyncPin, BridgeError> {
    let dto: ClientSyncPinInDto = deserialize_json(json)?;
    validate_origin(&dto.origin)?;
    let tree_size = parse_pin_counter(&dto.tree_size, "treeSize")?;
    let latest_audit_tree_size =
        parse_pin_counter(&dto.latest_audit_tree_size, "latestAuditTreeSize")?;
    if latest_audit_tree_size > tree_size || dto.latest_audit_type_heads.len() != 10 {
        return Err(BridgeError::bad(String::from("Invalid pinned audit floor")));
    }
    let mut latest_audit_type_heads = TypeHead::genesis_array();
    for (slot, item) in latest_audit_type_heads
        .iter_mut()
        .zip(dto.latest_audit_type_heads)
    {
        *slot = item.into_core()?;
    }
    validate_pin_headers(latest_audit_tree_size, &latest_audit_type_heads)?;
    Ok(ClientSyncPin {
        origin: dto.origin,
        coord_pk: parse_ed25519_pk_hex(&dto.coord_pk)?,
        tree_size,
        root_hash: parse_sha256_hex(&dto.root_hash)?,
        latest_audit_tree_size,
        latest_audit_root: parse_sha256_hex(&dto.latest_audit_root)?,
        latest_audit_type_heads,
        witnesses: build_witness_set(dto.witnesses, &dto.threshold_k)?,
    })
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientTrustAnchorOutDto {
    pub origin: String,
    pub coord_pk: String,
    pub threshold_k: u8,
    pub witnesses: Vec<WitnessEntryDto>,
}

impl ClientTrustAnchorOutDto {
    #[must_use]
    pub fn from_core(anchor: &ClientTrustAnchor) -> Self {
        Self {
            origin: anchor.origin.clone(),
            coord_pk: anchor.coord_pk.to_hex(),
            threshold_k: anchor.witnesses.threshold_k(),
            witnesses: anchor
                .witnesses
                .witnesses()
                .iter()
                .map(|w| WitnessEntryDto {
                    name: w.name.clone(),
                    pub_key: w.pub_key.to_hex(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ClientTrustAnchorInDto {
    origin: String,
    coord_pk: String,
    threshold_k: Value,
    witnesses: Vec<WitnessEntryDto>,
}

pub fn parse_trust_anchor_json(json: &str) -> Result<ClientTrustAnchor, BridgeError> {
    let dto: ClientTrustAnchorInDto = deserialize_json(json)?;
    validate_origin(&dto.origin)?;
    Ok(ClientTrustAnchor {
        origin: dto.origin,
        coord_pk: parse_ed25519_pk_hex(&dto.coord_pk)?,
        witnesses: build_witness_set(dto.witnesses, &dto.threshold_k)?,
    })
}

#[derive(Clone, Debug, Serialize)]
struct LeafHeaderDto {
    log_seq: String,
    type_heads_pre: Vec<TypeHeadDto>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafHeaderInputDto {
    log_seq: String,
    type_heads_pre: Vec<TypeHeadDto>,
}

fn header_to_dto(header: &LeafHeader) -> LeafHeaderDto {
    LeafHeaderDto {
        log_seq: header.log_seq.get().to_string(),
        type_heads_pre: type_heads_to_dto(&header.type_heads_pre),
    }
}

fn dto_to_header(dto: LeafHeaderInputDto) -> Result<LeafHeader, BridgeError> {
    Ok(LeafHeader {
        log_seq: LogSeq::new(parse_decimal_u64(&dto.log_seq, "log_seq")?),
        type_heads_pre: parse_type_heads_vec(dto.type_heads_pre)?,
    })
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "leaf_type")]
enum StateLeafOutDto {
    AuthorityGov {
        class_id: u8,
        header: LeafHeaderDto,
        auth_seq: String,
        kind: u8,
        payload_digest: String,
        nonce_hex: String,
    },
    Moderation {
        class_id: u8,
        header: LeafHeaderDto,
        epoch: String,
        kind: u8,
        payload_digest: String,
        nonce_hex: String,
    },
    Admission {
        class_id: u8,
        header: LeafHeaderDto,
        admit_kind: u8,
        directory_id: Bn254Scalar,
        cert_digest: String,
    },
    EnrollmentSeal {
        class_id: u8,
        header: LeafHeaderDto,
        epoch: String,
        batch_count: u32,
        batch_digest: String,
        merkle_root_e: Bn254Scalar,
        coord_sig: String,
    },
    PersonaClaim {
        class_id: u8,
        header: LeafHeaderDto,
        epoch: String,
        slot: u8,
        persona_pk: String,
        tag_nonce: Bn254Scalar,
        persona_tag: Bn254Scalar,
        kem_pub_field: Bn254Scalar,
        nullifier: Bn254Scalar,
        link_tag_l: Bn254Scalar,
        merkle_root_e: Bn254Scalar,
        claim_proof_digest: String,
        persona_sig: String,
    },
    PersonaName {
        class_id: u8,
        header: LeafHeaderDto,
        persona_pk: String,
        claim_seq: String,
        claim_epoch: String,
        ciphertext_digest: String,
        persona_sig: String,
    },
    ModAccept {
        class_id: u8,
        header: LeafHeaderDto,
        persona_pk_hash: String,
        mod_signing_pks_digest: String,
        persona_sig: String,
        mod_sigs_digest: String,
    },
    GatewayConfig {
        class_id: u8,
        header: LeafHeaderDto,
        key_id_hex: String,
        hpke_config_digest: String,
        valid_from_seq: String,
        coord_sig: String,
    },
    PollSeal {
        class_id: u8,
        header: LeafHeaderDto,
        poll_id: String,
        epoch: String,
        vote_count: u32,
        sorted_votes_digest: String,
        coord_sig: String,
    },
    EpochActivate {
        class_id: u8,
        header: LeafHeaderDto,
        epoch: String,
        coord_sig: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "leaf_type", deny_unknown_fields)]
enum StateLeafInDto {
    AuthorityGov {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        auth_seq: String,
        kind: u8,
        payload_digest: String,
        nonce_hex: String,
    },
    Moderation {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        epoch: String,
        kind: u8,
        payload_digest: String,
        nonce_hex: String,
    },
    Admission {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        admit_kind: u8,
        directory_id: Bn254Scalar,
        cert_digest: String,
    },
    EnrollmentSeal {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        epoch: String,
        batch_count: u32,
        batch_digest: String,
        merkle_root_e: Bn254Scalar,
        coord_sig: String,
    },
    PersonaClaim {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        epoch: String,
        slot: u8,
        persona_pk: String,
        tag_nonce: Bn254Scalar,
        persona_tag: Bn254Scalar,
        kem_pub_field: Bn254Scalar,
        nullifier: Bn254Scalar,
        link_tag_l: Bn254Scalar,
        merkle_root_e: Bn254Scalar,
        claim_proof_digest: String,
        persona_sig: String,
    },
    PersonaName {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        persona_pk: String,
        claim_seq: String,
        claim_epoch: String,
        ciphertext_digest: String,
        persona_sig: String,
    },
    ModAccept {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        persona_pk_hash: String,
        mod_signing_pks_digest: String,
        persona_sig: String,
        mod_sigs_digest: String,
    },
    GatewayConfig {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        key_id_hex: String,
        hpke_config_digest: String,
        valid_from_seq: String,
        coord_sig: String,
    },
    PollSeal {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        poll_id: String,
        epoch: String,
        vote_count: u32,
        sorted_votes_digest: String,
        coord_sig: String,
    },
    EpochActivate {
        #[serde(default)]
        class_id: Option<u8>,
        header: LeafHeaderInputDto,
        epoch: String,
        coord_sig: String,
    },
}

pub fn parse_fixed_hex<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], BridgeError> {
    proxeny_core::crypto::unhex::<N>(hex_str)
        .ok_or_else(|| BridgeError::bad(format!("Invalid lowercase {label} hex")))
}

fn state_leaf_to_dto_low(
    leaf: &StateLeaf,
    class_id: u8,
    header: LeafHeaderDto,
) -> Option<StateLeafOutDto> {
    match leaf {
        StateLeaf::AuthorityGov {
            auth_seq,
            kind,
            payload_digest,
            nonce,
            ..
        } => Some(StateLeafOutDto::AuthorityGov {
            class_id,
            header,
            auth_seq: auth_seq.get().to_string(),
            kind: kind.as_u8(),
            payload_digest: payload_digest.to_hex(),
            nonce_hex: hex::encode(nonce),
        }),
        StateLeaf::Moderation {
            epoch,
            kind,
            payload_digest,
            nonce,
            ..
        } => Some(StateLeafOutDto::Moderation {
            class_id,
            header,
            epoch: epoch.get().to_string(),
            kind: kind.as_u8(),
            payload_digest: payload_digest.to_hex(),
            nonce_hex: hex::encode(nonce),
        }),
        StateLeaf::Admission {
            admit_kind,
            directory_id,
            cert_digest,
            ..
        } => Some(StateLeafOutDto::Admission {
            class_id,
            header,
            admit_kind: admit_kind.as_u8(),
            directory_id: *directory_id,
            cert_digest: cert_digest.to_hex(),
        }),
        StateLeaf::EnrollmentSeal {
            epoch,
            batch_count,
            batch_digest,
            merkle_root_e,
            coord_sig,
            ..
        } => Some(StateLeafOutDto::EnrollmentSeal {
            class_id,
            header,
            epoch: epoch.get().to_string(),
            batch_count: *batch_count,
            batch_digest: batch_digest.to_hex(),
            merkle_root_e: *merkle_root_e,
            coord_sig: coord_sig.to_hex(),
        }),
        StateLeaf::PersonaClaim {
            epoch,
            slot,
            persona_pk,
            tag_nonce,
            persona_tag,
            kem_pub_field,
            nullifier,
            link_tag_l,
            merkle_root_e,
            claim_proof_digest,
            persona_sig,
            ..
        } => Some(StateLeafOutDto::PersonaClaim {
            class_id,
            header,
            epoch: epoch.get().to_string(),
            slot: slot.as_u8(),
            persona_pk: persona_pk.to_hex(),
            tag_nonce: *tag_nonce,
            persona_tag: *persona_tag,
            kem_pub_field: *kem_pub_field,
            nullifier: *nullifier,
            link_tag_l: *link_tag_l,
            merkle_root_e: *merkle_root_e,
            claim_proof_digest: claim_proof_digest.to_hex(),
            persona_sig: persona_sig.to_hex(),
        }),
        _ => None,
    }
}

fn state_leaf_to_dto_high(
    leaf: &StateLeaf,
    class_id: u8,
    header: LeafHeaderDto,
) -> Option<StateLeafOutDto> {
    match leaf {
        StateLeaf::PersonaName {
            persona_pk,
            claim_seq,
            claim_epoch,
            ciphertext_digest,
            persona_sig,
            ..
        } => Some(StateLeafOutDto::PersonaName {
            class_id,
            header,
            persona_pk: persona_pk.to_hex(),
            claim_seq: claim_seq.get().to_string(),
            claim_epoch: claim_epoch.get().to_string(),
            ciphertext_digest: ciphertext_digest.to_hex(),
            persona_sig: persona_sig.to_hex(),
        }),
        StateLeaf::ModAccept {
            persona_pk_hash,
            mod_signing_pks_digest,
            persona_sig,
            mod_sigs_digest,
            ..
        } => Some(StateLeafOutDto::ModAccept {
            class_id,
            header,
            persona_pk_hash: persona_pk_hash.to_hex(),
            mod_signing_pks_digest: mod_signing_pks_digest.to_hex(),
            persona_sig: persona_sig.to_hex(),
            mod_sigs_digest: mod_sigs_digest.to_hex(),
        }),
        StateLeaf::GatewayConfig {
            key_id,
            hpke_config_digest,
            valid_from_seq,
            coord_sig,
            ..
        } => Some(StateLeafOutDto::GatewayConfig {
            class_id,
            header,
            key_id_hex: hex::encode(key_id),
            hpke_config_digest: hpke_config_digest.to_hex(),
            valid_from_seq: valid_from_seq.get().to_string(),
            coord_sig: coord_sig.to_hex(),
        }),
        StateLeaf::PollSeal {
            poll_id,
            epoch,
            vote_count,
            sorted_votes_digest,
            coord_sig,
            ..
        } => Some(StateLeafOutDto::PollSeal {
            class_id,
            header,
            poll_id: hex::encode(poll_id),
            epoch: epoch.get().to_string(),
            vote_count: *vote_count,
            sorted_votes_digest: sorted_votes_digest.to_hex(),
            coord_sig: coord_sig.to_hex(),
        }),
        StateLeaf::EpochActivate {
            epoch, coord_sig, ..
        } => Some(StateLeafOutDto::EpochActivate {
            class_id,
            header,
            epoch: epoch.get().to_string(),
            coord_sig: coord_sig.to_hex(),
        }),
        _ => None,
    }
}

pub fn state_leaf_to_json(leaf: &StateLeaf) -> Result<String, BridgeError> {
    let class_id = leaf.class().as_u8();
    let header = header_to_dto(leaf.header());
    let dto = state_leaf_to_dto_low(leaf, class_id, header.clone())
        .or_else(|| state_leaf_to_dto_high(leaf, class_id, header))
        .ok_or_else(|| BridgeError::bad("Unsupported state leaf variant".to_owned()))?;
    serialize_json(&dto)
}

fn check_optional_class_id(class_id: Option<u8>, leaf: &StateLeaf) -> Result<(), BridgeError> {
    if let Some(id) = class_id
        && id != leaf.class().as_u8()
    {
        return Err(BridgeError::bad(
            "Mismatched state leaf class_id".to_owned(),
        ));
    }
    Ok(())
}

fn dto_to_state_leaf_low(dto: StateLeafInDto) -> Result<StateLeaf, BridgeError> {
    match dto {
        StateLeafInDto::AuthorityGov {
            class_id,
            header,
            auth_seq,
            kind,
            payload_digest,
            nonce_hex,
        } => {
            let leaf = StateLeaf::AuthorityGov {
                header: dto_to_header(header)?,
                auth_seq: AuthSeq::new(parse_decimal_u64(&auth_seq, "auth_seq")?),
                kind: AuthorityGovKind::try_from(kind)?,
                payload_digest: parse_sha256_hex(&payload_digest)?,
                nonce: parse_fixed_hex::<16>(&nonce_hex, "nonce")?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::Moderation {
            class_id,
            header,
            epoch,
            kind,
            payload_digest,
            nonce_hex,
        } => {
            let leaf = StateLeaf::Moderation {
                header: dto_to_header(header)?,
                epoch: parse_epoch_decimal(&epoch)?,
                kind: ModerationKind::try_from(kind)?,
                payload_digest: parse_sha256_hex(&payload_digest)?,
                nonce: parse_fixed_hex::<16>(&nonce_hex, "nonce")?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::Admission {
            class_id,
            header,
            admit_kind,
            directory_id,
            cert_digest,
        } => {
            let leaf = StateLeaf::Admission {
                header: dto_to_header(header)?,
                admit_kind: AdmitKind::try_from(admit_kind)?,
                directory_id,
                cert_digest: parse_sha256_hex(&cert_digest)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::EnrollmentSeal {
            class_id,
            header,
            epoch,
            batch_count,
            batch_digest,
            merkle_root_e,
            coord_sig,
        } => {
            let leaf = StateLeaf::EnrollmentSeal {
                header: dto_to_header(header)?,
                epoch: parse_epoch_decimal(&epoch)?,
                batch_count,
                batch_digest: parse_sha256_hex(&batch_digest)?,
                merkle_root_e,
                coord_sig: parse_ed25519_sig_hex(&coord_sig)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::PersonaClaim { .. } => dto_to_persona_claim(dto),
        other => dto_to_state_leaf_high(other),
    }
}

fn dto_to_persona_claim(dto: StateLeafInDto) -> Result<StateLeaf, BridgeError> {
    let StateLeafInDto::PersonaClaim {
        class_id,
        header,
        epoch,
        slot,
        persona_pk,
        tag_nonce,
        persona_tag,
        kem_pub_field,
        nullifier,
        link_tag_l,
        merkle_root_e,
        claim_proof_digest,
        persona_sig,
    } = dto
    else {
        return Err(BridgeError::bad("Unexpected leaf variant".to_owned()));
    };
    let leaf = StateLeaf::PersonaClaim {
        header: dto_to_header(header)?,
        epoch: parse_epoch_decimal(&epoch)?,
        slot: PersonaSlot::try_from(slot)?,
        persona_pk: parse_ed25519_pk_hex(&persona_pk)?,
        tag_nonce,
        persona_tag,
        kem_pub_field,
        nullifier,
        link_tag_l,
        merkle_root_e,
        claim_proof_digest: parse_sha256_hex(&claim_proof_digest)?,
        persona_sig: parse_ed25519_sig_hex(&persona_sig)?,
    };
    check_optional_class_id(class_id, &leaf)?;
    Ok(leaf)
}

fn dto_to_state_leaf_high(dto: StateLeafInDto) -> Result<StateLeaf, BridgeError> {
    match dto {
        StateLeafInDto::PersonaName {
            class_id,
            header,
            persona_pk,
            claim_seq,
            claim_epoch,
            ciphertext_digest,
            persona_sig,
        } => {
            let leaf = StateLeaf::PersonaName {
                header: dto_to_header(header)?,
                persona_pk: parse_ed25519_pk_hex(&persona_pk)?,
                claim_seq: LogSeq::new(parse_decimal_u64(&claim_seq, "claim_seq")?),
                claim_epoch: parse_epoch_decimal(&claim_epoch)?,
                ciphertext_digest: parse_sha256_hex(&ciphertext_digest)?,
                persona_sig: parse_ed25519_sig_hex(&persona_sig)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::ModAccept {
            class_id,
            header,
            persona_pk_hash,
            mod_signing_pks_digest,
            persona_sig,
            mod_sigs_digest,
        } => {
            let leaf = StateLeaf::ModAccept {
                header: dto_to_header(header)?,
                persona_pk_hash: parse_sha256_hex(&persona_pk_hash)?,
                mod_signing_pks_digest: parse_sha256_hex(&mod_signing_pks_digest)?,
                persona_sig: parse_ed25519_sig_hex(&persona_sig)?,
                mod_sigs_digest: parse_sha256_hex(&mod_sigs_digest)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::GatewayConfig {
            class_id,
            header,
            key_id_hex,
            hpke_config_digest,
            valid_from_seq,
            coord_sig,
        } => {
            let leaf = StateLeaf::GatewayConfig {
                header: dto_to_header(header)?,
                key_id: parse_fixed_hex::<8>(&key_id_hex, "key_id")?,
                hpke_config_digest: parse_sha256_hex(&hpke_config_digest)?,
                valid_from_seq: LogSeq::new(parse_decimal_u64(&valid_from_seq, "valid_from_seq")?),
                coord_sig: parse_ed25519_sig_hex(&coord_sig)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::PollSeal {
            class_id,
            header,
            poll_id,
            epoch,
            vote_count,
            sorted_votes_digest,
            coord_sig,
        } => {
            let leaf = StateLeaf::PollSeal {
                header: dto_to_header(header)?,
                poll_id: parse_fixed_hex::<32>(&poll_id, "poll_id")?,
                epoch: parse_epoch_decimal(&epoch)?,
                vote_count,
                sorted_votes_digest: parse_sha256_hex(&sorted_votes_digest)?,
                coord_sig: parse_ed25519_sig_hex(&coord_sig)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        StateLeafInDto::EpochActivate {
            class_id,
            header,
            epoch,
            coord_sig,
        } => {
            let leaf = StateLeaf::EpochActivate {
                header: dto_to_header(header)?,
                epoch: parse_epoch_decimal(&epoch)?,
                coord_sig: parse_ed25519_sig_hex(&coord_sig)?,
            };
            check_optional_class_id(class_id, &leaf)?;
            Ok(leaf)
        }
        _ => Err(BridgeError::bad("Unexpected leaf variant".to_owned())),
    }
}

pub fn parse_state_leaf_json(json: &str) -> Result<StateLeaf, BridgeError> {
    dto_to_state_leaf_low(deserialize_json(json)?)
}

#[derive(Serialize)]
struct VerifiedCheckpointDto {
    origin: String,
    tree_size: String,
    root_hash: String,
    cosignatures: Vec<CosignatureDto>,
}

#[derive(Serialize)]
struct CosignatureDto {
    name: String,
    key_id: String,
    timestamp: String,
}

pub fn verify_checkpoint_to_json(
    raw_note: &str,
    expected_origin: &str,
    coord_pk_hex: &str,
    witnesses_json: &str,
) -> Result<String, BridgeError> {
    check_str_cap(raw_note, MAX_CHECKPOINT_BYTES, "raw_note")?;
    let note = proxeny_core::v2::tlog::parse_signed_note(raw_note)?;
    let coord_pk = parse_ed25519_pk_hex(coord_pk_hex)?;
    let set: WitnessSetPayload = deserialize_json(witnesses_json)?;
    let keys: Vec<WitnessKey<'_>> = set
        .witnesses()
        .iter()
        .map(|w| WitnessKey {
            name: &w.name,
            pub_key: w.pub_key,
        })
        .collect();
    let verified: VerifiedCheckpoint = proxeny_core::v2::tlog::verify_witnessed_checkpoint(
        &note,
        expected_origin,
        &coord_pk,
        &keys,
        usize::from(set.threshold_k()),
    )?;
    let dto = VerifiedCheckpointDto {
        origin: verified.body.origin,
        tree_size: verified.body.tree_size.to_string(),
        root_hash: verified.body.root_hash.to_hex(),
        cosignatures: verified
            .cosignatures
            .into_iter()
            .map(|c| CosignatureDto {
                name: c.name,
                key_id: hex::encode(c.key_id),
                timestamp: c.timestamp.to_string(),
            })
            .collect(),
    };
    serialize_json(&dto)
}

#[derive(Serialize)]
struct EpochSummaryDto {
    open_seq: String,
    lifecycle: &'static str,
    opens_at_secs: String,
    epoch_key_commit: String,
    next_open_deadline_secs: String,
    r_base_root: Bn254Scalar,
    read_token_hash: String,
    r_roots: Vec<Bn254Scalar>,
    seal_roots: Vec<Bn254Scalar>,
}

#[derive(Serialize)]
struct ClaimSummaryDto {
    epoch: String,
    slot: u8,
    persona_pk: String,
    kem_pub_field: Bn254Scalar,
    wrap_owner_pk_e: Option<String>,
    kem_pub_e: Option<String>,
    ban_entry: BanEntry,
}

#[derive(Serialize)]
struct NameSummaryDto {
    claim_epoch: String,
    persona_pk: String,
    claim_seq: String,
    ciphertext_digest: String,
}

#[derive(Serialize)]
struct MigrationSummaryDto {
    seq: String,
    origin: String,
    coord_pk: String,
}

#[derive(Serialize)]
struct PendingRecoverySummaryDto {
    digest: String,
    seq: String,
    at: String,
    next: AdminSetConfig,
    lock: String,
}

#[derive(Serialize)]
struct StateSummaryDto {
    deployment_id: String,
    origin: String,
    coord_checkpoint_pk: String,
    admin_set: AdminSetConfig,
    policy: Policy,
    transport_mode: TransportMode,
    recovery_root_pk: Option<proxeny_core::v2::payloads::HybridPubKey>,
    proof_system: ProofSystem,
    verifying_key_digests: Option<[String; 4]>,
    tree_size: String,
    root_hash: String,
    type_heads: Vec<TypeHeadDto>,
    auth_seq: String,
    first_epoch: String,
    live_epoch: Option<String>,
    latest_epoch: Option<String>,
    audit_floor: Option<String>,
    last_witness_change: Option<String>,
    relay_url: Option<String>,
    gateway_digest: Option<String>,
    directory: Vec<Bn254Scalar>,
    global_bans: Vec<BanEntry>,
    ban_count: String,
    moderation_count: String,
    gateway_config_count: String,
    accepted_moderators: BTreeMap<String, String>,
    active_moderators: BTreeMap<String, String>,
    moderation_log: BTreeMap<String, ModerationPayload>,
    gateway_configs: BTreeMap<String, GatewayConfigPayload>,
    sealed_polls: BTreeMap<String, PollSealBlob>,
    pending_recovery: Option<PendingRecoverySummaryDto>,
    witnesses: WitnessSetPayload,
    migrations: Vec<MigrationSummaryDto>,
    claims: BTreeMap<String, ClaimSummaryDto>,
    names: BTreeMap<String, NameSummaryDto>,
    epochs: BTreeMap<String, EpochSummaryDto>,
}

fn summarize_epochs(state: &V2ProtocolState) -> BTreeMap<String, EpochSummaryDto> {
    state
        .epochs()
        .iter()
        .map(|(epoch, rec)| {
            let lifecycle = match rec.lifecycle {
                EpochLifecycle::Opened => "opened",
                EpochLifecycle::Activated => "activated",
                EpochLifecycle::Superseded => "superseded",
            };
            (
                epoch.get().to_string(),
                EpochSummaryDto {
                    open_seq: rec.open_seq.get().to_string(),
                    lifecycle,
                    opens_at_secs: rec.opens_at_secs.to_string(),
                    epoch_key_commit: rec.epoch_key_commit.to_hex(),
                    next_open_deadline_secs: rec.next_open_deadline_secs.to_string(),
                    r_base_root: rec.r_base_root,
                    read_token_hash: rec.read_token_hash.to_hex(),
                    r_roots: rec.r_roots.iter().copied().collect(),
                    seal_roots: rec.seal_roots.clone(),
                },
            )
        })
        .collect()
}

fn summarize_claims(state: &V2ProtocolState) -> BTreeMap<String, ClaimSummaryDto> {
    state
        .claims()
        .iter()
        .map(|(seq, claim)| {
            (
                seq.get().to_string(),
                ClaimSummaryDto {
                    epoch: claim.epoch.get().to_string(),
                    slot: claim.slot.as_u8(),
                    persona_pk: claim.persona_pk.to_hex(),
                    kem_pub_field: claim.kem_pub_field,
                    wrap_owner_pk_e: claim.wrap_owner_pk_e.map(|pk| pk.to_hex()),
                    kem_pub_e: claim
                        .kem_pub_e
                        .as_ref()
                        .map(|pk| proxeny_core::v2::tlog::encode_base64(&pk.0[..])),
                    ban_entry: claim.ban_entry,
                },
            )
        })
        .collect()
}

fn summarize_names(state: &V2ProtocolState) -> BTreeMap<String, NameSummaryDto> {
    state
        .names()
        .iter()
        .map(|(seq, name)| {
            (
                seq.get().to_string(),
                NameSummaryDto {
                    claim_epoch: name.claim_epoch.get().to_string(),
                    persona_pk: name.persona_pk.to_hex(),
                    claim_seq: name.claim_seq.get().to_string(),
                    ciphertext_digest: name.ciphertext_digest.to_hex(),
                },
            )
        })
        .collect()
}

pub fn state_summary_to_json(state: &V2ProtocolState) -> Result<String, BridgeError> {
    let migrations = state
        .migrations()
        .iter()
        .map(|(seq, (origin, pk))| MigrationSummaryDto {
            seq: seq.get().to_string(),
            origin: origin.clone(),
            coord_pk: pk.to_hex(),
        })
        .collect();
    let accepted_moderators = state
        .accepted_moderators()
        .iter()
        .map(|(persona_hash, key)| (persona_hash.to_hex(), key.ed25519.to_hex()))
        .collect();
    let active_moderators = state
        .active_moderators()
        .iter()
        .map(|(pk, bound)| (pk.to_hex(), bound.bound_persona_pk_hash.to_hex()))
        .collect();
    let moderation_log = state
        .moderation_log()
        .iter()
        .map(|(seq, payload)| (seq.get().to_string(), payload.clone()))
        .collect();
    let gateway_configs = state
        .gateway_configs_map()
        .iter()
        .map(|(seq, cfg)| (seq.get().to_string(), cfg.clone()))
        .collect();
    let sealed_polls = state
        .sealed_polls()
        .iter()
        .map(|(id, blob)| (id.to_hex(), blob.clone()))
        .collect();
    let pending_recovery = state
        .pending_recovery()
        .map(|pending| PendingRecoverySummaryDto {
            digest: pending.proposal_digest.to_hex(),
            seq: pending.propose_seq.get().to_string(),
            at: pending.proposed_at_secs.to_string(),
            next: pending.admins().clone(),
            lock: pending.lock_secs().to_string(),
        });
    let latest_epoch = state
        .epochs()
        .keys()
        .next_back()
        .map(|e| e.get().to_string());
    let dto = StateSummaryDto {
        deployment_id: state.deployment_id().as_str().to_owned(),
        origin: state.origin().to_owned(),
        coord_checkpoint_pk: state.coord_checkpoint_pk().to_hex(),
        admin_set: state.admin_set().clone(),
        policy: state.policy().clone(),
        transport_mode: state.transport_mode(),
        recovery_root_pk: state.recovery_root_pk().cloned(),
        proof_system: state.proof_system(),
        verifying_key_digests: state
            .verifying_key_digests()
            .map(|digests| digests.map(|d| d.to_hex())),
        tree_size: state.tree_size().to_string(),
        root_hash: state.root_hash().to_hex(),
        type_heads: type_heads_to_dto(&state.type_heads()),
        auth_seq: state.auth_seq().get().to_string(),
        first_epoch: state.first_epoch().get().to_string(),
        live_epoch: state.live_epoch().map(|e| e.get().to_string()),
        latest_epoch,
        audit_floor: state.audit_floor().map(|n| n.to_string()),
        last_witness_change: state.last_witness_change().map(|n| n.to_string()),
        relay_url: state.relay_url().map(str::to_owned),
        gateway_digest: state.gateway_digest().map(|d| d.to_hex()),
        directory: state.directory().to_vec(),
        global_bans: state.global_bans().to_vec(),
        ban_count: state.global_bans().len().to_string(),
        moderation_count: state.moderation_log().len().to_string(),
        gateway_config_count: state.gateway_configs().count().to_string(),
        accepted_moderators,
        active_moderators,
        moderation_log,
        gateway_configs,
        sealed_polls,
        pending_recovery,
        witnesses: state.witnesses().clone(),
        migrations,
        claims: summarize_claims(state),
        names: summarize_names(state),
        epochs: summarize_epochs(state),
    };
    serialize_json(&dto)
}

#[derive(Serialize)]
struct HandleOwnerDto {
    status: &'static str,
    owner_name_seq: String,
    owner_claim_seq: String,
    persona_pk: String,
}

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum NameDecryptionDto {
    Valid { handle: String },
    Undecryptable,
    InvalidHandle,
}

#[derive(Serialize)]
struct ResolvedHandlesDto {
    owners: BTreeMap<String, HandleOwnerDto>,
    by_name_leaf: BTreeMap<String, NameDecryptionDto>,
}

pub fn resolved_handles_to_json(resolved: &ResolvedHandles) -> Result<String, BridgeError> {
    let owners = resolved
        .owners
        .iter()
        .map(|(handle, status)| {
            let dto = match status {
                HandleStatus::Active {
                    owner_name_seq,
                    owner_claim_seq,
                    persona_pk,
                } => HandleOwnerDto {
                    status: "active",
                    owner_name_seq: owner_name_seq.get().to_string(),
                    owner_claim_seq: owner_claim_seq.get().to_string(),
                    persona_pk: persona_pk.to_hex(),
                },
                HandleStatus::SuspendedByBan {
                    owner_name_seq,
                    owner_claim_seq,
                    persona_pk,
                } => HandleOwnerDto {
                    status: "suspended_by_ban",
                    owner_name_seq: owner_name_seq.get().to_string(),
                    owner_claim_seq: owner_claim_seq.get().to_string(),
                    persona_pk: persona_pk.to_hex(),
                },
            };
            (handle.as_str().to_owned(), dto)
        })
        .collect();

    let by_name_leaf = resolved
        .by_name_leaf
        .iter()
        .map(|(seq, outcome)| {
            let dto = match outcome {
                NameDecryption::Valid(handle) => NameDecryptionDto::Valid {
                    handle: handle.as_str().to_owned(),
                },
                NameDecryption::Undecryptable => NameDecryptionDto::Undecryptable,
                NameDecryption::InvalidHandle => NameDecryptionDto::InvalidHandle,
            };
            (seq.get().to_string(), dto)
        })
        .collect();

    serialize_json(&ResolvedHandlesDto {
        owners,
        by_name_leaf,
    })
}

pub fn parse_name_ciphertexts_json(json: &str) -> Result<BTreeMap<LogSeq, Vec<u8>>, BridgeError> {
    let raw: BTreeMap<String, String> = deserialize_json(json)?;
    raw.into_iter()
        .map(|(seq_str, ct_hex)| {
            let seq = LogSeq::new(parse_decimal_u64(&seq_str, "name log_seq")?);
            let bytes = decode_lowercase_hex(&ct_hex, "ciphertext")?;
            Ok((seq, bytes))
        })
        .collect()
}

pub fn parse_persona_log_keys_json(json: &str) -> Result<BTreeMap<Epoch, [u8; 32]>, BridgeError> {
    let raw: BTreeMap<String, String> = deserialize_json(json)?;
    raw.into_iter()
        .map(|(epoch_str, key_hex)| {
            let epoch = parse_epoch_decimal(&epoch_str)?;
            let key = parse_fixed_hex::<32>(&key_hex, "persona_log_key")?;
            Ok((epoch, key))
        })
        .collect()
}

pub fn decode_lowercase_hex(hex_str: &str, label: &str) -> Result<Vec<u8>, BridgeError> {
    if hex_str.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(BridgeError::bad(format!("Invalid lowercase {label} hex")));
    }
    hex::decode(hex_str).map_err(|_| BridgeError::bad(format!("Invalid {label} hex")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackBitmapInputDto {
    epoch: Epoch,
    bitmap_hex: String,
    slot_count: usize,
}

pub fn pack_padded_bitmap_bucket_json(input_json: &str) -> Result<Vec<u8>, BridgeError> {
    let dto: PackBitmapInputDto = deserialize_json(input_json)?;
    let bitmap = decode_lowercase_hex(&dto.bitmap_hex, "bitmap")?;
    pack_padded_bitmap_bucket(dto.epoch, &bitmap, dto.slot_count).map_err(BridgeError::from)
}

pub fn unpack_padded_bitmap_bucket_to_json(bucket: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(bucket, MAX_PAGE_BYTES, "bitmap bucket")?;
    let unpacked: PaddedWrapBitmap = unpack_padded_bitmap_bucket(bucket)?;
    serialize_json(&unpacked)
}

pub fn pack_padded_json_page_from_str(items_json: &str) -> Result<Vec<u8>, BridgeError> {
    let items: Vec<Value> = deserialize_json(items_json)?;
    pack_padded_json_page(0, 1, &items).map_err(BridgeError::from)
}

#[derive(Serialize)]
struct PaddedJsonPageDto {
    page_index: String,
    total_pages: String,
    items: Vec<Value>,
}

pub fn unpack_padded_json_page_to_json(page: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(page, MAX_PAGE_BYTES, "padded JSON page")?;
    let unpacked: PaddedJsonPage<Value> = unpack_padded_json_page(page)?;
    serialize_json(&PaddedJsonPageDto {
        page_index: unpacked.page_index.to_string(),
        total_pages: unpacked.total_pages.to_string(),
        items: unpacked.items,
    })
}

pub fn unpack_padded_wrap_page_to_json(page: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(page, MAX_PAGE_BYTES, "padded wrap page")?;
    let unpacked: PaddedWrapPage = unpack_padded_wrap_page(page)?;
    serialize_json(&unpacked)
}

pub fn pack_padded_wrap_pages_to_vec(
    epoch_str: &str,
    records_json: &str,
) -> Result<Vec<Vec<u8>>, BridgeError> {
    let epoch = parse_epoch_decimal(epoch_str)?;
    let records: Vec<WrapRecord> = deserialize_json(records_json)?;
    proxeny_core::v2::payloads::pack_padded_wrap_pages(epoch, &records).map_err(BridgeError::from)
}

pub fn canonicalize_json_str(input: &str) -> Result<String, BridgeError> {
    let value: Value = deserialize_json(input)?;
    let bytes = canonical_json_bytes(&value)?;
    String::from_utf8(bytes)
        .map_err(|_| BridgeError::bad("Invalid UTF-8 in canonical JSON".to_owned()))
}

pub fn parse_hash_tile_to_json(tile: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(tile, MAX_TILE_BYTES, "hash tile")?;
    if tile.is_empty() || !tile.len().is_multiple_of(32) || tile.len() > 256 * 32 {
        return Err(BridgeError::bad("Invalid hash tile length".to_owned()));
    }
    let hashes: Vec<String> = tile.chunks_exact(32).map(hex::encode).collect();
    serialize_json(&hashes)
}

pub fn parse_signed_note_checked(raw: &str) -> Result<SignedNote, BridgeError> {
    check_str_cap(raw, MAX_CHECKPOINT_BYTES, "signed note")?;
    proxeny_core::v2::tlog::parse_signed_note(raw).map_err(BridgeError::from)
}

#[derive(Serialize)]
struct VerifiedPowDto {
    pow_id: String,
    scope: PowScope,
    bits: u8,
    expires_at_secs: String,
}

pub fn verify_pow_json(
    submission_json: &str,
    expected_deployment: &str,
    expected_epoch_str: &str,
    expected_scope_json: &str,
    required_bits_str: &str,
    now_secs_str: &str,
) -> Result<String, BridgeError> {
    let submission: PowSubmission = deserialize_json(submission_json)?;
    let deployment = DeploymentId::from_str(expected_deployment)?;
    let epoch = parse_epoch_decimal(expected_epoch_str)?;
    let scope: PowScope = deserialize_json(expected_scope_json)?;
    let required_bits = parse_decimal_u8(required_bits_str, "required_bits")?;
    let now_secs = parse_decimal_u64(now_secs_str, "now_secs")?;
    let verified = proxeny_core::v2::pow::verify_pow_submission(
        &submission,
        &deployment,
        epoch,
        scope,
        required_bits,
        now_secs,
    )?;
    serialize_json(&VerifiedPowDto {
        pow_id: verified.pow_id.to_hex(),
        scope: verified.scope,
        bits: verified.bits,
        expires_at_secs: verified.expires_at_secs.to_string(),
    })
}

pub fn normalize_or_validate_handle(input: &str) -> Result<String, BridgeError> {
    proxeny_core::v2::types::Handle::parse(input)
        .map(|h| h.as_str().to_owned())
        .map_err(BridgeError::from)
}
