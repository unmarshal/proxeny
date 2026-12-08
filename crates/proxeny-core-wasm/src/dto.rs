use std::{collections::BTreeMap, str::FromStr};

use proxeny_core::{
    Rejection,
    crypto::DeploymentId,
    v2::{
        audit::{ClientSyncPin, ClientTrustAnchor, HandleStatus, ResolvedHandles},
        crypto::NameDecryption,
        groth16::PreparedV2VerifyingKeys,
        payloads::{
            AdminSetConfig, PaddedJsonPage, PaddedWrapBitmap, PaddedWrapPage, Policy,
            TransportMode, WitnessSetPayload, WrapRecord, canonical_json_bytes,
            pack_padded_bitmap_bucket, pack_padded_json_page, unpack_padded_bitmap_bucket,
            unpack_padded_json_page, unpack_padded_wrap_page,
        },
        pow::{PowScope, PowSubmission},
        state::{ApplyError, AuditAlarm, EpochLifecycle, GenesisConfig, V2ProtocolState},
        state_log::{LeafHeader, StateLeaf, TypeHead},
        tlog::{SignedNote, VerifiedCheckpoint, WitnessKey},
        types::{
            AdmitKind, AuthSeq, AuthorityGovKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes,
            Ed25519SigBytes, Epoch, LogSeq, ModerationKind, PersonaSlot, Sha256Digest,
        },
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Structured boundary error serialized into `JsError.message` JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BridgeError {
    Alarm {
        alarm: &'static str,
        message: String,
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
        let message = format!("{alarm:?}");
        Self::Alarm {
            alarm: kind,
            message,
        }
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

pub fn serialize_json<T: Serialize>(value: &T) -> Result<String, BridgeError> {
    serde_json::to_string(value).map_err(BridgeError::from)
}

pub fn deserialize_json<'a, T: Deserialize<'a>>(input: &'a str) -> Result<T, BridgeError> {
    serde_json::from_str(input).map_err(BridgeError::from)
}

pub fn parse_sha256_hex(hex_str: &str) -> Result<Sha256Digest, BridgeError> {
    Sha256Digest::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_ed25519_pk_hex(hex_str: &str) -> Result<Ed25519PubKeyBytes, BridgeError> {
    Ed25519PubKeyBytes::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_ed25519_sig_hex(hex_str: &str) -> Result<Ed25519SigBytes, BridgeError> {
    Ed25519SigBytes::from_hex(hex_str).map_err(BridgeError::from)
}

pub fn parse_hex_digest_list(json: &str) -> Result<Vec<Sha256Digest>, BridgeError> {
    let items: Vec<String> = deserialize_json(json)?;
    items.iter().map(|s| parse_sha256_hex(s)).collect()
}

pub fn parse_decimal_u64(s: &str, label: &str) -> Result<u64, BridgeError> {
    if !proxeny_core::crypto::canonical_decimal(s) {
        return Err(BridgeError::bad(format!("Noncanonical {label}")));
    }
    s.parse()
        .map_err(|_| BridgeError::bad(format!("Invalid {label}")))
}

pub fn parse_decimal_u16(s: &str, label: &str) -> Result<u16, BridgeError> {
    let n = parse_decimal_u64(s, label)?;
    u16::try_from(n).map_err(|_| BridgeError::bad(format!("{label} out of u16 range")))
}

pub fn parse_decimal_u8(s: &str, label: &str) -> Result<u8, BridgeError> {
    let n = parse_decimal_u64(s, label)?;
    u8::try_from(n).map_err(|_| BridgeError::bad(format!("{label} out of u8 range")))
}

pub fn parse_blobs_map(blobs_json: &str) -> Result<BTreeMap<Sha256Digest, Vec<u8>>, BridgeError> {
    let raw_map: BTreeMap<String, String> = deserialize_json(blobs_json)?;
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
    match aux_json {
        None => Ok(Value::Null),
        Some(raw) if raw.trim().is_empty() => Ok(Value::Null),
        Some(raw) => deserialize_json(raw),
    }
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
    #[serde(default)]
    recovery_root_pk: Option<proxeny_core::v2::payloads::HybridPubKey>,
    #[serde(default)]
    initial_epoch: Option<Epoch>,
    #[serde(default)]
    directory: Vec<Bn254Scalar>,
    #[serde(default)]
    bans: Vec<BanEntry>,
    #[serde(default)]
    verifying_key_digests: Option<[Sha256Digest; 3]>,
}

pub fn parse_genesis_json(json: &str) -> Result<GenesisConfig, BridgeError> {
    let dto: GenesisDto = deserialize_json(json)?;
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
        verifying_key_digests: dto.verifying_key_digests,
    })
}

pub fn parse_vkeys_json(
    join_json: &str,
    claim_json: &str,
    ban_chunk_json: &str,
) -> Result<PreparedV2VerifyingKeys, BridgeError> {
    let join: Value = deserialize_json(join_json)?;
    let claim: Value = deserialize_json(claim_json)?;
    let ban_chunk: Value = deserialize_json(ban_chunk_json)?;
    PreparedV2VerifyingKeys::from_snarkjs_values(&join, &claim, &ban_chunk)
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

pub fn type_heads_to_dto(heads: &[TypeHead; 10]) -> Vec<TypeHeadDto> {
    heads.iter().copied().map(TypeHeadDto::from_core).collect()
}

pub fn parse_type_heads_vec(items: Vec<TypeHeadDto>) -> Result<[TypeHead; 10], BridgeError> {
    if items.len() != 10 {
        return Err(BridgeError::bad(
            "Expected exactly 10 type heads".to_owned(),
        ));
    }
    let mut out = TypeHead::genesis_array();
    for (slot, item) in out.iter_mut().zip(items) {
        *slot = item.into_core()?;
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSyncPinDto {
    pub origin: String,
    pub coord_pk: Ed25519PubKeyBytes,
    pub tree_size: String,
    pub root_hash: Sha256Digest,
    pub latest_audit_tree_size: String,
    pub latest_audit_root: Sha256Digest,
    pub latest_audit_type_heads: Vec<TypeHeadDto>,
    pub witnesses: WitnessSetPayload,
}

impl ClientSyncPinDto {
    #[must_use]
    pub fn from_core(pin: &ClientSyncPin) -> Self {
        Self {
            origin: pin.origin.clone(),
            coord_pk: pin.coord_pk,
            tree_size: pin.tree_size.to_string(),
            root_hash: pin.root_hash,
            latest_audit_tree_size: pin.latest_audit_tree_size.to_string(),
            latest_audit_root: pin.latest_audit_root,
            latest_audit_type_heads: type_heads_to_dto(&pin.latest_audit_type_heads),
            witnesses: pin.witnesses.clone(),
        }
    }

    pub fn into_core(self) -> Result<ClientSyncPin, BridgeError> {
        Ok(ClientSyncPin {
            origin: self.origin,
            coord_pk: self.coord_pk,
            tree_size: parse_decimal_u64(&self.tree_size, "pin tree_size")?,
            root_hash: self.root_hash,
            latest_audit_tree_size: parse_decimal_u64(
                &self.latest_audit_tree_size,
                "pin latest_audit_tree_size",
            )?,
            latest_audit_root: self.latest_audit_root,
            latest_audit_type_heads: parse_type_heads_vec(self.latest_audit_type_heads)?,
            witnesses: self.witnesses,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientTrustAnchorDto {
    origin: String,
    coord_pk: Ed25519PubKeyBytes,
    witnesses: WitnessSetPayload,
}

pub fn parse_trust_anchor_json(json: &str) -> Result<ClientTrustAnchor, BridgeError> {
    let dto: ClientTrustAnchorDto = deserialize_json(json)?;
    Ok(ClientTrustAnchor {
        origin: dto.origin,
        coord_pk: dto.coord_pk,
        witnesses: dto.witnesses,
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
struct StateSummaryDto {
    deployment_id: String,
    origin: String,
    coord_checkpoint_pk: String,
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
    ban_count: String,
    moderation_count: String,
    gateway_config_count: String,
    witnesses: WitnessSetPayload,
    migrations: Vec<MigrationSummaryDto>,
    claims: BTreeMap<String, ClaimSummaryDto>,
    names: BTreeMap<String, NameSummaryDto>,
    epochs: BTreeMap<String, EpochSummaryDto>,
}

pub fn state_summary_to_json(state: &V2ProtocolState) -> Result<String, BridgeError> {
    let epochs = state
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
        .collect();

    let claims = state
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
                    ban_entry: claim.ban_entry,
                },
            )
        })
        .collect();

    let names = state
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
        .collect();

    let migrations = state
        .migrations()
        .iter()
        .map(|(seq, (origin, pk))| MigrationSummaryDto {
            seq: seq.get().to_string(),
            origin: origin.clone(),
            coord_pk: pk.to_hex(),
        })
        .collect();

    let latest_epoch = state
        .epochs()
        .keys()
        .next_back()
        .map(|e| e.get().to_string());
    let dto = StateSummaryDto {
        deployment_id: state.deployment_id().as_str().to_owned(),
        origin: state.origin().to_owned(),
        coord_checkpoint_pk: state.coord_checkpoint_pk().to_hex(),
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
        ban_count: state.global_bans().len().to_string(),
        moderation_count: state.moderation_log().len().to_string(),
        gateway_config_count: state.gateway_configs().count().to_string(),
        witnesses: state.witnesses().clone(),
        migrations,
        claims,
        names,
        epochs,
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
    let unpacked: PaddedJsonPage<Value> = unpack_padded_json_page(page)?;
    serialize_json(&PaddedJsonPageDto {
        page_index: unpacked.page_index.to_string(),
        total_pages: unpacked.total_pages.to_string(),
        items: unpacked.items,
    })
}

pub fn unpack_padded_wrap_page_to_json(page: &[u8]) -> Result<String, BridgeError> {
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
    if tile.is_empty() || !tile.len().is_multiple_of(32) || tile.len() > 256 * 32 {
        return Err(BridgeError::bad("Invalid hash tile length".to_owned()));
    }
    let hashes: Vec<String> = tile.chunks_exact(32).map(hex::encode).collect();
    serialize_json(&hashes)
}

pub fn parse_signed_note_checked(raw: &str) -> Result<SignedNote, BridgeError> {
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
