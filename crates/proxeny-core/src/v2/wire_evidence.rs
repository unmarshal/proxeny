//! Canonical wire encoding/decoding of detached evidence and leaf dispatch.
#![warn(clippy::pedantic, clippy::nursery)]

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    payloads::{
        AdminQuorumCert, IndexedHybridSig, MAX_POLL_SEAL_BLOB_BYTES, MAX_POLL_SEAL_VOTES,
        VoteRecord,
    },
    state::{
        ApplyError, AuditAlarm, EmergencyMode, EpochAuditNote, GovAuthorization, LeafEvidence,
        ModerationAuthorization, PollHistory, TimeCheck, V2ProtocolState, V2VerifyingKeys,
    },
    state_log::{StateLeaf, TypeHead, decode_state_leaf},
    types::{Ed25519PubKeyBytes, Sha256Digest},
};
use crate::{Rejection, crypto::canonical_decimal};

fn parse_decimal(s: &str) -> Result<u64, Rejection> {
    if !canonical_decimal(s) {
        return Err(Rejection::bad("Noncanonical audit counter"));
    }
    s.parse()
        .map_err(|_| Rejection::bad("Invalid audit counter"))
}

#[must_use]
pub fn governance_aux(auth: GovAuthorization<'_>) -> Value {
    match auth {
        GovAuthorization::Quorum(cert) => json!(["quorum", cert]),
        GovAuthorization::OpenEpoch(cert, note) => json!([
            "open",
            cert,
            note.type_heads
                .map(|h| (h.count.to_string(), h.last_seq.to_string(), h.chain_hash)),
            note.r_base_root,
            note.next_open_deadline_secs.to_string(),
            match note.mode {
                EmergencyMode::Normal => "normal",
                EmergencyMode::Emergency => "emergency",
            }
        ]),
        GovAuthorization::Migration {
            cert,
            origin,
            origin_cert,
        } => json!(["migration", cert, origin, origin_cert]),
        GovAuthorization::RecoveryRoot => json!(["root"]),
        GovAuthorization::Cancel(sig) => json!(["cancel", sig]),
        GovAuthorization::Execute => json!(["execute"]),
    }
}

/// Decodes detached governance authorization JSON (`aux_json`) and invokes `apply`.
///
/// # Errors
/// Propagates wire schema rejections or errors returned by `apply`.
pub fn governance<T, E: From<Rejection>>(
    v: &Value,
    apply: impl FnOnce(GovAuthorization<'_>) -> Result<T, E>,
) -> Result<T, E> {
    const INVALID: Rejection = Rejection::bad("Invalid governance authorization");
    let fields = v.as_array().ok_or(INVALID)?;
    match fields.as_slice() {
        [tag, cert] if tag == "quorum" => {
            let cert: AdminQuorumCert =
                serde_json::from_value(cert.clone()).map_err(|_| INVALID)?;
            apply(GovAuthorization::Quorum(&cert))
        }
        [tag, cert, heads, root, deadline, mode] if tag == "open" => {
            let note = parse_open_epoch_note(heads, root, deadline, mode)?;
            let cert: AdminQuorumCert =
                serde_json::from_value(cert.clone()).map_err(|_| INVALID)?;
            apply(GovAuthorization::OpenEpoch(&cert, &note))
        }
        [tag, cert, origin, origin_cert] if tag == "migration" => {
            let cert: AdminQuorumCert =
                serde_json::from_value(cert.clone()).map_err(|_| INVALID)?;
            let origin = origin.as_str().ok_or(INVALID)?;
            let origin_cert: AdminQuorumCert =
                serde_json::from_value(origin_cert.clone()).map_err(|_| INVALID)?;
            apply(GovAuthorization::Migration {
                cert: &cert,
                origin,
                origin_cert: &origin_cert,
            })
        }
        [tag] if tag == "root" => apply(GovAuthorization::RecoveryRoot),
        [tag, sig] if tag == "cancel" => {
            let sig: IndexedHybridSig = serde_json::from_value(sig.clone()).map_err(|_| INVALID)?;
            apply(GovAuthorization::Cancel(&sig))
        }
        [tag] if tag == "execute" => apply(GovAuthorization::Execute),
        _ => Err(INVALID.into()),
    }
}

fn parse_open_epoch_note(
    heads: &Value,
    root: &Value,
    deadline: &Value,
    mode: &Value,
) -> Result<EpochAuditNote, Rejection> {
    const INVALID: Rejection = Rejection::bad("Invalid governance authorization");
    let wire: [(String, String, Sha256Digest); 10] =
        serde_json::from_value(heads.clone()).map_err(|_| INVALID)?;
    let mut type_heads = TypeHead::genesis_array();
    for (head, (count, last_seq, chain_hash)) in type_heads.iter_mut().zip(wire) {
        *head = TypeHead {
            count: parse_decimal(&count)?,
            last_seq: parse_decimal(&last_seq)?,
            chain_hash,
        };
    }
    let deadline_str = deadline
        .as_str()
        .ok_or_else(|| Rejection::bad("Missing deadline"))?;
    Ok(EpochAuditNote {
        type_heads,
        r_base_root: serde_json::from_value(root.clone()).map_err(|_| INVALID)?,
        next_open_deadline_secs: parse_decimal(deadline_str)?,
        mode: match mode.as_str() {
            Some("normal") => EmergencyMode::Normal,
            Some("emergency") => EmergencyMode::Emergency,
            _ => return Err(Rejection::bad("Invalid emergency mode")),
        },
    })
}

#[must_use]
pub fn moderation_aux(auth: ModerationAuthorization<'_>) -> Value {
    match auth {
        ModerationAuthorization::Admin(sig) => json!(["admin", sig]),
        ModerationAuthorization::Moderator(pk, sig) => json!(["moderator", pk, sig]),
        ModerationAuthorization::Quorum { actor_index, cert } => {
            json!(["quorum", actor_index, cert])
        }
    }
}

/// Decodes detached moderation authorization JSON (`aux_json`) and invokes `apply`.
///
/// # Errors
/// Propagates wire schema rejections or errors returned by `apply`.
pub fn moderation<T, E: From<Rejection>>(
    v: &Value,
    apply: impl FnOnce(ModerationAuthorization<'_>) -> Result<T, E>,
) -> Result<T, E> {
    const INVALID: Rejection = Rejection::bad("Invalid moderation authorization");
    let fields = v.as_array().ok_or(INVALID)?;
    match fields.as_slice() {
        [tag, sig] if tag == "admin" => {
            let sig: IndexedHybridSig = serde_json::from_value(sig.clone()).map_err(|_| INVALID)?;
            apply(ModerationAuthorization::Admin(&sig))
        }
        [tag, pk, sig] if tag == "moderator" => {
            let pk: Ed25519PubKeyBytes = serde_json::from_value(pk.clone()).map_err(|_| INVALID)?;
            let sig: super::payloads::HybridSignature =
                serde_json::from_value(sig.clone()).map_err(|_| INVALID)?;
            apply(ModerationAuthorization::Moderator(pk, &sig))
        }
        [tag, index, cert] if tag == "quorum" => {
            let actor_index = u16::deserialize(index.clone()).map_err(|_| INVALID)?;
            let cert: AdminQuorumCert =
                serde_json::from_value(cert.clone()).map_err(|_| INVALID)?;
            apply(ModerationAuthorization::Quorum {
                actor_index,
                cert: &cert,
            })
        }
        _ => Err(INVALID.into()),
    }
}

fn require_verified_blob<'a>(
    blobs: &'a BTreeMap<Sha256Digest, Vec<u8>>,
    expected: &Sha256Digest,
) -> Result<&'a [u8], Rejection> {
    let bytes = blobs
        .get(expected)
        .ok_or_else(|| Rejection::bad("Missing companion blob"))?;
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    if Sha256Digest::from_bytes(actual) != *expected {
        return Err(Rejection::bad("Payload digest mismatch"));
    }
    Ok(bytes)
}

fn map_leaf_error(leaf: &StateLeaf, err: ApplyError) -> ApplyError {
    if !matches!(err, ApplyError::Rejected(_)) {
        return err;
    }
    let log_seq = leaf.header().log_seq;
    match leaf {
        StateLeaf::EpochActivate { epoch, .. } => AuditAlarm::InvalidEpochActivate {
            log_seq,
            epoch: *epoch,
        }
        .into(),
        StateLeaf::EnrollmentSeal { epoch, .. } => AuditAlarm::InvalidEnrollmentSeal {
            log_seq,
            epoch: *epoch,
        }
        .into(),
        StateLeaf::PollSeal { poll_id, epoch, .. } => AuditAlarm::InvalidPollSeal {
            log_seq,
            poll_id: Sha256Digest::from_bytes(*poll_id),
            epoch: *epoch,
        }
        .into(),
        _ => err,
    }
}

fn decode_poll_seal_votes(
    vote_count: u32,
    raw: &[u8],
    poll_history_override: Option<&[VoteRecord]>,
) -> Result<Vec<VoteRecord>, Rejection> {
    if usize::try_from(vote_count)
        .ok()
        .is_none_or(|n| n > MAX_POLL_SEAL_VOTES)
    {
        return Err(Rejection::bad("Poll seal vote count exceeds limit"));
    }
    if raw.len() > MAX_POLL_SEAL_BLOB_BYTES {
        return Err(Rejection::bad("Poll seal blob exceeds byte limit"));
    }
    if poll_history_override.is_some() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(raw).map_err(|_| Rejection::bad("Invalid poll votes"))
}

impl V2ProtocolState {
    /// Decodes a binary leaf, verifies companion digests and detached wire evidence,
    /// and applies the transition while preserving identical alarm classification.
    ///
    /// # Errors
    /// Raises `TypeHeadsStepMismatch` on sequence/head mismatch, `Rejected` on missing
    /// or invalid verifying keys or non-coordinator rejections, and `InvalidEpochActivate` /
    /// `InvalidEnrollmentSeal` / `InvalidPollSeal` if evidence or proof verification fails
    /// on coordinator-signed boundary leaves.
    pub fn apply_wire(
        &mut self,
        raw_leaf: &[u8],
        blobs: &BTreeMap<Sha256Digest, Vec<u8>>,
        aux: &Value,
        time: TimeCheck,
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), ApplyError> {
        self.apply_wire_with_poll_history(raw_leaf, blobs, aux, None, time, keys)
    }

    /// Variant of [`V2ProtocolState::apply_wire`] allowing an explicit verified poll-history slice.
    ///
    /// # Errors
    /// Matches [`V2ProtocolState::apply_wire`].
    pub fn apply_wire_with_poll_history(
        &mut self,
        raw_leaf: &[u8],
        blobs: &BTreeMap<Sha256Digest, Vec<u8>>,
        aux: &Value,
        poll_history_override: Option<&[VoteRecord]>,
        time: TimeCheck,
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), ApplyError> {
        let leaf = decode_state_leaf(raw_leaf)?;
        if leaf.header() != &self.next_header() {
            return Err(AuditAlarm::TypeHeadsStepMismatch {
                log_seq: leaf.header().log_seq,
            }
            .into());
        }
        if matches!(
            leaf,
            StateLeaf::EnrollmentSeal { .. }
                | StateLeaf::PersonaClaim { .. }
                | StateLeaf::PollSeal { .. }
        ) {
            let k = keys.ok_or(Rejection::bad("Missing pinned verification keys"))?;
            self.check_proof_keys(k)?;
        }
        self.apply_wire_inner(&leaf, blobs, aux, poll_history_override, time, keys)
            .map_err(|err| map_leaf_error(&leaf, err))
    }

    fn apply_wire_inner(
        &mut self,
        leaf: &StateLeaf,
        blobs: &BTreeMap<Sha256Digest, Vec<u8>>,
        aux: &Value,
        poll_history_override: Option<&[VoteRecord]>,
        time: TimeCheck,
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), ApplyError> {
        match leaf {
            StateLeaf::AuthorityGov { payload_digest, .. } => {
                let raw = require_verified_blob(blobs, payload_digest)?;
                governance(aux, |auth| {
                    self.apply_with_optional_keys(
                        leaf,
                        LeafEvidence::Governance(raw, auth),
                        time,
                        keys,
                    )
                })
            }
            StateLeaf::Moderation { payload_digest, .. } => {
                let raw = require_verified_blob(blobs, payload_digest)?;
                moderation(aux, |auth| {
                    self.apply_with_optional_keys(
                        leaf,
                        LeafEvidence::Moderation(raw, auth),
                        time,
                        keys,
                    )
                })
            }
            StateLeaf::ModAccept {
                mod_signing_pks_digest,
                mod_sigs_digest,
                ..
            } => {
                let persona: Ed25519PubKeyBytes = serde_json::from_value(aux.clone())
                    .map_err(|_| Rejection::bad("Invalid ModAccept persona evidence"))?;
                let mod_keys = require_verified_blob(blobs, mod_signing_pks_digest)?;
                let signatures = require_verified_blob(blobs, mod_sigs_digest)?;
                self.apply_with_optional_keys(
                    leaf,
                    LeafEvidence::ModAccept {
                        persona,
                        keys: mod_keys,
                        signatures,
                    },
                    time,
                    keys,
                )
            }
            StateLeaf::PollSeal {
                vote_count,
                sorted_votes_digest,
                ..
            } => {
                if !aux.is_null() {
                    return Err(Rejection::bad("Unexpected detached evidence").into());
                }
                let raw = require_verified_blob(blobs, sorted_votes_digest)?;
                let decoded = decode_poll_seal_votes(*vote_count, raw, poll_history_override)?;
                let votes = poll_history_override.unwrap_or(&decoded);
                self.apply_with_optional_keys(
                    leaf,
                    LeafEvidence::Poll {
                        raw,
                        history: PollHistory { votes },
                    },
                    time,
                    keys,
                )
            }
            _ if !aux.is_null() => Err(Rejection::bad("Unexpected detached evidence").into()),
            StateLeaf::Admission { cert_digest, .. } => {
                let raw = require_verified_blob(blobs, cert_digest)?;
                self.apply_with_optional_keys(leaf, LeafEvidence::Admission(raw), time, keys)
            }
            StateLeaf::EnrollmentSeal { batch_digest, .. } => {
                let raw = require_verified_blob(blobs, batch_digest)?;
                self.apply_with_optional_keys(leaf, LeafEvidence::Enrollment(raw), time, keys)
            }
            StateLeaf::PersonaClaim {
                claim_proof_digest, ..
            } => {
                let raw = require_verified_blob(blobs, claim_proof_digest)?;
                self.apply_with_optional_keys(leaf, LeafEvidence::Claim(raw), time, keys)
            }
            StateLeaf::PersonaName {
                ciphertext_digest, ..
            } => {
                let raw = require_verified_blob(blobs, ciphertext_digest)?;
                self.apply_with_optional_keys(leaf, LeafEvidence::PersonaName(raw), time, keys)
            }
            StateLeaf::GatewayConfig {
                hpke_config_digest, ..
            } => {
                let raw = require_verified_blob(blobs, hpke_config_digest)?;
                self.apply_with_optional_keys(leaf, LeafEvidence::Gateway(raw), time, keys)
            }
            StateLeaf::EpochActivate { .. } => {
                self.apply_with_optional_keys(leaf, LeafEvidence::Inline, time, keys)
            }
        }
    }
}
