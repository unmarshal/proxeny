use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::str::FromStr;

use crate::{
    Rejection,
    crypto::DeploymentId,
    v2::{
        crypto::signal_scalar,
        payloads::canonical_json_bytes,
        types::{Bn254Scalar, Ed25519PubKeyBytes, Epoch, LogSeq, Sha256Digest},
    },
};
use sha2::{Digest, Sha256};

/// Minimum size for a stage-1 AES-256-GCM padded escrowed contact packet ciphertext
/// (`12B IV + >=1B plaintext + 16B tag`; X-Wing wrapping happens at stage-2 `Accept`).
pub const MIN_INTRO_CIPHERTEXT_BYTES: usize = 12 + 16 + 1;

/// Maximum size for a padded escrowed contact packet ciphertext.
pub const MAX_INTRO_CIPHERTEXT_BYTES: usize = 8192;

/// Exact byte length of an X-Wing (1120B) + AES-256-GCM (12B IV + 32B deposit key + 16B tag) key wrap.
pub const INTRO_KEY_WRAP_BYTES: usize = 1120 + 12 + 32 + 16;

/// Maximum allowed clock skew / replay window (seconds) for party-authenticated intro list requests.
pub const INTRO_LIST_FRESHNESS_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IntroRole {
    Requester,
    Responder,
}

impl IntroRole {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Requester => 0,
            Self::Responder => 1,
        }
    }

    #[must_use]
    pub const fn peer(self) -> Self {
        match self {
            Self::Requester => Self::Responder,
            Self::Responder => Self::Requester,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Requester => "requester",
            Self::Responder => "responder",
        }
    }
}

impl FromStr for IntroRole {
    type Err = Rejection;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "requester" => Ok(Self::Requester),
            "responder" => Ok(Self::Responder),
            _ => Err(Rejection::bad("Invalid introduction role")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntroAction {
    Accept,
    Ack,
    Cancel,
}

impl IntroAction {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Ack => "ack",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntroDepositDecision {
    Insert,
    Update,
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroParty {
    pub public_key: Ed25519PubKeyBytes,
    pub package_hash: Option<Sha256Digest>,
    pub ciphertext: Option<Vec<u8>>,
    pub key_wrap: Option<Vec<u8>>,
    pub accepted: bool,
    pub acked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroRecord {
    pub epoch: Epoch,
    pub hid: Sha256Digest,
    pub parties: [IntroParty; 2],
    pub committed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntroActionOutcome {
    Updated(Box<IntroRecord>),
    Cancelled,
    /// Returned once both parties have acknowledged delivery so the entire row is deleted and scrubbed.
    Erased,
}

#[derive(Clone, Copy, Debug)]
pub struct IntroDepositBinding<'a> {
    pub deployment_id: &'a DeploymentId,
    pub epoch: Epoch,
    pub hid: Sha256Digest,
    pub role: IntroRole,
    pub keys: [Ed25519PubKeyBytes; 2],
    pub package_hash: Sha256Digest,
    pub claim_seq: LogSeq,
    pub merkle_root: Bn254Scalar,
    pub nullifier: Bn254Scalar,
}

/// Validates canonical key ordering (`requester < responder`) so both peers unambiguously agree on roles.
///
/// # Errors
/// Rejects identical or misordered keys.
pub fn validate_intro_keys(keys: [Ed25519PubKeyBytes; 2]) -> Result<(), Rejection> {
    if keys[0].as_bytes() >= keys[1].as_bytes() {
        return Err(Rejection::bad("Invalid introduction keys"));
    }
    Ok(())
}

/// Derives the deterministic handshake ID (`hid`) bound to `(deployment_id, epoch, req_pk, resp_pk)`.
///
/// # Errors
/// Rejects misordered keys or canonicalization failures.
pub fn derive_intro_hid(
    deployment_id: &DeploymentId,
    epoch: Epoch,
    keys: [Ed25519PubKeyBytes; 2],
) -> Result<Sha256Digest, Rejection> {
    validate_intro_keys(keys)?;
    let bytes = canonical_json_bytes(&json!([
        "proxeny-intro-hid-v2",
        deployment_id,
        epoch,
        keys[0],
        keys[1],
    ]))?;
    Ok(Sha256Digest::from_bytes(Sha256::digest(&bytes).into()))
}

/// Validates escrowed ciphertext bounds and returns its SHA-256 package hash.
///
/// # Errors
/// Rejects undersized or oversized ciphertexts.
pub fn hash_intro_ciphertext(ciphertext: &[u8]) -> Result<Sha256Digest, Rejection> {
    if ciphertext.len() < MIN_INTRO_CIPHERTEXT_BYTES {
        return Err(Rejection::bad("Introduction ciphertext too short"));
    }
    if ciphertext.len() > MAX_INTRO_CIPHERTEXT_BYTES {
        return Err(Rejection::bad("Introduction ciphertext too large"));
    }
    Ok(Sha256Digest::from_bytes(Sha256::digest(ciphertext).into()))
}

/// Validates exact length of an `Accept` key wrap and returns its SHA-256 digest.
///
/// # Errors
/// Rejects key wraps that do not match `INTRO_KEY_WRAP_BYTES`.
pub fn hash_intro_key_wrap(key_wrap: &[u8]) -> Result<Sha256Digest, Rejection> {
    if key_wrap.len() != INTRO_KEY_WRAP_BYTES {
        return Err(Rejection::bad("Invalid introduction key wrap length"));
    }
    Ok(Sha256Digest::from_bytes(Sha256::digest(key_wrap).into()))
}

/// Validates freshness of a party-authenticated intro list request timestamp.
///
/// # Errors
/// Rejects timestamps outside the `INTRO_LIST_FRESHNESS_SECS` window.
pub const fn validate_intro_list_timestamp(
    now_secs: u64,
    timestamp_secs: u64,
) -> Result<(), Rejection> {
    if now_secs.abs_diff(timestamp_secs) > INTRO_LIST_FRESHNESS_SECS {
        return Err(Rejection::bad("Expired introduction list timestamp"));
    }
    Ok(())
}

/// Canonical signing payload for party-authenticated bulk intro listing (`POST /v2/epochs/:epoch/intros/list`).
#[must_use]
pub fn intro_list_signing_value(
    deployment_id: &DeploymentId,
    epoch: Epoch,
    persona_pk: Ed25519PubKeyBytes,
    timestamp_secs: u64,
) -> Value {
    json!([
        "proxeny-intro-list-v3",
        deployment_id,
        epoch,
        persona_pk,
        timestamp_secs,
    ])
}

/// Canonical signing value for `POST /v2/epochs/:epoch/intros/deposit`.
#[must_use]
pub fn intro_deposit_signing_value(b: &IntroDepositBinding<'_>) -> Value {
    json!([
        "proxeny-intro-deposit-v2",
        b.deployment_id,
        b.epoch,
        b.hid,
        b.role.label(),
        b.keys[0],
        b.keys[1],
        b.package_hash,
        b.claim_seq,
        b.merkle_root,
        b.nullifier,
    ])
}

/// `member_gate` ZK proof `(message, scope)` pair for an escrowed contact deposit.
#[must_use]
pub fn intro_deposit_proof_statement(b: &IntroDepositBinding<'_>) -> (Bn254Scalar, Bn254Scalar) {
    let msg = intro_deposit_signing_value(b);
    let scope = json!([
        "proxeny-intro-scope-v2",
        b.deployment_id,
        b.epoch,
        b.hid,
        b.role.label(),
        b.package_hash,
    ]);
    (signal_scalar(&msg), signal_scalar(&scope))
}

/// Canonical signing payload for `Accept`, `Ack`, and `Cancel` escrow actions.
///
/// # Errors
/// Rejects `Accept` if either party's package hash or the acceptor's `key_wrap_hash` is missing.
pub fn intro_action_signing_value(
    deployment_id: &DeploymentId,
    role: IntroRole,
    action: IntroAction,
    row: &IntroRecord,
    key_wrap_hash: Option<Sha256Digest>,
) -> Result<Value, Rejection> {
    match action {
        IntroAction::Accept => {
            let req_hash = row.parties[0]
                .package_hash
                .ok_or_else(|| Rejection::new(409, "Both parties must deposit first"))?;
            let resp_hash = row.parties[1]
                .package_hash
                .ok_or_else(|| Rejection::new(409, "Both parties must deposit first"))?;
            let wrap_hash =
                key_wrap_hash.ok_or_else(|| Rejection::bad("Missing introduction key wrap"))?;
            Ok(json!([
                "proxeny-intro-accept-v3",
                deployment_id,
                row.epoch,
                row.hid,
                role.label(),
                req_hash,
                resp_hash,
                wrap_hash,
            ]))
        }
        IntroAction::Ack => {
            let req_hash = row.parties[0]
                .package_hash
                .ok_or_else(|| Rejection::new(409, "Both parties must accept first"))?;
            let resp_hash = row.parties[1]
                .package_hash
                .ok_or_else(|| Rejection::new(409, "Both parties must accept first"))?;
            Ok(json!([
                "proxeny-intro-ack-v3",
                deployment_id,
                row.epoch,
                row.hid,
                role.label(),
                req_hash,
                resp_hash,
            ]))
        }
        IntroAction::Cancel => {
            let req_hash = row.parties[0]
                .package_hash
                .map_or_else(String::new, |h| h.to_hex());
            let resp_hash = row.parties[1]
                .package_hash
                .map_or_else(String::new, |h| h.to_hex());
            Ok(json!([
                "proxeny-intro-cancel-v3",
                deployment_id,
                row.epoch,
                row.hid,
                role.label(),
                req_hash,
                resp_hash,
            ]))
        }
    }
}

/// Pure decision logic for depositing an encrypted contact package into escrow.
///
/// # Errors
/// Rejects invalid keys, mismatched keys, committed intros, or conflicting re-deposits.
pub fn decide_intro_deposit(
    existing: Option<&IntroRecord>,
    role: IntroRole,
    keys: [Ed25519PubKeyBytes; 2],
    package_hash: Sha256Digest,
) -> Result<IntroDepositDecision, Rejection> {
    validate_intro_keys(keys)?;
    let Some(row) = existing else {
        return Ok(IntroDepositDecision::Insert);
    };
    if row.parties[0].public_key != keys[0] || row.parties[1].public_key != keys[1] {
        return Err(Rejection::new(409, "Introduction keys do not match"));
    }
    if row.committed {
        return Err(Rejection::new(409, "Introduction already committed"));
    }
    match row.parties[role.index()].package_hash {
        Some(saved) if saved == package_hash => Ok(IntroDepositDecision::Noop),
        Some(_) => Err(Rejection::new(
            409,
            "A package was already deposited for this role",
        )),
        None => Ok(IntroDepositDecision::Update),
    }
}

/// Pure escrow state transition for `Accept`, `Ack`, and `Cancel`.
///
/// # Errors
/// Enforces deposit-before-accept, accept-before-ack, cancel-before-commit, key-wrap presence on
/// `Accept`, and signature validity.
pub fn decide_intro_action(
    existing: Option<IntroRecord>,
    role: IntroRole,
    action: IntroAction,
    accept_key_wrap: Option<Vec<u8>>,
    signature_valid: impl FnOnce(&IntroRecord, Option<Sha256Digest>) -> bool,
) -> Result<IntroActionOutcome, Rejection> {
    let Some(mut row) = existing else {
        return match action {
            IntroAction::Accept => Err(Rejection::new(409, "Both parties must deposit first")),
            IntroAction::Ack => Err(Rejection::new(409, "Both parties must accept first")),
            IntroAction::Cancel => Err(Rejection::new(404, "Introduction not found")),
        };
    };

    match action {
        IntroAction::Cancel => {
            if row.committed {
                return Err(Rejection::new(
                    409,
                    "Cannot cancel a committed introduction",
                ));
            }
            if !signature_valid(&row, None) {
                return Err(Rejection::new(403, "Invalid introduction signature"));
            }
            Ok(IntroActionOutcome::Cancelled)
        }
        IntroAction::Accept => {
            if !row.parties.iter().all(|p| p.package_hash.is_some()) {
                return Err(Rejection::new(409, "Both parties must deposit first"));
            }
            let key_wrap =
                accept_key_wrap.ok_or_else(|| Rejection::bad("Missing introduction key wrap"))?;
            let wrap_hash = hash_intro_key_wrap(&key_wrap)?;
            if !signature_valid(&row, Some(wrap_hash)) {
                return Err(Rejection::new(403, "Invalid introduction signature"));
            }
            let own = role.index();
            let peer = role.peer().index();
            if let Some(existing_wrap) = row.parties[own].key_wrap.as_deref()
                && existing_wrap != key_wrap.as_slice()
            {
                return Err(Rejection::new(
                    409,
                    "Introduction already accepted with a different key wrap",
                ));
            }
            row.parties[own].key_wrap = Some(key_wrap);
            row.parties[own].accepted = true;
            row.committed = row.parties[peer].accepted;
            Ok(IntroActionOutcome::Updated(Box::new(row)))
        }
        IntroAction::Ack => {
            if !row.committed {
                return Err(Rejection::new(409, "Both parties must accept first"));
            }
            if !signature_valid(&row, None) {
                return Err(Rejection::new(403, "Invalid introduction signature"));
            }
            let own = role.index();
            let peer = role.peer().index();
            row.parties[own].acked = true;
            // Erase the peer's escrowed ciphertext and key wrap immediately once delivery is acknowledged.
            row.parties[peer].ciphertext = None;
            row.parties[peer].key_wrap = None;
            if row.parties[0].acked && row.parties[1].acked {
                return Ok(IntroActionOutcome::Erased);
            }
            Ok(IntroActionOutcome::Updated(Box::new(row)))
        }
    }
}

/// Fail-closed JSON projection of escrow status: NEVER exposes either ciphertext or key wrap
/// unless `committed == true`.
#[must_use]
pub fn format_intro_status(
    epoch: Epoch,
    hid: Sha256Digest,
    existing: Option<&IntroRecord>,
) -> Value {
    let Some(row) = existing else {
        return json!({
            "exists": false,
            "hid": hid,
            "epoch": epoch,
            "req_pk": Value::Null,
            "resp_pk": Value::Null,
            "has_req_deposit": false,
            "has_resp_deposit": false,
            "req_pkg_hash": Value::Null,
            "resp_pkg_hash": Value::Null,
            "req_accepted": false,
            "resp_accepted": false,
            "committed": false,
            "req_acked": false,
            "resp_acked": false,
            "req_ciphertext": Value::Null,
            "resp_ciphertext": Value::Null,
            "req_key_wrap": Value::Null,
            "resp_key_wrap": Value::Null,
        });
    };
    let [req, resp] = &row.parties;
    let (req_ct, resp_ct, req_wrap, resp_wrap) = if row.committed {
        (
            req.ciphertext.as_deref().map(hex::encode),
            resp.ciphertext.as_deref().map(hex::encode),
            req.key_wrap.as_deref().map(hex::encode),
            resp.key_wrap.as_deref().map(hex::encode),
        )
    } else {
        (None, None, None, None)
    };
    json!({
        "exists": true,
        "hid": row.hid,
        "epoch": row.epoch,
        "req_pk": req.public_key,
        "resp_pk": resp.public_key,
        "has_req_deposit": req.package_hash.is_some(),
        "has_resp_deposit": resp.package_hash.is_some(),
        "req_pkg_hash": req.package_hash,
        "resp_pkg_hash": resp.package_hash,
        "req_accepted": req.accepted,
        "resp_accepted": resp.accepted,
        "committed": row.committed,
        "req_acked": req.acked,
        "resp_acked": resp.acked,
        "req_ciphertext": req_ct,
        "resp_ciphertext": resp_ct,
        "req_key_wrap": req_wrap,
        "resp_key_wrap": resp_wrap,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn ordered_keys() -> [Ed25519PubKeyBytes; 2] {
        let mut a = Ed25519PubKeyBytes::from_bytes(
            SigningKey::from_bytes(&[0x11; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        let mut b = Ed25519PubKeyBytes::from_bytes(
            SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        if a.as_bytes() > b.as_bytes() {
            std::mem::swap(&mut a, &mut b);
        }
        [a, b]
    }

    fn sample_ct(byte: u8) -> Vec<u8> {
        vec![byte; MIN_INTRO_CIPHERTEXT_BYTES + 64]
    }

    fn sample_wrap(byte: u8) -> Vec<u8> {
        vec![byte; INTRO_KEY_WRAP_BYTES]
    }

    fn base_record(keys: [Ed25519PubKeyBytes; 2]) -> IntroRecord {
        let dep: DeploymentId = "intro-test".parse().unwrap();
        let epoch = Epoch::new(1).unwrap();
        let hid = derive_intro_hid(&dep, epoch, keys).unwrap();
        IntroRecord {
            epoch,
            hid,
            parties: [
                IntroParty {
                    public_key: keys[0],
                    package_hash: None,
                    ciphertext: None,
                    key_wrap: None,
                    accepted: false,
                    acked: false,
                },
                IntroParty {
                    public_key: keys[1],
                    package_hash: None,
                    ciphertext: None,
                    key_wrap: None,
                    accepted: false,
                    acked: false,
                },
            ],
            committed: false,
        }
    }

    #[test]
    fn escrow_enforces_key_ordering_key_wraps_simultaneous_release_and_erasure() {
        let keys = ordered_keys();
        let reversed = [keys[1], keys[0]];
        assert_eq!(
            validate_intro_keys(reversed),
            Err(Rejection::bad("Invalid introduction keys"))
        );
        assert_eq!(
            validate_intro_keys([keys[0], keys[0]]),
            Err(Rejection::bad("Invalid introduction keys"))
        );
        assert_eq!(
            validate_intro_list_timestamp(1000, 1000 + INTRO_LIST_FRESHNESS_SECS + 1),
            Err(Rejection::bad("Expired introduction list timestamp"))
        );
        assert_eq!(validate_intro_list_timestamp(1000, 1060), Ok(()));

        assert_eq!(
            hash_intro_ciphertext(&[1; MIN_INTRO_CIPHERTEXT_BYTES - 1]),
            Err(Rejection::bad("Introduction ciphertext too short"))
        );
        assert_eq!(
            hash_intro_ciphertext(&vec![1; MAX_INTRO_CIPHERTEXT_BYTES + 1]),
            Err(Rejection::bad("Introduction ciphertext too large"))
        );
        assert_eq!(
            hash_intro_key_wrap(&vec![1; INTRO_KEY_WRAP_BYTES - 1]),
            Err(Rejection::bad("Invalid introduction key wrap length"))
        );

        let ct_req = sample_ct(0xaa);
        let ct_resp = sample_ct(0xbb);
        let wrap_req = sample_wrap(0x11);
        let wrap_resp = sample_wrap(0x22);
        let hash_req = hash_intro_ciphertext(&ct_req).unwrap();
        let hash_resp = hash_intro_ciphertext(&ct_resp).unwrap();

        // First deposit -> Insert
        assert_eq!(
            decide_intro_deposit(None, IntroRole::Requester, keys, hash_req),
            Ok(IntroDepositDecision::Insert)
        );
        let mut rec = base_record(keys);
        rec.parties[0].package_hash = Some(hash_req);
        rec.parties[0].ciphertext = Some(ct_req.clone());

        // Same deposit -> Noop; different deposit for same role -> 409
        assert_eq!(
            decide_intro_deposit(Some(&rec), IntroRole::Requester, keys, hash_req),
            Ok(IntroDepositDecision::Noop)
        );
        assert_eq!(
            decide_intro_deposit(Some(&rec), IntroRole::Requester, keys, hash_resp),
            Err(Rejection::new(
                409,
                "A package was already deposited for this role"
            ))
        );

        // Uncommitted status NEVER leaks ciphertext or key wraps
        let st1 = format_intro_status(rec.epoch, rec.hid, Some(&rec));
        assert_eq!(st1["has_req_deposit"], true);
        assert_eq!(st1["has_resp_deposit"], false);
        assert_eq!(st1["committed"], false);
        assert!(st1["req_ciphertext"].is_null());
        assert!(st1["resp_ciphertext"].is_null());
        assert!(st1["req_key_wrap"].is_null());
        assert!(st1["resp_key_wrap"].is_null());

        // Accept before both deposit -> 409
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Requester,
                IntroAction::Accept,
                Some(wrap_req.clone()),
                |_, _| true
            ),
            Err(Rejection::new(409, "Both parties must deposit first"))
        );

        // Second deposit -> Update
        assert_eq!(
            decide_intro_deposit(Some(&rec), IntroRole::Responder, keys, hash_resp),
            Ok(IntroDepositDecision::Update)
        );
        rec.parties[1].package_hash = Some(hash_resp);
        rec.parties[1].ciphertext = Some(ct_resp.clone());

        // Accept without key_wrap -> 400
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Requester,
                IntroAction::Accept,
                None,
                |_, _| true
            ),
            Err(Rejection::bad("Missing introduction key wrap"))
        );

        // Ack before commit -> 409
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Requester,
                IntroAction::Ack,
                None,
                |_, _| true
            ),
            Err(Rejection::new(409, "Both parties must accept first"))
        );

        // Invalid signature on Accept -> 403
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Requester,
                IntroAction::Accept,
                Some(wrap_req.clone()),
                |_, _| false
            ),
            Err(Rejection::new(403, "Invalid introduction signature"))
        );

        // First Accept -> still uncommitted, STILL zero ciphertext or key_wrap leak!
        let IntroActionOutcome::Updated(rec) = decide_intro_action(
            Some(rec),
            IntroRole::Requester,
            IntroAction::Accept,
            Some(wrap_req.clone()),
            |_, _| true,
        )
        .unwrap() else {
            panic!("expected Updated");
        };
        let rec = *rec;
        assert!(rec.parties[0].accepted);
        assert!(!rec.committed);
        let st2 = format_intro_status(rec.epoch, rec.hid, Some(&rec));
        assert!(st2["req_ciphertext"].is_null());
        assert!(st2["resp_ciphertext"].is_null());
        assert!(st2["req_key_wrap"].is_null());
        assert!(st2["resp_key_wrap"].is_null());

        // Cancel BEFORE commit succeeds; invalid sig fails 403
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Responder,
                IntroAction::Cancel,
                None,
                |_, _| false
            ),
            Err(Rejection::new(403, "Invalid introduction signature"))
        );
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Responder,
                IntroAction::Cancel,
                None,
                |_, _| true
            ),
            Ok(IntroActionOutcome::Cancelled)
        );

        // Second Accept -> commits atomically & releases BOTH ciphertexts + key wraps simultaneously!
        let IntroActionOutcome::Updated(rec) = decide_intro_action(
            Some(rec),
            IntroRole::Responder,
            IntroAction::Accept,
            Some(wrap_resp.clone()),
            |_, _| true,
        )
        .unwrap() else {
            panic!("expected Updated");
        };
        let rec = *rec;
        assert!(rec.committed);
        let st3 = format_intro_status(rec.epoch, rec.hid, Some(&rec));
        assert_eq!(st3["committed"], true);
        assert_eq!(st3["req_ciphertext"], hex::encode(&ct_req));
        assert_eq!(st3["resp_ciphertext"], hex::encode(&ct_resp));
        assert_eq!(st3["req_key_wrap"], hex::encode(&wrap_req));
        assert_eq!(st3["resp_key_wrap"], hex::encode(&wrap_resp));

        // Cancel AFTER commit -> 409
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Requester,
                IntroAction::Cancel,
                None,
                |_, _| true
            ),
            Err(Rejection::new(
                409,
                "Cannot cancel a committed introduction"
            ))
        );

        // Requester Ack erases Responder's ciphertext AND key_wrap while keeping Requester's for Responder!
        let IntroActionOutcome::Updated(rec) = decide_intro_action(
            Some(rec),
            IntroRole::Requester,
            IntroAction::Ack,
            None,
            |_, _| true,
        )
        .unwrap() else {
            panic!("expected Updated");
        };
        let rec = *rec;
        assert!(rec.parties[0].acked);
        assert!(rec.parties[1].ciphertext.is_none());
        assert!(rec.parties[1].key_wrap.is_none());
        assert!(rec.parties[0].ciphertext.is_some());
        assert!(rec.parties[0].key_wrap.is_some());
        let st4 = format_intro_status(rec.epoch, rec.hid, Some(&rec));
        assert_eq!(st4["req_ciphertext"], hex::encode(&ct_req));
        assert_eq!(st4["req_key_wrap"], hex::encode(&wrap_req));
        assert!(st4["resp_ciphertext"].is_null());
        assert!(st4["resp_key_wrap"].is_null());

        // Responder Ack -> both acked -> Erased (entire row deleted + WAL scrubbed)!
        assert_eq!(
            decide_intro_action(
                Some(rec.clone()),
                IntroRole::Responder,
                IntroAction::Ack,
                None,
                |_, _| true
            ),
            Ok(IntroActionOutcome::Erased)
        );

        // Ack and Cancel v3 signing payloads MUST bind both package hashes so signatures
        // cannot be replayed against a later retry between the same pair in the same epoch.
        let dep: DeploymentId = "test".parse().unwrap();
        let ack_a =
            intro_action_signing_value(&dep, IntroRole::Requester, IntroAction::Ack, &rec, None)
                .unwrap();
        let cancel_a =
            intro_action_signing_value(&dep, IntroRole::Requester, IntroAction::Cancel, &rec, None)
                .unwrap();
        let mut retry_rec = rec;
        retry_rec.parties[0].package_hash = Some(Sha256Digest::from_bytes([0xee; 32]));
        let ack_b = intro_action_signing_value(
            &dep,
            IntroRole::Requester,
            IntroAction::Ack,
            &retry_rec,
            None,
        )
        .unwrap();
        let cancel_b = intro_action_signing_value(
            &dep,
            IntroRole::Requester,
            IntroAction::Cancel,
            &retry_rec,
            None,
        )
        .unwrap();
        assert_ne!(ack_a, ack_b);
        assert_ne!(cancel_a, cancel_b);
    }
}
