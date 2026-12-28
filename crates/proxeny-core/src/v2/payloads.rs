//! Canonical, content-addressed companions to the fixed-size v2 log leaves.
//!
//! Object keys are encoded recursively in UTF-8 byte order. Arrays retain
//! their protocol order. Integers and scalars are
//! decimal strings, fixed binary fields are lowercase hex, and X-Wing keys
//! are padded RFC 4648 base64.

use std::{collections::BTreeSet, fmt::Display, str::FromStr};

use ark_bn254::{Bn254, Fr};
use ark_groth16::PreparedVerifyingKey;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeOwned, Error as _},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    crypto::{self, verify_ed25519_strict_value},
    groth16::{self, BanChunkPublicInputs, ClaimGatePublicInputs, JoinGatePublicInputs},
    pow::{MAX_POW_BITS, MIN_POW_BITS, STANDARD_BODY_CAP_BYTES},
    state_log::StateLeaf,
    tlog::{MAX_WITNESSES, decode_base64, encode_base64},
    types::{
        AdmitKind, AuthSeq, AuthorityGovKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes,
        Ed25519SigBytes, Epoch, LogSeq, ModerationKind, NonZeroSha256, PersonaSlot, ProofBytes,
        ProofSystem, Sha256Digest,
    },
};
use crate::{
    Rejection,
    crypto::{
        DeploymentId, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, canonical_decimal,
        canonical_v2 as canonical, mldsa65_verify_bytes, unhex, valid_mldsa65_public_key,
    },
};

pub const WRAP_PAGE_BYTES: usize = 512 * 1024;
pub const WRAP_BITMAP_BUCKET_BYTES: usize = 2048;
const BITMAP_BUCKET_SIZES: [usize; 3] = [WRAP_BITMAP_BUCKET_BYTES, 8192, 32768];
const MAX_BITMAP_SLOTS: u64 = 1 << 16;

#[must_use]
pub const fn quantize_timestamp_60s(now_secs: u64) -> u64 {
    (now_secs / 60) * 60
}

/// Encodes a payload in its unique JSON representation.
///
/// # Errors
/// Returns a rejection if serialization fails.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, Rejection> {
    let value =
        serde_json::to_value(value).map_err(|_| Rejection::bad("Unencodable JSON payload"))?;
    Ok(canonical(&value))
}

/// Hashes the canonical payload bytes.
///
/// # Errors
/// Propagates serialization failures.
pub fn canonical_json_digest<T: Serialize>(value: &T) -> Result<Sha256Digest, Rejection> {
    Ok(hash(&canonical_json_bytes(value)?))
}

fn hash(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(bytes).into())
}

/// Checks the content address of arbitrary blob bytes, including opaque ciphertext.
///
/// # Errors
/// Returns a rejection when the bytes do not match the committed digest.
pub fn verify_payload_digest(raw: &[u8], expected: &Sha256Digest) -> Result<(), Rejection> {
    if hash(raw) != *expected {
        return Err(Rejection::bad("Payload digest mismatch"));
    }
    Ok(())
}

mod sealed {
    use super::{Rejection, Value};

    // Only the canonical byte decoder can supply this argument, even to a
    // downstream generic caller with a VerifiedJsonPayload bound.
    pub struct CanonicalValue(pub(super) Value);
    pub trait Parse: Sized {
        fn parse_verified_value(raw: CanonicalValue) -> Result<Self, Rejection>;
    }
}

/// A protocol companion with a private, schema-checked wire decoder.
pub trait VerifiedJsonPayload: sealed::Parse {}
impl<T: sealed::Parse> VerifiedJsonPayload for T {}

/// Checks the digest before parsing, then requires an exact canonical round trip.
/// Duplicate properties disappear during JSON parsing and therefore also fail.
///
/// # Errors
/// Rejects digest mismatches, malformed JSON, noncanonical bytes and invalid typed payloads.
pub fn decode_verified_json_payload<T: VerifiedJsonPayload>(
    raw_bytes: &[u8],
    expected_digest: &Sha256Digest,
) -> Result<T, Rejection> {
    verify_payload_digest(raw_bytes, expected_digest)?;
    T::parse_verified_value(parse_canonical_value(raw_bytes)?)
}

fn parse_canonical_value(raw_bytes: &[u8]) -> Result<sealed::CanonicalValue, Rejection> {
    let value: Value =
        serde_json::from_slice(raw_bytes).map_err(|_| Rejection::bad("Invalid JSON payload"))?;
    if canonical(&value) != raw_bytes {
        return Err(Rejection::bad("Noncanonical JSON payload"));
    }
    Ok(sealed::CanonicalValue(value))
}

pub(super) mod decimal {
    use super::*;
    pub fn serialize<T: Display, S: Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }
    pub fn deserialize<'de, T: FromStr, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let text = String::deserialize(deserializer)?;
        if !canonical_decimal(&text) {
            return Err(D::Error::custom("Noncanonical unsigned decimal"));
        }
        text.parse()
            .map_err(|_| D::Error::custom("Unsigned decimal out of range"))
    }
}

pub(super) mod fixed_hex {
    use super::*;
    pub fn serialize<const N: usize, S: Serializer>(
        value: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }
    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        unhex(&String::deserialize(deserializer)?)
            .ok_or_else(|| D::Error::custom("Invalid fixed-width lowercase hex"))
    }
}

macro_rules! string_wire {
    ($ty:ty, $encode:expr, $parse:expr) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&($encode)(self))
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                ($parse)(&String::deserialize(deserializer)?).map_err(D::Error::custom)
            }
        }
    };
}
string_wire!(
    DeploymentId,
    |d: &DeploymentId| d.as_str().to_owned(),
    DeploymentId::from_str
);
string_wire!(Sha256Digest, Sha256Digest::to_hex, Sha256Digest::from_hex);
string_wire!(
    Ed25519PubKeyBytes,
    Ed25519PubKeyBytes::to_hex,
    Ed25519PubKeyBytes::from_hex
);
string_wire!(
    Ed25519SigBytes,
    Ed25519SigBytes::to_hex,
    Ed25519SigBytes::from_hex
);
string_wire!(
    Bn254Scalar,
    Bn254Scalar::to_decimal,
    Bn254Scalar::from_decimal
);

macro_rules! decimal_wire {
    ($ty:ty, $read:expr, $write:ident) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                decimal::serialize(&self.$write(), serializer)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                ($read)(decimal::deserialize(deserializer)?).map_err(D::Error::custom)
            }
        }
    };
}
decimal_wire!(Epoch, Epoch::new, get);
decimal_wire!(LogSeq, |n| Ok::<_, Rejection>(Self::new(n)), get);
decimal_wire!(AdmitKind, <AdmitKind as TryFrom<u8>>::try_from, as_u8);

impl Serialize for BanEntry {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        [self.tag_nonce, self.banned_tag].serialize(s)
    }
}
impl<'de> Deserialize<'de> for BanEntry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let [tag_nonce, banned_tag] = <[Bn254Scalar; 2]>::deserialize(d)?;
        if tag_nonce.is_zero() && banned_tag != Self::tombstone().banned_tag {
            return Err(D::Error::custom("Invalid positional ban tombstone"));
        }
        Ok(Self {
            tag_nonce,
            banned_tag,
        })
    }
}

impl Serialize for ProofBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_base64(self.as_bytes()))
    }
}
impl<'de> Deserialize<'de> for ProofBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(d)?;
        let raw = decode_base64(&encoded).map_err(D::Error::custom)?;
        Self::from_bytes(raw).map_err(D::Error::custom)
    }
}

// A private serde proxy keeps unchecked deserialization inaccessible, including
// to callers using Deserialize directly. Declare each wire layout only once.
macro_rules! checked_wire {
    ($remote:literal, [$($wire:meta),*], $(check $check:ident;)? $(gate $gate:ident;)? $(#[$attr:meta])*
        pub $kind:ident $name:ident { $($fields:tt)* }) => {
        $(#[$attr])*
        #[derive(Serialize)]
        #[serde($($wire),*)]
        pub $kind $name { $($fields)* }

        const _: () = {
            #[derive(Deserialize)]
            #[serde(remote = $remote, $($wire),*)]
            $kind Wire { $($fields)* }

            impl $name {
                fn parse_wire(raw: &Value) -> Result<Self, Rejection> {
                    let value = Wire::deserialize(raw).map_err(|_| Rejection::bad("Invalid typed payload"))?;
                    ensure_wire_shape(raw, &value)?;
                    $(value.$check()?;)?
                    Ok(value)
                }
            }
            checked_wire!(@decoder $name $(, $gate)?);
        };
    };
    (@decoder $name:ident) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Self::parse_wire(&Value::deserialize(d)?).map_err(D::Error::custom)
            }
        }
    };
    (@decoder $name:ident, verified) => {
        impl sealed::Parse for $name {
            fn parse_verified_value(raw: sealed::CanonicalValue) -> Result<Self, Rejection> {
                Self::parse_wire(&raw.0)
            }
        }
    };
}

fn ensure_wire_shape<T: Serialize>(raw: &Value, value: &T) -> Result<(), Rejection> {
    let encoded =
        serde_json::to_value(value).map_err(|_| Rejection::bad("Invalid payload fields"))?;
    if *raw != encoded {
        return Err(Rejection::bad("Noncanonical payload schema"));
    }
    Ok(())
}

/// Maximum number of recipient wrap records permitted per member wrap batch (`POST /epochs/:e/wraps`).
pub const MAX_WRAPS_PER_OPEN: u32 = 3;
/// Number of allowed `member_gate` batch slots (`0..=15`) per epoch for member wrap batches.
pub const MAX_WRAP_BATCH_SLOTS: u8 = 16;
/// Maximum age of a recovery proposal at live append.
pub const MAX_RECOVERY_PROPOSAL_SKEW_SECS: u64 = 300;
/// Maximum number of `JoinProofRecord` entries permitted in a single `EnrollmentSeal` batch.
/// Pending queues exceeding this limit are split across consecutive `EnrollmentSeal` leaves so
/// every companion blob stays strictly bounded under transport and WASM replay budgets.
pub const MAX_ENROLLMENT_SEAL_RECORDS: usize = 1024;
/// Maximum canonical byte length of one `EnrollmentSeal` companion blob, derived from
/// `MAX_ENROLLMENT_SEAL_RECORDS` records each bounded by `STANDARD_BODY_CAP_BYTES` plus
/// canonical JSON array framing (`[` + `]` + `N - 1` commas = `N + 1` bytes).
pub const MAX_ENROLLMENT_SEAL_BLOB_BYTES: usize =
    MAX_ENROLLMENT_SEAL_RECORDS * (STANDARD_BODY_CAP_BYTES + 1) + 1;
/// Maximum number of `VoteRecord` entries permitted in one `PollSeal` (matches the depth-16
/// membership enrollment tree capacity `2^16`).
pub const MAX_POLL_SEAL_VOTES: usize = 1 << 16;
/// Maximum raw byte length of `VoteRecord.encrypted_choice` (AES-256-GCM ballot ciphertext).
pub const MAX_VOTE_ENCRYPTED_CHOICE_BYTES: usize = 256;
/// Worst-case canonical JSON byte length of one valid `VoteRecord` for `proof_system`:
/// 104 B keys/framing + 20 B u64 epoch + 2×78 B field decimals + 64 B poll_id hex
/// + padded RFC 4648 base64 of `proof_system.max_proof_bytes()` and `MAX_VOTE_ENCRYPTED_CHOICE_BYTES`.
#[must_use]
pub const fn max_vote_record_json_bytes(proof_system: ProofSystem) -> usize {
    104 + 20
        + 78
        + 78
        + 64
        + proof_system.max_proof_base64_len()
        + MAX_VOTE_ENCRYPTED_CHOICE_BYTES.div_ceil(3) * 4
}
/// Maximum canonical byte length of one `PollSeal` companion blob for `proof_system`.
#[must_use]
pub const fn max_poll_seal_blob_bytes(proof_system: ProofSystem) -> usize {
    MAX_POLL_SEAL_VOTES * (max_vote_record_json_bytes(proof_system) + 1) + 1
}
/// Default worst-case canonical JSON byte length of one valid `VoteRecord` for BN254 Groth16.
pub const MAX_VOTE_RECORD_JSON_BYTES: usize = max_vote_record_json_bytes(ProofSystem::Bn254Groth16);
/// Default maximum canonical byte length of one `PollSeal` companion blob for BN254 Groth16.
pub const MAX_POLL_SEAL_BLOB_BYTES: usize = max_poll_seal_blob_bytes(ProofSystem::Bn254Groth16);
/// Largest valid companion blob across every blob-carrying `StateLeaf` class.
pub const MAX_COMPANION_BLOB_BYTES: usize =
    if MAX_POLL_SEAL_BLOB_BYTES > MAX_ENROLLMENT_SEAL_BLOB_BYTES {
        MAX_POLL_SEAL_BLOB_BYTES
    } else {
        MAX_ENROLLMENT_SEAL_BLOB_BYTES
    };

/// A validated 1,120-byte X-Wing ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingCiphertext(pub Box<[u8; 1120]>);
string_wire!(
    XWingCiphertext,
    |ct: &XWingCiphertext| encode_base64(&ct.0[..]),
    |s: &str| {
        if s.len() != 1496 {
            return Err(Rejection::bad("Invalid X-Wing ciphertext length"));
        }
        decode_base64(s)?
            .into_boxed_slice()
            .try_into()
            .map(XWingCiphertext)
            .map_err(|_| Rejection::bad("Invalid X-Wing ciphertext"))
    }
);

/// Role of the uploader creating a `WrapRecord` (§9 Rule C).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WrapperRole {
    Admin,
    Member,
}

/// Computes `epoch_key_commit_e = sha256(canonical(['proxeny-epoch-key-commit-v2', D, String(e), hex(board_key_e)]))`.
#[must_use]
pub fn epoch_key_commit_e(d: &DeploymentId, epoch: Epoch, board_key_e: &[u8; 32]) -> Sha256Digest {
    hash(&canonical(&json!([
        "proxeny-epoch-key-commit-v2",
        d.as_str(),
        epoch.get().to_string(),
        hex::encode(board_key_e)
    ])))
}

/// Computes AES-256-GCM AAD for a key-wrap record (§9):
/// `canonical(['proxeny-key-wrap-aad-v2', D, String(e), String(claim_seq), kem_pub_field])`.
#[must_use]
pub fn key_wrap_aad(
    d: &DeploymentId,
    epoch: Epoch,
    claim_seq: LogSeq,
    kem_pub_field: Bn254Scalar,
) -> Vec<u8> {
    canonical(&json!([
        "proxeny-key-wrap-aad-v2",
        d.as_str(),
        epoch.get().to_string(),
        claim_seq.get().to_string(),
        kem_pub_field.to_decimal()
    ]))
}

#[must_use]
pub fn admin_key_wrap_aad(
    d: &DeploymentId,
    epoch: Epoch,
    member_index: u16,
    admin_kem_pub: &XWingPublicKey,
) -> Vec<u8> {
    canonical(&json!([
        "proxeny-admin-key-wrap-aad-v2",
        d.as_str(),
        epoch.get().to_string(),
        member_index.to_string(),
        encode_base64(&admin_kem_pub.0[..])
    ]))
}

/// Canonical signing preimage for recipient malformed-wrap deletion (§9).
#[must_use]
pub fn wrap_delete_sig_preimage(
    d: &DeploymentId,
    epoch: Epoch,
    claim_seq: LogSeq,
    kem_pub_field: Bn254Scalar,
    wrap_digest: &Sha256Digest,
) -> Value {
    json!([
        "proxeny-wrap-delete-v2",
        d.as_str(),
        epoch.get().to_string(),
        claim_seq.get().to_string(),
        kem_pub_field.to_decimal(),
        wrap_digest.to_hex()
    ])
}

/// Canonical signing preimage for Admin-authenticated wrap batches (§4.4 Rule C).
#[must_use]
pub fn admin_wrap_batch_sig_preimage(
    d: &DeploymentId,
    epoch: Epoch,
    auth_seq: AuthSeq,
    batch_nonce: &[u8; 16],
    records_digest: &Sha256Digest,
) -> Value {
    json!([
        "proxeny-admin-wrap-batch-v2",
        d.as_str(),
        epoch.get().to_string(),
        auth_seq.get().to_string(),
        hex::encode(batch_nonce),
        records_digest.to_hex()
    ])
}

/// Canonical `member_gate` `scope` scalar for member wrap batch slot `batch_slot ∈ [0, 15]`.
///
/// # Errors
/// Rejects `batch_slot >= 16`.
pub fn wrap_batch_scope_scalar(
    d: &DeploymentId,
    epoch: Epoch,
    batch_slot: u8,
) -> Result<Bn254Scalar, Rejection> {
    if batch_slot >= MAX_WRAP_BATCH_SLOTS {
        return Err(Rejection::bad("Wrap batch slot out of range"));
    }
    Ok(crypto::signal_scalar(&json!([
        "proxeny-wrap-batch-v2",
        d.as_str(),
        epoch.get().to_string(),
        batch_slot.to_string()
    ])))
}

/// Canonical `member_gate` `message` scalar binding a wrap batch's records digest.
#[must_use]
pub fn wrap_batch_message_scalar(
    d: &DeploymentId,
    epoch: Epoch,
    records_digest: &Sha256Digest,
) -> Bn254Scalar {
    crypto::signal_scalar(&json!([
        "proxeny-wrap-batch-msg-v2",
        d.as_str(),
        epoch.get().to_string(),
        records_digest.to_hex()
    ]))
}

/// A validated 1,216-byte X-Wing encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingPublicKey(pub Box<[u8; 1216]>);
string_wire!(
    XWingPublicKey,
    |key: &XWingPublicKey| encode_base64(&key.0[..]),
    |s: &str| {
        if s.len() != 1624 {
            return Err(Rejection::bad("Invalid X-Wing public key length"));
        }
        decode_base64(s)?
            .into_boxed_slice()
            .try_into()
            .map(XWingPublicKey)
            .map_err(|_| Rejection::bad("Invalid X-Wing public key"))
    }
);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mldsa65PublicKey(Box<[u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl Mldsa65PublicKey {
    pub fn from_hex(raw: &str) -> Result<Self, Rejection> {
        if !valid_mldsa65_public_key(raw) {
            return Err(Rejection::bad("Invalid ML-DSA-65 public key"));
        }
        let mut bytes = Box::new([0; MLDSA65_PUBLIC_KEY_BYTES]);
        hex::decode_to_slice(raw, &mut bytes[..])
            .map_err(|_| Rejection::bad("Invalid ML-DSA-65 encoding"))?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0[..])
    }
}
string_wire!(
    Mldsa65PublicKey,
    Mldsa65PublicKey::to_hex,
    Mldsa65PublicKey::from_hex
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mldsa65Signature(Box<[u8; MLDSA65_SIGNATURE_BYTES]>);

impl Mldsa65Signature {
    pub fn from_hex(raw: &str) -> Result<Self, Rejection> {
        unhex(raw)
            .map(Box::new)
            .map(Self)
            .ok_or(Rejection::bad("Invalid ML-DSA-65 signature encoding"))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0[..])
    }
}
string_wire!(
    Mldsa65Signature,
    Mldsa65Signature::to_hex,
    Mldsa65Signature::from_hex
);

checked_wire! { "HybridPubKey", [deny_unknown_fields],
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPubKey {
    pub ed25519: Ed25519PubKeyBytes,
    pub mldsa65: Mldsa65PublicKey,
}
}
checked_wire!(@decoder HybridPubKey, verified);

impl HybridPubKey {
    pub fn new(ed25519: Ed25519PubKeyBytes, mldsa65: impl AsRef<str>) -> Result<Self, Rejection> {
        Ok(Self {
            ed25519,
            mldsa65: Mldsa65PublicKey::from_hex(mldsa65.as_ref())?,
        })
    }
}

checked_wire! { "HybridSignature", [deny_unknown_fields],
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: Ed25519SigBytes,
    pub mldsa65: Mldsa65Signature,
}
}
checked_wire!(@decoder HybridSignature, verified);

impl HybridSignature {
    pub fn new(ed25519: Ed25519SigBytes, mldsa65: impl AsRef<str>) -> Result<Self, Rejection> {
        Ok(Self {
            ed25519,
            mldsa65: Mldsa65Signature::from_hex(mldsa65.as_ref())?,
        })
    }

    /// # Errors
    /// Rejects failure of either signature over the same canonical value.
    pub fn verify(&self, signer: &HybridPubKey, signing_value: &Value) -> Result<(), Rejection> {
        let message = canonical(signing_value);
        if !crypto::verify_ed25519_strict_bytes(
            *signer.ed25519.as_bytes(),
            &message,
            *self.ed25519.as_bytes(),
        ) {
            return Err(Rejection::bad("Invalid Ed25519 signature"));
        }
        if !mldsa65_verify_bytes(&signer.mldsa65.to_hex(), &message, &self.mldsa65.to_hex()) {
            return Err(Rejection::bad("Invalid ML-DSA-65 signature"));
        }
        Ok(())
    }
}

fn verify_ed(
    key: &Ed25519PubKeyBytes,
    value: &Value,
    sig: &Ed25519SigBytes,
) -> Result<(), Rejection> {
    if !verify_ed25519_strict_value(*key.as_bytes(), value, *sig.as_bytes()) {
        return Err(Rejection::bad("Invalid Ed25519 signature"));
    }
    Ok(())
}

checked_wire! { "AdminMember", [deny_unknown_fields],
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminMember {
    pub signing: HybridPubKey,
    pub admin_kem_pub: XWingPublicKey,
}
}

checked_wire! { "AdminKeyWrap", [deny_unknown_fields],
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminKeyWrap {
    #[serde(with = "decimal")]
    pub member_index: u16,
    pub xwing_ct: XWingCiphertext,
    #[serde(with = "fixed_hex")]
    pub aead_nonce: [u8; 12],
    #[serde(with = "fixed_hex")]
    pub wrapped_board_key: [u8; 48],
}
}

checked_wire! { "OpenEpochKeyWrap", [deny_unknown_fields],
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenEpochKeyWrap {
    pub epoch: Epoch,
    pub wrap: AdminKeyWrap,
}
}

checked_wire! { "AdminSetConfig", [deny_unknown_fields], check validate;
/// Member positions are signed certificate indices. Preserve their order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminSetConfig {
    members: Vec<AdminMember>,
    #[serde(with = "decimal")]
    threshold_m: u16,
    #[serde(with = "decimal")]
    admin_notes_key_version: u64,
    pub admin_notes_key_hash: Sha256Digest,
}
}

impl AdminSetConfig {
    /// # Errors
    /// Rejects duplicate component keys, invalid thresholds and a zero notes version.
    pub fn new(
        members: Vec<AdminMember>,
        threshold_m: u16,
        admin_notes_key_version: u64,
        admin_notes_key_hash: Sha256Digest,
    ) -> Result<Self, Rejection> {
        let config = Self {
            members,
            threshold_m,
            admin_notes_key_version,
            admin_notes_key_hash,
        };
        config.validate()?;
        Ok(config)
    }
    fn validate(&self) -> Result<(), Rejection> {
        if self.members.is_empty() {
            return Err(Rejection::bad("Empty admin set"));
        }
        if self.members.len() > usize::from(u16::MAX) {
            return Err(Rejection::bad("Invalid admin set size"));
        }
        if self.threshold_m == 0 {
            return Err(Rejection::bad("Zero admin threshold"));
        }
        if usize::from(self.threshold_m) > self.members.len() {
            return Err(Rejection::bad("Invalid admin quorum threshold"));
        }
        if self.admin_notes_key_version == 0 {
            return Err(Rejection::bad("Invalid admin notes key version"));
        }
        let mut ed_keys = BTreeSet::new();
        let mut pq_keys = BTreeSet::new();
        let mut kem_keys = BTreeSet::new();
        for member in &self.members {
            if !ed_keys.insert(member.signing.ed25519.as_bytes()) {
                return Err(Rejection::bad("Duplicate admin Ed25519 key"));
            }
            if !pq_keys.insert(&member.signing.mldsa65) {
                return Err(Rejection::bad("Duplicate admin ML-DSA key"));
            }
            if !kem_keys.insert(&member.admin_kem_pub.0) {
                return Err(Rejection::bad("Duplicate admin KEM key"));
            }
        }
        Ok(())
    }
    #[must_use]
    pub fn members(&self) -> &[AdminMember] {
        &self.members
    }
    #[must_use]
    pub const fn threshold_m(&self) -> u16 {
        self.threshold_m
    }
    #[must_use]
    pub const fn admin_notes_key_version(&self) -> u64 {
        self.admin_notes_key_version
    }
    /// Strict majority. Conflicting certificates are excluded when f < 2M - N.
    pub fn verify_bft_threshold(&self) -> Result<(), Rejection> {
        if usize::from(self.threshold_m) <= self.members.len() / 2 {
            return Err(Rejection::bad("New admin set requires strict majority"));
        }
        Ok(())
    }
}

checked_wire! { "IndexedHybridSig", [deny_unknown_fields],
/// One hybrid signature indexed into the ordered admin roster.
#[derive(Clone, Debug)]
pub struct IndexedHybridSig {
    #[serde(with = "decimal")]
    pub signer_index: u16,
    pub signature: HybridSignature,
}

}

checked_wire! { "AdminQuorumCert", [deny_unknown_fields],
/// Detached signatures over one governance signing value.
#[derive(Clone, Debug)]
pub struct AdminQuorumCert {
    pub signatures: Vec<IndexedHybridSig>,
}
}

/// # Errors
/// Rejects insufficient signers, unknown or repeated indices, and any invalid signature.
pub fn verify_admin_quorum_cert(
    cert: &AdminQuorumCert,
    admin_set: &AdminSetConfig,
    signing_value: &Value,
) -> Result<(), Rejection> {
    if cert.signatures.len() < usize::from(admin_set.threshold_m) {
        return Err(Rejection::bad("Insufficient admin signatures"));
    }
    if cert.signatures.len() > admin_set.members.len() {
        return Err(Rejection::bad("Too many admin signatures"));
    }
    let mut seen = BTreeSet::new();
    for entry in &cert.signatures {
        if !seen.insert(entry.signer_index) {
            return Err(Rejection::bad("Duplicate admin signer"));
        }
        verify_indexed_signature(entry, admin_set, signing_value)?;
    }
    Ok(())
}

fn verify_indexed_signature(
    entry: &IndexedHybridSig,
    admins: &AdminSetConfig,
    value: &Value,
) -> Result<(), Rejection> {
    let signer = admins
        .members
        .get(usize::from(entry.signer_index))
        .ok_or(Rejection::bad("Unknown admin signer"))?;
    entry.signature.verify(&signer.signing, value)
}

/// Canonical governance signing value. The certificate is detached from the signed digest.
#[must_use]
pub fn authority_gov_sig_preimage(
    d: &DeploymentId,
    kind: AuthorityGovKind,
    auth_seq: AuthSeq,
    expected_auth_seq: AuthSeq,
    payload_digest: Sha256Digest,
) -> Value {
    json!([
        "proxeny-gov-v2",
        d.as_str(),
        kind.as_u8().to_string(),
        auth_seq.get().to_string(),
        expected_auth_seq.get().to_string(),
        payload_digest.to_hex()
    ])
}

/// A C2SP note signer name paired with its pinned public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessEntry {
    pub name: String,
    pub pub_key: Ed25519PubKeyBytes,
}

checked_wire! { "WitnessSetPayload", [deny_unknown_fields], check validate;
/// Distinct witness names and public keys are independent quorum requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessSetPayload {
    witnesses: Vec<WitnessEntry>,
    #[serde(with = "decimal")]
    threshold_k: u8,
}
}
impl WitnessSetPayload {
    /// # Errors
    /// Rejects invalid C2SP names, duplicate names or keys and impossible thresholds.
    pub fn new(witnesses: Vec<WitnessEntry>, threshold_k: u8) -> Result<Self, Rejection> {
        let set = Self {
            witnesses,
            threshold_k,
        };
        set.validate()?;
        Ok(set)
    }
    fn validate(&self) -> Result<(), Rejection> {
        if self.witnesses.len() > MAX_WITNESSES {
            return Err(Rejection::bad("Too many witnesses"));
        }
        if usize::from(self.threshold_k) > self.witnesses.len() {
            return Err(Rejection::bad("Unreachable witness threshold"));
        }
        let mut names = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for w in &self.witnesses {
            if w.name.is_empty()
                || w.name
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '+')
            {
                return Err(Rejection::bad("Invalid witness name"));
            }
            if !names.insert(&w.name) {
                return Err(Rejection::bad("Duplicate witness name"));
            }
            if !keys.insert(w.pub_key.as_bytes()) {
                return Err(Rejection::bad("Duplicate witness public key"));
            }
        }
        Ok(())
    }
    #[must_use]
    pub fn witnesses(&self) -> &[WitnessEntry] {
        &self.witnesses
    }
    #[must_use]
    pub const fn threshold_k(&self) -> u8 {
        self.threshold_k
    }
}

/// Nonblank UTF-8 text bounded by its encoded byte length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct BoundedText<const MAX: usize>(String);
impl<const MAX: usize> TryFrom<String> for BoundedText<MAX> {
    type Error = Rejection;
    fn try_from(value: String) -> Result<Self, Rejection> {
        if value.chars().all(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c,
                    '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}'
                    | '\u{17B4}' | '\u{17B5}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{2800}'
                    | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}')
        }) {
            return Err(Rejection::bad("Blank bounded text"));
        }
        if value.len() > MAX {
            return Err(Rejection::bad("Invalid bounded text length"));
        }
        Ok(Self(value))
    }
}
impl<const MAX: usize> BoundedText<MAX> {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Reasons and badge labels have byte limits independent of JSON escaping.
pub type Reason = BoundedText<1024>;
/// Nonempty badge text; clearing a badge uses a separate action.
pub type BadgeLabel = BoundedText<64>;

/// Client transport policy selected by governance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportMode {
    Ohttp,
    Tor,
    Direct,
}

checked_wire! { "Policy", [deny_unknown_fields], check validate;
/// Governance policy carried whole in a `SetPolicy` action. A zero rate cap
/// disables that class of moderator action.
#[derive(Clone, Debug)]
pub struct Policy {
    #[serde(with = "decimal")]
    pub mod_ban_cap: u32,
    #[serde(with = "decimal")]
    pub mod_hide_cap: u32,
    #[serde(with = "decimal")]
    pub mod_mute_cap: u32,
    #[serde(with = "decimal")]
    pub pow_bits_default: u8,
    #[serde(with = "decimal")]
    pub mod_badge_cap: u32,
    #[serde(with = "decimal")]
    pub recovery_lock_secs: u64,
    #[serde(with = "decimal")]
    pub open_epoch_lead_secs_min: u64,
    #[serde(with = "decimal")]
    pub open_epoch_lead_secs_max: u64,
}
}
impl Policy {
    /// # Errors
    /// Rejects invalid difficulty, an empty recovery lock, or an invalid lead interval.
    pub fn validate(&self) -> Result<(), Rejection> {
        if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&self.pow_bits_default) {
            return Err(Rejection::bad("Invalid policy PoW difficulty"));
        }
        if self.recovery_lock_secs == 0 {
            return Err(Rejection::bad("Empty recovery lock"));
        }
        if self.open_epoch_lead_secs_max == 0 {
            return Err(Rejection::bad("Zero maximum epoch lead"));
        }
        if self.open_epoch_lead_secs_min > self.open_epoch_lead_secs_max {
            return Err(Rejection::bad("Invalid epoch lead interval"));
        }
        Ok(())
    }
}

/// Offline evidence attached by a witnessed deployment. Slice 2B authenticates
/// the notes against historical pins, inclusion, log positions and witness times.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCheckpoints {
    pub covering_proposal: String,
    pub before_execution: String,
}

checked_wire! { "AuthorityGovPayload", [tag = "kind", deny_unknown_fields], check validate;
/// The committed action excludes its detached quorum certificate.
#[derive(Clone, Debug)]
pub enum AuthorityGovPayload {
    SetAdminSet {
        new_admin_set: AdminSetConfig,
        open_epoch_key_wraps: Vec<OpenEpochKeyWrap>,
    },
    SetModeratorRoster {
        moderators: Vec<Ed25519PubKeyBytes>,
    },
    SetPolicy(Policy),
    OpenEpoch {
        epoch: Epoch,
        #[serde(with = "decimal")]
        opens_at_secs: u64,
        #[serde(with = "decimal")]
        audit_checkpoint_size: u64,
        audit_checkpoint_root: Sha256Digest,
        audit_note_digest: Sha256Digest,
        ban_list_digest: Sha256Digest,
        ban_entries: Vec<BanEntry>,
        read_token_hash: Sha256Digest,
        epoch_key_commit: Sha256Digest,
        #[serde(with = "option_hex60")]
        prev_key_wrap: Option<[u8; 60]>,
        admin_key_wraps: Vec<AdminKeyWrap>,
        admission_cutoff_seq: LogSeq,
    },
    RevokeBan {
        #[serde(with = "decimal")]
        target_ban_id: u64,
        reason: Reason,
    },
    RevokeMember {
        target_directory_id_hash: Bn254Scalar,
        effective_epoch: Epoch,
        reason: Reason,
    },
    UnrevokeMember {
        target_directory_id_hash: Bn254Scalar,
        effective_epoch: Epoch,
        reason: Reason,
    },
    SetTransport {
        mode: TransportMode,
        #[serde(deserialize_with = "Option::deserialize")]
        ohttp_relay_url: Option<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        ohttp_gateway_key_digest: Option<Sha256Digest>,
    },
    SetWitnesses {
        new_witnesses: WitnessSetPayload,
        #[serde(with = "decimal")]
        freeze_tree_size: u64,
        prev_checkpoint_root: Sha256Digest,
    },
    SetRecoveryRoot {
        #[serde(deserialize_with = "Option::deserialize")]
        recovery_root_pk: Option<HybridPubKey>,
    },
    SetCheckpointKey {
        new_coord_checkpoint_pk: Ed25519PubKeyBytes,
        #[serde(with = "decimal")]
        audited_prefix_size: u64,
        audited_prefix_root: Sha256Digest,
        migration_reason: Reason,
    },
    RecoveryPropose {
        proposed_admin_set: AdminSetConfig,
        #[serde(with = "decimal")]
        proposed_at_secs: u64,
        recovery_sig: HybridSignature,
    },
    RecoveryCancel {
        proposal_digest: Sha256Digest,
        reason: Reason,
    },
    RecoveryExecute {
        proposal_digest: Sha256Digest,
        #[serde(with = "decimal")]
        executed_at_secs: u64,
        #[serde(deserialize_with = "Option::deserialize")]
        checkpoints: Option<RecoveryCheckpoints>,
    },
}
}

impl AuthorityGovPayload {
    #[must_use]
    pub const fn kind(&self) -> AuthorityGovKind {
        match self {
            Self::SetAdminSet { .. } => AuthorityGovKind::SetAdminSet,
            Self::SetModeratorRoster { .. } => AuthorityGovKind::SetModeratorRoster,
            Self::SetPolicy(_) => AuthorityGovKind::SetPolicy,
            Self::OpenEpoch { .. } => AuthorityGovKind::OpenEpoch,
            Self::RevokeBan { .. } => AuthorityGovKind::RevokeBan,
            Self::RevokeMember { .. } => AuthorityGovKind::RevokeMember,
            Self::UnrevokeMember { .. } => AuthorityGovKind::UnrevokeMember,
            Self::SetTransport { .. } => AuthorityGovKind::SetTransport,
            Self::SetWitnesses { .. } => AuthorityGovKind::SetWitnesses,
            Self::SetRecoveryRoot { .. } => AuthorityGovKind::SetRecoveryRoot,
            Self::SetCheckpointKey { .. } => AuthorityGovKind::SetCheckpointKey,
            Self::RecoveryPropose { .. } => AuthorityGovKind::RecoveryPropose,
            Self::RecoveryCancel { .. } => AuthorityGovKind::RecoveryCancel,
            Self::RecoveryExecute { .. } => AuthorityGovKind::RecoveryExecute,
        }
    }

    /// # Errors
    /// Rejects inconsistent configuration or an invalid frozen epoch commitment.
    pub fn validate(&self) -> Result<(), Rejection> {
        match self {
            Self::SetAdminSet { new_admin_set, .. } => new_admin_set.verify_bft_threshold(),
            Self::RecoveryPropose {
                proposed_admin_set, ..
            } => proposed_admin_set.verify_bft_threshold(),
            Self::SetModeratorRoster { moderators } => {
                let mut keys = BTreeSet::new();
                if moderators.iter().any(|k| !keys.insert(k.as_bytes())) {
                    return Err(Rejection::bad("Duplicate moderator key"));
                }
                Ok(())
            }
            Self::SetPolicy(policy) => policy.validate(),
            Self::OpenEpoch {
                ban_entries,
                ban_list_digest,
                admin_key_wraps,
                ..
            } => {
                if admin_key_wraps.is_empty() {
                    return Err(Rejection::bad("Missing admin key wraps"));
                }
                for (index, wrap) in admin_key_wraps.iter().enumerate() {
                    if usize::from(wrap.member_index) != index {
                        return Err(Rejection::bad("Invalid admin key wrap order"));
                    }
                }
                if crypto::ban_list_digest(ban_entries) != *ban_list_digest {
                    return Err(Rejection::bad("Frozen ban digest mismatch"));
                }
                let tombstone = BanEntry::tombstone();
                if ban_entries
                    .iter()
                    .any(|b| b.tag_nonce.is_zero() && *b != tombstone)
                {
                    return Err(Rejection::bad("Invalid ban tombstone"));
                }
                Ok(())
            }
            Self::SetTransport {
                mode,
                ohttp_relay_url,
                ohttp_gateway_key_digest,
            } => {
                match mode {
                    TransportMode::Direct | TransportMode::Tor => {
                        if ohttp_relay_url.is_some() {
                            return Err(Rejection::bad("Unexpected OHTTP relay"));
                        }
                        if ohttp_gateway_key_digest.is_some() {
                            return Err(Rejection::bad("Unexpected OHTTP gateway digest"));
                        }
                    }
                    TransportMode::Ohttp => {
                        let relay = ohttp_relay_url
                            .as_deref()
                            .ok_or(Rejection::bad("Missing HTTPS relay URL"))?;
                        parse_relay_url(relay)?;
                        if ohttp_gateway_key_digest.is_none() {
                            return Err(Rejection::bad("Missing OHTTP gateway digest"));
                        }
                    }
                }
                Ok(())
            }
            Self::SetWitnesses { new_witnesses, .. } => new_witnesses.validate(),
            Self::SetRecoveryRoot { .. }
            | Self::SetCheckpointKey { .. }
            | Self::RevokeBan { .. }
            | Self::RevokeMember { .. }
            | Self::UnrevokeMember { .. }
            | Self::RecoveryCancel { .. }
            | Self::RecoveryExecute { .. } => Ok(()),
        }
    }
}

// Relay endpoints are HTTPS DNS names with an optional port and absolute path.
fn parse_relay_url(url: &str) -> Result<(), Rejection> {
    let error = || Rejection::bad("Invalid HTTPS relay URL");
    let rest = url.strip_prefix("https://").ok_or_else(error)?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.len() > 253 {
        return Err(error());
    }
    for label in host.split('.') {
        if !(1..=63).contains(&label.len()) {
            return Err(error());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(error());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(error());
        }
    }
    if let Some(port) = port {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(error());
        }
        if !port.parse::<u16>().is_ok_and(|n| n > 0) {
            return Err(error());
        }
    }
    for segment in path.split('/') {
        if matches!(segment, "." | "..") {
            return Err(error());
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b))
        {
            return Err(error());
        }
    }
    Ok(())
}

mod option_hex60 {
    use super::*;
    #[expect(
        clippy::ref_option,
        reason = "Serde passes the optional field by reference"
    )]
    pub fn serialize<S: Serializer>(value: &Option<[u8; 60]>, s: S) -> Result<S::Ok, S::Error> {
        value.as_ref().map(hex::encode).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 60]>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| unhex(&s).ok_or_else(|| D::Error::custom("Invalid previous key wrap")))
            .transpose()
    }
}

decimal_wire!(AuthSeq, |n| Ok::<_, Rejection>(Self::new(n)), get);

checked_wire! { "AuthorityGovRecord", [deny_unknown_fields], gate verified;
/// The leaf nonce is also committed inside the signed digest. Otherwise a
/// coordinator could assign a fresh nonce to a non-advancing recovery action.
#[derive(Clone, Debug)]
pub struct AuthorityGovRecord {
    #[serde(with = "fixed_hex")]
    pub nonce: [u8; 16],
    pub expected_auth_seq: AuthSeq,
    pub payload: AuthorityGovPayload,
}
}

impl AuthorityGovRecord {
    /// Binds the action to the leaf, current authority revision and any append freeze.
    ///
    /// # Errors
    /// Rejects wrong kinds, positions, sequence numbers, nonces and digests.
    pub fn signing_value(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        current: AuthSeq,
    ) -> Result<Value, Rejection> {
        let StateLeaf::AuthorityGov {
            header,
            auth_seq,
            kind,
            payload_digest,
            nonce,
        } = leaf
        else {
            return Err(Rejection::bad("Expected governance leaf"));
        };
        self.payload.validate()?;
        if *kind != self.payload.kind() {
            return Err(Rejection::bad("Governance kind mismatch"));
        }
        if nonce != &self.nonce {
            return Err(Rejection::bad("Governance nonce mismatch"));
        }
        if current != self.expected_auth_seq {
            return Err(Rejection::bad("Stale governance action"));
        }
        let sequence = match &self.payload {
            AuthorityGovPayload::RecoveryPropose { .. }
            | AuthorityGovPayload::RecoveryCancel { .. } => current,
            _ => current
                .next()
                .ok_or(Rejection::bad("Authority sequence overflow"))?,
        };
        if sequence != *auth_seq {
            return Err(Rejection::bad("Invalid authority sequence"));
        }
        match &self.payload {
            AuthorityGovPayload::OpenEpoch {
                admission_cutoff_seq,
                ..
            } if *admission_cutoff_seq != header.log_seq => {
                return Err(Rejection::bad(
                    "Admission cutoff does not match opening leaf",
                ));
            }
            AuthorityGovPayload::SetWitnesses {
                freeze_tree_size: size,
                ..
            }
            | AuthorityGovPayload::SetCheckpointKey {
                audited_prefix_size: size,
                ..
            } if *size != header.log_seq.get() => {
                return Err(Rejection::bad("Governance prefix size mismatch"));
            }
            _ => {}
        }
        if canonical_json_digest(self)? != *payload_digest {
            return Err(Rejection::bad("Governance payload digest mismatch"));
        }
        Ok(authority_gov_sig_preimage(
            d,
            *kind,
            *auth_seq,
            current,
            *payload_digest,
        ))
    }

    /// # Errors
    /// Rejects an unbound proposal, an incorrect anchored time, or failure of
    /// either component of the active recovery root's signature.
    pub fn verify_recovery_proposal(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        current: AuthSeq,
        root: &HybridPubKey,
        now_secs: Option<u64>,
    ) -> Result<(), Rejection> {
        self.signing_value(d, leaf, current)?;
        let AuthorityGovPayload::RecoveryPropose {
            proposed_admin_set,
            proposed_at_secs,
            recovery_sig,
        } = &self.payload
        else {
            return Err(Rejection::bad("Expected recovery proposal"));
        };
        if let Some(now) = now_secs {
            if *proposed_at_secs > now {
                return Err(Rejection::bad("Recovery proposal time mismatch"));
            }
            if now.saturating_sub(*proposed_at_secs) > MAX_RECOVERY_PROPOSAL_SKEW_SECS {
                return Err(Rejection::bad(
                    "Recovery proposal backdated beyond allowed skew",
                ));
            }
        }
        recovery_sig.verify(
            root,
            &recovery_propose_sig_preimage(
                d,
                current,
                &self.nonce,
                proposed_admin_set,
                *proposed_at_secs,
            )?,
        )
    }
}

/// Signs the absolute replacement configuration, without hashing the signature into itself.
///
/// # Errors
/// Propagates canonical encoding failures for the replacement set.
pub fn recovery_propose_sig_preimage(
    d: &DeploymentId,
    current: AuthSeq,
    nonce: &[u8; 16],
    set: &AdminSetConfig,
    proposed_at_secs: u64,
) -> Result<Value, Rejection> {
    Ok(json!([
        "proxeny-recovery-propose-v2",
        d.as_str(),
        current.get().to_string(),
        hex::encode(nonce),
        canonical_json_digest(set)?.to_hex(),
        proposed_at_secs.to_string()
    ]))
}

/// Actor authority bound into the moderation signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationActorRole {
    Admin,
    BoundModerator,
}

/// Content types addressable by a moderation decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModeratedObjectKind {
    Post,
    Comment,
    Poll,
}

/// A badge edit distinguishes clearing from setting a nonblank label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BadgeUpdate {
    Set(BadgeLabel),
    Clear,
}

checked_wire! { "ModerationPayload", [tag = "kind", deny_unknown_fields], gate verified;
/// The target claim sequence is distinct from the log sequence of the moderation action.
#[derive(Clone, Debug)]
pub enum ModerationPayload {
    BanHandleTag {
        epoch: Epoch,
        target_claim_log_seq: LogSeq,
        target_tag: Bn254Scalar,
        target_persona_pk_hash: Sha256Digest,
        ban_cert_sig: Ed25519SigBytes,
        reason: Reason,
    },
    HideObject {
        epoch: Epoch,
        object_kind: ModeratedObjectKind,
        object_id: Sha256Digest,
        reason: Reason,
    },
    UnhideObject {
        epoch: Epoch,
        object_kind: ModeratedObjectKind,
        object_id: Sha256Digest,
        reason: Reason,
    },
    MutePersona {
        epoch: Epoch,
        target_persona_pk: Ed25519PubKeyBytes,
        target_claim_log_seq: LogSeq,
        reason: Reason,
    },
    UnmutePersona {
        epoch: Epoch,
        target_persona_pk: Ed25519PubKeyBytes,
        target_claim_log_seq: LogSeq,
        reason: Reason,
    },
    SetHandleBadge {
        epoch: Epoch,
        target_claim_log_seq: LogSeq,
        badge_label: BadgeUpdate,
    },
}
}

impl ModerationPayload {
    #[must_use]
    pub const fn kind(&self) -> ModerationKind {
        match self {
            Self::BanHandleTag { .. } => ModerationKind::BanHandleTag,
            Self::HideObject { .. } => ModerationKind::HideObject,
            Self::UnhideObject { .. } => ModerationKind::UnhideObject,
            Self::MutePersona { .. } => ModerationKind::MutePersona,
            Self::UnmutePersona { .. } => ModerationKind::UnmutePersona,
            Self::SetHandleBadge { .. } => ModerationKind::SetHandleBadge,
        }
    }
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        match self {
            Self::BanHandleTag { epoch, .. }
            | Self::HideObject { epoch, .. }
            | Self::UnhideObject { epoch, .. }
            | Self::MutePersona { epoch, .. }
            | Self::UnmutePersona { epoch, .. }
            | Self::SetHandleBadge { epoch, .. } => *epoch,
        }
    }
    /// # Errors
    /// Rejects a wrong leaf, epoch, action kind or content address.
    pub fn signing_value(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        live_epoch: Epoch,
        role: ModerationActorRole,
    ) -> Result<Value, Rejection> {
        let StateLeaf::Moderation {
            epoch,
            kind,
            payload_digest,
            nonce,
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected moderation leaf"));
        };
        if *epoch != self.epoch() || *epoch != live_epoch {
            return Err(Rejection::bad("Moderation epoch mismatch"));
        }
        if *kind != self.kind() {
            return Err(Rejection::bad("Moderation kind mismatch"));
        }
        if canonical_json_digest(self)? != *payload_digest {
            return Err(Rejection::bad("Moderation payload digest mismatch"));
        }
        Ok(moderation_sig_preimage(
            d,
            *epoch,
            *kind,
            role,
            *payload_digest,
            nonce,
        ))
    }

    /// Binds the ban certificate to the referenced claim's key, tag and append-only ban slot.
    ///
    /// # Errors
    /// Rejects a mismatched claim, target or actor signature. Claim proof and historical
    /// actor eligibility are checked by the state transition verifier.
    pub fn verify_ban_target(
        &self,
        d: &DeploymentId,
        claim: &StateLeaf,
        actor: &Ed25519PubKeyBytes,
        ban_slot: u64,
    ) -> Result<(), Rejection> {
        let Self::BanHandleTag {
            epoch,
            target_claim_log_seq,
            target_tag,
            target_persona_pk_hash,
            ban_cert_sig,
            ..
        } = self
        else {
            return Err(Rejection::bad("Expected ban action"));
        };
        let StateLeaf::PersonaClaim {
            header,
            persona_pk,
            persona_tag,
            ..
        } = claim
        else {
            return Err(Rejection::bad("Expected target persona claim"));
        };
        if header.log_seq != *target_claim_log_seq {
            return Err(Rejection::bad("Ban claim index mismatch"));
        }
        if *persona_tag != *target_tag {
            return Err(Rejection::bad("Ban claim tag mismatch"));
        }
        if hash(persona_pk.as_bytes()) != *target_persona_pk_hash {
            return Err(Rejection::bad("Ban claim key mismatch"));
        }
        verify_ed(
            actor,
            &ban_cert_preimage(
                d,
                *epoch,
                *target_claim_log_seq,
                *target_tag,
                *target_persona_pk_hash,
                ban_slot,
            ),
            ban_cert_sig,
        )
    }
}

#[must_use]
pub fn moderation_sig_preimage(
    d: &DeploymentId,
    epoch: Epoch,
    kind: ModerationKind,
    role: ModerationActorRole,
    payload_digest: Sha256Digest,
    nonce: &[u8; 16],
) -> Value {
    json!([
        "proxeny-moderation-v2",
        d.as_str(),
        epoch.get().to_string(),
        kind.as_u8().to_string(),
        role,
        payload_digest.to_hex(),
        hex::encode(nonce)
    ])
}

#[must_use]
pub fn ban_cert_preimage(
    d: &DeploymentId,
    epoch: Epoch,
    claim_seq: LogSeq,
    tag: Bn254Scalar,
    persona_pk_hash: Sha256Digest,
    ban_slot: u64,
) -> Value {
    json!([
        "proxeny-ban-v2",
        d.as_str(),
        epoch.get().to_string(),
        claim_seq.get().to_string(),
        tag.to_decimal(),
        persona_pk_hash.to_hex(),
        ban_slot.to_string()
    ])
}

checked_wire! { "BanChunkBlob", [deny_unknown_fields],
/// Chunk zero is part of the primary circuit; tail proofs start at chunk one.
#[derive(Clone, Debug)]
pub struct BanChunkBlob {
    #[serde(with = "decimal")]
    pub chunk_index: u32,
    pub entries: [BanEntry; 32],
    pub proof: ProofBytes,
}
}

impl BanChunkBlob {
    /// # Errors
    /// Rejects an incorrect index or entries that differ from the verifier's frozen chunk.
    pub fn to_ban_chunk_inputs(
        &self,
        d: &DeploymentId,
        link_tag_l: Bn254Scalar,
        expected_index: u32,
        frozen_chunk: &[BanEntry; 32],
    ) -> Result<BanChunkPublicInputs, Rejection> {
        if self.chunk_index == 0 || self.chunk_index != expected_index {
            return Err(Rejection::bad("Invalid ban chunk position"));
        }
        if self.entries != *frozen_chunk {
            return Err(Rejection::bad("Frozen ban chunk mismatch"));
        }
        Ok(BanChunkPublicInputs {
            d_hash: Bn254Scalar::from_fr(crypto::deployment_hash(d)),
            link_tag_l,
            packed_tag_nonce: frozen_chunk.map(|b| b.tag_nonce),
            banned_tag: frozen_chunk.map(|b| b.banned_tag),
        })
    }
}

checked_wire! { "JoinProofRecord", [deny_unknown_fields],
/// Per-member enrollment proof record in `/v2/blobs/:batch_digest` (§4.4).
/// `directory_id` stays private inside `join_gate`; publishing it here would link identities.
#[derive(Clone, Debug)]
pub struct JoinProofRecord {
    pub commitment_c: Bn254Scalar,
    pub r_root: Bn254Scalar,
    pub link_tag_l: Bn254Scalar,
    pub ban_list_digest: Sha256Digest,
    pub proof: ProofBytes,
    pub ban_chunks: Vec<BanChunkBlob>,
}
}

impl JoinProofRecord {
    /// # Errors
    /// Rejects a zero admission root, substituted ban list or missing/reordered overflow chunks.
    pub fn to_join_gate_inputs(
        &self,
        epoch: Epoch,
        d: &DeploymentId,
        frozen_bans: &[BanEntry],
    ) -> Result<JoinGatePublicInputs, Rejection> {
        if self.r_root.is_zero() {
            return Err(Rejection::bad("Zero join root"));
        }
        if crypto::ban_list_digest(frozen_bans) != self.ban_list_digest {
            return Err(Rejection::bad("Join ban list digest mismatch"));
        }
        let head = check_chunk_layout(&self.ban_chunks, frozen_bans)?;
        Ok(JoinGatePublicInputs {
            d_hash: Bn254Scalar::from_fr(crypto::deployment_hash(d)),
            epoch: Bn254Scalar::from_fr(Fr::from(epoch.get())),
            r_e: self.r_root,
            c_e: self.commitment_c,
            link_tag_l: self.link_tag_l,
            packed_tag_nonce: head.map(|b| b.tag_nonce),
            banned_tag: head.map(|b| b.banned_tag),
        })
    }
}

fn check_chunk_layout(
    chunks: &[BanChunkBlob],
    frozen_bans: &[BanEntry],
) -> Result<[BanEntry; 16], Rejection> {
    let (head, tail) = crypto::pack_ban_chunks(frozen_bans);
    if chunks.len() != tail.len() {
        return Err(Rejection::bad("Missing or extra overflow ban chunk"));
    }
    for (i, (chunk, entries)) in chunks.iter().zip(tail).enumerate() {
        if usize::try_from(chunk.chunk_index).ok() != i.checked_add(1) {
            return Err(Rejection::bad("Out-of-order ban chunk"));
        }
        if chunk.entries != entries {
            return Err(Rejection::bad("Ban chunk entries mismatch"));
        }
    }
    Ok(head)
}

impl JoinProofRecord {
    /// Verifies the primary proof and all positional overflow proofs against
    /// the same deployment, frozen ban list and link tag.
    ///
    /// # Errors
    /// Rejects substituted statements and invalid proofs. The caller supplies
    /// pinned circuit keys and checks historical membership of the admission root.
    pub fn verify_proofs(
        &self,
        proof_system: ProofSystem,
        epoch: Epoch,
        d: &DeploymentId,
        frozen_bans: &[BanEntry],
        join_key: &PreparedVerifyingKey<Bn254>,
        chunk_key: &PreparedVerifyingKey<Bn254>,
    ) -> Result<(), Rejection> {
        let inputs = self.to_join_gate_inputs(epoch, d, frozen_bans)?;
        if !groth16::verify_join_gate(proof_system, join_key, &self.proof, &inputs) {
            return Err(Rejection::bad("Invalid join proof"));
        }
        verify_chunk_proofs(
            proof_system,
            &self.ban_chunks,
            inputs.d_hash,
            self.link_tag_l,
            chunk_key,
        )
    }
}

// Called only after check_chunk_layout binds every entry and position to B_e.
fn verify_chunk_proofs(
    proof_system: ProofSystem,
    chunks: &[BanChunkBlob],
    d_hash: Bn254Scalar,
    link_tag_l: Bn254Scalar,
    key: &PreparedVerifyingKey<Bn254>,
) -> Result<(), Rejection> {
    for chunk in chunks {
        let inputs = BanChunkPublicInputs {
            d_hash,
            link_tag_l,
            packed_tag_nonce: chunk.entries.map(|b| b.tag_nonce),
            banned_tag: chunk.entries.map(|b| b.banned_tag),
        };
        if !groth16::verify_ban_chunk_gate(proof_system, key, &chunk.proof, &inputs) {
            return Err(Rejection::bad("Invalid overflow ban proof"));
        }
    }
    Ok(())
}

/// Content-addressed ordered array of enrollment records.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct EnrollmentSealBlob(pub Vec<JoinProofRecord>);

impl sealed::Parse for EnrollmentSealBlob {
    fn parse_verified_value(raw: sealed::CanonicalValue) -> Result<Self, Rejection> {
        let seal = Self(
            Vec::deserialize(&raw.0).map_err(|_| Rejection::bad("Invalid enrollment records"))?,
        );
        ensure_wire_shape(&raw.0, &seal)?;
        seal.validate()?;
        Ok(seal)
    }
}

impl EnrollmentSealBlob {
    pub fn records(&self) -> &[JoinProofRecord] {
        &self.0
    }

    fn validate(&self) -> Result<(), Rejection> {
        if self.0.is_empty() {
            return Err(Rejection::bad("Empty enrollment seal"));
        }
        if self.0.len() > MAX_ENROLLMENT_SEAL_RECORDS {
            return Err(Rejection::bad("Enrollment seal batch exceeds limit"));
        }
        let mut links = BTreeSet::new();
        for record in &self.0 {
            if record.r_root.is_zero() {
                return Err(Rejection::bad("Zero join root"));
            }
            if !links.insert(record.link_tag_l.as_bytes()) {
                return Err(Rejection::bad("Repeated enrollment link tag"));
            }
        }
        Ok(())
    }
    /// # Errors
    /// Rejects an invalid batch binding or coordinator signature. Validating historical
    /// prefix roots, proofs and the resulting membership tree requires replay state.
    pub fn verify_leaf(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        coordinator: &Ed25519PubKeyBytes,
    ) -> Result<(), Rejection> {
        let StateLeaf::EnrollmentSeal {
            header,
            epoch,
            batch_count,
            batch_digest,
            merkle_root_e,
            coord_sig,
        } = leaf
        else {
            return Err(Rejection::bad("Expected enrollment seal"));
        };
        self.validate()?;
        if u32::try_from(self.0.len()).ok() != Some(*batch_count) {
            return Err(Rejection::bad("Seal count mismatch"));
        }
        let raw = canonical_json_bytes(self)?;
        if raw.len() > MAX_ENROLLMENT_SEAL_BLOB_BYTES {
            return Err(Rejection::bad("Enrollment seal blob exceeds byte limit"));
        }
        if hash(&raw) != *batch_digest {
            return Err(Rejection::bad("Seal digest mismatch"));
        }
        if merkle_root_e.is_zero() {
            return Err(Rejection::bad("Zero enrollment root"));
        }
        verify_ed(
            coordinator,
            &crypto::enrollment_seal_sig_preimage(
                d,
                header.log_seq,
                *epoch,
                *batch_count,
                *batch_digest,
                *merkle_root_e,
            ),
            coord_sig,
        )
    }
}

/// Partitions pending enrollment records into canonical `EnrollmentSealBlob` batches
/// ordered by `commitment_c`, each obeying `MAX_ENROLLMENT_SEAL_RECORDS` and
/// `MAX_ENROLLMENT_SEAL_BLOB_BYTES`.
///
/// # Errors
/// Rejects empty queues, zero admission roots, duplicate link tags, or records whose
/// canonical JSON representation alone exceeds the blob byte ceiling.
pub fn partition_enrollment_seal_batches(
    records: Vec<JoinProofRecord>,
) -> Result<Vec<EnrollmentSealBlob>, Rejection> {
    partition_enrollment_seal_batches_with_limits(
        records,
        MAX_ENROLLMENT_SEAL_RECORDS,
        MAX_ENROLLMENT_SEAL_BLOB_BYTES,
    )
}

/// Partitions pending enrollment records using explicit record-count and byte limits
/// (clamped to protocol maxima).
///
/// # Errors
/// Rejects zero limits, limits exceeding protocol maxima, invalid records, or records
/// that cannot fit in a single seal blob.
pub fn partition_enrollment_seal_batches_with_limits(
    mut records: Vec<JoinProofRecord>,
    max_records: usize,
    max_bytes: usize,
) -> Result<Vec<EnrollmentSealBlob>, Rejection> {
    if max_records == 0 || max_records > MAX_ENROLLMENT_SEAL_RECORDS {
        return Err(Rejection::bad("Invalid enrollment seal record limit"));
    }
    if !(2..=MAX_ENROLLMENT_SEAL_BLOB_BYTES).contains(&max_bytes) {
        return Err(Rejection::bad("Invalid enrollment seal byte limit"));
    }
    if records.is_empty() {
        return Err(Rejection::bad("Empty enrollment seal"));
    }
    records.sort_unstable_by_key(|r| *r.commitment_c.as_bytes());
    let mut seen_links = BTreeSet::new();
    let mut batches = Vec::new();
    let mut current = Vec::new();
    // Account for the enclosing `[` and `]` brackets of the canonical JSON array.
    let mut current_bytes: usize = 2;

    for record in records {
        if record.r_root.is_zero() {
            return Err(Rejection::bad("Zero join root"));
        }
        if !seen_links.insert(*record.link_tag_l.as_bytes()) {
            return Err(Rejection::bad("Repeated enrollment link tag"));
        }
        let record_len = canonical_json_bytes(&record)?.len();
        if record_len.saturating_add(2) > max_bytes {
            return Err(Rejection::bad("Enrollment seal blob exceeds byte limit"));
        }
        let comma = usize::from(!current.is_empty());
        let next_bytes = current_bytes
            .saturating_add(comma)
            .saturating_add(record_len);
        if !current.is_empty() && (current.len() >= max_records || next_bytes > max_bytes) {
            let seal = EnrollmentSealBlob(std::mem::take(&mut current));
            seal.validate()?;
            batches.push(seal);
            current_bytes = 2;
        }
        let added = usize::from(!current.is_empty()).saturating_add(record_len);
        current_bytes = current_bytes.saturating_add(added);
        current.push(record);
    }

    if !current.is_empty() {
        let seal = EnrollmentSealBlob(current);
        seal.validate()?;
        batches.push(seal);
    }
    Ok(batches)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionCode {
    Invite(NonZeroSha256),
    DirectQr,
}

impl AdmissionCode {
    pub const fn digest(self) -> Sha256Digest {
        match self {
            Self::Invite(hash) => *hash.as_digest(),
            Self::DirectQr => Sha256Digest::ZERO,
        }
    }

    fn from_hex(raw: &str) -> Result<Self, Rejection> {
        let hash = Sha256Digest::from_hex(raw)?;
        if hash == Sha256Digest::ZERO {
            return Ok(Self::DirectQr);
        }
        NonZeroSha256::new(hash).map(Self::Invite)
    }
}

string_wire!(
    AdmissionCode,
    |code: &AdmissionCode| code.digest().to_hex(),
    AdmissionCode::from_hex
);

checked_wire! { "AdmissionCertPayload", [deny_unknown_fields], check validate; gate verified;
/// The certificate's signing key must belong to the set active at the admission index.
#[derive(Clone, Debug)]
pub struct AdmissionCertPayload {
    pub admit_kind: AdmitKind,
    pub code_hash_or_zero: AdmissionCode,
    pub directory_id_hash: Bn254Scalar,
    pub e_mint: Epoch,
    #[serde(with = "decimal")]
    pub valid_epochs: u64,
    pub admin_pk: Ed25519PubKeyBytes,
    pub admin_sig: Ed25519SigBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_pk: Option<Ed25519PubKeyBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_sig: Option<Ed25519SigBytes>,
}
}

impl AdmissionCertPayload {
    const fn validate(&self) -> Result<(), Rejection> {
        match (
            self.admit_kind,
            self.code_hash_or_zero,
            self.bearer_pk.is_some(),
            self.bearer_sig.is_some(),
        ) {
            (AdmitKind::DirectQr, AdmissionCode::DirectQr, false, false)
            | (AdmitKind::InviteClaim, AdmissionCode::Invite(_), false, false)
            | (AdmitKind::BearerInvite, AdmissionCode::Invite(_), true, true) => Ok(()),
            _ => Err(Rejection::bad("Admission kind and code disagree")),
        }
    }

    /// # Errors
    /// Rejects a mismatched leaf, expired certificate, unknown signer or bad signature.
    pub fn verify_leaf(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        admins: &AdminSetConfig,
        active_epoch: Epoch,
    ) -> Result<(), Rejection> {
        let StateLeaf::Admission {
            admit_kind,
            directory_id,
            cert_digest,
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected admission leaf"));
        };
        if *admit_kind != self.admit_kind {
            return Err(Rejection::bad("Admission kind mismatch"));
        }
        if *directory_id != self.directory_id_hash {
            return Err(Rejection::bad("Admission target mismatch"));
        }
        self.validate()?;
        if active_epoch
            .get()
            .checked_sub(self.e_mint.get())
            .is_none_or(|age| age >= self.valid_epochs)
        {
            return Err(Rejection::bad("Admission outside validity window"));
        }
        if canonical_json_digest(self)? != *cert_digest {
            return Err(Rejection::bad("Admission certificate digest mismatch"));
        }
        if !admins
            .members
            .iter()
            .any(|a| a.signing.ed25519 == self.admin_pk)
        {
            return Err(Rejection::bad("Inactive admission signer"));
        }
        if self.admit_kind == AdmitKind::BearerInvite {
            let bearer_pk = self
                .bearer_pk
                .ok_or(Rejection::bad("Missing bearer invite key"))?;
            let bearer_sig = self
                .bearer_sig
                .ok_or(Rejection::bad("Missing bearer invite signature"))?;
            verify_ed(
                &self.admin_pk,
                &crypto::bearer_cert_preimage(
                    d,
                    self.code_hash_or_zero.digest(),
                    &bearer_pk,
                    self.e_mint,
                    self.valid_epochs,
                ),
                &self.admin_sig,
            )?;
            return verify_ed(
                &bearer_pk,
                &crypto::bearer_claim_sig_preimage(
                    d,
                    self.code_hash_or_zero.digest(),
                    self.directory_id_hash,
                    self.e_mint,
                    self.valid_epochs,
                ),
                &bearer_sig,
            );
        }
        verify_ed(
            &self.admin_pk,
            &crypto::admission_cert_preimage(
                d,
                self.admit_kind,
                self.code_hash_or_zero.digest(),
                self.directory_id_hash,
                self.e_mint,
                self.valid_epochs,
            ),
            &self.admin_sig,
        )
    }
}

checked_wire! { "GatewayConfigPayload", [deny_unknown_fields], check validate; gate verified;
/// Canonical JSON companion committed by `StateLeaf::GatewayConfig.hpke_config_digest`.
#[derive(Clone, Debug)]
pub struct GatewayConfigPayload {
    #[serde(with = "fixed_hex")]
    pub key_id: [u8; 8],
    #[serde(with = "base64_bytes")]
    pub hpke_config: Vec<u8>,
    pub valid_from_seq: LogSeq,
}
}

mod base64_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_base64(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        decode_base64(&String::deserialize(d)?).map_err(D::Error::custom)
    }
}

impl GatewayConfigPayload {
    const fn validate(&self) -> Result<(), Rejection> {
        if self.hpke_config.is_empty() {
            return Err(Rejection::bad("Empty HPKE configuration"));
        }
        Ok(())
    }

    /// # Errors
    /// Rejects empty/substituted gateway bytes, mismatched metadata and invalid signatures.
    pub fn verify_leaf(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        coordinator: &Ed25519PubKeyBytes,
    ) -> Result<(), Rejection> {
        let StateLeaf::GatewayConfig {
            header,
            key_id,
            hpke_config_digest,
            valid_from_seq,
            coord_sig,
        } = leaf
        else {
            return Err(Rejection::bad("Expected gateway config"));
        };
        if self.key_id != *key_id || self.valid_from_seq != *valid_from_seq {
            return Err(Rejection::bad("Gateway metadata mismatch"));
        }
        self.validate()?;
        if canonical_json_digest(self)? != *hpke_config_digest {
            return Err(Rejection::bad("Payload digest mismatch"));
        }
        verify_ed(
            coordinator,
            &crypto::gateway_config_sig_preimage(
                d,
                header.log_seq,
                *key_id,
                *hpke_config_digest,
                *valid_from_seq,
            ),
            coord_sig,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "ClaimGatePublicInputs", deny_unknown_fields)]
struct ClaimInputsWire {
    d_hash: Bn254Scalar,
    epoch: Bn254Scalar,
    slot: Bn254Scalar,
    merkle_root_e: Bn254Scalar,
    tag_nonce: Bn254Scalar,
    persona_tag: Bn254Scalar,
    persona_pk_field: Bn254Scalar,
    kem_pub_field: Bn254Scalar,
    nullifier: Bn254Scalar,
    link_tag_l: Bn254Scalar,
    packed_tag_nonce: [Bn254Scalar; 16],
    banned_tag: [Bn254Scalar; 16],
}

checked_wire! { "PersonaClaimProofBlob", [deny_unknown_fields], check validate; gate verified;
/// Positional ban proofs use the same L as the primary claim.
/// Slot-0 claims publish `kem_pub_e` (1,216 B X-Wing) and `wrap_owner_pk_e` (32 B Ed25519)
/// directly inside this `/v2/blobs/:claim_proof_digest` payload (§9).
#[derive(Clone, Debug)]
pub struct PersonaClaimProofBlob {
    #[serde(with = "ClaimInputsWire")]
    pub claim_gate_inputs: ClaimGatePublicInputs,
    pub kem_pub_e: Option<XWingPublicKey>,
    pub wrap_owner_pk_e: Option<Ed25519PubKeyBytes>,
    pub proof: ProofBytes,
    pub ban_chunks: Vec<BanChunkBlob>,
}
}

impl PersonaClaimProofBlob {
    /// Validates internal wrap-target publication invariants against `claim_gate_inputs.slot`.
    ///
    /// # Errors
    /// Rejects invalid slots or missing/unexpected/mismatched `(kem_pub_e, wrap_owner_pk_e)`.
    pub fn validate(&self) -> Result<(), Rejection> {
        let slot = if self.claim_gate_inputs.slot == Bn254Scalar::ZERO {
            PersonaSlot::Primary
        } else if self.claim_gate_inputs.slot == Bn254Scalar::from_fr(Fr::from(1_u64)) {
            PersonaSlot::Secondary
        } else {
            return Err(Rejection::bad("Invalid persona claim slot scalar"));
        };
        let target = self.wrap_target(slot)?;
        if self.claim_gate_inputs.kem_pub_field
            != Bn254Scalar::from_fr(crypto::kem_pub_field(target))
        {
            return Err(Rejection::bad("Claim wrap target mismatch"));
        }
        Ok(())
    }

    /// Extracts the typed wrap target from the embedded keys (`Some` for slot-0, `None` for slot-1).
    ///
    /// # Errors
    /// Rejects missing keys on slot-0 or non-empty keys on slot-1.
    pub fn wrap_target(&self, slot: PersonaSlot) -> Result<crypto::WrapTarget<'_>, Rejection> {
        match (slot, &self.kem_pub_e, &self.wrap_owner_pk_e) {
            (PersonaSlot::Primary, Some(kem_pub_e), Some(wrap_owner_pk_e)) => {
                Ok(crypto::WrapTarget::Primary {
                    kem_pub_e: &kem_pub_e.0,
                    wrap_owner_pk_e,
                })
            }
            (PersonaSlot::Secondary, None, None) => Ok(crypto::WrapTarget::Secondary),
            _ => Err(Rejection::bad("Invalid wrap target keys for persona slot")),
        }
    }

    /// Reconstructs the public statement from the authenticated leaf and the
    /// verifier's frozen ban list before producing the persona signing value.
    ///
    /// # Errors
    /// Rejects a substituted blob, public input, persona key, or overflow chunk.
    pub fn claim_sig_inputs(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        frozen_bans: &[BanEntry],
    ) -> Result<Value, Rejection> {
        let StateLeaf::PersonaClaim {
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
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected persona claim"));
        };
        if canonical_json_digest(self)? != *claim_proof_digest {
            return Err(Rejection::bad("Claim proof digest mismatch"));
        }
        if merkle_root_e.is_zero() {
            return Err(Rejection::bad("Zero claim root"));
        }
        if tag_nonce.is_zero() {
            return Err(Rejection::bad("Zero persona tag nonce"));
        }
        self.validate()?;
        let _ = self.wrap_target(*slot)?;
        let head = check_chunk_layout(&self.ban_chunks, frozen_bans)?;
        let key_field = Bn254Scalar::from_fr(crypto::persona_pk_field(persona_pk));
        let expected = ClaimGatePublicInputs {
            d_hash: Bn254Scalar::from_fr(crypto::deployment_hash(d)),
            epoch: Bn254Scalar::from_fr(Fr::from(epoch.get())),
            slot: Bn254Scalar::from_fr(Fr::from(slot.as_u8())),
            merkle_root_e: *merkle_root_e,
            tag_nonce: *tag_nonce,
            persona_tag: *persona_tag,
            persona_pk_field: key_field,
            kem_pub_field: *kem_pub_field,
            nullifier: *nullifier,
            link_tag_l: *link_tag_l,
            packed_tag_nonce: head.map(|b| b.tag_nonce),
            banned_tag: head.map(|b| b.banned_tag),
        };
        if self.claim_gate_inputs != expected {
            return Err(Rejection::bad("Claim public inputs mismatch"));
        }
        Ok(crypto::persona_claim_sig_preimage(
            d,
            *epoch,
            *slot,
            *link_tag_l,
            *nullifier,
            *persona_tag,
            *tag_nonce,
            key_field,
            *kem_pub_field,
            *merkle_root_e,
        ))
    }
}

impl PersonaClaimProofBlob {
    /// Binds the persona signature, embedded wrap target, and every proof to the same claim.
    ///
    /// # Errors
    /// Rejects a mismatched leaf, wrap target, signature or proof. The caller
    /// supplies the pinned circuit keys.
    pub fn verify_claim(
        &self,
        proof_system: ProofSystem,
        d: &DeploymentId,
        leaf: &StateLeaf,
        frozen_bans: &[BanEntry],
        claim_key: &PreparedVerifyingKey<Bn254>,
        chunk_key: &PreparedVerifyingKey<Bn254>,
    ) -> Result<(), Rejection> {
        let value = self.claim_sig_inputs(d, leaf, frozen_bans)?;
        let StateLeaf::PersonaClaim {
            persona_pk,
            persona_sig,
            slot,
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected persona claim"));
        };
        let target = self.wrap_target(*slot)?;
        let inputs = &self.claim_gate_inputs;
        if inputs.kem_pub_field != Bn254Scalar::from_fr(crypto::kem_pub_field(target)) {
            return Err(Rejection::bad("Claim wrap target mismatch"));
        }
        verify_ed(persona_pk, &value, persona_sig)?;
        if !groth16::verify_claim_gate(proof_system, claim_key, &self.proof, inputs) {
            return Err(Rejection::bad("Invalid persona claim proof"));
        }
        verify_chunk_proofs(
            proof_system,
            &self.ban_chunks,
            inputs.d_hash,
            inputs.link_tag_l,
            chunk_key,
        )
    }
}

checked_wire! { "WrapRecord", [deny_unknown_fields],
/// Per-recipient X-Wing + AES-256-GCM encrypted `board_key_e` wrap keyed by `claim_seq` (§9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrapRecord {
    pub epoch: Epoch,
    pub claim_seq: LogSeq,
    pub kem_pub_field: Bn254Scalar,
    pub wrapper_role: WrapperRole,
    pub xwing_ct: XWingCiphertext,
    #[serde(with = "fixed_hex")]
    pub aead_nonce: [u8; 12],
    #[serde(with = "fixed_hex")]
    pub wrapped_board_key: [u8; 48],
}
}

checked_wire! { "PaddedWrapPage", [deny_unknown_fields], check validate; gate verified;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddedWrapPage {
    pub epoch: Epoch,
    #[serde(with = "decimal")]
    pub page_index: u32,
    #[serde(with = "decimal")]
    pub total_pages: u32,
    pub records: Vec<WrapRecord>,
}
}

impl PaddedWrapPage {
    fn validate(&self) -> Result<(), Rejection> {
        if self.page_index >= self.total_pages {
            return Err(Rejection::bad("Invalid wrap page index"));
        }
        if self.records.iter().any(|record| record.epoch != self.epoch) {
            return Err(Rejection::bad("Wrap page epoch mismatch"));
        }
        Ok(())
    }
}

fn encode_padded<T: Serialize>(value: &T, size: usize) -> Result<Vec<u8>, Rejection> {
    let mut bytes = canonical_json_bytes(value)?;
    if bytes.len() > size {
        return Err(Rejection::bad("Payload exceeds padded size"));
    }
    bytes.resize(size, b' ');
    Ok(bytes)
}

fn decode_padded<T: VerifiedJsonPayload>(bytes: &[u8], size: usize) -> Result<T, Rejection> {
    T::parse_verified_value(padded_json_value(bytes, size)?)
}

fn padded_json_value(bytes: &[u8], size: usize) -> Result<sealed::CanonicalValue, Rejection> {
    if bytes.len() != size {
        return Err(Rejection::bad("Incorrect padded size"));
    }
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |last| last + 1);
    parse_canonical_value(&bytes[..end])
}

/// # Errors
/// Rejects mixed epochs, unencodable records, and page count overflow.
pub fn pack_padded_wrap_pages(
    epoch: Epoch,
    records: &[WrapRecord],
) -> Result<Vec<Vec<u8>>, Rejection> {
    let mut page = PaddedWrapPage {
        epoch,
        page_index: u32::MAX - 1,
        total_pages: u32::MAX,
        records: Vec::new(),
    };
    // Reserve both decimal counters at maximum width so assigning the final count
    // cannot overflow any page. The records array brackets are already included.
    let header_len = canonical_json_bytes(&page)?.len();
    let mut page_len = header_len;
    let mut pages = Vec::new();
    let mut start = 0;
    for (index, record) in records.iter().enumerate() {
        if record.epoch != epoch {
            return Err(Rejection::bad("Wrap page epoch mismatch"));
        }
        let record_len = canonical_json_bytes(record)?.len();
        if header_len + record_len > WRAP_PAGE_BYTES {
            return Err(Rejection::bad("Wrap record exceeds page size"));
        }
        let separator = usize::from(index != start);
        if page_len + separator + record_len > WRAP_PAGE_BYTES {
            pages.push(&records[start..index]);
            start = index;
            page_len = header_len;
        } else {
            page_len += separator;
        }
        page_len += record_len;
    }
    pages.push(&records[start..]);
    page.total_pages =
        u32::try_from(pages.len()).map_err(|_| Rejection::bad("Too many wrap pages"))?;
    pages
        .into_iter()
        .zip(0..page.total_pages)
        .map(|(records, index)| {
            page.page_index = index;
            records.clone_into(&mut page.records);
            encode_padded(&page, WRAP_PAGE_BYTES)
        })
        .collect()
}

/// # Errors
/// Rejects incorrect padding, noncanonical JSON, and invalid page metadata or records.
pub fn unpack_padded_wrap_page(page: &[u8]) -> Result<PaddedWrapPage, Rejection> {
    decode_padded(page, WRAP_PAGE_BYTES)
}

checked_wire! { "PaddedWrapPageEnvelope", [deny_unknown_fields], check validate; gate verified;
/// Wrap page envelope retaining unparsed `records` JSON so recipient diagnosis can run after sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddedWrapPageEnvelope {
    pub epoch: Epoch,
    #[serde(with = "decimal")]
    pub page_index: u32,
    #[serde(with = "decimal")]
    pub total_pages: u32,
    pub records: Vec<Value>,
}
}

impl PaddedWrapPageEnvelope {
    const fn validate(&self) -> Result<(), Rejection> {
        if self.page_index >= self.total_pages {
            return Err(Rejection::bad("Page index out of range"));
        }
        Ok(())
    }
}

/// Decodes a padded wrap page envelope without validating individual records.
///
/// # Errors
/// Rejects incorrect padding, noncanonical JSON, and invalid envelope counters or epoch.
pub fn unpack_padded_wrap_page_envelope(page: &[u8]) -> Result<PaddedWrapPageEnvelope, Rejection> {
    decode_padded(page, WRAP_PAGE_BYTES)
}

/// A decoded bulk response page with a zero-based index.
#[derive(Debug, PartialEq, Eq)]
pub struct PaddedJsonPage<T> {
    pub page_index: u32,
    pub total_pages: u32,
    pub items: Vec<T>,
}

// Borrow an item slice when packing and own the decoded items when unpacking.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkPageWire<Items> {
    #[serde(with = "decimal")]
    page_index: u32,
    #[serde(with = "decimal")]
    total_pages: u32,
    items: Items,
}

// Include the empty array brackets and the decimal width of both counters.
fn json_page_ranges(
    lengths: &[usize],
    total_pages: u32,
) -> Result<Vec<std::ops::Range<usize>>, Rejection> {
    let header_bytes = |page_index| {
        canonical_json_bytes(&BulkPageWire {
            page_index,
            total_pages,
            items: [(); 0],
        })
        .map(|bytes| bytes.len())
    };
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut available = WRAP_PAGE_BYTES - header_bytes(0)?;
    for (index, &length) in lengths.iter().enumerate() {
        let separator = usize::from(index != start);
        if length.saturating_add(separator) > available {
            if index == start {
                return Err(Rejection::bad("Item exceeds page size"));
            }
            ranges.push(start..index);
            let next = u32::try_from(ranges.len()).map_err(|_| Rejection::bad("Too many pages"))?;
            available = WRAP_PAGE_BYTES - header_bytes(next)?;
            start = index;
        }
        available = available
            .checked_sub(length + usize::from(index != start))
            .ok_or(Rejection::bad("Item exceeds page size"))?;
    }
    ranges.push(start..lengths.len());
    Ok(ranges)
}

/// Pack ordered items into uniform 512 KiB pages, including one page for an empty list.
///
/// # Errors
/// Rejects encoding failures, an item too large for a page, or a page count overflow.
pub fn pack_padded_json_pages<T: Serialize>(items: &[T]) -> Result<Vec<Vec<u8>>, Rejection> {
    let lengths = items
        .iter()
        .map(|item| canonical_json_bytes(item).map(|bytes| bytes.len()))
        .collect::<Result<Vec<_>, _>>()?;
    let ranges = padded_json_page_ranges(&lengths)?;
    let total_pages = ranges.len();
    ranges
        .into_iter()
        .enumerate()
        .map(|(page_index, range)| pack_padded_json_page(page_index, total_pages, &items[range]))
        .collect()
}

/// Item index ranges for each uniform 512 KiB page.
///
/// # Errors
/// Rejects oversized items and page count overflow.
pub fn padded_json_page_ranges(
    lengths: &[usize],
) -> Result<Vec<std::ops::Range<usize>>, Rejection> {
    Ok(json_page_layout(lengths)?.1)
}

/// Pack a single pre-sliced page of items into a uniform 512 KiB padded JSON page.
///
/// # Errors
/// Rejects out-of-range page indices, page count overflow, encoding failures, or oversized slices.
pub fn pack_padded_json_page<T: Serialize>(
    page_index: usize,
    total_pages: usize,
    items: &[T],
) -> Result<Vec<u8>, Rejection> {
    if total_pages == 0 || page_index >= total_pages {
        return Err(Rejection::bad("Page index out of range"));
    }
    let page_index = u32::try_from(page_index).map_err(|_| Rejection::bad("Too many pages"))?;
    let total_pages = u32::try_from(total_pages).map_err(|_| Rejection::bad("Too many pages"))?;
    let page = BulkPageWire {
        page_index,
        total_pages,
        items,
    };
    encode_padded(&page, WRAP_PAGE_BYTES)
}

/// Number of padded pages for items of the given canonical JSON byte lengths.
///
/// # Errors
/// Rejects oversized items and page count overflow.
pub fn padded_json_page_count(lengths: &[usize]) -> Result<usize, Rejection> {
    Ok(padded_json_page_ranges(lengths)?.len())
}

fn json_page_layout(lengths: &[usize]) -> Result<(u32, Vec<std::ops::Range<usize>>), Rejection> {
    let mut estimate = 1_u32;
    loop {
        let ranges = json_page_ranges(lengths, estimate)?;
        let total_pages =
            u32::try_from(ranges.len()).map_err(|_| Rejection::bad("Too many pages"))?;
        // Changing the count only affects the split when it gains a decimal digit.
        if estimate.ilog10() == total_pages.ilog10() {
            return Ok((total_pages, ranges));
        }
        estimate = total_pages;
    }
}

/// # Errors
/// Rejects invalid padding, noncanonical JSON, malformed items or out-of-range page indices.
pub fn unpack_padded_json_page<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<PaddedJsonPage<T>, Rejection> {
    let value = padded_json_value(bytes, WRAP_PAGE_BYTES)?.0;
    if !value.is_object() {
        return Err(Rejection::bad("Expected bulk page object"));
    }
    let page: BulkPageWire<Vec<T>> =
        serde_json::from_value(value).map_err(|_| Rejection::bad("Invalid bulk page"))?;
    if page.page_index >= page.total_pages {
        return Err(Rejection::bad("Invalid bulk page index"));
    }
    Ok(PaddedJsonPage {
        page_index: page.page_index,
        total_pages: page.total_pages,
        items: page.items,
    })
}

checked_wire! { "PaddedWrapBitmap", [deny_unknown_fields], check validate; gate verified;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddedWrapBitmap {
    pub epoch: Epoch,
    #[serde(with = "decimal")]
    pub slot_count: u64,
    pub bitmap_hex: String,
}
}

impl PaddedWrapBitmap {
    fn validate(&self) -> Result<(), Rejection> {
        self.bitmap_bytes().map(drop)
    }

    /// # Errors
    /// Rejects a bitmap exceeding depth 16, malformed hex, or set bits outside the roster.
    pub fn bitmap_bytes(&self) -> Result<Vec<u8>, Rejection> {
        if self.slot_count > MAX_BITMAP_SLOTS {
            return Err(Rejection::bad("Bitmap exceeds slot limit"));
        }
        if self.slot_count.div_ceil(8) * 2 != self.bitmap_hex.len() as u64 {
            return Err(Rejection::bad("Bitmap length differs from slot count"));
        }
        if self
            .bitmap_hex
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
        {
            return Err(Rejection::bad("Invalid bitmap hex"));
        }
        let bytes =
            hex::decode(&self.bitmap_hex).map_err(|_| Rejection::bad("Invalid bitmap hex"))?;
        check_spare_bits(self.slot_count, &bytes)?;
        Ok(bytes)
    }
}

fn check_spare_bits(slot_count: u64, bitmap: &[u8]) -> Result<(), Rejection> {
    let used = slot_count % 8;
    if used != 0 && bitmap.last().is_some_and(|byte| byte >> used != 0) {
        return Err(Rejection::bad("Nonzero spare bitmap bits"));
    }
    Ok(())
}

/// # Errors
/// Rejects incorrect bitmap lengths and payloads exceeding the fixed bucket.
pub fn pack_padded_bitmap_bucket(
    epoch: Epoch,
    bitmap: &[u8],
    slot_count: usize,
) -> Result<Vec<u8>, Rejection> {
    if bitmap.len() != slot_count.div_ceil(8) {
        return Err(Rejection::bad("Bitmap length differs from slot count"));
    }
    if slot_count as u64 > MAX_BITMAP_SLOTS {
        return Err(Rejection::bad("Bitmap exceeds slot limit"));
    }
    check_spare_bits(slot_count as u64, bitmap)?;
    let bucket = PaddedWrapBitmap {
        epoch,
        slot_count: slot_count as u64,
        bitmap_hex: hex::encode(bitmap),
    };
    let mut bytes = canonical_json_bytes(&bucket)?;
    let size = BITMAP_BUCKET_SIZES
        .into_iter()
        .find(|&size| bytes.len() <= size)
        .ok_or(Rejection::bad("Payload exceeds padded size"))?;
    bytes.resize(size, b' ');
    Ok(bytes)
}

/// # Errors
/// Rejects incorrect padding, noncanonical JSON, and invalid bitmap lengths or hex.
pub fn unpack_padded_bitmap_bucket(bucket: &[u8]) -> Result<PaddedWrapBitmap, Rejection> {
    if !BITMAP_BUCKET_SIZES.contains(&bucket.len()) {
        return Err(Rejection::bad("Incorrect padded size"));
    }
    decode_padded(bucket, bucket.len())
}

pub fn wrap_record_digest(record: &WrapRecord) -> Result<Sha256Digest, Rejection> {
    canonical_json_digest(record)
}

checked_wire! { "WrapBatchAuth", [tag = "mode", deny_unknown_fields],
/// Upload authentication mode for `POST /epochs/:e/wraps` (§4.4 Rule C + §9).
#[derive(Clone, Debug)]
pub enum WrapBatchAuth {
    Admin {
        auth_seq: AuthSeq,
        #[serde(with = "fixed_hex")]
        batch_nonce: [u8; 16],
        signer: IndexedHybridSig,
    },
    Member {
        #[serde(with = "decimal")]
        batch_slot: u8,
        merkle_root_e: Bn254Scalar,
        nullifier: Bn254Scalar,
        member_proof: ProofBytes,
    },
}

}

checked_wire! { "WrapBatchBlob", [deny_unknown_fields], check validate; gate verified;
/// Authenticated paginated wrap batch targeting epoch `e` (`POST /epochs/:e/wraps`, §9).
#[derive(Clone, Debug)]
pub struct WrapBatchBlob {
    pub epoch: Epoch,
    pub records: Vec<WrapRecord>,
    pub auth: WrapBatchAuth,
}
}

impl WrapBatchBlob {
    pub fn from_canonical_bytes(raw_bytes: &[u8]) -> Result<Self, Rejection> {
        <Self as sealed::Parse>::parse_verified_value(parse_canonical_value(raw_bytes)?)
    }

    fn validate(&self) -> Result<(), Rejection> {
        if self.records.is_empty() {
            return Err(Rejection::bad("Empty wrap batch"));
        }
        let expected_role = match &self.auth {
            WrapBatchAuth::Admin { .. } => WrapperRole::Admin,
            WrapBatchAuth::Member {
                batch_slot,
                merkle_root_e,
                nullifier,
                ..
            } => {
                if !u32::try_from(self.records.len()).is_ok_and(|n| n <= MAX_WRAPS_PER_OPEN) {
                    return Err(Rejection::bad("Too many member wrap records"));
                }
                if *batch_slot >= MAX_WRAP_BATCH_SLOTS {
                    return Err(Rejection::bad("Wrap batch slot out of range"));
                }
                if merkle_root_e.is_zero() {
                    return Err(Rejection::bad("Zero wrap batch root"));
                }
                if nullifier.is_zero() {
                    return Err(Rejection::bad("Zero wrap batch nullifier"));
                }
                WrapperRole::Member
            }
        };
        let mut seen_claims = BTreeSet::new();
        for record in &self.records {
            if record.epoch != self.epoch {
                return Err(Rejection::bad("Wrap record epoch mismatch"));
            }
            if record.wrapper_role != expected_role {
                return Err(Rejection::bad("Wrap record role mismatch"));
            }
            if !seen_claims.insert(record.claim_seq.get()) {
                return Err(Rejection::bad(
                    "Duplicate recipient claim_seq in wrap batch",
                ));
            }
        }
        Ok(())
    }

    /// Canonical digest over `records` bound by both Admin and Semaphore wrap batch proofs.
    ///
    /// # Errors
    /// Propagates JSON encoding failures.
    pub fn records_digest(&self) -> Result<Sha256Digest, Rejection> {
        canonical_json_digest(&self.records)
    }
}

checked_wire! { "WrapDeletePayload", [deny_unknown_fields], gate verified;
/// Recipient-signed deletion request for a malformed wrap (§4.4 / §9).
#[derive(Clone, Debug)]
pub struct WrapDeletePayload {
    pub epoch: Epoch,
    pub claim_seq: LogSeq,
    pub kem_pub_field: Bn254Scalar,
    pub wrap_digest: Sha256Digest,
    pub owner_sig: Ed25519SigBytes,
}
}

impl WrapDeletePayload {
    /// Verifies that `wrap_owner_pk_e` signed the §9 wrap-deletion preimage.
    ///
    /// # Errors
    /// Rejects invalid signatures.
    pub fn verify(
        &self,
        d: &DeploymentId,
        wrap_owner_pk_e: &Ed25519PubKeyBytes,
    ) -> Result<(), Rejection> {
        let value = wrap_delete_sig_preimage(
            d,
            self.epoch,
            self.claim_seq,
            self.kem_pub_field,
            &self.wrap_digest,
        );
        verify_ed(wrap_owner_pk_e, &value, &self.owner_sig)
    }
}

checked_wire! { "VoteRecord", [deny_unknown_fields],
/// Canonical vote records retain the ciphertext and the membership evidence for offline audit.
#[derive(Clone, Debug)]
pub struct VoteRecord {
    pub poll_id: Sha256Digest,
    pub epoch: Epoch,
    pub merkle_root_e_p: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    #[serde(with = "base64_bytes")]
    pub encrypted_choice: Vec<u8>,
    pub member_proof: ProofBytes,
}
}

/// The leaf commits only to the ordered array of vote records.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct PollSealBlob {
    pub sorted_votes: Vec<VoteRecord>,
}

impl sealed::Parse for PollSealBlob {
    fn parse_verified_value(raw: sealed::CanonicalValue) -> Result<Self, Rejection> {
        let sorted_votes =
            Vec::deserialize(&raw.0).map_err(|_| Rejection::bad("Invalid poll votes"))?;
        let seal = Self { sorted_votes };
        ensure_wire_shape(&raw.0, &seal)?;
        if seal.sorted_votes.len() > MAX_POLL_SEAL_VOTES {
            return Err(Rejection::bad("Poll seal vote count exceeds limit"));
        }
        if let Some(first) = seal.sorted_votes.first() {
            check_vote_array(&seal.sorted_votes, first.poll_id, first.epoch)?;
        }
        Ok(seal)
    }
}

/// Snapshot from independently verified votes at poll close. A vote enters
/// this snapshot only after its poll-scoped proof, message and epoch root
/// have been checked. Never populate the snapshot from the proposed seal.
pub struct VerifiedPollClose {
    epoch: Epoch,
    poll_id: Sha256Digest,
    sorted_votes_digest: Sha256Digest,
    sealed_voter_count: u32,
}

impl VerifiedPollClose {
    /// Checks the vote history against the log-derived live epoch.
    /// The verifier supplied by the caller checks each vote's Semaphore proof,
    /// historical enrollment root and binding to its encrypted choice and poll.
    ///
    /// # Errors
    /// Rejects a live poll, an invalid or duplicate vote, and count overflow.
    pub fn from_verified_votes(
        poll_id: Sha256Digest,
        epoch: Epoch,
        live_epoch: Epoch,
        votes: &[VoteRecord],
        verify_vote: impl Fn(&VoteRecord) -> Result<(), Rejection>,
    ) -> Result<Self, Rejection> {
        if live_epoch <= epoch {
            return Err(Rejection::bad("Poll epoch is still live"));
        }
        let sealed_voter_count =
            u32::try_from(votes.len()).map_err(|_| Rejection::bad("Poll vote count overflow"))?;
        check_vote_array(votes, poll_id, epoch)?;
        for vote in votes {
            verify_vote(vote)?;
        }
        Ok(Self {
            epoch,
            poll_id,
            sealed_voter_count,
            sorted_votes_digest: canonical_json_digest(&votes)?,
        })
    }
}

fn check_vote_array(
    votes: &[VoteRecord],
    poll_id: Sha256Digest,
    epoch: Epoch,
) -> Result<(), Rejection> {
    if votes.len() > MAX_POLL_SEAL_VOTES {
        return Err(Rejection::bad("Poll seal vote count exceeds limit"));
    }
    let mut previous = None;
    for vote in votes {
        if vote.poll_id != poll_id {
            return Err(Rejection::bad("Vote poll mismatch"));
        }
        if vote.epoch != epoch {
            return Err(Rejection::bad("Vote epoch mismatch"));
        }
        if vote.merkle_root_e_p.is_zero() {
            return Err(Rejection::bad("Zero vote enrollment root"));
        }
        if vote.encrypted_choice.is_empty() {
            return Err(Rejection::bad("Empty encrypted choice"));
        }
        if vote.encrypted_choice.len() > MAX_VOTE_ENCRYPTED_CHOICE_BYTES {
            return Err(Rejection::bad("Encrypted choice exceeds limit"));
        }
        if previous.is_some_and(|last| last >= vote.nullifier.as_bytes()) {
            return Err(Rejection::bad("Unsorted or duplicate vote nullifier"));
        }
        previous = Some(vote.nullifier.as_bytes());
    }
    Ok(())
}

impl PollSealBlob {
    /// Parses the committed vote array and authenticates it against the
    /// independent close snapshot and signed leaf, including for an empty poll.
    ///
    /// # Errors
    /// Rejects a premature seal, wrong vote count, modified array or bad signature.
    pub fn decode_verified(
        raw: &[u8],
        d: &DeploymentId,
        leaf: &StateLeaf,
        coordinator: &Ed25519PubKeyBytes,
        close: &VerifiedPollClose,
    ) -> Result<Self, Rejection> {
        let StateLeaf::PollSeal {
            header,
            poll_id,
            epoch,
            vote_count,
            sorted_votes_digest,
            coord_sig,
        } = leaf
        else {
            return Err(Rejection::bad("Expected poll seal"));
        };
        if usize::try_from(*vote_count)
            .ok()
            .is_none_or(|n| n > MAX_POLL_SEAL_VOTES)
        {
            return Err(Rejection::bad("Poll seal vote count exceeds limit"));
        }
        if raw.len() > MAX_POLL_SEAL_BLOB_BYTES {
            return Err(Rejection::bad("Poll seal blob exceeds byte limit"));
        }
        if *poll_id != *close.poll_id.as_bytes() {
            return Err(Rejection::bad("Poll seal ID mismatch"));
        }
        if *epoch != close.epoch {
            return Err(Rejection::bad("Poll seal epoch mismatch"));
        }
        if *vote_count != close.sealed_voter_count {
            return Err(Rejection::bad("Sealed voter count mismatch"));
        }
        if *sorted_votes_digest != close.sorted_votes_digest {
            return Err(Rejection::bad("Sealed votes differ from verified votes"));
        }
        let seal = decode_verified_json_payload(raw, sorted_votes_digest)?;
        verify_ed(
            coordinator,
            &crypto::poll_seal_sig_preimage(
                d,
                header.log_seq,
                *poll_id,
                *epoch,
                *vote_count,
                *sorted_votes_digest,
            ),
            coord_sig,
        )?;
        Ok(seal)
    }
}

/// Trust anchors supplied by replay for a pending recovery. Witnessed deployments
/// supply the independently reconstructed checkpoint bodies, so a valid signature
/// on an unrelated log prefix cannot establish elapsed time.
pub enum RecoveryClock<'a> {
    Coordinator,
    Witnessed {
        coordinator: &'a Ed25519PubKeyBytes,
        witnesses: &'a WitnessSetPayload,
        covering_proposal: &'a super::tlog::CheckpointBody,
        before_execution: &'a super::tlog::CheckpointBody,
    },
}

/// Pending proposal and lock policy snapshotted by authenticated replay.
pub struct PendingRecovery<'a> {
    pub proposal_digest: Sha256Digest,
    pub propose_seq: LogSeq,
    /// Trusted time at first inclusion, from the configured recovery clock.
    pub proposed_at_secs: u64,
    pub lock_secs: u64,
    pub clock: RecoveryClock<'a>,
}

impl AuthorityGovRecord {
    /// Authenticates the veto by any single active Admin against the pending proposal (§4.2).
    ///
    /// # Errors
    /// Rejects a non-cancellation, stale proposal, changed sequence or invalid signature.
    pub fn verify_recovery_cancel(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        current: AuthSeq,
        pending_digest: Sha256Digest,
        admins: &AdminSetConfig,
        signer: &IndexedHybridSig,
    ) -> Result<(), Rejection> {
        let AuthorityGovPayload::RecoveryCancel {
            proposal_digest, ..
        } = &self.payload
        else {
            return Err(Rejection::bad("Expected recovery cancellation"));
        };
        if *proposal_digest != pending_digest {
            return Err(Rejection::bad("Recovery proposal mismatch"));
        }
        let signing_value = self.signing_value(d, leaf, current)?;
        verify_indexed_signature(signer, admins, &signing_value)
    }

    /// Checks the pending proposal and the lock using the deployment's configured clock.
    ///
    /// # Errors
    /// Rejects a stale proposal, incorrect positions, unauthenticated witness evidence
    /// or a lock that has not elapsed. The caller consumes the pending proposal on success.
    pub fn verify_recovery_execute(
        &self,
        d: &DeploymentId,
        leaf: &StateLeaf,
        current: AuthSeq,
        pending: &PendingRecovery<'_>,
        now_secs: Option<u64>,
    ) -> Result<(), Rejection> {
        self.signing_value(d, leaf, current)?;
        let AuthorityGovPayload::RecoveryExecute {
            proposal_digest,
            executed_at_secs,
            checkpoints,
        } = &self.payload
        else {
            return Err(Rejection::bad("Expected recovery execution"));
        };
        if *proposal_digest != pending.proposal_digest {
            return Err(Rejection::bad("Recovery proposal mismatch"));
        }
        let execute_seq = leaf.header().log_seq;
        if execute_seq <= pending.propose_seq {
            return Err(Rejection::bad("Execution precedes recovery proposal"));
        }
        if now_secs.is_some_and(|now| *executed_at_secs > now) {
            return Err(Rejection::bad("Future recovery execution"));
        }
        if pending.lock_secs == 0 {
            return Err(Rejection::bad("Empty recovery lock"));
        }
        let (start, end) = match (&pending.clock, checkpoints) {
            (RecoveryClock::Coordinator, None) => (pending.proposed_at_secs, *executed_at_secs),
            (
                RecoveryClock::Witnessed {
                    coordinator,
                    witnesses,
                    covering_proposal,
                    before_execution,
                },
                Some(notes),
            ) => {
                if covering_proposal.tree_size <= pending.propose_seq.get()
                    || covering_proposal.tree_size > before_execution.tree_size
                {
                    return Err(Rejection::bad(
                        "Checkpoint does not cover recovery proposal",
                    ));
                }
                if before_execution.tree_size != execute_seq.get() {
                    return Err(Rejection::bad(
                        "Checkpoint does not precede recovery execution",
                    ));
                }
                if covering_proposal.origin != before_execution.origin {
                    return Err(Rejection::bad("Recovery checkpoint origin mismatch"));
                }
                let (_, start) = witness_times(
                    &notes.covering_proposal,
                    covering_proposal,
                    coordinator,
                    witnesses,
                )?;
                let (end, _) = witness_times(
                    &notes.before_execution,
                    before_execution,
                    coordinator,
                    witnesses,
                )?;
                (start, end)
            }
            _ => return Err(Rejection::bad("Incorrect recovery clock evidence")),
        };
        if end
            .checked_sub(start)
            .is_none_or(|elapsed| elapsed < pending.lock_secs)
        {
            return Err(Rejection::bad("Recovery time lock has not elapsed"));
        }
        Ok(())
    }
}

fn witness_times(
    note: &str,
    expected: &super::tlog::CheckpointBody,
    coordinator: &Ed25519PubKeyBytes,
    witnesses: &WitnessSetPayload,
) -> Result<(u64, u64), Rejection> {
    use super::tlog::{WitnessKey, parse_signed_note, verify_witnessed_checkpoint};
    if witnesses.threshold_k == 0 {
        return Err(Rejection::bad("Witness clock requires witnesses"));
    }
    let keys: Vec<_> = witnesses
        .witnesses
        .iter()
        .map(|w| WitnessKey {
            name: &w.name,
            pub_key: w.pub_key,
        })
        .collect();
    let verified = verify_witnessed_checkpoint(
        &parse_signed_note(note)?,
        &expected.origin,
        coordinator,
        &keys,
        usize::from(witnesses.threshold_k),
    )?;
    if &verified.body != expected {
        return Err(Rejection::bad("Recovery checkpoint prefix mismatch"));
    }
    // Use the latest proposal time and earliest execution time. Every counted
    // witness then attests to a separation at least as long as the lock.
    Ok(verified
        .cosignatures
        .iter()
        .fold((u64::MAX, 0), |(min, max), sig| {
            (min.min(sig.timestamp), max.max(sig.timestamp))
        }))
}

/// Resolves both `ModAccept` content addresses and checks possession of the
/// referenced persona key and both components of the moderator signing key.
///
/// # Errors
/// Rejects mismatched blob digests, a substituted persona or any invalid signature.
pub fn verify_mod_accept(
    d: &DeploymentId,
    leaf: &StateLeaf,
    persona: &Ed25519PubKeyBytes,
    keys_blob: &[u8],
    signatures_blob: &[u8],
) -> Result<HybridPubKey, Rejection> {
    let StateLeaf::ModAccept {
        persona_pk_hash,
        mod_signing_pks_digest,
        persona_sig,
        mod_sigs_digest,
        ..
    } = leaf
    else {
        return Err(Rejection::bad("Expected moderator acceptance"));
    };
    if hash(persona.as_bytes()) != *persona_pk_hash {
        return Err(Rejection::bad("Moderator persona mismatch"));
    }
    let keys = decode_verified_json_payload(keys_blob, mod_signing_pks_digest)?;
    let signatures: HybridSignature =
        decode_verified_json_payload(signatures_blob, mod_sigs_digest)?;
    let value = crypto::mod_accept_sig_preimage(d, *persona_pk_hash, *mod_signing_pks_digest);
    verify_ed(persona, &value, persona_sig)?;
    signatures.verify(&keys, &value)?;
    Ok(keys)
}

/// Canonical preimage value signed for v2 Coordinator operator controls.
#[must_use]
pub fn operator_control_statement(
    deployment_id: &DeploymentId,
    tree_size: u64,
    root_hash: Sha256Digest,
    operation: &Value,
) -> Value {
    json!([
        "proxeny-operator-control-v2",
        deployment_id.as_str(),
        tree_size.to_string(),
        root_hash,
        operation
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Mldsa65SigningKey, sign_value};
    use crate::v2::{
        groth16 as gates,
        state_log::{LeafHeader, TypeHead},
        types::PersonaSlot,
    };
    use ed25519_dalek::SigningKey;

    #[test]
    fn quantized_timestamps_floor_at_minute_boundaries() {
        for (now, expected) in [
            (0, 0),
            (59, 0),
            (60, 60),
            (121, 120),
            (u64::MAX, u64::MAX - 15),
        ] {
            assert_eq!(quantize_timestamp_60s(now), expected);
        }
    }

    #[test]
    fn wrap_pages_preserve_record_order_and_pad_even_empty_epochs() {
        let epoch = Epoch::new(7).unwrap();
        let empty = pack_padded_wrap_pages(epoch, &[]).unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].len(), 524_288);
        let parsed = unpack_padded_wrap_page(&empty[0]).unwrap();
        assert_eq!(
            parsed,
            PaddedWrapPage {
                epoch,
                page_index: 0,
                total_pages: 1,
                records: vec![]
            }
        );
        let json = canonical_json_bytes(&parsed).unwrap();
        assert!(empty[0][json.len()..].iter().all(|&b| b == b' '));
        assert!(unpack_padded_wrap_page(&empty[0][1..]).is_err());
        let record = WrapRecord {
            epoch,
            claim_seq: LogSeq::new(0),
            kem_pub_field: Bn254Scalar::ZERO,
            wrapper_role: WrapperRole::Admin,
            xwing_ct: XWingCiphertext(Box::new([9; 1120])),
            aead_nonce: [1; 12],
            wrapped_board_key: [2; 48],
        };
        let records: Vec<_> = (0..400)
            .map(|i| WrapRecord {
                claim_seq: LogSeq::new(i),
                ..record.clone()
            })
            .collect();
        let pages = pack_padded_wrap_pages(epoch, &records).unwrap();
        assert_eq!(pages.len(), 2);
        let mut decoded = Vec::new();
        for (index, page) in pages.iter().enumerate() {
            assert_eq!(page.len(), 524_288);
            let page = unpack_padded_wrap_page(page).unwrap();
            assert_eq!(page.epoch, epoch);
            assert_eq!(page.total_pages, 2);
            assert_eq!(page.page_index as usize, index);
            decoded.extend(page.records);
        }
        assert_eq!(decoded, records);
        assert!(pack_padded_wrap_pages(Epoch::new(8).unwrap(), &records).is_err());
        let mut malformed = empty.into_iter().next().unwrap();
        *malformed.last_mut().unwrap() = b'\t';
        assert!(unpack_padded_wrap_page(&malformed).is_err());
    }

    #[test]
    fn wrap_page_rejects_wrong_index_and_mixed_epochs() {
        let epoch = Epoch::new(1).unwrap();
        let mut page = PaddedWrapPage {
            epoch,
            page_index: 1,
            total_pages: 1,
            records: vec![],
        };
        reject(
            unpack_padded_wrap_page(&encode_padded(&page, WRAP_PAGE_BYTES).unwrap()),
            "Invalid wrap page index",
        );
        page.page_index = 0;
        let record = WrapRecord {
            epoch,
            claim_seq: LogSeq::new(0),
            kem_pub_field: Bn254Scalar::ZERO,
            wrapper_role: WrapperRole::Admin,
            xwing_ct: XWingCiphertext(Box::new([9; 1120])),
            aead_nonce: [0; 12],
            wrapped_board_key: [0; 48],
        };
        page.records = vec![
            record.clone(),
            WrapRecord {
                epoch: Epoch::new(2).unwrap(),
                ..record
            },
        ];
        reject(
            pack_padded_wrap_pages(epoch, &page.records),
            "Wrap page epoch mismatch",
        );
        reject(
            unpack_padded_wrap_page(&encode_padded(&page, WRAP_PAGE_BYTES).unwrap()),
            "Wrap page epoch mismatch",
        );
    }

    #[test]
    fn bulk_pages_round_trip_including_empty_and_exact_fit() {
        let empty = pack_padded_json_pages::<String>(&[]).unwrap();
        assert_eq!(empty.len(), 1);
        let header = unpack_padded_json_page::<String>(&empty[0]).unwrap();
        assert_eq!(
            (header.page_index, header.total_pages, header.items.len()),
            (0, 1, 0)
        );
        let envelope = BulkPageWire {
            page_index: 0,
            total_pages: 1,
            items: header.items,
        };
        let exact = WRAP_PAGE_BYTES - canonical_json_bytes(&envelope).unwrap().len() - 2;
        let items = vec!["a".repeat(exact), "second".into(), "third".into()];
        let pages = pack_padded_json_pages(&items).unwrap();
        assert_eq!(pages.len(), 2);
        let mut decoded = Vec::new();
        for (index, bytes) in pages.iter().enumerate() {
            assert_eq!(bytes.len(), WRAP_PAGE_BYTES);
            let page = unpack_padded_json_page::<String>(bytes).unwrap();
            assert_eq!((page.page_index as usize, page.total_pages), (index, 2));
            decoded.extend(page.items);
        }
        assert_eq!(decoded, items);
        reject(
            pack_padded_json_pages(&["a".repeat(exact + 1)]),
            "Item exceeds page size",
        );
        let invalid = BulkPageWire {
            page_index: 2,
            total_pages: 2,
            ..envelope
        };
        reject(
            unpack_padded_json_page::<String>(&encode_padded(&invalid, WRAP_PAGE_BYTES).unwrap()),
            "Invalid bulk page index",
        );
    }

    #[test]
    fn single_page_encoder_matches_batch_and_rejects_bad_indices() {
        assert_eq!(padded_json_page_ranges(&[]).unwrap(), vec![0..0]);
        assert_eq!(
            pack_padded_json_page::<String>(0, 1, &[]).unwrap(),
            pack_padded_json_pages::<String>(&[]).unwrap()[0]
        );
        let items: Vec<String> = (0..12)
            .map(|i| format!("{i:02}:{}", "x".repeat(60_000)))
            .collect();
        let lengths: Vec<usize> = items
            .iter()
            .map(|item| canonical_json_bytes(item).unwrap().len())
            .collect();
        let ranges = padded_json_page_ranges(&lengths).unwrap();
        let expected = pack_padded_json_pages(&items).unwrap();
        assert_eq!(ranges.len(), expected.len());
        assert!(ranges.len() >= 2);
        for (idx, range) in ranges.iter().enumerate() {
            assert_eq!(
                pack_padded_json_page(idx, ranges.len(), &items[range.clone()]).unwrap(),
                expected[idx]
            );
        }
        reject(
            pack_padded_json_page::<String>(0, 0, &[]),
            "Page index out of range",
        );
        reject(
            pack_padded_json_page::<String>(ranges.len(), ranges.len(), &[]),
            "Page index out of range",
        );
    }

    #[test]
    fn expanded_bitmap_bucket_preserves_the_last_slot_and_rejects_spare_bits() {
        let epoch = Epoch::new(3).unwrap();
        let slots: usize = 8_001;
        let mut bitmap = vec![0; slots.div_ceil(8)];
        *bitmap.last_mut().unwrap() = 1;
        let packed = pack_padded_bitmap_bucket(epoch, &bitmap, slots).unwrap();
        assert_eq!(packed.len(), 8192);
        let mut parsed = unpack_padded_bitmap_bucket(&packed).unwrap();
        assert_eq!(parsed.bitmap_bytes().unwrap(), bitmap);
        *bitmap.last_mut().unwrap() = 2;
        reject(
            pack_padded_bitmap_bucket(epoch, &bitmap, slots),
            "Nonzero spare bitmap bits",
        );
        parsed.bitmap_hex = hex::encode(bitmap);
        reject(
            unpack_padded_bitmap_bucket(&encode_padded(&parsed, 8192).unwrap()),
            "Nonzero spare bitmap bits",
        );
    }

    #[test]
    fn bitmap_bucket_binds_slot_count_hex_and_padding() {
        let epoch = Epoch::new(3).unwrap();
        for (slots, bytes) in [(0, &[][..]), (9, &[0x82, 1][..]), (5000, &[0xab; 625][..])] {
            let bucket = pack_padded_bitmap_bucket(epoch, bytes, slots).unwrap();
            assert_eq!(bucket.len(), 2048);
            let parsed = unpack_padded_bitmap_bucket(&bucket).unwrap();
            assert_eq!((parsed.epoch, parsed.slot_count), (epoch, slots as u64));
            assert_eq!(parsed.bitmap_bytes().unwrap(), bytes);
            let json = canonical_json_bytes(&parsed).unwrap();
            assert!(bucket[json.len()..].iter().all(|&b| b == b' '));
            assert!(unpack_padded_bitmap_bucket(&bucket[..2047]).is_err());
        }
        for (slots, bitmap) in [
            ("8", "AA"),
            ("8", "zz"),
            ("9", "00"),
            ("0", "00"),
            ("08", "00"),
        ] {
            let bad = encode_padded(
                &json!({"epoch":"3", "slot_count":slots, "bitmap_hex":bitmap}),
                2048,
            )
            .unwrap();
            assert!(unpack_padded_bitmap_bucket(&bad).is_err());
        }
        assert!(pack_padded_bitmap_bucket(epoch, &[1], 9).is_err());
        for (slots, size) in [(10_000, 8192), (65_536, 32768)] {
            let bitmap = vec![0xff; slots / 8];
            let packed = pack_padded_bitmap_bucket(epoch, &bitmap, slots).unwrap();
            assert_eq!(packed.len(), size);
            assert_eq!(
                unpack_padded_bitmap_bucket(&packed)
                    .unwrap()
                    .bitmap_bytes()
                    .unwrap(),
                bitmap
            );
        }
        reject(
            pack_padded_bitmap_bucket(epoch, &[0; 8193], 65_537),
            "Bitmap exceeds slot limit",
        );
        reject(
            pack_padded_bitmap_bucket(epoch, &[255, 2], 9),
            "Nonzero spare bitmap bits",
        );
        let bad = encode_padded(
            &json!({"epoch":"3","slot_count":"9","bitmap_hex":"ff02"}),
            2048,
        )
        .unwrap();
        reject(
            unpack_padded_bitmap_bucket(&bad),
            "Nonzero spare bitmap bits",
        );
    }

    #[track_caller]
    fn reject<T>(result: Result<T, Rejection>, message: &'static str) {
        assert_eq!(result.err(), Some(Rejection::bad(message)));
    }

    #[track_caller]
    fn wire_error<T>(result: serde_json::Result<T>, message: &str) {
        assert_eq!(
            result.err().expect("wire payload must fail").to_string(),
            message
        );
    }

    fn header(n: u64) -> LeafHeader {
        LeafHeader {
            log_seq: LogSeq::new(n),
            type_heads_pre: TypeHead::genesis_array(),
        }
    }

    fn signer(seed: u8) -> (SigningKey, Mldsa65SigningKey, HybridPubKey) {
        let ed = SigningKey::from_bytes(&[seed; 32]);
        let pq = Mldsa65SigningKey::from_seed(&[seed; 32]);
        let key = HybridPubKey::new(
            Ed25519PubKeyBytes::from_bytes(ed.verifying_key().to_bytes()).unwrap(),
            pq.public_key(),
        )
        .unwrap();
        (ed, pq, key)
    }

    fn member(signing: HybridPubKey, kem: u8) -> AdminMember {
        AdminMember {
            signing,
            admin_kem_pub: XWingPublicKey(Box::new([kem; 1216])),
        }
    }

    fn signature(ed: &SigningKey, pq: &Mldsa65SigningKey, value: &Value) -> HybridSignature {
        HybridSignature::new(
            Ed25519SigBytes::from_hex(&sign_value(ed, value)).unwrap(),
            pq.sign_value(value, &[0; 32]).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn hybrid_signatures_verify_both_components_in_canonical_key_order() {
        let (ed, pq, key) = signer(1);
        let sorted = json!({"a": 1, "z": 2});
        let sig = signature(&ed, &pq, &sorted);
        sig.verify(&key, &json!({"z": 2, "a": 1})).unwrap();
    }

    #[test]
    fn canonical_payload_order_digest_and_strict_schema() {
        let canonical_bytes = br#"{"a":{"b":"2","c":"3"},"z":"1"}"#;
        assert_eq!(
            canonical_json_bytes(&json!({"z":"1","a":{"c":"3","b":"2"}})).unwrap(),
            canonical_bytes
        );
        assert!(parse_canonical_value(canonical_bytes).is_ok());
        for raw in [
            br#"{"z":"1","a":{}}"#.as_slice(),
            br#"{"a":"1","a":"1"}"#,
            br#"{"a": "1"}"#,
            br#"["\u0061"]"#,
        ] {
            reject(parse_canonical_value(raw), "Noncanonical JSON payload");
        }
        assert_eq!(
            decode_verified_json_payload::<EnrollmentSealBlob>(b"!", &Sha256Digest::ZERO)
                .unwrap_err(),
            Rejection::bad("Payload digest mismatch")
        );
        reject(parse_canonical_value(b"{} {}"), "Invalid JSON payload");
        let set = json!({"kind":"SetWitnesses","new_witnesses":{"witnesses":[],"threshold_k":"0"},"freeze_tree_size":u64::MAX.to_string(),"prev_checkpoint_root":Sha256Digest::ZERO});
        let mut value = set.clone();
        let parsed: AuthorityGovPayload = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), set);
        for bad in [json!(1), json!("01"), json!("18446744073709551616")] {
            value["freeze_tree_size"] = bad;
            wire_error(
                serde_json::from_value::<AuthorityGovPayload>(value.clone()),
                "Invalid typed payload",
            );
        }
        let positional = json!([[], "0"]);
        wire_error(
            serde_json::from_value::<WitnessSetPayload>(positional),
            "Noncanonical payload schema",
        );
        let mut unknown = set;
        unknown["extra"] = json!("1");
        wire_error(
            serde_json::from_value::<AuthorityGovPayload>(unknown),
            "Invalid typed payload",
        );
        wire_error(
            serde_json::from_value::<AuthorityGovPayload>(json!({"kind":"SetRecoveryRoot"})),
            "Invalid typed payload",
        );
        wire_error(
            serde_json::from_value::<XWingPublicKey>(json!("AA==")),
            "Invalid X-Wing public key length",
        );
        let key = XWingPublicKey(Box::new([0x42; 1216]));
        assert_eq!(
            serde_json::from_value::<XWingPublicKey>(serde_json::to_value(&key).unwrap()).unwrap(),
            key
        );
    }

    fn decode_value<T: VerifiedJsonPayload>(value: &Value) -> Result<T, Rejection> {
        let bytes = canonical_json_bytes(value)?;
        decode_verified_json_payload(&bytes, &hash(&bytes))
    }

    #[test]
    fn admission_kind_must_match_the_reserved_wire_hash() {
        let (_, _, key) = signer(4);
        let mut cert = json!({"admit_kind": AdmitKind::DirectQr, "code_hash_or_zero": Sha256Digest::ZERO,
            "directory_id_hash":"42","e_mint":"1","valid_epochs":"4","admin_pk":key.ed25519,
            "admin_sig":Ed25519SigBytes::from_bytes([0;64])});
        assert_eq!(
            decode_value::<AdmissionCertPayload>(&cert)
                .unwrap()
                .code_hash_or_zero,
            AdmissionCode::DirectQr
        );
        cert["admit_kind"] = json!(AdmitKind::InviteClaim);
        assert_eq!(
            decode_value::<AdmissionCertPayload>(&cert).unwrap_err(),
            Rejection::bad("Admission kind and code disagree")
        );
        let digest = hash(b"invite");
        cert["code_hash_or_zero"] = json!(digest);
        assert_eq!(
            decode_value::<AdmissionCertPayload>(&cert)
                .unwrap()
                .code_hash_or_zero,
            AdmissionCode::Invite(NonZeroSha256::new(digest).unwrap())
        );
        cert["admit_kind"] = json!(AdmitKind::DirectQr);
        assert_eq!(
            decode_value::<AdmissionCertPayload>(&cert).unwrap_err(),
            Rejection::bad("Admission kind and code disagree")
        );
    }

    #[test]
    fn confusable_blank_text_and_malformed_relay_authorities() {
        for text in [
            "\u{feff}",
            "\u{200b}",
            "\0\r\u{ad}",
            " \u{202e}\u{2060}",
            "\u{2800}\u{ffa0}",
        ] {
            assert_eq!(
                Reason::try_from(text.to_owned()),
                Err(Rejection::bad("Blank bounded text"))
            );
        }
        assert!(Reason::try_from("a\u{200d}b".to_owned()).is_ok());
        for url in [
            "https://user@evil.example/",
            "https://relay.example:99999/",
            "https://%%%/",
        ] {
            let transport = AuthorityGovPayload::SetTransport {
                mode: TransportMode::Ohttp,
                ohttp_relay_url: Some(url.to_owned()),
                ohttp_gateway_key_digest: Some(hash(b"gateway")),
            };
            assert_eq!(
                transport.validate(),
                Err(Rejection::bad("Invalid HTTPS relay URL"))
            );
        }
    }

    #[test]
    fn text_roles_and_hybrid_encodings_are_strict() {
        for text in ["", "  \t", "\u{feff}", "\u{200b}\n\u{feff}"] {
            wire_error(
                serde_json::from_value::<Reason>(json!(text)),
                "Blank bounded text",
            );
        }
        wire_error(
            serde_json::from_value::<BadgeLabel>(json!("a".repeat(65))),
            "Invalid bounded text length",
        );
        assert_eq!(json!(ModerationActorRole::Admin), "admin");
        assert_eq!(
            json!(ModerationActorRole::BoundModerator),
            "bound_moderator"
        );
        wire_error(
            serde_json::from_value::<ModerationActorRole>(json!("BoundModerator")),
            "unknown variant `BoundModerator`, expected `admin` or `bound_moderator`",
        );
        let (ed, pq, key) = signer(4);
        assert_eq!(key.mldsa65.to_hex(), pq.public_key());
        let signature = signature(&ed, &pq, &json!("domain"));
        let pq_sig = signature.mldsa65.to_hex();
        for bad in [pq_sig.to_uppercase(), pq_sig[2..].to_owned()] {
            reject(
                Mldsa65Signature::from_hex(&bad),
                "Invalid ML-DSA-65 signature encoding",
            );
        }
        for bad in [
            pq.public_key().to_uppercase(),
            pq.public_key()[2..].to_owned(),
        ] {
            reject(
                Mldsa65PublicKey::from_hex(&bad),
                "Invalid ML-DSA-65 public key",
            );
        }
        let positional = json!(["0", signature]);
        wire_error(
            serde_json::from_value::<IndexedHybridSig>(positional),
            "Noncanonical payload schema",
        );
    }

    #[test]
    fn transport_binds_both_ohttp_parameters_to_an_https_endpoint() {
        let transport = |mode, relay: Option<&str>, gateway: Option<Sha256Digest>| {
            serde_json::from_value::<AuthorityGovPayload>(
                json!({"kind":"SetTransport","mode":mode,"ohttp_relay_url":relay,"ohttp_gateway_key_digest":gateway}),
            )
        };
        let digest = Some(hash(b"gateway"));
        let relay = Some("https://relay.example:65535/ohttp/forward");
        assert!(transport(TransportMode::Ohttp, relay, digest).is_ok());
        wire_error(
            transport(TransportMode::Ohttp, None, digest),
            "Missing HTTPS relay URL",
        );
        wire_error(
            transport(TransportMode::Ohttp, relay, None),
            "Missing OHTTP gateway digest",
        );
        for mode in [TransportMode::Direct, TransportMode::Tor] {
            assert!(transport(mode, None, None).is_ok());
            wire_error(transport(mode, relay, None), "Unexpected OHTTP relay");
            wire_error(
                transport(mode, None, digest),
                "Unexpected OHTTP gateway digest",
            );
            wire_error(transport(mode, relay, digest), "Unexpected OHTTP relay");
        }
        for url in [
            "http://relay.example",
            "https://",
            "https://a@b",
            "https://a\\b",
            "https://a:0",
            "https://a:65536",
            "https://a:+2",
            "https://a:",
            "https://a:1:2",
            "https://-a",
            "https://a-",
            "https://a..b",
            "https://a/../b",
            "https://a/./b",
            "https://a/%2e",
            "https://a/b\n",
            "https://a/\u{feff}",
            "https://а",
        ] {
            wire_error(
                transport(TransportMode::Ohttp, Some(url), digest),
                "Invalid HTTPS relay URL",
            );
        }
    }

    #[test]
    fn all_action_payloads_round_trip_to_the_binary_leaf_discriminants() {
        let (ed, pq, key) = signer(7);
        let set =
            AdminSetConfig::new(vec![member(key.clone(), 1)], 1, 1, Sha256Digest::ZERO).unwrap();
        let wrap = AdminKeyWrap {
            member_index: 0,
            xwing_ct: XWingCiphertext(Box::new([1; 1120])),
            aead_nonce: [2; 12],
            wrapped_board_key: [3; 48],
        };
        let zero = Sha256Digest::ZERO;
        let policy = json!({"kind":"SetPolicy","mod_ban_cap":"0","mod_hide_cap":"4","mod_mute_cap":"5","pow_bits_default":"18",
            "mod_badge_cap":"3","recovery_lock_secs":"1209600",
            "open_epoch_lead_secs_min":"259200","open_epoch_lead_secs_max":"604800"});
        let open = json!({"kind":"OpenEpoch","epoch":"2","opens_at_secs":"100",
            "audit_checkpoint_size":"7","audit_checkpoint_root":zero,"audit_note_digest":zero,"ban_list_digest":crypto::ban_list_digest(&[]),
            "ban_entries":[],"read_token_hash":zero,"epoch_key_commit":zero,"prev_key_wrap":hex::encode([9;60]),"admin_key_wraps":[wrap],"admission_cutoff_seq":"9"});
        let mut transport = json!({"kind":"SetTransport","mode":"Ohttp","ohttp_relay_url":"https://relay.example/",
            "ohttp_gateway_key_digest":zero});
        let gov = [
            json!({"kind":"SetAdminSet","new_admin_set":set,"open_epoch_key_wraps":[{"epoch":"2","wrap":wrap}]}),
            json!({"kind":"SetModeratorRoster","moderators":[key.ed25519]}),
            policy.clone(),
            open.clone(),
            json!({"kind":"RevokeBan","target_ban_id":"0","reason":"revoked"}),
            json!({"kind":"RevokeMember","target_directory_id_hash":"1","effective_epoch":"2","reason":"revoked"}),
            json!({"kind":"UnrevokeMember","target_directory_id_hash":"1","effective_epoch":"2","reason":"restored"}),
            transport.clone(),
            json!({"kind":"SetWitnesses","new_witnesses":{"witnesses":[],"threshold_k":"0"},"freeze_tree_size":"0","prev_checkpoint_root":zero}),
            json!({"kind":"SetRecoveryRoot","recovery_root_pk":key}),
            json!({"kind":"SetCheckpointKey","new_coord_checkpoint_pk":key.ed25519,"audited_prefix_size":"4","audited_prefix_root":zero,"migration_reason":"migration"}),
            json!({"kind":"RecoveryPropose","proposed_admin_set":set,"proposed_at_secs":"100","recovery_sig":signature(&ed,&pq,&json!("test"))}),
            json!({"kind":"RecoveryCancel","proposal_digest":zero,"reason":"veto"}),
            json!({"kind":"RecoveryExecute","proposal_digest":zero,"executed_at_secs":"200","checkpoints":null}),
        ];
        for (i, action) in gov.iter().enumerate() {
            let raw = canonical_json_bytes(action).unwrap();
            let parsed: AuthorityGovPayload = serde_json::from_slice(&raw).unwrap();
            assert_eq!(usize::from(parsed.kind().as_u8()), i);
            assert_eq!(canonical_json_bytes(&parsed).unwrap(), raw);
        }
        check_open_epoch_wire(&open, &wrap);
        let AuthorityGovPayload::SetPolicy(mut typed_policy) =
            serde_json::from_value(policy.clone()).unwrap()
        else {
            unreachable!()
        };
        typed_policy.pow_bits_default = 17;
        reject(typed_policy.validate(), "Invalid policy PoW difficulty");
        let mut bad_policy = policy;
        bad_policy["pow_bits_default"] = json!("17");
        let mut bad_open = open;
        bad_open["ban_list_digest"] = json!(zero);
        transport["ohttp_gateway_key_digest"] = Value::Null;
        for (invalid, message) in [
            (bad_policy, "Invalid typed payload"),
            (bad_open, "Frozen ban digest mismatch"),
            (transport, "Missing OHTTP gateway digest"),
            (
                json!({"kind":"SetModeratorRoster","moderators":[key.ed25519,key.ed25519]}),
                "Duplicate moderator key",
            ),
        ] {
            wire_error(
                serde_json::from_value::<AuthorityGovPayload>(invalid),
                message,
            );
        }
    }

    #[test]
    fn moderation_payloads_round_trip_to_leaf_discriminants() {
        let (_, _, key) = signer(7);
        let zero = Sha256Digest::ZERO;
        let moderation = [
            json!({"kind":"BanHandleTag","epoch":"2","target_claim_log_seq":"7","target_tag":"3","target_persona_pk_hash":zero,
                "ban_cert_sig":Ed25519SigBytes::from_bytes([0;64]),"reason":"ban"}),
            json!({"kind":"HideObject","epoch":"2","object_kind":"Post","object_id":zero,"reason":"hide"}),
            json!({"kind":"UnhideObject","epoch":"2","object_kind":"Poll","object_id":zero,"reason":"restore"}),
            json!({"kind":"MutePersona","epoch":"2","target_persona_pk":key.ed25519,"target_claim_log_seq":"7","reason":"mute"}),
            json!({"kind":"UnmutePersona","epoch":"2","target_persona_pk":key.ed25519,"target_claim_log_seq":"7","reason":"unmute"}),
            json!({"kind":"SetHandleBadge","epoch":"2","target_claim_log_seq":"7","badge_label":{"Set":"member"}}),
        ];
        for (i, action) in moderation.iter().enumerate() {
            let raw = canonical_json_bytes(action).unwrap();
            let digest = hash(&raw);
            let parsed: ModerationPayload = decode_verified_json_payload(&raw, &digest).unwrap();
            assert_eq!(usize::from(parsed.kind().as_u8()), i);
            assert_eq!(canonical_json_bytes(&parsed).unwrap(), raw);
            let d: DeploymentId = "test".parse().unwrap();
            let verify = |kind, payload_digest| {
                let leaf = StateLeaf::Moderation {
                    header: header(1),
                    epoch: parsed.epoch(),
                    kind,
                    payload_digest,
                    nonce: [0; 16],
                };
                parsed.signing_value(&d, &leaf, parsed.epoch(), ModerationActorRole::Admin)
            };
            verify(parsed.kind(), digest).unwrap();
            let other_kind = if parsed.kind() == ModerationKind::MutePersona {
                ModerationKind::UnmutePersona
            } else {
                ModerationKind::MutePersona
            };
            reject(verify(other_kind, digest), "Moderation kind mismatch");
            reject(
                verify(parsed.kind(), Sha256Digest::ZERO),
                "Moderation payload digest mismatch",
            );
        }
    }

    fn check_open_epoch_wire(open: &Value, wrap: &AdminKeyWrap) {
        for (wraps, message) in [
            (json!([]), "Missing admin key wraps"),
            (json!([wrap, wrap]), "Invalid admin key wrap order"),
        ] {
            let mut invalid = open.clone();
            invalid["admin_key_wraps"] = wraps;
            wire_error(
                serde_json::from_value::<AuthorityGovPayload>(invalid),
                message,
            );
        }
        let record = AuthorityGovRecord {
            nonce: [6; 16],
            expected_auth_seq: AuthSeq::new(0),
            payload: serde_json::from_value(open.clone()).unwrap(),
        };
        let opening = |n| StateLeaf::AuthorityGov {
            header: header(n),
            auth_seq: AuthSeq::new(1),
            kind: AuthorityGovKind::OpenEpoch,
            payload_digest: canonical_json_digest(&record).unwrap(),
            nonce: record.nonce,
        };
        let deployment = "test".parse().unwrap();
        assert!(
            record
                .signing_value(&deployment, &opening(9), record.expected_auth_seq)
                .is_ok()
        );
        reject(
            record.signing_value(&deployment, &opening(10), record.expected_auth_seq),
            "Admission cutoff does not match opening leaf",
        );
        let mut previous = open.clone();
        previous["prev_key_wrap"] = Value::Null;
        assert!(serde_json::from_value::<AuthorityGovPayload>(previous.clone()).is_ok());
        for invalid in ["00".repeat(59), "FF".repeat(60)] {
            previous["prev_key_wrap"] = json!(invalid);
            wire_error(
                serde_json::from_value::<AuthorityGovPayload>(previous.clone()),
                "Invalid typed payload",
            );
        }
        previous.as_object_mut().unwrap().remove("prev_key_wrap");
        wire_error(
            serde_json::from_value::<AuthorityGovPayload>(previous),
            "Invalid typed payload",
        );
    }

    #[test]
    fn quorum_counts_distinct_components_and_checks_surplus_signatures() {
        let (ed1, pq1, key1) = signer(1);
        let key1 = member(key1, 1);
        let (ed2, pq2, key2) = signer(2);
        let key2 = member(key2, 2);
        let set =
            |members, threshold| AdminSetConfig::new(members, threshold, 1, Sha256Digest::ZERO);
        reject(set(vec![], 1), "Empty admin set");
        reject(set(vec![key1.clone()], 0), "Zero admin threshold");
        reject(set(vec![key1.clone()], 2), "Invalid admin quorum threshold");
        let mixed = member(
            HybridPubKey {
                ed25519: key2.signing.ed25519,
                mldsa65: key1.signing.mldsa65.clone(),
            },
            3,
        );
        reject(
            set(vec![key1.clone(), member(key2.signing.clone(), 1)], 1),
            "Duplicate admin KEM key",
        );
        reject(
            set(vec![key1.clone(), mixed.clone()], 1),
            "Duplicate admin ML-DSA key",
        );
        reject(
            set(vec![key2.clone(), mixed], 1),
            "Duplicate admin Ed25519 key",
        );
        let admins = set(vec![key1, key2], 1).unwrap();
        reject(
            admins.verify_bft_threshold(),
            "New admin set requires strict majority",
        );
        let value = json!(["action", "1"]);
        let first = IndexedHybridSig {
            signer_index: 0,
            signature: signature(&ed1, &pq1, &value),
        };
        let second = IndexedHybridSig {
            signer_index: 1,
            signature: signature(&ed2, &pq2, &value),
        };
        let mut cert = AdminQuorumCert {
            signatures: vec![first.clone(), second],
        };
        verify_admin_quorum_cert(&cert, &admins, &value).unwrap();
        cert.signatures[1].signature.ed25519 = first.signature.ed25519;
        reject(
            verify_admin_quorum_cert(&cert, &admins, &value),
            "Invalid Ed25519 signature",
        );
        cert.signatures[1].signature = signature(&ed2, &pq1, &value);
        reject(
            verify_admin_quorum_cert(&cert, &admins, &value),
            "Invalid ML-DSA-65 signature",
        );
        cert.signatures[1] = first;
        reject(
            verify_admin_quorum_cert(&cert, &admins, &value),
            "Duplicate admin signer",
        );
        cert.signatures[1].signer_index = 2;
        reject(
            verify_admin_quorum_cert(&cert, &admins, &value),
            "Unknown admin signer",
        );
        cert.signatures.clear();
        reject(
            verify_admin_quorum_cert(&cert, &admins, &value),
            "Insufficient admin signatures",
        );
    }

    #[test]
    fn zero_nonce_ban_entries_must_decode_as_the_positional_tombstone() {
        let tombstone = BanEntry::tombstone();
        assert_eq!(
            serde_json::from_value::<BanEntry>(json!(tombstone)).unwrap(),
            tombstone
        );
        wire_error(
            serde_json::from_value::<BanEntry>(json!(["0", "0"])),
            "Invalid positional ban tombstone",
        );
    }

    #[test]
    fn witness_aliases_and_thresholds_fail_on_parse() {
        let key = |n| {
            Ed25519PubKeyBytes::from_bytes(
                SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
            )
            .unwrap()
        };
        let a = WitnessEntry {
            name: "one".to_owned(),
            pub_key: key(1),
        };
        let mut b = WitnessEntry {
            name: "two".to_owned(),
            pub_key: key(1),
        };
        let config = |entries: Vec<WitnessEntry>, threshold| {
            serde_json::from_value::<WitnessSetPayload>(
                json!({"threshold_k":threshold,"witnesses":entries}),
            )
        };
        wire_error(
            config(vec![a.clone(), b.clone()], "2"),
            "Duplicate witness public key",
        );
        b.pub_key = key(2);
        assert!(config(vec![a.clone(), b.clone()], "2").is_ok());
        b.name = "two+three".to_owned();
        reject(
            WitnessSetPayload::new(vec![b.clone()], 1),
            "Invalid witness name",
        );
        b.name.clone_from(&a.name);
        wire_error(config(vec![a, b], "1"), "Duplicate witness name");
        wire_error(config(vec![], "1"), "Unreachable witness threshold");
        assert!(config(vec![], "0").is_ok());
        // WitnessSetPayload allows at most MAX_WITNESSES (64), leaving room for 1 Coordinator sig in MAX_NOTE_SIGNATURES (65).
        let witnesses_64: Vec<WitnessEntry> = (0u8..64)
            .map(|i| WitnessEntry {
                name: format!("w{i}"),
                pub_key: key(i.saturating_add(1)),
            })
            .collect();
        assert!(WitnessSetPayload::new(witnesses_64.clone(), 64).is_ok());
        let mut witnesses_65 = witnesses_64;
        witnesses_65.push(WitnessEntry {
            name: "w64".to_owned(),
            pub_key: key(65),
        });
        reject(
            WitnessSetPayload::new(witnesses_65, 64),
            "Too many witnesses",
        );
    }

    fn gov_leaf(record: &AuthorityGovRecord, seq: u64) -> StateLeaf {
        StateLeaf::AuthorityGov {
            header: header(9),
            auth_seq: AuthSeq::new(seq),
            kind: record.payload.kind(),
            payload_digest: canonical_json_digest(record).unwrap(),
            nonce: record.nonce,
        }
    }

    #[test]
    fn recovery_binds_signer_nonce_pending_digest_and_exact_lock_boundary() {
        let d = "test".parse().unwrap();
        let current = AuthSeq::new(8);
        let (ed, pq, root) = signer(1);
        let set =
            AdminSetConfig::new(vec![member(root.clone(), 3)], 1, 1, Sha256Digest::ZERO).unwrap();
        let nonce = [2; 16];
        let value = recovery_propose_sig_preimage(&d, current, &nonce, &set, 100).unwrap();
        let proposal = AuthorityGovRecord {
            nonce,
            expected_auth_seq: current,
            payload: AuthorityGovPayload::RecoveryPropose {
                proposed_admin_set: set.clone(),
                proposed_at_secs: 100,
                recovery_sig: signature(&ed, &pq, &value),
            },
        };
        let leaf = gov_leaf(&proposal, 8);
        for now in [Some(100), Some(400), None] {
            proposal
                .verify_recovery_proposal(&d, &leaf, current, &root, now)
                .unwrap();
        }
        reject(
            proposal.verify_recovery_proposal(&d, &leaf, current, &root, Some(401)),
            "Recovery proposal backdated beyond allowed skew",
        );
        reject(
            proposal.verify_recovery_proposal(&d, &leaf, current, &root, Some(99)),
            "Recovery proposal time mismatch",
        );
        reject(
            proposal.verify_recovery_proposal(
                &d,
                &gov_leaf(&proposal, 9),
                current,
                &root,
                Some(100),
            ),
            "Invalid authority sequence",
        );
        let pending_digest = canonical_json_digest(&proposal).unwrap();
        let cancel = AuthorityGovRecord {
            nonce: [4; 16],
            expected_auth_seq: current,
            payload: AuthorityGovPayload::RecoveryCancel {
                proposal_digest: pending_digest,
                reason: "veto".to_owned().try_into().unwrap(),
            },
        };
        let cancel_leaf = gov_leaf(&cancel, 8);
        let single_veto = IndexedHybridSig {
            signer_index: 0,
            signature: signature(
                &ed,
                &pq,
                &cancel.signing_value(&d, &cancel_leaf, current).unwrap(),
            ),
        };
        cancel
            .verify_recovery_cancel(
                &d,
                &cancel_leaf,
                current,
                pending_digest,
                &set,
                &single_veto,
            )
            .unwrap();
        reject(
            cancel.verify_recovery_cancel(
                &d,
                &cancel_leaf,
                current,
                Sha256Digest::ZERO,
                &set,
                &single_veto,
            ),
            "Recovery proposal mismatch",
        );
    }

    #[test]
    fn recovery_execution_binds_authority_sequence_and_lock() {
        let d = "test".parse().unwrap();
        let current = AuthSeq::new(8);
        let pending_digest = hash(b"pending");
        let execute = AuthorityGovRecord {
            nonce: [5; 16],
            expected_auth_seq: current,
            payload: AuthorityGovPayload::RecoveryExecute {
                executed_at_secs: 150,
                proposal_digest: pending_digest,
                checkpoints: None,
            },
        };
        let mut pending = PendingRecovery {
            proposal_digest: pending_digest,
            propose_seq: LogSeq::new(3),
            proposed_at_secs: 100,
            lock_secs: 50,
            clock: RecoveryClock::Coordinator,
        };
        execute
            .verify_recovery_execute(&d, &gov_leaf(&execute, 9), current, &pending, Some(150))
            .unwrap();
        reject(
            execute.verify_recovery_execute(
                &d,
                &gov_leaf(&execute, 8),
                current,
                &pending,
                Some(150),
            ),
            "Invalid authority sequence",
        );
        pending.lock_secs = 51;
        reject(
            execute.verify_recovery_execute(
                &d,
                &gov_leaf(&execute, 9),
                current,
                &pending,
                Some(150),
            ),
            "Recovery time lock has not elapsed",
        );
    }

    #[test]
    fn poll_seal_binds_verified_ballots_count_and_signature() {
        let d = "test".parse().unwrap();
        let epoch = Epoch::new(1).unwrap();
        let next = Epoch::new(2).unwrap();
        let poll_id = hash(b"poll");
        let v: Value =
            serde_json::from_str(include_str!("../../../../interop/v2/vectors.json")).unwrap();
        let proof = gates::V2Groth16Proof::from_snarkjs_json(&v["gates"][0]["proof"])
            .unwrap()
            .to_proof_bytes();
        let vote = VoteRecord {
            poll_id,
            epoch,
            merkle_root_e_p: Bn254Scalar::from_fr(Fr::from(3)),
            nullifier: Bn254Scalar::from_fr(Fr::from(4)),
            encrypted_choice: vec![1],
            member_proof: proof,
        };
        // This test isolates the seal verifier from the historical vote verifier.
        let verified = |e, votes: &[VoteRecord]| {
            VerifiedPollClose::from_verified_votes(poll_id, epoch, e, votes, |_| Ok(()))
        };
        let votes = [vote.clone()];
        let close = verified(next, &votes).unwrap();
        reject(
            VerifiedPollClose::from_verified_votes(
                hash(b"other poll"),
                epoch,
                next,
                &votes,
                |_| Ok(()),
            ),
            "Vote poll mismatch",
        );
        reject(verified(epoch, &votes), "Poll epoch is still live");
        reject(
            verified(next, &[vote.clone(), vote.clone()]),
            "Unsorted or duplicate vote nullifier",
        );
        reject(
            verified(
                next,
                &[VoteRecord {
                    epoch: next,
                    ..vote.clone()
                }],
            ),
            "Vote epoch mismatch",
        );
        reject(
            VerifiedPollClose::from_verified_votes(poll_id, epoch, next, &votes, |_| {
                Err(Rejection::bad("Unverified vote"))
            }),
            "Unverified vote",
        );
        let (ed, _, key) = signer(7);
        let seq = LogSeq::new(7);
        let seal = |digest, count| StateLeaf::PollSeal {
            header: header(seq.get()),
            epoch,
            poll_id: *poll_id.as_bytes(),
            sorted_votes_digest: digest,
            vote_count: count,
            coord_sig: Ed25519SigBytes::from_hex(&sign_value(
                &ed,
                &crypto::poll_seal_sig_preimage(&d, seq, *poll_id.as_bytes(), epoch, count, digest),
            ))
            .unwrap(),
        };
        let bytes = canonical_json_bytes(&votes).unwrap();
        let leaf = seal(hash(&bytes), 1);
        assert_eq!(
            PollSealBlob::decode_verified(&bytes, &d, &leaf, &key.ed25519, &close)
                .unwrap()
                .sorted_votes
                .len(),
            1
        );
        reject(
            PollSealBlob::decode_verified(&bytes, &d, &seal(hash(&bytes), 2), &key.ed25519, &close),
            "Sealed voter count mismatch",
        );
        let stuffed = canonical_json_bytes(&[VoteRecord {
            encrypted_choice: vec![9],
            ..vote.clone()
        }])
        .unwrap();
        reject(
            PollSealBlob::decode_verified(
                &stuffed,
                &d,
                &seal(hash(&stuffed), 1),
                &key.ed25519,
                &close,
            ),
            "Sealed votes differ from verified votes",
        );

        // Max encrypted_choice boundary (256 accepted, 257 rejected) and worst-case JSON size invariant.
        let max_choice_vote = VoteRecord {
            encrypted_choice: vec![0xaa; MAX_VOTE_ENCRYPTED_CHOICE_BYTES],
            ..vote.clone()
        };
        assert!(
            canonical_json_bytes(&max_choice_vote).unwrap().len() <= MAX_VOTE_RECORD_JSON_BYTES
        );
        verified(next, &[max_choice_vote]).unwrap();
        let over_choice_vote = VoteRecord {
            encrypted_choice: vec![0xaa; MAX_VOTE_ENCRYPTED_CHOICE_BYTES + 1],
            ..vote.clone()
        };
        reject(
            verified(next, &[over_choice_vote]),
            "Encrypted choice exceeds limit",
        );

        // PollSeal vote count limit (> MAX_POLL_SEAL_VOTES) and byte limit (> MAX_POLL_SEAL_BLOB_BYTES).
        let over_vote_count = u32::try_from(MAX_POLL_SEAL_VOTES + 1).unwrap();
        reject(
            PollSealBlob::decode_verified(
                &bytes,
                &d,
                &seal(hash(&bytes), over_vote_count),
                &key.ed25519,
                &close,
            ),
            "Poll seal vote count exceeds limit",
        );
        let over_votes: Vec<VoteRecord> = (0..=MAX_POLL_SEAL_VOTES)
            .map(|i| VoteRecord {
                nullifier: Bn254Scalar::from_fr(Fr::from(u64::try_from(i).unwrap() + 1)),
                ..vote.clone()
            })
            .collect();
        reject(
            verified(next, &over_votes),
            "Poll seal vote count exceeds limit",
        );
    }

    #[test]
    fn recovery_requires_the_two_pinned_witnessed_prefixes() {
        use crate::v2::tlog::{
            CheckpointBody, SignedNote, format_signed_note, sign_checkpoint_ed25519,
            sign_cosignature_v1,
        };
        let (coord, _, coord_pk) = signer(3);
        let (wit, _, wit_pk) = signer(4);
        let witnesses = WitnessSetPayload::new(
            vec![WitnessEntry {
                name: "wit".to_owned(),
                pub_key: wit_pk.ed25519,
            }],
            1,
        )
        .unwrap();
        let body = |n| CheckpointBody {
            origin: "test".to_owned(),
            tree_size: n,
            root_hash: hash(&n.to_be_bytes()),
        };
        let note = |body: &CheckpointBody, timestamp| {
            format_signed_note(&SignedNote {
                body: body.format_body(),
                signatures: vec![
                    sign_checkpoint_ed25519("test", &coord, body),
                    sign_cosignature_v1("wit", &wit, timestamp, body),
                ],
            })
        };
        let start = body(4);
        let end = body(9);
        let pending = PendingRecovery {
            proposal_digest: hash(b"proposal"),
            propose_seq: LogSeq::new(3),
            proposed_at_secs: 100,
            lock_secs: 50,
            clock: RecoveryClock::Witnessed {
                coordinator: &coord_pk.ed25519,
                witnesses: &witnesses,
                covering_proposal: &start,
                before_execution: &end,
            },
        };
        let d = "test".parse().unwrap();
        let current = AuthSeq::new(6);
        let record = |checkpoints| AuthorityGovRecord {
            nonce: [0; 16],
            expected_auth_seq: current,
            payload: AuthorityGovPayload::RecoveryExecute {
                proposal_digest: pending.proposal_digest,
                executed_at_secs: 200,
                checkpoints,
            },
        };
        let verify = |action: AuthorityGovRecord| {
            action.verify_recovery_execute(&d, &gov_leaf(&action, 7), current, &pending, Some(200))
        };
        let notes = |end: &CheckpointBody, time| {
            Some(RecoveryCheckpoints {
                covering_proposal: note(&start, 101),
                before_execution: note(end, time),
            })
        };
        verify(record(notes(&end, 151))).unwrap();
        assert_eq!(
            verify(record(notes(&end, 150))),
            Err(Rejection::bad("Recovery time lock has not elapsed"))
        );
        assert_eq!(
            verify(record(notes(&body(8), 155))),
            Err(Rejection::bad("Recovery checkpoint prefix mismatch"))
        );
        assert_eq!(
            verify(record(None)),
            Err(Rejection::bad("Incorrect recovery clock evidence"))
        );
    }

    #[test]
    fn recovery_checkpoint_order_and_origin_guards() {
        use crate::v2::tlog::CheckpointBody;
        let current = AuthSeq::new(6);
        let (_, _, coordinator) = signer(3);
        let witnesses = WitnessSetPayload::new(
            vec![WitnessEntry {
                name: "w".into(),
                pub_key: signer(4).2.ed25519,
            }],
            1,
        )
        .unwrap();
        let digest = hash(b"proposal");
        let action = AuthorityGovRecord {
            nonce: [0; 16],
            expected_auth_seq: current,
            payload: AuthorityGovPayload::RecoveryExecute {
                proposal_digest: digest,
                executed_at_secs: 200,
                checkpoints: Some(RecoveryCheckpoints {
                    covering_proposal: String::new(),
                    before_execution: String::new(),
                }),
            },
        };
        let leaf = gov_leaf(&action, 7);
        let body = |tree_size, origin: &str| CheckpointBody {
            tree_size,
            root_hash: hash(b"prefix"),
            origin: origin.into(),
        };
        for (proposal, start, end, origin, message) in [
            (9, 10, 9, "old", "Execution precedes recovery proposal"),
            (10, 11, 9, "old", "Execution precedes recovery proposal"),
            (
                3,
                3,
                9,
                "old",
                "Checkpoint does not cover recovery proposal",
            ),
            (
                3,
                10,
                9,
                "old",
                "Checkpoint does not cover recovery proposal",
            ),
            (
                3,
                4,
                8,
                "old",
                "Checkpoint does not precede recovery execution",
            ),
            (3, 4, 9, "new", "Recovery checkpoint origin mismatch"),
        ] {
            let pending = PendingRecovery {
                proposal_digest: digest,
                propose_seq: LogSeq::new(proposal),
                proposed_at_secs: 100,
                lock_secs: 50,
                clock: RecoveryClock::Witnessed {
                    coordinator: &coordinator.ed25519,
                    witnesses: &witnesses,
                    covering_proposal: &body(start, "old"),
                    before_execution: &body(end, origin),
                },
            };
            assert_eq!(
                action.verify_recovery_execute(
                    &"test".parse().unwrap(),
                    &leaf,
                    current,
                    &pending,
                    Some(200)
                ),
                Err(Rejection::bad(message))
            );
        }
    }

    #[test]
    fn proof_companions_reconstruct_interop_gate_inputs_and_reject_substitution() {
        let v: Value =
            serde_json::from_str(include_str!("../../../../interop/v2/vectors.json")).unwrap();
        let d = v["inputs"]["deployment"].as_str().unwrap().parse().unwrap();
        let epoch = Epoch::new(v["inputs"]["epoch"].as_u64().unwrap()).unwrap();
        let scalar = |field: &str| serde_json::from_value(v["keys"][field].clone()).unwrap();
        let bans: Vec<BanEntry> = serde_json::from_value(v["bans"][2]["entries"].clone()).unwrap();
        let (_, tail) = crypto::pack_ban_chunks(&bans);
        let proof = |i: usize| {
            gates::V2Groth16Proof::from_snarkjs_json(&v["gates"][i]["proof"])
                .unwrap()
                .to_proof_bytes()
        };
        let chunk = BanChunkBlob {
            chunk_index: 1,
            entries: tail[0],
            proof: proof(3),
        };
        let record = JoinProofRecord {
            commitment_c: scalar("commitment"),
            r_root: scalar("directoryRoot"),
            link_tag_l: scalar("joinL"),
            ban_list_digest: crypto::ban_list_digest(&bans),
            proof: proof(0),
            ban_chunks: vec![chunk.clone()],
        };
        let inputs = record.to_join_gate_inputs(epoch, &d, &bans).unwrap();
        let vk = |name: &str| gates::parse_snarkjs_vkey(&v["vkeys"][name]).unwrap();
        assert!(gates::verify_join_gate(
            ProofSystem::Bn254Groth16,
            &vk("join_gate"),
            &record.proof,
            &inputs
        ));
        let tail_inputs = chunk
            .to_ban_chunk_inputs(&d, record.link_tag_l, 1, &tail[0])
            .unwrap();
        assert!(gates::verify_ban_chunk_gate(
            ProofSystem::Bn254Groth16,
            &vk("ban_chunk_gate"),
            &chunk.proof,
            &tail_inputs
        ));
        reject(
            record.to_join_gate_inputs(epoch, &d, &bans[1..]),
            "Join ban list digest mismatch",
        );
        let zero_index = BanChunkBlob {
            chunk_index: 0,
            ..chunk.clone()
        };
        reject(
            zero_index.to_ban_chunk_inputs(&d, record.link_tag_l, 0, &tail[0]),
            "Invalid ban chunk position",
        );
        let zero_root = JoinProofRecord {
            r_root: Bn254Scalar::ZERO,
            ..record.clone()
        };
        reject(
            zero_root.to_join_gate_inputs(epoch, &d, &bans),
            "Zero join root",
        );
        check_claim_inputs(&v, &d, epoch, &bans, chunk);
        for (invalid, message) in [
            (json!([]), "Empty enrollment seal"),
            (json!([record, record]), "Repeated enrollment link tag"),
            (
                json!({"epoch":epoch,"records":[record]}),
                "Invalid enrollment records",
            ),
        ] {
            reject(decode_value::<EnrollmentSealBlob>(&invalid), message);
        }
        let mut invalid = json!([record]);
        invalid[0]["r_root"] = json!("0");
        reject(
            decode_value::<EnrollmentSealBlob>(&invalid),
            "Zero join root",
        );
        assert_eq!(
            canonical_json_digest(&vec![&record]).unwrap(),
            canonical_json_digest(&EnrollmentSealBlob(vec![record.clone()])).unwrap()
        );
        let seal = EnrollmentSealBlob(vec![record.clone()]);
        let bytes = canonical_json_bytes(&seal).unwrap();
        let parsed: EnrollmentSealBlob =
            decode_verified_json_payload(&bytes, &hash(&bytes)).unwrap();
        assert_eq!(parsed.records()[0].proof, seal.records()[0].proof);

        // Canonical EnrollmentSeal batch cap & deterministic multi-seal partitioning.
        let make_records = |count: usize| -> Vec<JoinProofRecord> {
            (0..count)
                .map(|i| {
                    let n = u64::try_from(i).unwrap() + 1;
                    JoinProofRecord {
                        commitment_c: Bn254Scalar::from_fr(Fr::from(n)),
                        link_tag_l: Bn254Scalar::from_fr(Fr::from(n + 1_000_000)),
                        ..record.clone()
                    }
                })
                .collect()
        };
        let oversized = EnrollmentSealBlob(make_records(MAX_ENROLLMENT_SEAL_RECORDS + 1));
        let oversized_bytes = canonical_json_bytes(&oversized).unwrap();
        reject(
            decode_verified_json_payload::<EnrollmentSealBlob>(
                &oversized_bytes,
                &hash(&oversized_bytes),
            ),
            "Enrollment seal batch exceeds limit",
        );

        let split =
            partition_enrollment_seal_batches(make_records(MAX_ENROLLMENT_SEAL_RECORDS + 1))
                .unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].records().len(), MAX_ENROLLMENT_SEAL_RECORDS);
        assert_eq!(split[1].records().len(), 1);
        for batch in &split {
            let raw = canonical_json_bytes(batch).unwrap();
            assert!(raw.len() <= MAX_ENROLLMENT_SEAL_BLOB_BYTES);
            let roundtrip: EnrollmentSealBlob =
                decode_verified_json_payload(&raw, &hash(&raw)).unwrap();
            assert_eq!(roundtrip.records().len(), batch.records().len());
        }

        let sample = make_records(5);
        let sample_len = canonical_json_bytes(&sample[0]).unwrap().len();
        let by_bytes = partition_enrollment_seal_batches_with_limits(
            sample,
            MAX_ENROLLMENT_SEAL_RECORDS,
            2 + 2 * sample_len + 1,
        )
        .unwrap();
        assert_eq!(
            by_bytes
                .iter()
                .map(|b| b.records().len())
                .collect::<Vec<_>>(),
            vec![2, 2, 1]
        );
        reject(
            partition_enrollment_seal_batches_with_limits(
                make_records(1),
                MAX_ENROLLMENT_SEAL_RECORDS,
                sample_len,
            ),
            "Enrollment seal blob exceeds byte limit",
        );
        reject(
            partition_enrollment_seal_batches(Vec::new()),
            "Empty enrollment seal",
        );
        reject(
            partition_enrollment_seal_batches_with_limits(
                make_records(1),
                MAX_ENROLLMENT_SEAL_RECORDS + 1,
                MAX_ENROLLMENT_SEAL_BLOB_BYTES,
            ),
            "Invalid enrollment seal record limit",
        );
        reject(
            partition_enrollment_seal_batches_with_limits(
                make_records(1),
                1,
                MAX_ENROLLMENT_SEAL_BLOB_BYTES + 1,
            ),
            "Invalid enrollment seal byte limit",
        );
    }

    fn check_claim_inputs(
        v: &Value,
        d: &DeploymentId,
        epoch: Epoch,
        bans: &[BanEntry],
        chunk: BanChunkBlob,
    ) {
        let (head, _) = crypto::pack_ban_chunks(bans);
        let signals: Vec<Bn254Scalar> =
            serde_json::from_value(v["gates"][1]["publicSignals"].clone()).unwrap();
        let kem_pub_e = XWingPublicKey(Box::new(
            decode_base64(v["keys"]["kemPub"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ));
        let wrap_owner_pk_e: Ed25519PubKeyBytes =
            serde_json::from_value(v["keys"]["ownerPk"].clone()).unwrap();
        let claim = PersonaClaimProofBlob {
            kem_pub_e: Some(kem_pub_e),
            wrap_owner_pk_e: Some(wrap_owner_pk_e),
            proof: gates::V2Groth16Proof::from_snarkjs_json(&v["gates"][1]["proof"])
                .unwrap()
                .to_proof_bytes(),
            ban_chunks: vec![chunk],
            claim_gate_inputs: ClaimGatePublicInputs {
                d_hash: signals[0],
                epoch: signals[1],
                slot: signals[2],
                merkle_root_e: signals[3],
                tag_nonce: signals[4],
                persona_tag: signals[5],
                persona_pk_field: signals[6],
                kem_pub_field: signals[7],
                nullifier: signals[8],
                link_tag_l: signals[9],
                packed_tag_nonce: head.map(|b| b.tag_nonce),
                banned_tag: head.map(|b| b.banned_tag),
            },
        };
        let mut leaf = StateLeaf::PersonaClaim {
            header: header(3),
            epoch,
            slot: PersonaSlot::Primary,
            persona_pk: serde_json::from_value(v["keys"]["personaPk"].clone()).unwrap(),
            tag_nonce: signals[4],
            persona_tag: signals[5],
            kem_pub_field: signals[7],
            nullifier: signals[8],
            link_tag_l: signals[9],
            merkle_root_e: signals[3],
            claim_proof_digest: canonical_json_digest(&claim).unwrap(),
            persona_sig: Ed25519SigBytes::from_bytes([0; 64]),
        };
        claim.claim_sig_inputs(d, &leaf, bans).unwrap();
        let mut bad_claim = claim.clone();
        bad_claim.kem_pub_e = None;
        reject(
            bad_claim.validate(),
            "Invalid wrap target keys for persona slot",
        );
        if let StateLeaf::PersonaClaim { persona_tag, .. } = &mut leaf {
            *persona_tag = Bn254Scalar::ZERO;
        }
        reject(
            claim.claim_sig_inputs(d, &leaf, bans),
            "Claim public inputs mismatch",
        );
    }

    #[test]
    fn wrap_preimages_bind_recipient_record_and_admin_freshness() {
        let d = "test".parse().unwrap();
        let epoch = Epoch::new(2).unwrap();
        let kem_field = Bn254Scalar::from_decimal("71").unwrap();
        let scope_scalar = wrap_batch_scope_scalar(&d, epoch, 15).unwrap();
        assert!(!scope_scalar.is_zero());
        reject(
            wrap_batch_scope_scalar(&d, epoch, 16),
            "Wrap batch slot out of range",
        );
        let commit = epoch_key_commit_e(&d, epoch, &[7; 32]);
        assert_ne!(commit, epoch_key_commit_e(&d, epoch, &[8; 32]));
        let wrap_rec = WrapRecord {
            epoch,
            claim_seq: LogSeq::new(3),
            kem_pub_field: kem_field,
            wrapper_role: WrapperRole::Admin,
            xwing_ct: XWingCiphertext(Box::new([9; 1120])),
            aead_nonce: [1; 12],
            wrapped_board_key: [2; 48],
        };
        let (ed, pq, owner) = signer(1);
        let wrap_digest = wrap_record_digest(&wrap_rec).unwrap();
        let deletion = wrap_delete_sig_preimage(
            &d,
            epoch,
            wrap_rec.claim_seq,
            wrap_rec.kem_pub_field,
            &wrap_digest,
        );
        assert_eq!(
            deletion,
            json!([
                "proxeny-wrap-delete-v2",
                d.as_str(),
                epoch,
                "3",
                kem_field,
                wrap_digest
            ])
        );
        let mut delete = WrapDeletePayload {
            epoch,
            claim_seq: wrap_rec.claim_seq,
            kem_pub_field: wrap_rec.kem_pub_field,
            wrap_digest,
            owner_sig: Ed25519SigBytes::from_hex(&sign_value(&ed, &deletion)).unwrap(),
        };
        delete.verify(&d, &owner.ed25519).unwrap();
        delete.wrap_digest = Sha256Digest::ZERO;
        reject(
            delete.verify(&d, &owner.ed25519),
            "Invalid Ed25519 signature",
        );
        check_admin_batch_wire(&d, epoch, wrap_rec, &ed, &pq);
    }

    fn check_admin_batch_wire(
        d: &DeploymentId,
        epoch: Epoch,
        wrap_rec: WrapRecord,
        ed: &SigningKey,
        pq: &Mldsa65SigningKey,
    ) {
        let admin_kem = XWingPublicKey(Box::new([7; 1216]));
        assert_eq!(
            admin_key_wrap_aad(d, epoch, 3, &admin_kem),
            canonical(&json!([
                "proxeny-admin-key-wrap-aad-v2",
                d.as_str(),
                epoch,
                "3",
                encode_base64(&[7; 1216])
            ]))
        );
        let auth_seq = AuthSeq::new(5);
        let batch_nonce = [6; 16];
        let records = vec![wrap_rec];
        let digest = canonical_json_digest(&records).unwrap();
        let preimage = admin_wrap_batch_sig_preimage(d, epoch, auth_seq, &batch_nonce, &digest);
        assert_eq!(
            preimage,
            json!([
                "proxeny-admin-wrap-batch-v2",
                d.as_str(),
                epoch,
                "5",
                "06".repeat(16),
                digest
            ])
        );
        let batch = WrapBatchBlob {
            epoch,
            records,
            auth: WrapBatchAuth::Admin {
                auth_seq,
                batch_nonce,
                signer: IndexedHybridSig {
                    signer_index: 0,
                    signature: signature(ed, pq, &preimage),
                },
            },
        };
        let batch_bytes = canonical_json_bytes(&batch).unwrap();
        let batch_parsed = WrapBatchBlob::from_canonical_bytes(&batch_bytes).unwrap();
        let mut padded = batch_bytes;
        padded.push(b' ');
        reject(
            WrapBatchBlob::from_canonical_bytes(&padded),
            "Noncanonical JSON payload",
        );
        let mut missing = json!(batch);
        missing["auth"]
            .as_object_mut()
            .unwrap()
            .remove("batch_nonce");
        reject(
            decode_value::<WrapBatchBlob>(&missing),
            "Invalid typed payload",
        );
        assert_eq!(batch_parsed.records.len(), 1);
    }

    #[test]
    fn member_wrap_cap_counts_recipient_records() {
        let epoch = Epoch::new(2).unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../../../../interop/v2/vectors.json")).unwrap();
        let proof = gates::V2Groth16Proof::from_snarkjs_json(&vectors["gates"][0]["proof"])
            .unwrap()
            .to_proof_bytes();
        let root = Bn254Scalar::from_decimal("3").unwrap();
        let record = WrapRecord {
            epoch,
            claim_seq: LogSeq::new(3),
            kem_pub_field: root,
            wrapper_role: WrapperRole::Member,
            xwing_ct: XWingCiphertext(Box::new([9; 1120])),
            aead_nonce: [1; 12],
            wrapped_board_key: [2; 48],
        };
        let mut peer = WrapBatchBlob {
            epoch,
            records: vec![record],
            auth: WrapBatchAuth::Member {
                batch_slot: 15,
                merkle_root_e: root,
                nullifier: Bn254Scalar::from_decimal("8").unwrap(),
                member_proof: proof,
            },
        };
        for index in 1..MAX_WRAPS_PER_OPEN {
            let mut record = peer.records[0].clone();
            record.claim_seq = LogSeq::new(u64::from(index) + 3);
            peer.records.push(record);
        }
        assert!(WrapBatchBlob::from_canonical_bytes(&canonical_json_bytes(&peer).unwrap()).is_ok());
        let mut extra = peer.records[0].clone();
        extra.claim_seq = LogSeq::new(99);
        peer.records.push(extra);
        assert_eq!(
            WrapBatchBlob::from_canonical_bytes(&canonical_json_bytes(&peer).unwrap()).map(|_| ()),
            Err(Rejection::bad("Too many member wrap records"))
        );
    }
}
