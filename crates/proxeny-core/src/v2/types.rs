use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

use super::crypto::{ban_sentinel, is_valid_v2_ed25519_point};
use crate::{
    Rejection,
    crypto::{decimal_less_than, unhex},
};

pub const SCALAR_FIELD: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/// Hard wire-layer ceiling on opaque proof bytes before proof-system-specific decoding.
pub const MAX_WIRE_PROOF_BYTES: usize = 512 * 1024;

/// Active zero-knowledge proof system pinned in genesis.
/// Match exhaustively so adding future backends (e.g. BLS12-381 Groth16 or Halo2-IPA)
/// forces every verifier and framing bound to handle them explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofSystem {
    Bn254Groth16,
}

impl ProofSystem {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bn254Groth16 => "bn254-groth16",
        }
    }

    #[must_use]
    pub const fn max_proof_bytes(self) -> usize {
        match self {
            Self::Bn254Groth16 => 256,
        }
    }

    #[must_use]
    pub const fn max_proof_base64_len(self) -> usize {
        self.max_proof_bytes().div_ceil(3) * 4
    }
}

/// Length-agnostic, non-empty proof payload carried on the wire.
/// Decoded into concrete proof structures only inside the active `ProofSystem` verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofBytes(Vec<u8>);

impl ProofBytes {
    /// # Errors
    /// Rejects empty proof payloads and payloads exceeding `MAX_WIRE_PROOF_BYTES`.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Rejection> {
        if bytes.is_empty() {
            return Err(Rejection::bad("Empty proof bytes"));
        }
        if bytes.len() > MAX_WIRE_PROOF_BYTES {
            return Err(Rejection::bad("Proof bytes exceed wire limit"));
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::from_bytes(Sha256::digest(&self.0).into())
    }
}

const BN254_R: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Epoch(u64);

impl Epoch {
    pub const fn new(value: u64) -> Result<Self, Rejection> {
        if value == 0 || value > 9_007_199_254_740_991 {
            return Err(Rejection::bad("Invalid epoch"));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

macro_rules! sequence {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(u64);

        impl $name {
            #[must_use]
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }

            #[must_use]
            pub const fn next(self) -> Option<Self> {
                match self.0.checked_add(1) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }
        }
    };
}

sequence!(LogSeq);
sequence!(AuthSeq);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    pub const ZERO: Self = Self([0; 32]);

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(value: &str) -> Result<Self, Rejection> {
        unhex(value)
            .map(Self)
            .ok_or(Rejection::bad("Invalid SHA-256 digest"))
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroSha256(Sha256Digest);

impl NonZeroSha256 {
    pub fn new(digest: Sha256Digest) -> Result<Self, Rejection> {
        if digest == Sha256Digest::ZERO {
            return Err(Rejection::bad("Expected nonzero SHA-256 digest"));
        }
        Ok(Self(digest))
    }

    pub fn from_hex(value: &str) -> Result<Self, Rejection> {
        Self::new(Sha256Digest::from_hex(value)?)
    }

    #[must_use]
    pub const fn as_digest(&self) -> &Sha256Digest {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        self.0.to_hex()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Handle(String);

impl Handle {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        let trimmed = raw.trim_ascii();
        if !(3..=24).contains(&trimmed.len()) {
            return Err(Rejection::bad("Invalid handle length"));
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Rejection::bad("Invalid handle character"));
        }
        if trimmed.starts_with('-') || trimmed.ends_with('-') {
            return Err(Rejection::bad("Invalid handle boundary"));
        }
        if trimmed.contains("--") {
            return Err(Rejection::bad("Repeated handle hyphen"));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254Scalar([u8; 32]);

impl Bn254Scalar {
    pub const ZERO: Self = Self([0; 32]);

    pub fn from_be_bytes(bytes: [u8; 32]) -> Result<Self, Rejection> {
        if bytes >= BN254_R {
            return Err(Rejection::bad("Invalid BN254 scalar"));
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn from_fr(value: Fr) -> Self {
        Self(
            value
                .into_bigint()
                .to_bytes_be()
                .try_into()
                .expect("four 64-bit limbs"),
        )
    }

    #[must_use]
    pub fn to_fr(&self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.0)
    }

    pub fn from_decimal(value: &str) -> Result<Self, Rejection> {
        if !decimal_less_than(value, SCALAR_FIELD) {
            return Err(Rejection::bad("Invalid BN254 scalar"));
        }
        value
            .parse::<Fr>()
            .map(Self::from_fr)
            .map_err(|_| Rejection::bad("Invalid BN254 scalar"))
    }

    #[must_use]
    pub fn to_decimal(&self) -> String {
        self.to_fr().into_bigint().to_string()
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519PubKeyBytes([u8; 32]);

impl Ed25519PubKeyBytes {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Rejection> {
        if !is_valid_v2_ed25519_point(bytes) {
            return Err(Rejection::bad("Invalid Ed25519 public key"));
        }
        Ok(Self(bytes))
    }

    pub fn from_hex(value: &str) -> Result<Self, Rejection> {
        Self::from_bytes(unhex(value).ok_or(Rejection::bad("Invalid Ed25519 public key"))?)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519SigBytes([u8; 64]);

impl Ed25519SigBytes {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(value: &str) -> Result<Self, Rejection> {
        unhex(value)
            .map(Self)
            .ok_or(Rejection::bad("Invalid Ed25519 signature encoding"))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BanEntry {
    pub tag_nonce: Bn254Scalar,
    pub banned_tag: Bn254Scalar,
}

impl BanEntry {
    #[must_use]
    pub fn tombstone() -> Self {
        Self {
            tag_nonce: Bn254Scalar::ZERO,
            banned_tag: Bn254Scalar::from_fr(ban_sentinel()),
        }
    }
}

macro_rules! wire_enum {
    ($name:ident, $error:literal; $($variant:ident = $value:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum $name {
            $($variant = $value),+
        }

        impl $name {
            #[must_use]
            pub const fn as_u8(self) -> u8 {
                self as u8
            }
        }

        impl TryFrom<u8> for $name {
            type Error = Rejection;

            fn try_from(value: u8) -> Result<Self, Rejection> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(Rejection::bad($error)),
                }
            }
        }
    };
}

wire_enum!(PersonaSlot, "Invalid persona slot"; Primary = 0, Secondary = 1);
wire_enum!(AdmitKind, "Invalid admission kind"; InviteClaim = 0, DirectQr = 1, BearerInvite = 2);
wire_enum!(AuthorityGovKind, "Invalid authority governance kind";
    SetAdminSet = 0,
    SetModeratorRoster = 1,
    SetPolicy = 2,
    OpenEpoch = 3,
    RevokeBan = 4,
    RevokeMember = 5,
    UnrevokeMember = 6,
    SetTransport = 7,
    SetWitnesses = 8,
    SetRecoveryRoot = 9,
    SetCheckpointKey = 10,
    RecoveryPropose = 11,
    RecoveryCancel = 12,
    RecoveryExecute = 13,
);
wire_enum!(ModerationKind, "Invalid moderation kind";
    BanHandleTag = 0,
    HideObject = 1,
    UnhideObject = 2,
    MutePersona = 3,
    UnmutePersona = 4,
    SetHandleBadge = 5,
);
wire_enum!(StateLeafClass, "Invalid state leaf class";
    AuthorityGov = 0,
    Moderation = 1,
    Admission = 2,
    EnrollmentSeal = 3,
    PersonaClaim = 4,
    PersonaName = 5,
    ModAccept = 6,
    GatewayConfig = 7,
    PollSeal = 8,
    EpochActivate = 9,
);

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::{
        AdmitKind, AuthSeq, AuthorityGovKind, BN254_R, BanEntry, Bn254Scalar, Ed25519PubKeyBytes,
        Ed25519SigBytes, Epoch, LogSeq, MAX_WIRE_PROOF_BYTES, ModerationKind, PersonaSlot,
        ProofBytes, ProofSystem, SCALAR_FIELD as FIELD, Sha256Digest, StateLeafClass,
    };

    #[test]
    fn proof_system_and_proof_bytes_enforce_wire_bounds() {
        assert_eq!(ProofSystem::Bn254Groth16.as_str(), "bn254-groth16");
        assert_eq!(ProofSystem::Bn254Groth16.max_proof_bytes(), 256);
        assert_eq!(ProofSystem::Bn254Groth16.max_proof_base64_len(), 344);
        assert_eq!(
            serde_json::from_str::<ProofSystem>(r#""bn254-groth16""#).unwrap(),
            ProofSystem::Bn254Groth16
        );
        assert!(serde_json::from_str::<ProofSystem>(r#""unknown-system""#).is_err());

        assert_eq!(
            ProofBytes::from_bytes(Vec::new()),
            Err(crate::Rejection::bad("Empty proof bytes"))
        );
        assert_eq!(
            ProofBytes::from_bytes(vec![1; MAX_WIRE_PROOF_BYTES + 1]),
            Err(crate::Rejection::bad("Proof bytes exceed wire limit"))
        );
        let ok = ProofBytes::from_bytes(vec![0xab; 4]).unwrap();
        assert_eq!(ok.len(), 4);
        assert!(!ok.is_empty());
        assert_ne!(ok.digest(), Sha256Digest::ZERO);
    }

    #[test]
    fn handle_normalization_and_boundaries() {
        for valid in ["owner", "alice-42", "ab1", &"a".repeat(24)] {
            assert_eq!(super::Handle::parse(valid).unwrap().as_str(), valid);
        }
        assert_eq!(
            super::Handle::parse(" \tOwNeR\r\n").unwrap().as_str(),
            "owner"
        );
        for invalid in [
            "@owner",
            "a--b",
            "-alice",
            "alice-",
            "ab",
            &"x".repeat(25),
            "\u{feff}owner",
            "owner\u{200b}",
            "оwner",
            "",
            "own\ter",
            "\u{a0}owner",
            "ow😀ner",
        ] {
            assert!(super::Handle::parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn nonzero_digest_rejects_the_reserved_value() {
        assert!(super::NonZeroSha256::from_hex(&"00".repeat(32)).is_err());
        let hex = "01".repeat(32);
        let digest = super::NonZeroSha256::from_hex(&hex).unwrap();
        assert_eq!(digest.to_hex(), hex);
        assert_eq!(digest.as_digest(), &Sha256Digest::from_hex(&hex).unwrap());
    }

    #[test]
    fn epoch_range_and_full_width_sequences() {
        let max_epoch = 9_007_199_254_740_991;
        assert_eq!(Epoch::new(1).unwrap().get(), 1);
        assert_eq!(Epoch::new(max_epoch).unwrap().get(), max_epoch);
        for invalid in [0, max_epoch + 1, u64::MAX] {
            assert!(Epoch::new(invalid).is_err());
        }
        assert_eq!(LogSeq::new(0).next(), Some(LogSeq::new(1)));
        assert_eq!(LogSeq::new(u64::MAX - 1).next().unwrap().get(), u64::MAX);
        assert_eq!(LogSeq::new(u64::MAX).next(), None);
        assert_eq!(AuthSeq::new(0).next(), Some(AuthSeq::new(1)));
        assert_eq!(AuthSeq::new(u64::MAX - 1).next().unwrap().get(), u64::MAX);
        assert_eq!(AuthSeq::new(u64::MAX).next(), None);
    }

    #[test]
    fn scalar_decoders_reject_noncanonical_values() {
        let max_decimal =
            "21888242871839275222246405745257275088548364400416034343698204186575808495616";
        let mut max_bytes = BN254_R;
        max_bytes[31] = 0;
        let max = Bn254Scalar::from_be_bytes(max_bytes).unwrap();
        assert_eq!(max, Bn254Scalar::from_decimal(max_decimal).unwrap());
        assert_eq!(max.to_decimal(), max_decimal);
        assert_eq!(Bn254Scalar::from_fr(max.to_fr()), max);
        assert_eq!(Bn254Scalar::from_decimal("0").unwrap(), Bn254Scalar::ZERO);
        assert!(Bn254Scalar::ZERO.is_zero());
        assert!(!max.is_zero());
        assert_eq!(Bn254Scalar::ZERO.to_decimal(), "0");
        for invalid in [BN254_R, [0xff; 32]] {
            assert!(Bn254Scalar::from_be_bytes(invalid).is_err());
        }
        for invalid in [FIELD, "", "00", "0123", "+1", "-1", " 1", "1 ", "１", "1e2"] {
            assert!(Bn254Scalar::from_decimal(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn strict_hex_and_public_key_parsing() {
        let digest_hex = "ab".repeat(32);
        let digest = Sha256Digest::from_hex(&digest_hex).unwrap();
        assert_eq!(digest.as_bytes(), &[0xab; 32]);
        assert_eq!(digest.to_hex(), digest_hex);
        assert!(Sha256Digest::from_hex(&digest_hex.to_uppercase()).is_err());
        assert!(Sha256Digest::from_hex(&digest_hex[2..]).is_err());

        let sig_hex = "42".repeat(64);
        assert_eq!(
            Ed25519SigBytes::from_hex(&sig_hex).unwrap().to_hex(),
            sig_hex
        );
        assert!(Ed25519SigBytes::from_hex(&sig_hex[2..]).is_err());
        let public = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let public = Ed25519PubKeyBytes::from_bytes(public).unwrap();
        assert_eq!(
            Ed25519PubKeyBytes::from_hex(&public.to_hex()).unwrap(),
            public
        );
        assert!(Ed25519PubKeyBytes::from_bytes([0; 32]).is_err());
        assert!(Ed25519PubKeyBytes::from_hex(&"ff".repeat(32)).is_err());

        let tombstone = BanEntry::tombstone();
        assert!(tombstone.tag_nonce.is_zero());
        assert_eq!(
            tombstone.banned_tag.to_decimal(),
            "7152344586261298320427254406339312540905051328760594631413850464328505460311"
        );
    }

    #[test]
    fn wire_discriminants_are_exhaustive() {
        for byte in 0..=u8::MAX {
            assert_eq!(
                PersonaSlot::try_from(byte).ok().map(PersonaSlot::as_u8),
                (byte < 2).then_some(byte)
            );
            assert_eq!(
                AdmitKind::try_from(byte).ok().map(AdmitKind::as_u8),
                (byte < 3).then_some(byte)
            );
            assert_eq!(
                AuthorityGovKind::try_from(byte)
                    .ok()
                    .map(AuthorityGovKind::as_u8),
                (byte < 14).then_some(byte)
            );
            assert_eq!(
                ModerationKind::try_from(byte)
                    .ok()
                    .map(ModerationKind::as_u8),
                (byte < 6).then_some(byte)
            );
            assert_eq!(
                StateLeafClass::try_from(byte)
                    .ok()
                    .map(StateLeafClass::as_u8),
                (byte < 10).then_some(byte)
            );
        }
        assert_eq!(
            AuthorityGovKind::try_from(10).unwrap(),
            AuthorityGovKind::SetCheckpointKey
        );
        assert_eq!(
            AuthorityGovKind::try_from(13).unwrap(),
            AuthorityGovKind::RecoveryExecute
        );
        assert_eq!(
            ModerationKind::try_from(5).unwrap(),
            ModerationKind::SetHandleBadge
        );
        assert_eq!(
            StateLeafClass::try_from(9).unwrap(),
            StateLeafClass::EpochActivate
        );
    }
}
