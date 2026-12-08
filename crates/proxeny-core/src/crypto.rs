use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MldsaSigner, Verifier as MldsaVerifier};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::Rejection;

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub const RSA_BYTES: usize = 384;
pub const RSA_SUITE: &str = "RSABSSA-SHA384-PSS-Deterministic";
pub const MLDSA65_SEED_BYTES: usize = 32;
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SIGNATURE_BYTES: usize = ml_dsa_65::SIG_LEN;

pub fn canonical(value: &Value) -> Vec<u8> {
    canonical_with_order(value, ObjectKeyOrder::JavaScript)
}

pub(crate) fn canonical_v2(value: &Value) -> Vec<u8> {
    canonical_with_order(value, ObjectKeyOrder::Utf8)
}

#[derive(Clone, Copy)]
enum ObjectKeyOrder {
    JavaScript,
    Utf8,
}

fn canonical_with_order(value: &Value, order: ObjectKeyOrder) -> Vec<u8> {
    let mut out = String::new();
    write_canonical(value, &mut out, order);
    out.into_bytes()
}

fn write_canonical(value: &Value, out: &mut String, order: ObjectKeyOrder) {
    match value {
        Value::Number(number) => js_number(number.as_f64().expect("JSON number"), out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_canonical(item, out, order);
            }
            out.push(']');
        }
        Value::Object(items) => {
            let mut entries: Vec<_> = items.iter().collect();
            match order {
                ObjectKeyOrder::Utf8 => entries.sort_unstable_by_key(|&(key, _)| key),
                ObjectKeyOrder::JavaScript => entries.sort_by_key(|(key, _)| {
                    key.parse::<u32>()
                        .ok()
                        .filter(|n| n.to_string() == **key)
                        .unwrap_or(u32::MAX)
                }),
            }
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("JSON string"));
                out.push(':');
                write_canonical(item, out, order);
            }
            out.push('}');
        }
        _ => out.push_str(&value.to_string()),
    }
}

fn js_number(number: f64, out: &mut String) {
    if number == 0.0 {
        out.push('0');
        return;
    }
    if number.is_sign_negative() {
        out.push('-');
    }
    let mut buf = ryu::Buffer::new();
    let text = buf.format_finite(number.abs());
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
    let decimal = i32::try_from(mantissa.find('.').unwrap_or(mantissa.len()))
        .expect("Ryu mantissa length fits i32");
    let digits = mantissa.replace('.', "");
    let significant = digits.trim_start_matches('0');
    let leading =
        i32::try_from(digits.len() - significant.len()).expect("Ryu leading zero count fits i32");
    let digits = significant.trim_end_matches('0');
    let decimal = decimal + exponent.parse::<i32>().expect("Ryu exponent") - leading;

    match decimal {
        1..=21 => {
            let decimal_usize = usize::try_from(decimal).expect("positive decimal fits usize");
            let split = decimal_usize.min(digits.len());
            out.push_str(&digits[..split]);
            if split < digits.len() {
                out.push('.');
                out.push_str(&digits[split..]);
            } else {
                out.push_str(&"0".repeat(decimal_usize - split));
            }
        }
        -5..=0 => {
            let zeros = usize::try_from(-decimal).expect("non-negative zero count fits usize");
            out.push_str("0.");
            out.push_str(&"0".repeat(zeros));
            out.push_str(digits);
        }
        _ => {
            out.push_str(&digits[..1]);
            if digits.len() > 1 {
                out.push('.');
                out.push_str(&digits[1..]);
            }
            out.push('e');
            let exponent = decimal - 1;
            if exponent >= 0 {
                out.push('+');
            }
            out.push_str(&exponent.to_string());
        }
    }
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn hash_value(value: &Value) -> String {
    digest(&canonical(value))
}

pub fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn unhex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if !is_hex(value, N) {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

pub fn canonical_decimal(value: &str) -> bool {
    if value == "0" {
        return true;
    }
    matches!(value.as_bytes().first(), Some(b'1'..=b'9'))
        && value.bytes().all(|b| b.is_ascii_digit())
}

pub fn decimal_less_than(value: &str, modulus: &str) -> bool {
    canonical_decimal(value)
        && (value.len() < modulus.len() || (value.len() == modulus.len() && value < modulus))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentId(String);

impl std::str::FromStr for DeploymentId {
    type Err = Rejection;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !valid_deployment(value) {
            return Err(Rejection::bad("Invalid deployment ID"));
        }
        Ok(Self(value.to_owned()))
    }
}

impl DeploymentId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct Ed25519PubKey(String);

impl std::str::FromStr for Ed25519PubKey {
    type Err = Rejection;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !valid_public_key(value) {
            return Err(Rejection::bad("Invalid steward admin public key"));
        }
        Ok(Self(value.to_owned()))
    }
}

impl Ed25519PubKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn valid_deployment(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub fn valid_epoch(epoch: i64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&epoch)
}

fn strict_point(bytes: [u8; 32]) -> bool {
    let Some(point) = CompressedEdwardsY(bytes).decompress() else {
        return false;
    };
    point.compress().to_bytes() == bytes && !point.is_identity() && point.is_torsion_free()
}

pub fn valid_public_key(key: &str) -> bool {
    unhex::<32>(key).is_some_and(strict_point)
}

pub fn verify_value(key: &str, value: &Value, signature: &str) -> bool {
    let Some(public) = unhex::<32>(key).filter(|bytes| strict_point(*bytes)) else {
        return false;
    };
    let Some(signature) = unhex::<64>(signature) else {
        return false;
    };
    let signature = Signature::from_bytes(&signature);
    if !strict_point(*signature.r_bytes()) {
        return false;
    }
    // Dalek's strict verifier checks canonical S and the cofactorless equation.
    VerifyingKey::from_bytes(&public)
        .is_ok_and(|key| key.verify_strict(&canonical(value), &signature).is_ok())
}

pub fn sign_value(key: &SigningKey, value: &Value) -> String {
    hex::encode(key.sign(&canonical(value)).to_bytes())
}

pub fn public_key(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

pub fn mldsa65_keypair_from_seed(
    seed: &[u8; MLDSA65_SEED_BYTES],
) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
    ml_dsa_65::KG::keygen_from_seed(seed)
}

pub fn mldsa65_public_key_bytes(key: &ml_dsa_65::PublicKey) -> [u8; MLDSA65_PUBLIC_KEY_BYTES] {
    key.clone().into_bytes()
}

pub fn mldsa65_public_key(key: &ml_dsa_65::PublicKey) -> String {
    hex::encode(mldsa65_public_key_bytes(key))
}

pub struct Mldsa65SigningKey {
    public: String,
    public_hash: String,
    secret: ml_dsa_65::PrivateKey,
}

impl Mldsa65SigningKey {
    #[must_use]
    pub fn from_seed(seed: &[u8; MLDSA65_SEED_BYTES]) -> Self {
        let (pk, secret) = mldsa65_keypair_from_seed(seed);
        let pk_bytes = mldsa65_public_key_bytes(&pk);
        Self {
            public: hex::encode(pk_bytes),
            public_hash: digest(&pk_bytes),
            secret,
        }
    }

    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    #[must_use]
    pub fn public_key_hash(&self) -> &str {
        &self.public_hash
    }

    pub fn sign_value(&self, value: &Value, rnd: &[u8; 32]) -> Result<String, Rejection> {
        mldsa65_sign_value(&self.secret, value, rnd)
    }

    pub fn sign_v2_value(&self, value: &Value, rnd: &[u8; 32]) -> Result<String, Rejection> {
        mldsa65_sign_v2_value(&self.secret, value, rnd)
    }
}

pub fn valid_mldsa65_public_key(key: &str) -> bool {
    unhex::<MLDSA65_PUBLIC_KEY_BYTES>(key)
        .is_some_and(|bytes| ml_dsa_65::PublicKey::try_from_bytes(bytes).is_ok())
}

pub fn mldsa65_sign_value(
    key: &ml_dsa_65::PrivateKey,
    value: &Value,
    rnd: &[u8; 32],
) -> Result<String, Rejection> {
    let sig = key
        .try_sign_with_seed(rnd, &canonical(value), b"")
        .map_err(|_| Rejection::new(500, "ML-DSA-65 signing failed"))?;
    Ok(hex::encode(sig))
}

pub fn mldsa65_sign_v2_value(
    key: &ml_dsa_65::PrivateKey,
    value: &Value,
    rnd: &[u8; 32],
) -> Result<String, Rejection> {
    let sig = key
        .try_sign_with_seed(rnd, &canonical_v2(value), b"")
        .map_err(|_| Rejection::new(500, "ML-DSA-65 signing failed"))?;
    Ok(hex::encode(sig))
}

pub fn mldsa65_verify_value(key: &str, value: &Value, signature: &str) -> bool {
    mldsa65_verify_bytes(key, &canonical(value), signature)
}

pub(crate) fn mldsa65_verify_bytes(key: &str, message: &[u8], signature: &str) -> bool {
    let Some(public) = unhex::<MLDSA65_PUBLIC_KEY_BYTES>(key)
        .and_then(|bytes| ml_dsa_65::PublicKey::try_from_bytes(bytes).ok())
    else {
        return false;
    };
    let Some(signature) = unhex::<MLDSA65_SIGNATURE_BYTES>(signature) else {
        return false;
    };
    public.verify(message, &signature, b"")
}

pub struct EpochKey {
    spki: String,
    pub key_id: String,
    #[cfg_attr(not(feature = "v1-rsa"), allow(dead_code))]
    pkcs1: Vec<u8>,
}

pub fn parse_epoch_key(spki: &str) -> Result<EpochKey, Rejection> {
    let invalid = Rejection::bad("Expected a canonical 3072-bit RSA SPKI");
    let Some(der) = unhex::<422>(spki) else {
        return Err(invalid);
    };
    // The fixed-length DER for rsaEncryption with NULL parameters, an initial
    // modulus sign byte, and exponent 65537 has only 384 variable bytes.
    let prefix = hex::decode("308201a2300d06092a864886f70d01010105000382018f003082018a0282018100")
        .expect("fixed SPKI prefix");
    if !der.starts_with(&prefix) {
        return Err(invalid);
    }
    if !der.ends_with(&[2, 3, 1, 0, 1]) {
        return Err(invalid);
    }
    if der[prefix.len()] < 0x80 {
        return Err(invalid);
    }
    Ok(EpochKey {
        spki: spki.to_owned(),
        key_id: digest(&der),
        pkcs1: der[24..].to_vec(),
    })
}

impl EpochKey {
    pub fn spki(&self) -> &str {
        &self.spki
    }

    #[cfg(feature = "v1-rsa")]
    pub fn verify_renewal(&self, message: &[u8; 32], signature: &[u8; RSA_BYTES]) -> bool {
        // Ring's PSS verifier requires the salt length to equal the SHA-384 digest length.
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PSS_2048_8192_SHA384,
            &self.pkcs1,
        )
        .verify(message, signature)
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn javascript_canonical_bytes() {
        let value: Value = serde_json::from_str(r#"["é\u2028\n\u0000/",-0.0,0.000001,0.0000001,1e20,1e21,9007199254740993,{"z":0,"a":1,"20":2,"3":3}]"#).unwrap();
        let expected = "[\"é\u{2028}\\n\\u0000/\",0,0.000001,1e-7,100000000000000000000,1e+21,9007199254740992,{\"3\":3,\"20\":2,\"z\":0,\"a\":1}]";
        assert_eq!(canonical(&value), expected.as_bytes());
    }

    #[test]
    fn strict_ed25519_checks_both_points_and_scalar() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let payload = json!(["domain", "test"]);
        let sig = sign_value(&key, &payload);
        let public = public_key(&key);
        assert!(verify_value(&public, &payload, &sig));
        assert!(!verify_value(&public, &json!(["changed"]), &sig));
        let identity = format!("01{}", "00".repeat(31));
        assert!(!valid_public_key(&identity));
        assert!(!verify_value(
            &public,
            &payload,
            &format!("{identity}{}", &sig[64..])
        ));
        let torsion = curve25519_dalek::constants::EIGHT_TORSION[1];
        let point = CompressedEdwardsY(key.verifying_key().to_bytes())
            .decompress()
            .unwrap();
        let mixed_order = hex::encode((point + torsion).compress().to_bytes());
        assert!(!valid_public_key(&mixed_order));
        // The Ed25519 subgroup order encoded little-endian is already too large for S.
        let order = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
        assert!(!verify_value(
            &public,
            &payload,
            &format!("{}{order}", &sig[..64])
        ));
        assert!(!valid_public_key(
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        ));
    }

    #[cfg(feature = "v1-rsa")]
    #[test]
    fn verifies_rfc9474_blind_signature_and_exact_salt_length() {
        let fixture: Value =
            serde_json::from_str(include_str!("../fixtures/rsa-pss.json")).unwrap();
        let spki = fixture["spki"].as_str().unwrap();
        let key = parse_epoch_key(spki).unwrap();
        assert_eq!(key.key_id, fixture["key_id"]);
        let decode = |name: &str| unhex::<RSA_BYTES>(fixture[name].as_str().unwrap()).unwrap();
        let message = unhex(fixture["message"].as_str().unwrap()).unwrap();
        assert!(key.verify_renewal(&message, &decode("signature")));
        assert!(!key.verify_renewal(&message, &decode("wrong_salt")));
        assert!(!key.verify_renewal(&[0u8; 32], &decode("signature")));
        assert!(parse_epoch_key(&format!("{spki}00")).is_err());
        assert!(parse_epoch_key(&format!("{}000003", &spki[..spki.len() - 6])).is_err());
    }

    #[test]
    fn mldsa65_matches_noble_vector_and_rejects_tampered_inputs() {
        let (pk, sk) = mldsa65_keypair_from_seed(&[7; MLDSA65_SEED_BYTES]);
        let pk_bytes = mldsa65_public_key_bytes(&pk);
        assert_eq!(
            digest(&pk_bytes),
            "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"
        );
        let raw_sig = sk
            .try_sign_with_seed(&[0; 32], b"proxeny-mldsa65-interop-v1", b"")
            .unwrap();
        assert_eq!(
            digest(&raw_sig),
            "e54d44191fcbd78426019a20ccaea552ab16f3cf4ebe5d23dbab00d603d3601a"
        );

        let pk_hex = mldsa65_public_key(&pk);
        assert!(valid_mldsa65_public_key(&pk_hex));
        assert!(!valid_mldsa65_public_key("ab".repeat(32).as_str()));
        assert!(!valid_mldsa65_public_key(&pk_hex[2..]));

        let payload = json!(["proxeny-epoch-roster-pq-v1", "test"]);
        let sig = mldsa65_sign_value(&sk, &payload, &[3; 32]).unwrap();
        assert!(mldsa65_verify_value(&pk_hex, &payload, &sig));
        assert!(!mldsa65_verify_value(&pk_hex, &json!(["changed"]), &sig));
        let mutated_sig = format!(
            "{}{}",
            if sig.starts_with("00") { "ff" } else { "00" },
            &sig[2..]
        );
        assert!(!mldsa65_verify_value(&pk_hex, &payload, &mutated_sig));
        let (other_pk, _) = mldsa65_keypair_from_seed(&[8; MLDSA65_SEED_BYTES]);
        assert!(!mldsa65_verify_value(
            &mldsa65_public_key(&other_pk),
            &payload,
            &sig
        ));
    }
}
