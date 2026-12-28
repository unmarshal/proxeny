use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, PrimeField};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

use super::{
    poseidon::{poseidon_hash2, poseidon_hash3, poseidon_hash4, poseidon_hash5},
    tlog::encode_base64,
    types::{
        AdmitKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes, Epoch, Handle, LogSeq, NonZeroSha256,
        PersonaSlot, Sha256Digest,
    },
};
use crate::{
    Rejection,
    crypto::{DeploymentId, canonical_v2 as canonical, is_hex},
};

pub const TAG_DIR_ID: u64 = 1;
pub const TAG_TERM_SK: u64 = 2;
pub const TAG_BAN_TAG: u64 = 3;
pub const TAG_LINK_TAG: u64 = 4;
pub const TAG_CLAIM_NULLIFIER: u64 = 5;
pub const TAG_EPOCH_COMM: u64 = 6;
pub const TAG_NULLIFIER: u64 = 7;

#[must_use]
pub fn is_valid_v2_ed25519_point(bytes: [u8; 32]) -> bool {
    let Some(point) = CompressedEdwardsY(bytes).decompress() else {
        return false;
    };
    // Cofactorless verification permits canonical mixed-order points.
    point.compress().to_bytes() == bytes && !point.is_small_order()
}

#[must_use]
pub fn verify_ed25519_strict_bytes(pub_bytes: [u8; 32], msg: &[u8], sig_bytes: [u8; 64]) -> bool {
    if !is_valid_v2_ed25519_point(pub_bytes) {
        return false;
    }
    let sig_r = *sig_bytes
        .first_chunk::<32>()
        .expect("signature has an R component");
    if !is_valid_v2_ed25519_point(sig_r) {
        return false;
    }
    VerifyingKey::from_bytes(&pub_bytes).is_ok_and(|key| {
        key.verify_strict(msg, &Signature::from_bytes(&sig_bytes))
            .is_ok()
    })
}

#[must_use]
pub fn verify_ed25519_strict_value(
    pub_bytes: [u8; 32],
    value: &Value,
    sig_bytes: [u8; 64],
) -> bool {
    verify_ed25519_strict_bytes(pub_bytes, &canonical(value), sig_bytes)
}

const AES_GCM_TAG_BYTES: usize = 16;

pub fn derive_hkdf(ikm: &[u8], info: &Value, out: &mut [u8]) -> Result<(), Rejection> {
    let salt = Sha256::digest(b"introducer/hkdf/v1");
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), ikm);
    let info_bytes = canonical(info);
    hkdf.expand(&info_bytes, out)
        .map_err(|_| Rejection::bad("Invalid HKDF output length"))
}

pub fn derive_root_secret_s(entropy: &[u8; 16], d: &DeploymentId) -> Result<Fr, Rejection> {
    let mut out = [0; 64];
    derive_hkdf(
        entropy,
        &json!(["proxeny-zk-root-v2", d.as_str()]),
        &mut out,
    )?;
    Ok(Fr::from_be_bytes_mod_order(&out))
}

fn derive_key(ikm: &[u8], info: &Value) -> Result<[u8; 32], Rejection> {
    let mut out = [0; 32];
    derive_hkdf(ikm, info, &mut out)?;
    Ok(out)
}

fn epoch_info(domain: &str, d: &DeploymentId, epoch: Epoch) -> Value {
    json!([domain, d.as_str(), epoch.get().to_string()])
}

// The textual invite code is the protocol input to both derivations.
fn invite_code(code: &str) -> Result<&str, Rejection> {
    if !is_hex(code, 16) {
        return Err(Rejection::bad("Invalid invite code"));
    }
    Ok(code)
}

/// Compute the public invite identifier on the client.
///
/// # Errors
/// Rejects malformed invite codes and the reserved zero digest.
pub fn derive_invite_code_hash(
    deployment: &DeploymentId,
    code: &str,
) -> Result<NonZeroSha256, Rejection> {
    let preimage = canonical(&json!([
        "proxeny-invite-v2",
        deployment.as_str(),
        invite_code(code)?
    ]));
    NonZeroSha256::new(Sha256Digest::from_bytes(Sha256::digest(preimage).into()))
}

/// Derive the client-only AES key for the mint epoch.
///
/// # Errors
/// Rejects malformed invite codes or an HKDF expansion failure.
pub fn derive_invite_wrap_key(
    deployment: &DeploymentId,
    e_mint: Epoch,
    code: &str,
) -> Result<[u8; 32], Rejection> {
    derive_key(
        invite_code(code)?.as_bytes(),
        &epoch_info("proxeny-invite-wrap-v2", deployment, e_mint),
    )
}

#[must_use]
pub fn invite_wrap_aad(
    deployment: &DeploymentId,
    e_mint: Epoch,
    code_hash: &Sha256Digest,
) -> Vec<u8> {
    canonical(&json!([
        "proxeny-invite-wrap-aad-v2",
        deployment.as_str(),
        e_mint.get().to_string(),
        code_hash.to_hex()
    ]))
}

pub fn derive_epoch_kem_seed(
    entropy: &[u8; 16],
    d: &DeploymentId,
    epoch: Epoch,
) -> Result<[u8; 32], Rejection> {
    derive_key(entropy, &epoch_info("proxeny-epoch-kem-v2", d, epoch))
}

pub fn derive_wrap_owner_seed(
    entropy: &[u8; 16],
    d: &DeploymentId,
    epoch: Epoch,
) -> Result<[u8; 32], Rejection> {
    derive_key(entropy, &epoch_info("proxeny-wrap-owner-v2", d, epoch))
}

pub fn derive_persona_seed(
    entropy: &[u8; 16],
    d: &DeploymentId,
    epoch: Epoch,
    slot: PersonaSlot,
) -> Result<[u8; 32], Rejection> {
    derive_key(
        entropy,
        &json!([
            "proxeny-persona-seed-v2",
            d.as_str(),
            epoch.get().to_string(),
            slot.as_u8().to_string(),
        ]),
    )
}

pub fn derive_admin_kem_seed(entropy: &[u8; 16], d: &DeploymentId) -> Result<[u8; 32], Rejection> {
    derive_key(entropy, &json!(["proxeny-admin-kem-v2", d.as_str()]))
}

#[must_use]
pub fn derive_read_token(board_key_e: &[u8; 32], d: &DeploymentId, epoch: Epoch) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(board_key_e).expect("HMAC accepts any key size");
    mac.update(&canonical(&epoch_info("proxeny-read-token-v2", d, epoch)));
    mac.finalize().into_bytes().into()
}

#[must_use]
pub fn read_token_hash(token: &[u8; 32]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(token).into())
}

pub fn derive_persona_log_key(
    board_key_e: &[u8; 32],
    d: &DeploymentId,
    epoch: Epoch,
) -> Result<[u8; 32], Rejection> {
    derive_key(board_key_e, &epoch_info("proxeny-persona-log-v2", d, epoch))
}

pub fn derive_backchain_wrap_key(
    board_key_e: &[u8; 32],
    d: &DeploymentId,
    epoch: Epoch,
) -> Result<[u8; 32], Rejection> {
    derive_key(board_key_e, &epoch_info("proxeny-backchain-v2", d, epoch))
}

fn backchain_aad(d: &DeploymentId, epoch: Epoch) -> Result<Vec<u8>, Rejection> {
    if epoch.get() < 2 {
        return Err(Rejection::bad("The first epoch has no previous board key"));
    }
    Ok(canonical(&json!([
        "proxeny-backchain-aad-v2",
        d.as_str(),
        epoch.get().to_string(),
        (epoch.get() - 1).to_string()
    ])))
}

fn aes256_key(bytes: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(bytes.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameDecryption {
    Valid(Handle),
    Undecryptable,
    InvalidHandle,
}

#[must_use]
pub fn persona_name_aad(
    d: &DeploymentId,
    claim_epoch: Epoch,
    claim_seq: LogSeq,
    persona_pk_hash: &Sha256Digest,
) -> Vec<u8> {
    canonical(&json!([
        "proxeny-persona-name-aad-v2",
        d.as_str(),
        claim_epoch.get().to_string(),
        claim_seq.get().to_string(),
        persona_pk_hash.to_hex()
    ]))
}

/// The caller supplies a nonce unique to this epoch's persona log key.
pub fn seal_persona_name(
    persona_log_key_e: &[u8; 32],
    handle: &Handle,
    d: &DeploymentId,
    claim_epoch: Epoch,
    claim_seq: LogSeq,
    persona_pk_hash: &Sha256Digest,
    nonce: [u8; 12],
) -> Result<Vec<u8>, Rejection> {
    let aad = persona_name_aad(d, claim_epoch, claim_seq, persona_pk_hash);
    let mut raw = nonce.to_vec();
    raw.extend_from_slice(handle.as_str().as_bytes());
    let tag = aes256_key(persona_log_key_e)
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut raw[12..])
        .map_err(|_| Rejection::bad("Could not seal persona name"))?;
    raw.extend_from_slice(tag.as_slice());
    Ok(raw)
}

pub fn open_persona_name(
    persona_log_key_e: &[u8; 32],
    raw_ciphertext: &[u8],
    expected_digest: &Sha256Digest,
    d: &DeploymentId,
    claim_epoch: Epoch,
    claim_seq: LogSeq,
    persona_pk_hash: &Sha256Digest,
) -> Result<NameDecryption, Rejection> {
    if Sha256Digest::from_bytes(Sha256::digest(raw_ciphertext).into()) != *expected_digest {
        return Err(Rejection::bad("PersonaName ciphertext digest mismatch"));
    }
    let Some((nonce, ciphertext)) = raw_ciphertext.split_first_chunk::<12>() else {
        return Ok(NameDecryption::Undecryptable);
    };
    if ciphertext.len() < AES_GCM_TAG_BYTES {
        return Ok(NameDecryption::Undecryptable);
    }
    let aad = persona_name_aad(d, claim_epoch, claim_seq, persona_pk_hash);
    let mut buffer = ciphertext.to_vec();
    if aes256_key(persona_log_key_e)
        .decrypt_in_place(Nonce::from_slice(nonce), &aad, &mut buffer)
        .is_err()
    {
        return Ok(NameDecryption::Undecryptable);
    }
    let Ok(text) = std::str::from_utf8(&buffer) else {
        return Ok(NameDecryption::InvalidHandle);
    };
    Ok(match Handle::parse(text) {
        Ok(handle) => NameDecryption::Valid(handle),
        Err(_) => NameDecryption::InvalidHandle,
    })
}

/// The caller supplies a nonce unique to this wrapping key.
pub fn seal_prev_key_wrap(
    backchain_wrap_key_e: &[u8; 32],
    prev_board_key: &[u8; 32],
    d: &DeploymentId,
    epoch: Epoch,
    nonce: [u8; 12],
) -> Result<[u8; 60], Rejection> {
    let aad = backchain_aad(d, epoch)?;
    let mut wrapped = [0; 60];
    wrapped[..12].copy_from_slice(&nonce);
    wrapped[12..44].copy_from_slice(prev_board_key);
    let tag = aes256_key(backchain_wrap_key_e)
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut wrapped[12..44])
        .map_err(|_| Rejection::bad("Could not seal previous board key"))?;
    wrapped[44..].copy_from_slice(tag.as_slice());
    Ok(wrapped)
}

pub fn open_prev_key_wrap(
    backchain_wrap_key_e: &[u8; 32],
    wrapped: &[u8; 60],
    d: &DeploymentId,
    epoch: Epoch,
) -> Result<[u8; 32], Rejection> {
    let aad = backchain_aad(d, epoch)?;
    let (nonce, ciphertext) = wrapped
        .split_first_chunk::<12>()
        .expect("wrap contains a nonce");
    let mut buffer = ciphertext.to_vec();
    aes256_key(backchain_wrap_key_e)
        .decrypt_in_place(Nonce::from_slice(nonce), &aad, &mut buffer)
        .map_err(|_| Rejection::bad("Invalid previous board key wrap"))?;
    buffer
        .try_into()
        .map_err(|_| Rejection::bad("Invalid previous board key wrap"))
}

#[must_use]
pub fn deployment_hash(d: &DeploymentId) -> Fr {
    Fr::from_be_bytes_mod_order(&Sha512::digest(canonical(&json!([
        "proxeny-deployment-v2",
        d.as_str()
    ]))))
}

#[must_use]
pub fn ban_sentinel() -> Fr {
    Fr::from_be_bytes_mod_order(&Sha512::digest(canonical(&json!([
        "proxeny-empty-ban-slot-v2"
    ]))))
}

#[must_use]
pub fn derive_directory_id(d_hash: Fr, s: Fr) -> Fr {
    poseidon_hash3(Fr::from(TAG_DIR_ID), d_hash, s)
}

/// Maps an arbitrary canonical JSON statement into a field scalar via SHA-256 mod r.
#[must_use]
pub fn signal_scalar(value: &Value) -> Bn254Scalar {
    Bn254Scalar::from_fr(Fr::from_be_bytes_mod_order(&Sha256::digest(canonical(
        value,
    ))))
}

#[must_use]
pub fn derive_epoch_secret_scalar(d_hash: Fr, s: Fr, e: Epoch) -> Fr {
    poseidon_hash4(Fr::from(TAG_TERM_SK), d_hash, s, Fr::from(e.get()))
}

#[must_use]
pub fn derive_epoch_commitment(d_hash: Fr, s: Fr, e: Epoch) -> (Fr, Fr) {
    let sk_e = derive_epoch_secret_scalar(d_hash, s, e);
    (sk_e, poseidon_hash2(Fr::from(TAG_EPOCH_COMM), sk_e))
}

#[must_use]
pub fn derive_member_nullifier(scope: Fr, sk_e: Fr) -> Fr {
    poseidon_hash3(Fr::from(TAG_NULLIFIER), scope, sk_e)
}

#[must_use]
pub fn derive_persona_tag(d_hash: Fr, s: Fr, tag_nonce: Fr) -> Fr {
    poseidon_hash4(Fr::from(TAG_BAN_TAG), d_hash, s, tag_nonce)
}

#[must_use]
pub fn derive_link_tag(d_hash: Fr, s: Fr, link_nonce: Fr) -> Fr {
    poseidon_hash4(Fr::from(TAG_LINK_TAG), d_hash, s, link_nonce)
}

#[must_use]
pub fn derive_claim_nullifier(d_hash: Fr, s: Fr, e: Epoch, slot: PersonaSlot) -> Fr {
    poseidon_hash5(
        Fr::from(TAG_CLAIM_NULLIFIER),
        d_hash,
        s,
        Fr::from(e.get()),
        Fr::from(slot.as_u8()),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapTarget<'a> {
    Primary {
        kem_pub_e: &'a [u8; 1216],
        wrap_owner_pk_e: &'a Ed25519PubKeyBytes,
    },
    Secondary,
}

#[must_use]
pub fn kem_pub_field(target: WrapTarget<'_>) -> Fr {
    match target {
        WrapTarget::Primary {
            kem_pub_e,
            wrap_owner_pk_e,
        } => Fr::from_be_bytes_mod_order(&Sha256::digest(canonical(&json!([
            "proxeny-wrap-target-v2",
            encode_base64(kem_pub_e),
            wrap_owner_pk_e.to_hex(),
        ])))),
        WrapTarget::Secondary => Fr::ZERO,
    }
}

#[must_use]
pub fn persona_pk_field(persona_pk: &Ed25519PubKeyBytes) -> Fr {
    Fr::from_be_bytes_mod_order(&Sha256::digest(persona_pk.as_bytes()))
}

#[must_use]
pub fn qr_sas_6digit(
    d: &DeploymentId,
    directory_id: Bn254Scalar,
    handoff_kem_pub: &[u8; 1216],
    admin_nonce: &[u8; 16],
) -> u32 {
    let digest = Sha256::digest(canonical(&json!([
        "proxeny-sas-v2",
        d.as_str(),
        directory_id.to_decimal(),
        encode_base64(handoff_kem_pub),
        hex::encode(admin_nonce),
    ])));
    u32::from_be_bytes(
        *digest
            .first_chunk()
            .expect("SHA-256 has at least four bytes"),
    ) % 1_000_000
}

#[must_use]
pub fn admission_cert_preimage(
    d: &DeploymentId,
    admit_kind: AdmitKind,
    code_hash_or_zero: Sha256Digest,
    directory_id: Bn254Scalar,
    e_mint: Epoch,
    valid_epochs: u64,
) -> Value {
    json!([
        "proxeny-admit-v2",
        d.as_str(),
        admit_kind.as_u8().to_string(),
        code_hash_or_zero.to_hex(),
        directory_id.to_decimal(),
        e_mint.get().to_string(),
        valid_epochs.to_string()
    ])
}

/// Derives the Ed25519 bearer claim key seed from a 32-hex invite code.
/// Domain-separated from `derive_invite_wrap_key` so revealing the bearer public key
/// and claim signature leaks nothing about the board-key wrap key.
///
/// # Errors
/// Rejects malformed invite codes.
pub fn derive_bearer_claim_seed(d: &DeploymentId, code: &str) -> Result<[u8; 32], Rejection> {
    derive_key(
        invite_code(code)?.as_bytes(),
        &json!(["proxeny-bearer-claim-key-v2", d.as_str()]),
    )
}

#[must_use]
pub fn bearer_cert_preimage(
    d: &DeploymentId,
    code_hash: Sha256Digest,
    bearer_pk: &Ed25519PubKeyBytes,
    e_mint: Epoch,
    valid_epochs: u64,
) -> Value {
    json!([
        "proxeny-bearer-admit-v2",
        d.as_str(),
        AdmitKind::BearerInvite.as_u8().to_string(),
        code_hash.to_hex(),
        bearer_pk.to_hex(),
        e_mint.get().to_string(),
        valid_epochs.to_string()
    ])
}

#[must_use]
pub fn bearer_claim_sig_preimage(
    d: &DeploymentId,
    code_hash: Sha256Digest,
    directory_id: Bn254Scalar,
    e_mint: Epoch,
    valid_epochs: u64,
) -> Value {
    json!([
        "proxeny-bearer-claim-sig-v2",
        d.as_str(),
        code_hash.to_hex(),
        directory_id.to_decimal(),
        e_mint.get().to_string(),
        valid_epochs.to_string()
    ])
}

#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "The protocol fixes this signature preimage's fields"
)]
pub fn persona_claim_sig_preimage(
    d: &DeploymentId,
    epoch: Epoch,
    slot: PersonaSlot,
    link_tag_l: Bn254Scalar,
    nullifier: Bn254Scalar,
    persona_tag: Bn254Scalar,
    tag_nonce: Bn254Scalar,
    persona_pk_field_scalar: Bn254Scalar,
    kem_pub_field_scalar: Bn254Scalar,
    merkle_root_e: Bn254Scalar,
) -> Value {
    json!([
        "proxeny-persona-claim-v2",
        d.as_str(),
        epoch.get().to_string(),
        slot.as_u8().to_string(),
        link_tag_l.to_decimal(),
        nullifier.to_decimal(),
        persona_tag.to_decimal(),
        tag_nonce.to_decimal(),
        persona_pk_field_scalar.to_decimal(),
        kem_pub_field_scalar.to_decimal(),
        merkle_root_e.to_decimal()
    ])
}

#[must_use]
pub fn persona_name_sig_preimage(
    d: &DeploymentId,
    persona_pk_hash: Sha256Digest,
    claim_seq: LogSeq,
    claim_epoch: Epoch,
    ciphertext_digest: Sha256Digest,
) -> Value {
    json!([
        "proxeny-persona-name-v2",
        d.as_str(),
        persona_pk_hash.to_hex(),
        claim_seq.get().to_string(),
        claim_epoch.get().to_string(),
        ciphertext_digest.to_hex()
    ])
}

#[must_use]
pub fn mod_accept_sig_preimage(
    d: &DeploymentId,
    persona_pk_hash: Sha256Digest,
    mod_signing_pks_digest: Sha256Digest,
) -> Value {
    json!([
        "proxeny-mod-accept-v2",
        d.as_str(),
        persona_pk_hash.to_hex(),
        mod_signing_pks_digest.to_hex()
    ])
}

#[must_use]
pub fn enrollment_seal_sig_preimage(
    d: &DeploymentId,
    log_seq: LogSeq,
    epoch: Epoch,
    batch_count: u32,
    batch_digest: Sha256Digest,
    merkle_root_e: Bn254Scalar,
) -> Value {
    json!([
        "proxeny-enrollment-seal-v2",
        d.as_str(),
        log_seq.get().to_string(),
        epoch.get().to_string(),
        batch_count.to_string(),
        batch_digest.to_hex(),
        merkle_root_e.to_decimal()
    ])
}

#[must_use]
pub fn gateway_config_sig_preimage(
    d: &DeploymentId,
    log_seq: LogSeq,
    key_id: [u8; 8],
    hpke_config_digest: Sha256Digest,
    valid_from_seq: LogSeq,
) -> Value {
    json!([
        "proxeny-gateway-config-v2",
        d.as_str(),
        log_seq.get().to_string(),
        hex::encode(key_id),
        hpke_config_digest.to_hex(),
        valid_from_seq.get().to_string()
    ])
}

#[must_use]
pub fn poll_seal_sig_preimage(
    d: &DeploymentId,
    log_seq: LogSeq,
    poll_id: [u8; 32],
    epoch: Epoch,
    vote_count: u32,
    sorted_votes_digest: Sha256Digest,
) -> Value {
    json!([
        "proxeny-poll-seal-v2",
        d.as_str(),
        log_seq.get().to_string(),
        hex::encode(poll_id),
        epoch.get().to_string(),
        vote_count.to_string(),
        sorted_votes_digest.to_hex()
    ])
}

#[must_use]
pub fn epoch_activate_sig_preimage(d: &DeploymentId, log_seq: LogSeq, epoch: Epoch) -> Value {
    json!([
        "proxeny-epoch-activate-v2",
        d.as_str(),
        log_seq.get().to_string(),
        epoch.get().to_string()
    ])
}

#[must_use]
pub fn ban_list_digest(entries: &[BanEntry]) -> Sha256Digest {
    let values = entries
        .iter()
        .map(|entry| json!([entry.tag_nonce.to_decimal(), entry.banned_tag.to_decimal()]))
        .collect();
    Sha256Digest::from_bytes(Sha256::digest(canonical(&Value::Array(values))).into())
}

#[must_use]
pub fn pack_ban_chunks(entries: &[BanEntry]) -> ([BanEntry; 16], Vec<[BanEntry; 32]>) {
    let tombstone = BanEntry::tombstone();
    let (head, tail) = entries.split_at(entries.len().min(16));
    let mut primary = [tombstone; 16];
    primary[..head.len()].copy_from_slice(head);
    let overflow = tail
        .chunks(32)
        .map(|entries| {
            let mut chunk = [tombstone; 32];
            chunk[..entries.len()].copy_from_slice(entries);
            chunk
        })
        .collect();
    (primary, overflow)
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::AdditiveGroup;
    use curve25519_dalek::{constants::EIGHT_TORSION, edwards::EdwardsPoint, scalar::Scalar};
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;
    use sha2::{Digest, Sha512};

    use super::{
        WrapTarget, admission_cert_preimage, ban_list_digest, deployment_hash,
        derive_admin_kem_seed, derive_backchain_wrap_key, derive_claim_nullifier,
        derive_directory_id, derive_epoch_commitment, derive_epoch_kem_seed, derive_hkdf,
        derive_link_tag, derive_member_nullifier, derive_persona_log_key, derive_persona_tag,
        derive_read_token, derive_root_secret_s, derive_wrap_owner_seed,
        enrollment_seal_sig_preimage, epoch_activate_sig_preimage, gateway_config_sig_preimage,
        is_valid_v2_ed25519_point, kem_pub_field, mod_accept_sig_preimage, open_prev_key_wrap,
        pack_ban_chunks, persona_claim_sig_preimage, persona_name_sig_preimage, persona_pk_field,
        poll_seal_sig_preimage, qr_sas_6digit, read_token_hash, seal_prev_key_wrap, signal_scalar,
        verify_ed25519_strict_bytes, verify_ed25519_strict_value,
    };
    use crate::{
        crypto::{DeploymentId, canonical, unhex},
        v2::types::{
            AdmitKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes, Epoch, LogSeq, PersonaSlot,
            Sha256Digest,
        },
    };

    fn decimal(value: &str) -> Fr {
        Bn254Scalar::from_decimal(value).unwrap().to_fr()
    }

    #[test]
    fn persona_name_checks_digest_then_aead_then_grammar() {
        use super::{
            AeadInPlace, Handle, NameDecryption, Nonce, Sha256, aes256_key, open_persona_name,
            persona_name_aad, seal_persona_name,
        };
        let d = "test".parse().unwrap();
        let epoch = Epoch::new(2).unwrap();
        let seq = LogSeq::new(3);
        let pk = Sha256Digest::from_bytes([4; 32]);
        let key = [5; 32];
        let handle = Handle::parse("owner").unwrap();
        let digest = |raw: &[u8]| Sha256Digest::from_bytes(Sha256::digest(raw).into());
        let open =
            |key, raw: &[u8], seq| open_persona_name(key, raw, &digest(raw), &d, epoch, seq, &pk);
        let mut raw = seal_persona_name(&key, &handle, &d, epoch, seq, &pk, [6; 12]).unwrap();
        assert_eq!(
            persona_name_aad(&d, epoch, seq, &pk),
            canonical(&json!([
                "proxeny-persona-name-aad-v2",
                "test",
                "2",
                "3",
                "04".repeat(32)
            ]))
        );
        assert_eq!(
            open_persona_name(&key, &raw, &Sha256Digest::ZERO, &d, epoch, seq, &pk),
            Err(crate::Rejection::bad(
                "PersonaName ciphertext digest mismatch"
            ))
        );
        assert_eq!(open(&key, &raw, seq), Ok(NameDecryption::Valid(handle)));
        assert!(open_persona_name(&key, &[], &pk, &d, epoch, seq, &pk).is_err());
        assert_eq!(open(&[0; 32], &raw, seq), Ok(NameDecryption::Undecryptable));
        assert_eq!(
            open(&key, &raw, LogSeq::new(4)),
            Ok(NameDecryption::Undecryptable)
        );
        raw[12] ^= 1;
        assert_eq!(open(&key, &raw, seq), Ok(NameDecryption::Undecryptable));
        for len in [0, 12, 27] {
            assert_eq!(
                open(&key, &raw[..len], seq),
                Ok(NameDecryption::Undecryptable)
            );
        }
        // Exact 12-byte nonce + 16-byte tag boundary (`28` bytes): corrupted tag -> Undecryptable,
        // authentic empty plaintext -> InvalidHandle.
        let bad_28 = [0_u8; 12 + super::AES_GCM_TAG_BYTES];
        assert_eq!(open(&key, &bad_28, seq), Ok(NameDecryption::Undecryptable));
        let mut empty_ct = Vec::new();
        let empty_aad = persona_name_aad(&d, epoch, seq, &pk);
        aes256_key(&key)
            .encrypt_in_place(Nonce::from_slice(&[10; 12]), &empty_aad, &mut empty_ct)
            .unwrap();
        let mut raw_28 = [10; 12].to_vec();
        raw_28.extend_from_slice(&empty_ct);
        assert_eq!(raw_28.len(), 12 + super::AES_GCM_TAG_BYTES);
        assert_eq!(open(&key, &raw_28, seq), Ok(NameDecryption::InvalidHandle));
        for (nonce, text) in [
            (7, b"@owner".as_slice()),
            (8, "\u{feff}".as_bytes()),
            (9, &[0xff]),
        ] {
            let mut ciphertext = text.to_vec();
            let nonce = [nonce; 12];
            aes256_key(&key)
                .encrypt_in_place(
                    Nonce::from_slice(&nonce),
                    &persona_name_aad(&d, epoch, seq, &pk),
                    &mut ciphertext,
                )
                .unwrap();
            let mut blob = nonce.to_vec();
            blob.extend(ciphertext);
            assert_eq!(open(&key, &blob, seq), Ok(NameDecryption::InvalidHandle));
        }
    }

    #[test]
    fn strict_ed25519_rejects_bad_message_small_order_and_noncanonical_encodings() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let public = key.verifying_key().to_bytes();
        let payload = json!(["domain", "test"]);
        let sig = key.sign(&canonical(&payload)).to_bytes();
        assert!(verify_ed25519_strict_value(public, &payload, sig));
        assert!(!verify_ed25519_strict_value(
            public,
            &json!(["changed"]),
            sig
        ));

        for point in EIGHT_TORSION {
            let bytes = point.compress().to_bytes();
            assert!(!is_valid_v2_ed25519_point(bytes));
            let mut small_r = sig;
            small_r[..32].copy_from_slice(&bytes);
            assert!(!verify_ed25519_strict_value(public, &payload, small_r));
        }
        let noncanonical =
            unhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
        assert!(!is_valid_v2_ed25519_point(noncanonical));
        let mut negative_zero = [0; 32];
        negative_zero[0] = 1;
        negative_zero[31] = 0x80;
        assert!(!is_valid_v2_ed25519_point(negative_zero));

        let mut high_s = sig;
        let order = unhex::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap();
        high_s[32..].copy_from_slice(&order);
        assert!(!verify_ed25519_strict_value(public, &payload, high_s));
    }

    #[test]
    fn cofactorless_verification_accepts_mixed_order_only_when_torsion_cancels() {
        let secret = Scalar::from(11_u64);
        let nonce = Scalar::from(19_u64);
        let torsion = EIGHT_TORSION[4];
        let public = (EdwardsPoint::mul_base(&secret) + torsion)
            .compress()
            .to_bytes();
        let r = (EdwardsPoint::mul_base(&nonce) + torsion)
            .compress()
            .to_bytes();
        assert!(is_valid_v2_ed25519_point(public));
        assert!(is_valid_v2_ed25519_point(r));
        let mut seen = [false; 2];
        for counter in 0_u8..32 {
            let msg = [counter];
            let mut hash = Sha512::new();
            hash.update(r);
            hash.update(public);
            hash.update(msg);
            let challenge = Scalar::from_bytes_mod_order_wide(&hash.finalize().into());
            let parity = challenge.to_bytes()[0] & 1;
            let mut signature = [0; 64];
            signature[..32].copy_from_slice(&r);
            signature[32..].copy_from_slice(&(nonce + challenge * secret).to_bytes());
            assert_eq!(
                verify_ed25519_strict_bytes(public, &msg, signature),
                parity == 1
            );
            seen[usize::from(parity)] = true;
        }
        assert_eq!(seen, [true; 2]);
    }

    #[test]
    fn hkdf_and_tokens_match_node_crypto() {
        let d: DeploymentId = "test-v2".parse().unwrap();
        let epoch = Epoch::new(42).unwrap();
        let entropy = [7; 16];
        let board = [9; 32];
        assert_eq!(
            derive_root_secret_s(&entropy, &d).unwrap(),
            decimal(
                "11939892080226338980197265482356320211167374354400343797733046381903274141072"
            )
        );
        for (actual, expected) in [
            (
                derive_epoch_kem_seed(&entropy, &d, epoch).unwrap(),
                "48d03d91c9b6fb97fa85aab60897c3f1860d95679cdb149034b0c2302f83ceff",
            ),
            (
                derive_wrap_owner_seed(&entropy, &d, epoch).unwrap(),
                "c8463e594bdf9932e9cffa428cbd05d400be9e2e73e2a274ce59df0c3dbeb3b2",
            ),
            (
                derive_admin_kem_seed(&entropy, &d).unwrap(),
                "1c62a41acd5233751a3e1fe8aa32d3f8d37437bab8c30ae47fa9c38c6fce0c27",
            ),
            (
                derive_persona_log_key(&board, &d, epoch).unwrap(),
                "14012a743fc553ace66e3a937746c4b8705fbdbffa9aa9f53e38cd8dd6f8c5d5",
            ),
            (
                derive_backchain_wrap_key(&board, &d, epoch).unwrap(),
                "b6416400f2ad0986d11eedff161a7f5f91d233234c11d6e138442bca3cbf27b3",
            ),
        ] {
            assert_eq!(hex::encode(actual), expected);
        }
        let token = derive_read_token(&board, &d, epoch);
        assert_eq!(
            hex::encode(token),
            "5e67ec9587b11cf9b813eb53e92fcbe820f527f8b2afb94e680a4e305a2048e5"
        );
        assert_eq!(
            read_token_hash(&token).to_hex(),
            "ff0bf81a0fc1a16b10d5500cb8f3ca8da7cb30a347605371dbe573c213c0006e"
        );
        assert!(derive_hkdf(&entropy, &json!([]), &mut [0; 255 * 32]).is_ok());
        assert!(derive_hkdf(&entropy, &json!([]), &mut [0; 255 * 32 + 1]).is_err());
    }

    #[test]
    fn backchain_wrap_matches_node_crypto_and_authenticates_full_context() {
        let d: DeploymentId = "test-v2".parse().unwrap();
        let other_d: DeploymentId = "test-other".parse().unwrap();
        let epoch = Epoch::new(42).unwrap();
        let first = Epoch::new(1).unwrap();
        let key = derive_backchain_wrap_key(&[9; 32], &d, epoch).unwrap();
        let previous = [11; 32];
        let wrapped = seal_prev_key_wrap(&key, &previous, &d, epoch, [5; 12]).unwrap();
        assert_eq!(
            hex::encode(wrapped),
            "050505050505050505050505957d396f5cd276d07cd930d18d48fe0fda7e33963af1cda7db650f95702f617f8e69dcddc83e7d47cc6c7d665425933e"
        );
        assert_eq!(
            open_prev_key_wrap(&key, &wrapped, &d, epoch).unwrap(),
            previous
        );
        assert!(open_prev_key_wrap(&key, &wrapped, &other_d, epoch).is_err());
        assert!(open_prev_key_wrap(&key, &wrapped, &d, Epoch::new(43).unwrap()).is_err());
        assert!(open_prev_key_wrap(&[0; 32], &wrapped, &d, epoch).is_err());
        assert!(seal_prev_key_wrap(&key, &previous, &d, first, [5; 12]).is_err());
        assert!(open_prev_key_wrap(&key, &wrapped, &d, first).is_err());
        for index in [0, 12, 44, 59] {
            let mut tampered = wrapped;
            tampered[index] ^= 1;
            assert!(open_prev_key_wrap(&key, &tampered, &d, epoch).is_err());
        }
    }

    #[test]
    fn field_derivations_match_circom_poseidon_hash_only() {
        let d: DeploymentId = "test-v2".parse().unwrap();
        let e = Epoch::new(42).unwrap();
        let d_hash = deployment_hash(&d);
        let s = derive_root_secret_s(&[7; 16], &d).unwrap();
        assert_eq!(
            d_hash,
            decimal("3889861821501359014672910003902273200734476780772882993055524483589526907833")
        );
        assert_eq!(
            derive_directory_id(d_hash, s),
            decimal("57258348075020644980195621876490880189408676029982687182787467456641535512")
        );
        let (sk, commitment) = derive_epoch_commitment(d_hash, s, e);
        assert_eq!(
            sk,
            super::poseidon_hash4(Fr::from(super::TAG_TERM_SK), d_hash, s, Fr::from(e.get()))
        );
        assert_eq!(
            commitment,
            super::poseidon_hash2(Fr::from(super::TAG_EPOCH_COMM), sk)
        );
        let scope = signal_scalar(&json!(["proxeny-poll-v2", "test-v2", "42"])).to_fr();
        assert_eq!(
            derive_member_nullifier(scope, sk),
            super::poseidon_hash3(Fr::from(super::TAG_NULLIFIER), scope, sk)
        );
        assert_ne!(
            derive_member_nullifier(scope, sk),
            derive_member_nullifier(scope + Fr::from(1_u64), sk)
        );
        assert_eq!(
            derive_persona_tag(d_hash, s, Fr::from(12)),
            decimal(
                "20136670119241259928434780363968740354355492973551464902785125106241956509410"
            )
        );
        assert_eq!(
            derive_link_tag(d_hash, s, Fr::from(13)),
            decimal(
                "16178850782781181618983134040889291735622521383739612052819690183210322369412"
            )
        );
        assert_eq!(
            derive_claim_nullifier(d_hash, s, e, PersonaSlot::Secondary),
            decimal(
                "14672998611427858422963252769549661847341525835544201952849212358506043119379"
            )
        );
    }

    #[test]
    fn binding_fields_and_sas_match_sha256_vectors() {
        let d: DeploymentId = "test-v2".parse().unwrap();
        let dir_id = Bn254Scalar::from_fr(Fr::from(123_u64));
        let handoff_kem = [0x22_u8; 1216];
        let admin_nonce = [0xaa_u8; 16];
        assert!(qr_sas_6digit(&d, dir_id, &handoff_kem, &admin_nonce) < 1_000_000);
        let owner_sk = SigningKey::from_bytes(&[19; 32]);
        let owner_pk = Ed25519PubKeyBytes::from_bytes(owner_sk.verifying_key().to_bytes()).unwrap();
        assert_ne!(persona_pk_field(&owner_pk), Fr::ZERO);
        assert_ne!(
            kem_pub_field(WrapTarget::Primary {
                kem_pub_e: &handoff_kem,
                wrap_owner_pk_e: &owner_pk,
            }),
            Fr::ZERO
        );
        assert_eq!(kem_pub_field(WrapTarget::Secondary), Fr::ZERO);
    }

    #[test]
    fn canonical_preimages_pin_domains_order_and_decimal_strings() {
        let d: DeploymentId = "test-v2".parse().unwrap();
        let e = Epoch::new(42).unwrap();
        let seq = LogSeq::new(u64::MAX);
        let s = |n: u64| Bn254Scalar::from_fr(Fr::from(n));
        let h = |byte: u8| Sha256Digest::from_bytes([byte; 32]);
        let hex_a = "aa".repeat(32);
        let hex_b = "bb".repeat(32);
        for (value, expected) in [
            (
                admission_cert_preimage(&d, AdmitKind::DirectQr, h(0xaa), s(77), e, 2),
                format!(r#"["proxeny-admit-v2","test-v2","1","{hex_a}","77","42","2"]"#),
            ),
            (
                persona_claim_sig_preimage(
                    &d,
                    e,
                    PersonaSlot::Secondary,
                    s(1),
                    s(2),
                    s(3),
                    s(4),
                    s(5),
                    s(0),
                    s(7),
                ),
                r#"["proxeny-persona-claim-v2","test-v2","42","1","1","2","3","4","5","0","7"]"#
                    .to_owned(),
            ),
            (
                persona_name_sig_preimage(&d, h(0xaa), seq, e, h(0xbb)),
                format!(
                    r#"["proxeny-persona-name-v2","test-v2","{hex_a}","18446744073709551615","42","{hex_b}"]"#
                ),
            ),
            (
                mod_accept_sig_preimage(&d, h(0xaa), h(0xbb)),
                format!(r#"["proxeny-mod-accept-v2","test-v2","{hex_a}","{hex_b}"]"#),
            ),
            (
                enrollment_seal_sig_preimage(&d, seq, e, 3, h(0xaa), s(2)),
                format!(
                    r#"["proxeny-enrollment-seal-v2","test-v2","18446744073709551615","42","3","{hex_a}","2"]"#
                ),
            ),
            (
                gateway_config_sig_preimage(&d, seq, [0x11; 8], h(0xbb), LogSeq::new(12)),
                format!(
                    r#"["proxeny-gateway-config-v2","test-v2","18446744073709551615","1111111111111111","{hex_b}","12"]"#
                ),
            ),
            (
                poll_seal_sig_preimage(&d, seq, [0x22; 32], e, 5, h(0xbb)),
                format!(
                    r#"["proxeny-poll-seal-v2","test-v2","18446744073709551615","{}","42","5","{hex_b}"]"#,
                    "22".repeat(32)
                ),
            ),
            (
                epoch_activate_sig_preimage(&d, seq, e),
                r#"["proxeny-epoch-activate-v2","test-v2","18446744073709551615","42"]"#.to_owned(),
            ),
        ] {
            assert_eq!(canonical(&value), expected.as_bytes());
        }
    }

    #[test]
    fn ban_digest_and_chunks_preserve_tombstone_positions() {
        let tombstone = BanEntry::tombstone();
        let entry = |n| BanEntry {
            tag_nonce: Bn254Scalar::from_fr(Fr::from(n)),
            banned_tag: Bn254Scalar::from_fr(Fr::from(n + 1)),
        };
        assert_eq!(
            ban_list_digest(&[entry(0), entry(2)]).to_hex(),
            "44ab9634f99e1db3b6c222c56e6d82fec5e1fd46331646997185dbb8612c81c2"
        );
        assert_ne!(
            ban_list_digest(&[entry(0), tombstone]),
            ban_list_digest(&[entry(0)])
        );
        let mut entries: Vec<_> = (0_u64..49).map(entry).collect();
        entries[15] = tombstone;
        entries[16] = tombstone;
        for size in [0_usize, 1, 15, 16, 17, 47, 48, 49] {
            let (first, rest) = pack_ban_chunks(&entries[..size]);
            assert_eq!(rest.len(), size.saturating_sub(16).div_ceil(32));
            let packed: Vec<_> = first
                .into_iter()
                .chain(rest.into_iter().flatten())
                .collect();
            assert_eq!(packed[..size], entries[..size]);
            assert!(packed[size..].iter().all(|entry| *entry == tombstone));
        }
    }
}
