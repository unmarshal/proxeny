use std::{collections::BTreeSet, fmt::Write as _};

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};

use super::{
    crypto::verify_ed25519_strict_bytes,
    types::{Ed25519PubKeyBytes, Sha256Digest},
};
use crate::{Rejection, crypto::canonical_decimal};

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Maximum number of signature lines permitted in a single C2SP signed note.
pub const MAX_NOTE_SIGNATURES: usize = 64;

/// RFC 6962 §2.1 & C2SP `tlog-checkpoint` empty-tree hash (`SHA-256("")`).
pub const EMPTY_TREE_ROOT: Sha256Digest = Sha256Digest::from_bytes([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);

#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut triples = bytes.chunks_exact(3);
    for triple in &mut triples {
        let a = triple[0];
        let b = triple[1];
        let c = triple[2];
        push_base64(&mut out, a >> 2);
        push_base64(&mut out, ((a & 3) << 4) | (b >> 4));
        push_base64(&mut out, ((b & 15) << 2) | (c >> 6));
        push_base64(&mut out, c & 63);
    }
    match triples.remainder() {
        [a] => {
            push_base64(&mut out, a >> 2);
            push_base64(&mut out, (a & 3) << 4);
            out.push_str("==");
        }
        [a, b] => {
            push_base64(&mut out, a >> 2);
            push_base64(&mut out, ((a & 3) << 4) | (b >> 4));
            push_base64(&mut out, (b & 15) << 2);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn push_base64(out: &mut String, sextet: u8) {
    out.push(char::from(BASE64[usize::from(sextet)]));
}

const fn sextet(byte: u8) -> Result<u8, Rejection> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Rejection::bad("Invalid base64 character")),
    }
}

pub fn decode_base64(value: &str) -> Result<Vec<u8>, Rejection> {
    let (groups, remainder) = value.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(Rejection::bad("Invalid base64 length"));
    }
    let mut out = Vec::with_capacity(groups.len() * 3);
    for (i, &[a, b, c, d]) in groups.iter().enumerate() {
        let a = sextet(a)?;
        let b = sextet(b)?;
        out.push((a << 2) | (b >> 4));
        if c == b'=' {
            if i + 1 != groups.len() {
                return Err(Rejection::bad("Invalid base64 padding"));
            }
            if d != b'=' {
                return Err(Rejection::bad("Invalid base64 padding"));
            }
            if b & 15 != 0 {
                return Err(Rejection::bad("Invalid base64 padding"));
            }
            break;
        }
        let c = sextet(c)?;
        out.push((b << 4) | (c >> 2));
        if d == b'=' {
            if i + 1 != groups.len() {
                return Err(Rejection::bad("Invalid base64 padding"));
            }
            if c & 3 != 0 {
                return Err(Rejection::bad("Invalid base64 padding"));
            }
            break;
        }
        out.push((c << 6) | sextet(d)?);
    }
    Ok(out)
}

#[must_use]
pub fn rfc6962_leaf_hash(data: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update([0]);
    hasher.update(data);
    Sha256Digest::from_bytes(hasher.finalize().into())
}

#[must_use]
pub fn rfc6962_node_hash(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update([1]);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Sha256Digest::from_bytes(hasher.finalize().into())
}

#[must_use]
pub fn rfc6962_merkle_root(leaf_hashes: &[Sha256Digest]) -> Sha256Digest {
    match leaf_hashes {
        [] => EMPTY_TREE_ROOT,
        [leaf] => *leaf,
        _ => {
            let (left, right) = leaf_hashes.split_at(split_index(leaf_hashes.len()));
            rfc6962_node_hash(&rfc6962_merkle_root(left), &rfc6962_merkle_root(right))
        }
    }
}

// Largest power of two strictly below a subtree size greater than one.
const fn split_index(size: usize) -> usize {
    1 << (size - 1).ilog2()
}

const fn split_size(size: u64) -> u64 {
    1 << (size - 1).ilog2()
}

pub fn prove_inclusion(
    leaf_hashes: &[Sha256Digest],
    index: u64,
) -> Result<Vec<Sha256Digest>, Rejection> {
    let index = usize::try_from(index).map_err(|_| Rejection::bad("Leaf index out of bounds"))?;
    if index >= leaf_hashes.len() {
        return Err(Rejection::bad("Leaf index out of bounds"));
    }
    let mut proof = Vec::new();
    inclusion_path(leaf_hashes, index, &mut proof);
    Ok(proof)
}

fn inclusion_path(leaves: &[Sha256Digest], index: usize, proof: &mut Vec<Sha256Digest>) {
    if leaves.len() == 1 {
        return;
    }
    let (left, right) = leaves.split_at(split_index(leaves.len()));
    if index < left.len() {
        inclusion_path(left, index, proof);
        proof.push(rfc6962_merkle_root(right));
    } else {
        inclusion_path(right, index - left.len(), proof);
        proof.push(rfc6962_merkle_root(left));
    }
}

fn take_proof(proof: &mut &[Sha256Digest]) -> Result<Sha256Digest, Rejection> {
    let (hash, remainder) = proof
        .split_first()
        .ok_or(Rejection::bad("Truncated Merkle proof"))?;
    *proof = remainder;
    Ok(*hash)
}

pub fn verify_inclusion(
    leaf_hash: &Sha256Digest,
    index: u64,
    tree_size: u64,
    root: &Sha256Digest,
    mut proof: &[Sha256Digest],
) -> Result<(), Rejection> {
    if index >= tree_size {
        return Err(Rejection::bad("Leaf index out of bounds"));
    }
    let computed = inclusion_root(leaf_hash, index, tree_size, &mut proof)?;
    if &computed != root {
        return Err(Rejection::bad("Invalid Merkle inclusion proof"));
    }
    if !proof.is_empty() {
        return Err(Rejection::bad("Trailing hashes in Merkle inclusion proof"));
    }
    Ok(())
}

fn inclusion_root(
    leaf: &Sha256Digest,
    index: u64,
    size: u64,
    proof: &mut &[Sha256Digest],
) -> Result<Sha256Digest, Rejection> {
    if size == 1 {
        return Ok(*leaf);
    }
    let split = split_size(size);
    if index < split {
        let left = inclusion_root(leaf, index, split, proof)?;
        Ok(rfc6962_node_hash(&left, &take_proof(proof)?))
    } else {
        let right = inclusion_root(leaf, index - split, size - split, proof)?;
        Ok(rfc6962_node_hash(&take_proof(proof)?, &right))
    }
}

enum ConsistencySeed {
    TrustedOldRoot,
    Proof,
}

pub fn prove_consistency(
    leaf_hashes: &[Sha256Digest],
    old_size: u64,
) -> Result<Vec<Sha256Digest>, Rejection> {
    let old_size =
        usize::try_from(old_size).map_err(|_| Rejection::bad("Invalid old tree size"))?;
    if old_size > leaf_hashes.len() {
        return Err(Rejection::bad("Invalid old tree size"));
    }
    let mut proof = Vec::new();
    if old_size != 0 {
        consistency_path(
            leaf_hashes,
            old_size,
            ConsistencySeed::TrustedOldRoot,
            &mut proof,
        );
    }
    Ok(proof)
}

fn consistency_path(
    leaves: &[Sha256Digest],
    old_size: usize,
    seed: ConsistencySeed,
    proof: &mut Vec<Sha256Digest>,
) {
    if old_size == leaves.len() {
        if matches!(seed, ConsistencySeed::Proof) {
            proof.push(rfc6962_merkle_root(leaves));
        }
        return;
    }

    let (left, right) = leaves.split_at(split_index(leaves.len()));
    if old_size <= left.len() {
        consistency_path(left, old_size, seed, proof);
        proof.push(rfc6962_merkle_root(right));
    } else {
        consistency_path(right, old_size - left.len(), ConsistencySeed::Proof, proof);
        proof.push(rfc6962_merkle_root(left));
    }
}

pub fn verify_consistency(
    old_size: u64,
    old_root: &Sha256Digest,
    new_size: u64,
    new_root: &Sha256Digest,
    mut proof: &[Sha256Digest],
) -> Result<(), Rejection> {
    if old_size > new_size {
        return Err(Rejection::bad("Invalid old tree size"));
    }
    if old_size == 0 {
        if *old_root != EMPTY_TREE_ROOT {
            return Err(Rejection::bad("Invalid empty-tree root"));
        }
        if !proof.is_empty() {
            return Err(Rejection::bad("Invalid empty-tree consistency proof"));
        }
        if new_size == 0 && *new_root != EMPTY_TREE_ROOT {
            return Err(Rejection::bad("Invalid empty-tree root"));
        }
        return Ok(());
    }
    let (computed_old, computed_new) =
        consistency_roots(old_size, new_size, Some(old_root), &mut proof)?;
    if &computed_old != old_root {
        return Err(Rejection::bad("Invalid Merkle consistency proof"));
    }
    if &computed_new != new_root {
        return Err(Rejection::bad("Invalid Merkle consistency proof"));
    }
    if !proof.is_empty() {
        return Err(Rejection::bad(
            "Trailing hashes in Merkle consistency proof",
        ));
    }
    Ok(())
}

fn consistency_roots(
    old_size: u64,
    new_size: u64,
    seed: Option<&Sha256Digest>,
    proof: &mut &[Sha256Digest],
) -> Result<(Sha256Digest, Sha256Digest), Rejection> {
    if old_size == new_size {
        let root = if let Some(old_root) = seed {
            *old_root
        } else {
            take_proof(proof)?
        };
        return Ok((root, root));
    }

    let split = split_size(new_size);
    if old_size <= split {
        let (old, left) = consistency_roots(old_size, split, seed, proof)?;
        Ok((old, rfc6962_node_hash(&left, &take_proof(proof)?)))
    } else {
        // The old root spans this split, so the right subtree needs its own seed.
        let (old_right, new_right) =
            consistency_roots(old_size - split, new_size - split, None, proof)?;
        let left = take_proof(proof)?;
        Ok((
            rfc6962_node_hash(&left, &old_right),
            rfc6962_node_hash(&left, &new_right),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointBody {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: Sha256Digest,
}

impl CheckpointBody {
    #[must_use]
    pub fn format_body(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.tree_size,
            encode_base64(self.root_hash.as_bytes())
        )
    }

    pub fn parse_body(text: &str) -> Result<Self, Rejection> {
        let invalid = || Rejection::bad("Invalid checkpoint body");
        let mut fields = text.strip_suffix('\n').ok_or_else(invalid)?.split('\n');
        let origin = fields.next().ok_or_else(invalid)?;
        if !valid_name(origin) || origin.len() > 255 {
            return Err(Rejection::bad("Invalid checkpoint origin"));
        }
        let size = fields.next().ok_or_else(invalid)?;
        if !canonical_decimal(size) {
            return Err(Rejection::bad("Invalid checkpoint tree size"));
        }
        let tree_size = size
            .parse()
            .map_err(|_| Rejection::bad("Invalid checkpoint tree size"))?;
        let root = decode_base64(fields.next().ok_or_else(invalid)?)?;
        let root_hash = Sha256Digest::from_bytes(root.try_into().map_err(|_| invalid())?);
        if fields.next().is_some() {
            return Err(invalid());
        }
        Ok(Self {
            origin: origin.to_owned(),
            tree_size,
            root_hash,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignatureLine {
    pub name: String,
    pub key_id: [u8; 4],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNote {
    pub body: String,
    pub signatures: Vec<NoteSignatureLine>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '+')
}

/// Formats a note whose body ends with a newline.
#[must_use]
pub fn format_signed_note(note: &SignedNote) -> String {
    let mut out = note.body.clone();
    out.push('\n');
    for signature in &note.signatures {
        let mut bytes = signature.key_id.to_vec();
        bytes.extend_from_slice(&signature.signature);
        writeln!(out, "— {} {}", signature.name, encode_base64(&bytes))
            .expect("writing to a String");
    }
    out
}

pub fn parse_signed_note(text: &str) -> Result<SignedNote, Rejection> {
    let invalid = || Rejection::bad("Invalid signed note");
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(invalid());
    }
    if !text.ends_with('\n') {
        return Err(invalid());
    }
    let (body, lines) = text.rsplit_once("\n\n").ok_or_else(invalid)?;
    if body.is_empty() {
        return Err(invalid());
    }
    let mut signatures = Vec::new();
    let mut seen_signers = BTreeSet::new();
    for line in lines.split_terminator('\n') {
        if signatures.len() >= MAX_NOTE_SIGNATURES {
            return Err(Rejection::bad("Too many signed note signatures"));
        }
        let (name, encoded) = line
            .strip_prefix("— ")
            .and_then(|line| line.split_once(' '))
            .ok_or_else(invalid)?;
        if !valid_name(name) {
            return Err(Rejection::bad("Invalid note key name"));
        }
        let bytes = decode_base64(encoded)?;
        let (key_id, signature) = bytes.split_first_chunk().ok_or_else(invalid)?;
        if signature.is_empty() {
            return Err(invalid());
        }
        if !seen_signers.insert((name.to_owned(), *key_id)) {
            return Err(Rejection::bad("Duplicate signer in signed note"));
        }
        signatures.push(NoteSignatureLine {
            name: name.to_owned(),
            key_id: *key_id,
            signature: signature.to_vec(),
        });
    }
    if signatures.is_empty() {
        return Err(invalid());
    }
    Ok(SignedNote {
        body: format!("{body}\n"),
        signatures,
    })
}

fn note_key_id(name: &str, algorithm: u8, pub_bytes: [u8; 32]) -> [u8; 4] {
    let mut hash = Sha256::new();
    hash.update(name.as_bytes());
    hash.update([b'\n', algorithm]);
    hash.update(pub_bytes);
    *hash
        .finalize()
        .first_chunk()
        .expect("SHA-256 has at least four bytes")
}

#[must_use]
pub fn ed25519_note_key_id(name: &str, pub_bytes: [u8; 32]) -> [u8; 4] {
    note_key_id(name, 0x01, pub_bytes)
}

#[must_use]
pub fn witness_v1_key_id(name: &str, pub_bytes: [u8; 32]) -> [u8; 4] {
    note_key_id(name, 0x04, pub_bytes)
}

#[must_use]
pub fn sign_checkpoint_ed25519(
    name: &str,
    signing_key: &SigningKey,
    body: &CheckpointBody,
) -> NoteSignatureLine {
    NoteSignatureLine {
        name: name.to_owned(),
        key_id: ed25519_note_key_id(name, signing_key.verifying_key().to_bytes()),
        signature: signing_key
            .sign(body.format_body().as_bytes())
            .to_bytes()
            .to_vec(),
    }
}

#[must_use]
pub fn verify_checkpoint_ed25519(
    name: &str,
    pub_key: &Ed25519PubKeyBytes,
    body: &CheckpointBody,
    sig_line: &NoteSignatureLine,
) -> bool {
    let pub_bytes = *pub_key.as_bytes();
    if name != sig_line.name || ed25519_note_key_id(name, pub_bytes) != sig_line.key_id {
        return false;
    }
    let Ok(signature) = sig_line.signature.as_slice().try_into() else {
        return false;
    };
    verify_ed25519_strict_bytes(pub_bytes, body.format_body().as_bytes(), signature)
}

fn cosignature_message(timestamp: u64, body: &CheckpointBody) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{}", body.format_body())
}

#[must_use]
pub fn sign_cosignature_v1(
    name: &str,
    signing_key: &SigningKey,
    timestamp: u64,
    body: &CheckpointBody,
) -> NoteSignatureLine {
    let mut signature = Vec::with_capacity(72);
    signature.extend_from_slice(&timestamp.to_be_bytes());
    signature.extend_from_slice(
        &signing_key
            .sign(cosignature_message(timestamp, body).as_bytes())
            .to_bytes(),
    );
    NoteSignatureLine {
        name: name.to_owned(),
        key_id: witness_v1_key_id(name, signing_key.verifying_key().to_bytes()),
        signature,
    }
}

#[must_use]
pub fn verify_cosignature_v1(
    name: &str,
    pub_key: &Ed25519PubKeyBytes,
    body: &CheckpointBody,
    sig_line: &NoteSignatureLine,
) -> Option<u64> {
    let pub_bytes = *pub_key.as_bytes();
    if name != sig_line.name || witness_v1_key_id(name, pub_bytes) != sig_line.key_id {
        return None;
    }
    let (time, signature) = sig_line.signature.split_first_chunk()?;
    let timestamp = u64::from_be_bytes(*time);
    let signature = signature.try_into().ok()?;
    verify_ed25519_strict_bytes(
        pub_bytes,
        cosignature_message(timestamp, body).as_bytes(),
        signature,
    )
    .then_some(timestamp)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessKey<'a> {
    pub name: &'a str,
    pub pub_key: Ed25519PubKeyBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCosignature {
    pub name: String,
    pub key_id: [u8; 4],
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub body: CheckpointBody,
    pub cosignatures: Vec<VerifiedCosignature>,
}

pub fn verify_witnessed_checkpoint(
    note: &SignedNote,
    expected_origin: &str,
    coord_pk: &Ed25519PubKeyBytes,
    witnesses: &[WitnessKey<'_>],
    threshold_k: usize,
) -> Result<VerifiedCheckpoint, Rejection> {
    let body = CheckpointBody::parse_body(&note.body)?;
    if body.origin != expected_origin {
        return Err(Rejection::bad("Checkpoint origin mismatch"));
    }
    let has_coord_sig = note
        .signatures
        .iter()
        .any(|line| verify_checkpoint_ed25519(expected_origin, coord_pk, &body, line));
    if !has_coord_sig {
        return Err(Rejection::bad(
            "Missing valid Coordinator checkpoint signature",
        ));
    }

    let mut seen_pubkeys = BTreeSet::new();
    for witness in witnesses {
        if !seen_pubkeys.insert(*witness.pub_key.as_bytes()) {
            return Err(Rejection::bad("Duplicate witness public key"));
        }
    }
    let mut seen_witnesses = BTreeSet::new();
    let mut cosignatures = Vec::new();
    for line in &note.signatures {
        for witness in witnesses {
            let Some(timestamp) =
                verify_cosignature_v1(witness.name, &witness.pub_key, &body, line)
            else {
                continue;
            };
            if !seen_witnesses.insert((witness.name.to_owned(), line.key_id)) {
                return Err(Rejection::bad("Duplicate witness cosignature"));
            }
            cosignatures.push(VerifiedCosignature {
                name: witness.name.to_owned(),
                key_id: line.key_id,
                timestamp,
            });
            break;
        }
    }
    if cosignatures.len() < threshold_k {
        return Err(Rejection::bad("Insufficient witness cosignatures"));
    }
    Ok(VerifiedCheckpoint { body, cosignatures })
}

pub fn tile_path(level: u8, index: u64, partial_width: Option<u16>) -> Result<String, Rejection> {
    if level > 63 {
        return Err(Rejection::bad("Invalid Merkle tile level"));
    }
    if partial_width.is_some_and(|width| !(1..256).contains(&width)) {
        return Err(Rejection::bad("Invalid partial tile width"));
    }
    let digits = index.to_string();
    let mut path = format!("tile/{level}/");
    let mut remaining = digits.as_str();
    while remaining.len() > 3 {
        let width = (remaining.len() - 1) % 3 + 1;
        let (chunk, rest) = remaining.split_at(width);
        write!(path, "x{chunk:0>3}/").expect("writing to a String");
        remaining = rest;
    }
    write!(path, "{remaining:0>3}").expect("writing to a String");
    if let Some(width) = partial_width {
        write!(path, ".p/{width}").expect("writing to a String");
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::{
        CheckpointBody, EMPTY_TREE_ROOT, MAX_NOTE_SIGNATURES, SignedNote, WitnessKey,
        decode_base64, ed25519_note_key_id, encode_base64, format_signed_note, parse_signed_note,
        prove_consistency, prove_inclusion, rfc6962_leaf_hash, rfc6962_merkle_root,
        sign_checkpoint_ed25519, sign_cosignature_v1, tile_path, verify_checkpoint_ed25519,
        verify_consistency, verify_cosignature_v1, verify_inclusion, verify_witnessed_checkpoint,
        witness_v1_key_id,
    };
    use crate::v2::types::{Ed25519PubKeyBytes, Sha256Digest};

    #[test]
    fn rfc4648_vectors_and_padding_rejections() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode_base64(raw.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded).unwrap(), raw.as_bytes());
        }
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        assert_eq!(decode_base64(&encode_base64(&bytes)).unwrap(), bytes);
        for invalid in [
            "Zg", "Zg=", "Zg===", "Zg==\n", " Zg=", "Zm 8", "Zh==", "Zm9=", "Zg==Zm9v", "Zg=A",
            "====", "_w==", "éé",
        ] {
            assert!(decode_base64(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn unbalanced_tree_and_prefix_proof_have_known_hashes() {
        let leaves = b"abcde"
            .iter()
            .map(|b| rfc6962_leaf_hash(&[*b]))
            .collect::<Vec<_>>();
        let root = rfc6962_merkle_root(&leaves);
        assert_eq!(
            root.to_hex(),
            "fe14a5426fbd70c0fa73f52342afed0da0bd23c4838662ccf6b88a3070ead97b"
        );
        let proof = prove_consistency(&leaves, 3).unwrap();
        let expected = [
            "597fcb31282d34654c200d3418fca5705c648ebf326ec73d8ddef11841f876d8",
            "d070dc5b8da9aea7dc0f5ad4c29d89965200059c9a0ceca3abd5da2492dcb71d",
            "b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb",
            "2824a7ccda2caa720c85c9fba1e8b5b735eecfdb03878e4f8dfe6c3625030bc4",
        ]
        .map(|hex| Sha256Digest::from_hex(hex).unwrap());
        assert_eq!(proof, expected);
        let old_root = rfc6962_merkle_root(&leaves[..3]);
        assert!(verify_consistency(3, &old_root, 5, &root, &proof).is_ok());
        let mut swapped = proof;
        swapped.swap(0, 1);
        assert!(verify_consistency(3, &old_root, 5, &root, &swapped).is_err());
        assert!(verify_consistency(3, &old_root, 5, &root, &expected[..3]).is_err());
        assert!(verify_consistency(3, &Sha256Digest::ZERO, 5, &root, &expected).is_err());
    }

    #[test]
    fn merkle_proofs_cover_empty_equal_power_of_two_and_unbalanced_sizes() {
        let leaves = (0_u8..=40)
            .map(|b| rfc6962_leaf_hash(&[b]))
            .collect::<Vec<_>>();
        let roots: Vec<_> = (0..=leaves.len())
            .map(|size| rfc6962_merkle_root(&leaves[..size]))
            .collect();
        assert_eq!(roots[0], EMPTY_TREE_ROOT);
        assert_eq!(roots[1], leaves[0]);
        for (size, root) in roots.iter().enumerate() {
            let tree_size = u64::try_from(size).unwrap();
            for (index, leaf) in leaves[..size].iter().enumerate() {
                let index = u64::try_from(index).unwrap();
                let mut proof = prove_inclusion(&leaves[..size], index).unwrap();
                assert!(verify_inclusion(leaf, index, tree_size, root, &proof).is_ok());
                assert!(
                    verify_inclusion(&Sha256Digest::ZERO, index, tree_size, root, &proof).is_err()
                );
                if !proof.is_empty() {
                    assert!(verify_inclusion(leaf, index, tree_size, root, &proof[1..]).is_err());
                }
                proof.push(Sha256Digest::ZERO);
                assert!(verify_inclusion(leaf, index, tree_size, root, &proof).is_err());
            }
            for (old_size, old_root) in roots[..=size].iter().enumerate() {
                let old_size = u64::try_from(old_size).unwrap();
                let mut proof = prove_consistency(&leaves[..size], old_size).unwrap();
                assert!(verify_consistency(old_size, old_root, tree_size, root, &proof).is_ok());
                proof.push(Sha256Digest::ZERO);
                assert!(verify_consistency(old_size, old_root, tree_size, root, &proof).is_err());
            }
            assert!(prove_inclusion(&leaves[..size], tree_size).is_err());
            assert!(prove_consistency(&leaves[..size], tree_size + 1).is_err());
        }
        assert!(verify_consistency(0, &roots[1], 4, &roots[4], &[]).is_err());
        assert!(verify_consistency(0, &Sha256Digest::ZERO, 4, &roots[4], &[]).is_err());
        assert!(verify_consistency(0, &roots[0], 0, &roots[1], &[]).is_err());
        assert!(verify_consistency(0, &roots[0], 0, &Sha256Digest::ZERO, &[]).is_err());
        assert!(verify_consistency(2, &roots[2], 1, &roots[1], &[]).is_err());
        assert!(verify_consistency(2, &roots[2], 2, &roots[1], &[]).is_err());
        assert!(verify_inclusion(&leaves[0], u64::MAX - 1, u64::MAX, &roots[1], &[]).is_err());
        assert!(verify_consistency(1, &roots[1], u64::MAX, &roots[2], &[]).is_err());
    }

    #[test]
    fn checkpoint_parser_enforces_canonical_origin_size_and_hash() {
        let root = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
        let text = format!("example.com/log\n20852163\n{root}\n");
        let body = CheckpointBody::parse_body(&text).unwrap();
        assert_eq!(body.origin, "example.com/log");
        assert_eq!(body.tree_size, 20_852_163);
        assert_eq!(body.format_body(), text);
        assert!(
            CheckpointBody::parse_body(&format!("example.com/log\n{}\n{root}\n", u64::MAX)).is_ok()
        );
        for origin in [
            "",
            "a+b",
            "a b",
            "a\tb",
            "a\u{007f}b",
            "a\u{2003}b",
            &"a".repeat(256),
        ] {
            assert!(CheckpointBody::parse_body(&format!("{origin}\n0\n{root}\n")).is_err());
        }
        for size in ["", "-1", "+1", "01", " 1", "18446744073709551616"] {
            assert!(CheckpointBody::parse_body(&format!("a\n{size}\n{root}\n")).is_err());
        }
        for invalid in [
            text.trim_end().to_owned(),
            format!("{text}\n"),
            format!("{text}extension\n"),
            "a\n1\nZg==\n".to_owned(),
            text.replace('\n', "\r\n"),
        ] {
            assert!(CheckpointBody::parse_body(&invalid).is_err());
        }
    }

    #[test]
    fn signed_note_matches_c2sp_vector_and_rejects_bad_framing() {
        let text = "This is an example message.\n\n— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
        let note = parse_signed_note(text).unwrap();
        assert_eq!(format_signed_note(&note), text);
        let key = decode_base64("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").unwrap();
        let public: [u8; 32] = key[1..].try_into().unwrap();
        let line = &note.signatures[0];
        assert_eq!(line.key_id, [0x53, 0x0d, 0x90, 0x3a]);
        assert_eq!(ed25519_note_key_id(&line.name, public), line.key_id);
        assert!(super::verify_ed25519_strict_bytes(
            public,
            note.body.as_bytes(),
            line.signature.as_slice().try_into().unwrap()
        ));
        let multiline = text.replace("This is an example message.", "one\n\ntwo");
        assert_eq!(parse_signed_note(&multiline).unwrap().body, "one\n\ntwo\n");
        for invalid in [
            text.trim_end().to_owned(),
            format!("{text}\n"),
            text.replace("\n\n", "\n"),
            text.replace('—', "-"),
            text.replace("example.com/foo", "a+b"),
            text.replace("example.com/foo", "a\u{2003}b"),
            text.replace("This", "\tThis"),
            text.replace("This", "\u{007f}This"),
            "\n\n— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n".to_owned(),
            "body\n\n".to_owned(),
            "body\n\n— signer AQIDBA==\n".to_owned(),
        ] {
            assert!(parse_signed_note(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn checkpoint_and_timestamped_signatures_bind_the_wire_body() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pub_bytes = key.verifying_key().to_bytes();
        let public = Ed25519PubKeyBytes::from_bytes(pub_bytes).unwrap();
        let body = CheckpointBody {
            origin: "example.com/log".to_owned(),
            tree_size: 1,
            root_hash: rfc6962_leaf_hash(b"entry"),
        };
        let checkpoint = sign_checkpoint_ed25519("example.com/log", &key, &body);
        let witness_name = "example.com/witness";
        let timestamp = 1_679_315_147;
        let witness = sign_cosignature_v1(witness_name, &key, timestamp, &body);
        assert_eq!(witness.key_id, witness_v1_key_id(witness_name, pub_bytes));
        assert_ne!(witness.key_id, ed25519_note_key_id(witness_name, pub_bytes));
        assert_eq!(witness.signature[..8], timestamp.to_be_bytes());
        assert_eq!(checkpoint.signature.len(), 64);
        assert_eq!(witness.signature.len(), 72);

        let note = SignedNote {
            body: body.format_body(),
            signatures: vec![checkpoint.clone(), witness.clone()],
        };
        assert_eq!(parse_signed_note(&format_signed_note(&note)).unwrap(), note);
        assert!(verify_checkpoint_ed25519(
            &body.origin,
            &public,
            &body,
            &checkpoint
        ));
        assert_eq!(
            verify_cosignature_v1(witness_name, &public, &body, &witness),
            Some(timestamp)
        );
        assert!(!verify_checkpoint_ed25519(
            witness_name,
            &public,
            &body,
            &checkpoint
        ));
        assert_eq!(
            verify_cosignature_v1(&body.origin, &public, &body, &witness),
            None
        );
        let changed = CheckpointBody {
            tree_size: 2,
            ..body.clone()
        };
        assert!(!verify_checkpoint_ed25519(
            &body.origin,
            &public,
            &changed,
            &checkpoint
        ));
        assert_eq!(
            verify_cosignature_v1(witness_name, &public, &changed, &witness),
            None
        );
        let mut wrong_time = witness.clone();
        wrong_time.signature[7] ^= 1;
        assert_eq!(
            verify_cosignature_v1(witness_name, &public, &body, &wrong_time),
            None
        );
        let mut wrong_key_id = witness;
        wrong_key_id.key_id[0] ^= 1;
        assert_eq!(
            verify_cosignature_v1(witness_name, &public, &body, &wrong_key_id),
            None
        );
    }

    #[test]
    fn c2sp_tile_path_pads_decimal_groups() {
        assert_eq!(tile_path(0, 0, None).unwrap(), "tile/0/000");
        assert_eq!(tile_path(1, 999, Some(1)).unwrap(), "tile/1/999.p/1");
        assert_eq!(tile_path(2, 1000, None).unwrap(), "tile/2/x001/000");
        assert_eq!(
            tile_path(63, 1_234_067, Some(255)).unwrap(),
            "tile/63/x001/x234/067.p/255"
        );
        assert_eq!(
            tile_path(0, u64::MAX, None).unwrap(),
            "tile/0/x018/x446/x744/x073/x709/x551/615"
        );
        assert!(tile_path(64, 0, None).is_err());
        assert!(tile_path(0, 0, Some(0)).is_err());
        assert!(tile_path(0, 0, Some(256)).is_err());
    }

    #[test]
    fn signed_note_limits_duplicates_and_verifies_witness_quorum() {
        let coord_key = SigningKey::from_bytes(&[7; 32]);
        let w1_key = SigningKey::from_bytes(&[8; 32]);
        let w2_key = SigningKey::from_bytes(&[9; 32]);
        let coord_pk =
            Ed25519PubKeyBytes::from_bytes(coord_key.verifying_key().to_bytes()).unwrap();
        let w1_pk = Ed25519PubKeyBytes::from_bytes(w1_key.verifying_key().to_bytes()).unwrap();
        let w2_pk = Ed25519PubKeyBytes::from_bytes(w2_key.verifying_key().to_bytes()).unwrap();
        let body = CheckpointBody {
            origin: "example.com/log".to_owned(),
            tree_size: 1,
            root_hash: rfc6962_leaf_hash(b"entry"),
        };
        let c_sig = sign_checkpoint_ed25519(&body.origin, &coord_key, &body);
        let w1_sig = sign_cosignature_v1("w1.example", &w1_key, 100, &body);
        let w2_sig = sign_cosignature_v1("w2.example", &w2_key, 101, &body);

        let dup_note = SignedNote {
            body: body.format_body(),
            signatures: vec![c_sig.clone(), w1_sig.clone(), w1_sig.clone()],
        };
        assert!(parse_signed_note(&format_signed_note(&dup_note)).is_err());

        let too_many_note = SignedNote {
            body: body.format_body(),
            signatures: (0..=MAX_NOTE_SIGNATURES)
                .map(|idx| sign_checkpoint_ed25519(&format!("s{idx}.example"), &coord_key, &body))
                .collect(),
        };
        assert!(parse_signed_note(&format_signed_note(&too_many_note)).is_err());

        let witnesses = [
            WitnessKey {
                name: "w1.example",
                pub_key: w1_pk,
            },
            WitnessKey {
                name: "w2.example",
                pub_key: w2_pk,
            },
        ];
        let quorum_note = SignedNote {
            body: body.format_body(),
            signatures: vec![c_sig.clone(), w1_sig.clone(), w2_sig],
        };
        let verified =
            verify_witnessed_checkpoint(&quorum_note, "example.com/log", &coord_pk, &witnesses, 2)
                .unwrap();
        assert_eq!(verified.cosignatures.len(), 2);
        assert!(
            verify_witnessed_checkpoint(
                &quorum_note,
                "other.example/log",
                &coord_pk,
                &witnesses,
                2
            )
            .is_err()
        );
        assert!(
            verify_witnessed_checkpoint(&quorum_note, "example.com/log", &w1_pk, &witnesses, 2)
                .is_err()
        );

        let one_witness = SignedNote {
            body: body.format_body(),
            signatures: vec![c_sig, w1_sig],
        };
        assert!(
            verify_witnessed_checkpoint(&one_witness, "example.com/log", &coord_pk, &witnesses, 0)
                .is_ok()
        );
        assert!(
            verify_witnessed_checkpoint(&one_witness, "example.com/log", &coord_pk, &witnesses, 1)
                .is_ok()
        );
        assert!(
            verify_witnessed_checkpoint(&one_witness, "example.com/log", &coord_pk, &witnesses, 2)
                .is_err()
        );

        let dup_pk_witnesses = vec![
            WitnessKey {
                name: "w1.example",
                pub_key: w1_pk,
            },
            WitnessKey {
                name: "w1-alias.example",
                pub_key: w1_pk,
            },
        ];
        assert!(
            verify_witnessed_checkpoint(
                &one_witness,
                "example.com/log",
                &coord_pk,
                &dup_pk_witnesses,
                1,
            )
            .is_err()
        );
    }
}
