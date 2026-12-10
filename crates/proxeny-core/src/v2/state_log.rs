use sha2::{Digest, Sha256};

use super::{
    tlog::rfc6962_leaf_hash,
    types::{
        AdmitKind, AuthSeq, AuthorityGovKind, Bn254Scalar, Ed25519PubKeyBytes, Ed25519SigBytes,
        Epoch, LogSeq, ModerationKind, PersonaSlot, Sha256Digest, StateLeafClass,
    },
};
use crate::Rejection;

pub const MAX_STATE_LEAF_BYTES: usize = 818;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeHead {
    pub count: u64,
    pub last_seq: u64,
    pub chain_hash: Sha256Digest,
}

impl TypeHead {
    pub const GENESIS: Self = Self {
        count: 0,
        last_seq: u64::MAX,
        chain_hash: Sha256Digest::ZERO,
    };

    #[must_use]
    pub const fn genesis_array() -> [Self; 10] {
        [Self::GENESIS; 10]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafHeader {
    pub log_seq: LogSeq,
    pub type_heads_pre: [TypeHead; 10],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateLeaf {
    AuthorityGov {
        header: LeafHeader,
        auth_seq: AuthSeq,
        kind: AuthorityGovKind,
        payload_digest: Sha256Digest,
        nonce: [u8; 16],
    },
    Moderation {
        header: LeafHeader,
        epoch: Epoch,
        kind: ModerationKind,
        payload_digest: Sha256Digest,
        nonce: [u8; 16],
    },
    Admission {
        header: LeafHeader,
        admit_kind: AdmitKind,
        directory_id: Bn254Scalar,
        cert_digest: Sha256Digest,
    },
    EnrollmentSeal {
        header: LeafHeader,
        epoch: Epoch,
        batch_count: u32,
        batch_digest: Sha256Digest,
        merkle_root_e: Bn254Scalar,
        coord_sig: Ed25519SigBytes,
    },
    PersonaClaim {
        header: LeafHeader,
        epoch: Epoch,
        slot: PersonaSlot,
        persona_pk: Ed25519PubKeyBytes,
        tag_nonce: Bn254Scalar,
        persona_tag: Bn254Scalar,
        kem_pub_field: Bn254Scalar,
        nullifier: Bn254Scalar,
        link_tag_l: Bn254Scalar,
        merkle_root_e: Bn254Scalar,
        claim_proof_digest: Sha256Digest,
        persona_sig: Ed25519SigBytes,
    },
    PersonaName {
        header: LeafHeader,
        persona_pk: Ed25519PubKeyBytes,
        claim_seq: LogSeq,
        claim_epoch: Epoch,
        ciphertext_digest: Sha256Digest,
        persona_sig: Ed25519SigBytes,
    },
    ModAccept {
        header: LeafHeader,
        persona_pk_hash: Sha256Digest,
        mod_signing_pks_digest: Sha256Digest,
        persona_sig: Ed25519SigBytes,
        mod_sigs_digest: Sha256Digest,
    },
    GatewayConfig {
        header: LeafHeader,
        key_id: [u8; 8],
        hpke_config_digest: Sha256Digest,
        valid_from_seq: LogSeq,
        coord_sig: Ed25519SigBytes,
    },
    PollSeal {
        header: LeafHeader,
        poll_id: [u8; 32],
        epoch: Epoch,
        vote_count: u32,
        sorted_votes_digest: Sha256Digest,
        coord_sig: Ed25519SigBytes,
    },
    EpochActivate {
        header: LeafHeader,
        epoch: Epoch,
        coord_sig: Ed25519SigBytes,
    },
}

impl StateLeaf {
    #[must_use]
    pub const fn class(&self) -> StateLeafClass {
        match self {
            Self::AuthorityGov { .. } => StateLeafClass::AuthorityGov,
            Self::Moderation { .. } => StateLeafClass::Moderation,
            Self::Admission { .. } => StateLeafClass::Admission,
            Self::EnrollmentSeal { .. } => StateLeafClass::EnrollmentSeal,
            Self::PersonaClaim { .. } => StateLeafClass::PersonaClaim,
            Self::PersonaName { .. } => StateLeafClass::PersonaName,
            Self::ModAccept { .. } => StateLeafClass::ModAccept,
            Self::GatewayConfig { .. } => StateLeafClass::GatewayConfig,
            Self::PollSeal { .. } => StateLeafClass::PollSeal,
            Self::EpochActivate { .. } => StateLeafClass::EpochActivate,
        }
    }

    #[must_use]
    pub const fn header(&self) -> &LeafHeader {
        match self {
            Self::AuthorityGov { header, .. }
            | Self::Moderation { header, .. }
            | Self::Admission { header, .. }
            | Self::EnrollmentSeal { header, .. }
            | Self::PersonaClaim { header, .. }
            | Self::PersonaName { header, .. }
            | Self::ModAccept { header, .. }
            | Self::GatewayConfig { header, .. }
            | Self::PollSeal { header, .. }
            | Self::EpochActivate { header, .. } => header,
        }
    }
}

const fn encoded_len(class: StateLeafClass) -> usize {
    match class {
        StateLeafClass::AuthorityGov | StateLeafClass::Moderation => 546,
        StateLeafClass::Admission => 554,
        StateLeafClass::EnrollmentSeal | StateLeafClass::PollSeal => 629,
        StateLeafClass::PersonaClaim => MAX_STATE_LEAF_BYTES,
        StateLeafClass::PersonaName => 633,
        StateLeafClass::ModAccept => 649,
        StateLeafClass::GatewayConfig => 601,
        StateLeafClass::EpochActivate => 561,
    }
}

#[must_use]
pub fn encode_state_leaf(leaf: &StateLeaf) -> Vec<u8> {
    let class = leaf.class();
    let header = leaf.header();
    let mut out = Vec::with_capacity(encoded_len(class));
    out.push(class.as_u8());
    out.extend_from_slice(&header.log_seq.get().to_be_bytes());
    for head in &header.type_heads_pre {
        out.extend_from_slice(&head.count.to_be_bytes());
        out.extend_from_slice(&head.last_seq.to_be_bytes());
        out.extend_from_slice(head.chain_hash.as_bytes());
    }
    match leaf {
        StateLeaf::AuthorityGov {
            auth_seq,
            kind,
            payload_digest,
            nonce,
            ..
        } => {
            out.extend_from_slice(&auth_seq.get().to_be_bytes());
            out.push(kind.as_u8());
            out.extend_from_slice(payload_digest.as_bytes());
            out.extend_from_slice(nonce);
        }
        StateLeaf::Moderation {
            epoch,
            kind,
            payload_digest,
            nonce,
            ..
        } => {
            out.extend_from_slice(&epoch.get().to_be_bytes());
            out.push(kind.as_u8());
            out.extend_from_slice(payload_digest.as_bytes());
            out.extend_from_slice(nonce);
        }
        StateLeaf::Admission {
            admit_kind,
            directory_id,
            cert_digest,
            ..
        } => {
            out.push(admit_kind.as_u8());
            out.extend_from_slice(directory_id.as_bytes());
            out.extend_from_slice(cert_digest.as_bytes());
        }
        StateLeaf::EnrollmentSeal {
            epoch,
            batch_count,
            batch_digest,
            merkle_root_e,
            coord_sig,
            ..
        } => {
            out.extend_from_slice(&epoch.get().to_be_bytes());
            out.extend_from_slice(&batch_count.to_be_bytes());
            out.extend_from_slice(batch_digest.as_bytes());
            out.extend_from_slice(merkle_root_e.as_bytes());
            out.extend_from_slice(coord_sig.as_bytes());
        }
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
        } => {
            out.extend_from_slice(&epoch.get().to_be_bytes());
            out.push(slot.as_u8());
            out.extend_from_slice(persona_pk.as_bytes());
            out.extend_from_slice(tag_nonce.as_bytes());
            out.extend_from_slice(persona_tag.as_bytes());
            out.extend_from_slice(kem_pub_field.as_bytes());
            out.extend_from_slice(nullifier.as_bytes());
            out.extend_from_slice(link_tag_l.as_bytes());
            out.extend_from_slice(merkle_root_e.as_bytes());
            out.extend_from_slice(claim_proof_digest.as_bytes());
            out.extend_from_slice(persona_sig.as_bytes());
        }
        StateLeaf::PersonaName {
            persona_pk,
            claim_seq,
            claim_epoch,
            ciphertext_digest,
            persona_sig,
            ..
        } => {
            out.extend_from_slice(persona_pk.as_bytes());
            out.extend_from_slice(&claim_seq.get().to_be_bytes());
            out.extend_from_slice(&claim_epoch.get().to_be_bytes());
            out.extend_from_slice(ciphertext_digest.as_bytes());
            out.extend_from_slice(persona_sig.as_bytes());
        }
        StateLeaf::ModAccept {
            persona_pk_hash,
            mod_signing_pks_digest,
            persona_sig,
            mod_sigs_digest,
            ..
        } => {
            out.extend_from_slice(persona_pk_hash.as_bytes());
            out.extend_from_slice(mod_signing_pks_digest.as_bytes());
            out.extend_from_slice(persona_sig.as_bytes());
            out.extend_from_slice(mod_sigs_digest.as_bytes());
        }
        StateLeaf::GatewayConfig {
            key_id,
            hpke_config_digest,
            valid_from_seq,
            coord_sig,
            ..
        } => {
            out.extend_from_slice(key_id);
            out.extend_from_slice(hpke_config_digest.as_bytes());
            out.extend_from_slice(&valid_from_seq.get().to_be_bytes());
            out.extend_from_slice(coord_sig.as_bytes());
        }
        StateLeaf::PollSeal {
            poll_id,
            epoch,
            vote_count,
            sorted_votes_digest,
            coord_sig,
            ..
        } => {
            out.extend_from_slice(poll_id);
            out.extend_from_slice(&epoch.get().to_be_bytes());
            out.extend_from_slice(&vote_count.to_be_bytes());
            out.extend_from_slice(sorted_votes_digest.as_bytes());
            out.extend_from_slice(coord_sig.as_bytes());
        }
        StateLeaf::EpochActivate {
            epoch, coord_sig, ..
        } => {
            out.extend_from_slice(&epoch.get().to_be_bytes());
            out.extend_from_slice(coord_sig.as_bytes());
        }
    }
    debug_assert_eq!(out.len(), encoded_len(class));
    out
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Rejection> {
        let (field, rest) = self
            .0
            .split_first_chunk()
            .ok_or(Rejection::bad("Truncated state leaf"))?;
        self.0 = rest;
        Ok(*field)
    }

    fn u8(&mut self) -> Result<u8, Rejection> {
        let [value] = self.take()?;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, Rejection> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, Rejection> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    fn epoch(&mut self) -> Result<Epoch, Rejection> {
        Epoch::new(self.u64()?)
    }

    fn scalar(&mut self) -> Result<Bn254Scalar, Rejection> {
        Bn254Scalar::from_be_bytes(self.take()?)
    }

    fn digest(&mut self) -> Result<Sha256Digest, Rejection> {
        Ok(Sha256Digest::from_bytes(self.take()?))
    }

    fn pub_key(&mut self) -> Result<Ed25519PubKeyBytes, Rejection> {
        Ed25519PubKeyBytes::from_bytes(self.take()?)
    }

    fn signature(&mut self) -> Result<Ed25519SigBytes, Rejection> {
        Ok(Ed25519SigBytes::from_bytes(self.take()?))
    }

    fn header(&mut self) -> Result<LeafHeader, Rejection> {
        let log_seq = LogSeq::new(self.u64()?);
        let mut type_heads_pre = TypeHead::genesis_array();
        let mut total_count: u64 = 0;
        for head in &mut type_heads_pre {
            let count = self.u64()?;
            let last_seq = self.u64()?;
            let chain_hash = self.digest()?;
            if count == 0 && last_seq != u64::MAX {
                return Err(Rejection::bad("Invalid empty type head sequence"));
            }
            if count == 0 && chain_hash != Sha256Digest::ZERO {
                return Err(Rejection::bad("Invalid empty type head chain hash"));
            }
            if count > 0 && last_seq >= log_seq.get() {
                return Err(Rejection::bad("Invalid non-empty type head sequence"));
            }
            total_count = total_count
                .checked_add(count)
                .ok_or(Rejection::bad("Type head count overflow"))?;
            *head = TypeHead {
                count,
                last_seq,
                chain_hash,
            };
        }
        if total_count != log_seq.get() {
            return Err(Rejection::bad("Type head counts do not sum to log_seq"));
        }
        Ok(LeafHeader {
            log_seq,
            type_heads_pre,
        })
    }
}

pub fn decode_state_leaf(bytes: &[u8]) -> Result<StateLeaf, Rejection> {
    let mut reader = Reader(bytes);
    let class = StateLeafClass::try_from(reader.u8()?)?;
    if bytes.len() != encoded_len(class) {
        return Err(Rejection::bad("Invalid state leaf length"));
    }
    let header = reader.header()?;
    let leaf = match class {
        StateLeafClass::AuthorityGov => StateLeaf::AuthorityGov {
            header,
            auth_seq: AuthSeq::new(reader.u64()?),
            kind: AuthorityGovKind::try_from(reader.u8()?)?,
            payload_digest: reader.digest()?,
            nonce: reader.take()?,
        },
        StateLeafClass::Moderation => StateLeaf::Moderation {
            header,
            epoch: reader.epoch()?,
            kind: ModerationKind::try_from(reader.u8()?)?,
            payload_digest: reader.digest()?,
            nonce: reader.take()?,
        },
        StateLeafClass::Admission => StateLeaf::Admission {
            header,
            admit_kind: AdmitKind::try_from(reader.u8()?)?,
            directory_id: reader.scalar()?,
            cert_digest: reader.digest()?,
        },
        StateLeafClass::EnrollmentSeal => StateLeaf::EnrollmentSeal {
            header,
            epoch: reader.epoch()?,
            batch_count: reader.u32()?,
            batch_digest: reader.digest()?,
            merkle_root_e: reader.scalar()?,
            coord_sig: reader.signature()?,
        },
        StateLeafClass::PersonaClaim => StateLeaf::PersonaClaim {
            header,
            epoch: reader.epoch()?,
            slot: PersonaSlot::try_from(reader.u8()?)?,
            persona_pk: reader.pub_key()?,
            tag_nonce: reader.scalar()?,
            persona_tag: reader.scalar()?,
            kem_pub_field: reader.scalar()?,
            nullifier: reader.scalar()?,
            link_tag_l: reader.scalar()?,
            merkle_root_e: reader.scalar()?,
            claim_proof_digest: reader.digest()?,
            persona_sig: reader.signature()?,
        },
        StateLeafClass::PersonaName => StateLeaf::PersonaName {
            header,
            persona_pk: reader.pub_key()?,
            claim_seq: LogSeq::new(reader.u64()?),
            claim_epoch: reader.epoch()?,
            ciphertext_digest: reader.digest()?,
            persona_sig: reader.signature()?,
        },
        StateLeafClass::ModAccept => StateLeaf::ModAccept {
            header,
            persona_pk_hash: reader.digest()?,
            mod_signing_pks_digest: reader.digest()?,
            persona_sig: reader.signature()?,
            mod_sigs_digest: reader.digest()?,
        },
        StateLeafClass::GatewayConfig => StateLeaf::GatewayConfig {
            header,
            key_id: reader.take()?,
            hpke_config_digest: reader.digest()?,
            valid_from_seq: LogSeq::new(reader.u64()?),
            coord_sig: reader.signature()?,
        },
        StateLeafClass::PollSeal => StateLeaf::PollSeal {
            header,
            poll_id: reader.take()?,
            epoch: reader.epoch()?,
            vote_count: reader.u32()?,
            sorted_votes_digest: reader.digest()?,
            coord_sig: reader.signature()?,
        },
        StateLeafClass::EpochActivate => StateLeaf::EpochActivate {
            header,
            epoch: reader.epoch()?,
            coord_sig: reader.signature()?,
        },
    };
    if !reader.0.is_empty() {
        return Err(Rejection::bad("Trailing bytes in state leaf"));
    }
    Ok(leaf)
}

/// # Errors
/// Rejects unavailable tiles, incorrect widths, and malformed source leaves.
pub fn build_data_tile(
    raw_leaves: &[&[u8]],
    index: u64,
    partial_width: Option<u16>,
) -> Result<Vec<u8>, Rejection> {
    let range = super::tlog::tile_range(raw_leaves.len(), index, partial_width)?;
    let mut bytes = Vec::new();
    for &leaf in &raw_leaves[range] {
        decode_state_leaf(leaf)?;
        bytes.extend_from_slice(leaf);
    }
    Ok(bytes)
}

/// # Errors
/// Rejects empty or oversized tiles, malformed leaves, and trailing bytes.
pub fn parse_data_tile(mut bytes: &[u8]) -> Result<Vec<StateLeaf>, Rejection> {
    if bytes.is_empty() {
        return Err(Rejection::bad("Empty data tile"));
    }
    let mut leaves = Vec::new();
    while let Some(&tag) = bytes.first() {
        if leaves.len() == 256 {
            return Err(Rejection::bad("Too many leaves in data tile"));
        }
        let length = encoded_len(StateLeafClass::try_from(tag)?);
        let (leaf, rest) = bytes
            .split_at_checked(length)
            .ok_or(Rejection::bad("Truncated data tile leaf"))?;
        leaves.push(decode_state_leaf(leaf)?);
        bytes = rest;
    }
    Ok(leaves)
}

#[must_use]
pub fn state_leaf_hash(leaf: &StateLeaf) -> Sha256Digest {
    rfc6962_leaf_hash(&encode_state_leaf(leaf))
}

pub fn step_type_heads(
    prev: &[TypeHead; 10],
    leaf: &StateLeaf,
) -> Result<[TypeHead; 10], Rejection> {
    let mut next = *prev;
    let head = &mut next[usize::from(leaf.class().as_u8())];
    let count = head
        .count
        .checked_add(1)
        .ok_or(Rejection::bad("Type head count overflow"))?;
    let mut chain = Sha256::new();
    chain.update(head.chain_hash.as_bytes());
    chain.update(state_leaf_hash(leaf).as_bytes());
    *head = TypeHead {
        count,
        last_seq: leaf.header().log_seq.get(),
        chain_hash: Sha256Digest::from_bytes(chain.finalize().into()),
    };
    Ok(next)
}

pub fn verify_adjacent_step(prev: &StateLeaf, next: &StateLeaf) -> Result<(), Rejection> {
    let prev_header = prev.header();
    let next_header = next.header();
    if prev_header.log_seq.next() != Some(next_header.log_seq) {
        return Err(Rejection::bad("State leaves are not adjacent"));
    }
    if prev_header.log_seq.get() == 0 && prev_header.type_heads_pre != TypeHead::genesis_array() {
        return Err(Rejection::bad("Invalid genesis type heads"));
    }
    if step_type_heads(&prev_header.type_heads_pre, prev)? != next_header.type_heads_pre {
        return Err(Rejection::bad("Invalid type head step"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::{
        LeafHeader, MAX_STATE_LEAF_BYTES, StateLeaf, TypeHead, decode_state_leaf,
        encode_state_leaf, state_leaf_hash, step_type_heads, verify_adjacent_step,
    };
    use crate::v2::types::{
        AdmitKind, AuthSeq, AuthorityGovKind, Bn254Scalar, Ed25519PubKeyBytes, Ed25519SigBytes,
        Epoch, LogSeq, ModerationKind, PersonaSlot, Sha256Digest,
    };

    const HEADER_BYTES: usize = 489;

    fn header(seq: u64) -> LeafHeader {
        LeafHeader {
            log_seq: LogSeq::new(seq),
            type_heads_pre: TypeHead::genesis_array(),
        }
    }

    fn activation(header: LeafHeader) -> StateLeaf {
        StateLeaf::EpochActivate {
            header,
            epoch: Epoch::new(42).unwrap(),
            coord_sig: Ed25519SigBytes::from_bytes([7; 64]),
        }
    }

    fn leaf_examples() -> [(StateLeaf, Vec<u8>); 10] {
        let epoch = Epoch::new(0x01_0203_0405).unwrap();
        let e = epoch.get().to_be_bytes();
        let seq = LogSeq::new(0x0102_0304_0506_0708);
        let s = seq.get().to_be_bytes();
        let count = 0x0102_0304_u32;
        let n = count.to_be_bytes();
        let pub_key = SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes();
        let pk = Ed25519PubKeyBytes::from_bytes(pub_key).unwrap();
        let digest = Sha256Digest::from_bytes([0x21; 32]);
        let sig = Ed25519SigBytes::from_bytes([0x41; 64]);
        let scalar = |byte| Bn254Scalar::from_be_bytes([byte; 32]).unwrap();
        let mut consistent_heads = TypeHead::genesis_array();
        consistent_heads[0] = TypeHead {
            count: seq.get(),
            last_seq: seq.get() - 1,
            chain_hash: digest,
        };
        let h = || LeafHeader {
            log_seq: seq,
            type_heads_pre: consistent_heads,
        };
        [
            (
                StateLeaf::AuthorityGov {
                    header: h(),
                    auth_seq: AuthSeq::new(seq.get()),
                    kind: AuthorityGovKind::SetCheckpointKey,
                    payload_digest: digest,
                    nonce: [0x51; 16],
                },
                [&s[..], &[10], &[0x21; 32], &[0x51; 16]].concat(),
            ),
            (
                StateLeaf::Moderation {
                    header: h(),
                    epoch,
                    kind: ModerationKind::SetHandleBadge,
                    payload_digest: digest,
                    nonce: [0x52; 16],
                },
                [&e[..], &[5], &[0x21; 32], &[0x52; 16]].concat(),
            ),
            (
                StateLeaf::Admission {
                    header: h(),
                    admit_kind: AdmitKind::DirectQr,
                    directory_id: scalar(1),
                    cert_digest: digest,
                },
                [&[1][..], &[1; 32], &[0x21; 32]].concat(),
            ),
            (
                StateLeaf::EnrollmentSeal {
                    header: h(),
                    epoch,
                    batch_count: count,
                    batch_digest: digest,
                    merkle_root_e: scalar(2),
                    coord_sig: sig,
                },
                [&e[..], &n, &[0x21; 32], &[2; 32], &[0x41; 64]].concat(),
            ),
            (
                StateLeaf::PersonaClaim {
                    header: h(),
                    epoch,
                    slot: PersonaSlot::Primary,
                    persona_pk: pk,
                    tag_nonce: scalar(3),
                    persona_tag: scalar(4),
                    kem_pub_field: scalar(5),
                    nullifier: scalar(6),
                    link_tag_l: scalar(7),
                    merkle_root_e: scalar(8),
                    claim_proof_digest: digest,
                    persona_sig: sig,
                },
                [
                    &e[..],
                    &[0],
                    &pub_key,
                    &[3; 32],
                    &[4; 32],
                    &[5; 32],
                    &[6; 32],
                    &[7; 32],
                    &[8; 32],
                    &[0x21; 32],
                    &[0x41; 64],
                ]
                .concat(),
            ),
            (
                StateLeaf::PersonaName {
                    header: h(),
                    persona_pk: pk,
                    claim_seq: seq,
                    claim_epoch: epoch,
                    ciphertext_digest: digest,
                    persona_sig: sig,
                },
                [&pub_key[..], &s, &e, &[0x21; 32], &[0x41; 64]].concat(),
            ),
            (
                StateLeaf::ModAccept {
                    header: h(),
                    persona_pk_hash: digest,
                    mod_signing_pks_digest: Sha256Digest::from_bytes([0x22; 32]),
                    persona_sig: sig,
                    mod_sigs_digest: Sha256Digest::from_bytes([0x23; 32]),
                },
                [&[0x21; 32][..], &[0x22; 32], &[0x41; 64], &[0x23; 32]].concat(),
            ),
            (
                StateLeaf::GatewayConfig {
                    header: h(),
                    key_id: [0x61; 8],
                    hpke_config_digest: digest,
                    valid_from_seq: seq,
                    coord_sig: sig,
                },
                [&[0x61; 8][..], &[0x21; 32], &s, &[0x41; 64]].concat(),
            ),
            (
                StateLeaf::PollSeal {
                    header: h(),
                    poll_id: [0x71; 32],
                    epoch,
                    vote_count: count,
                    sorted_votes_digest: digest,
                    coord_sig: sig,
                },
                [&[0x71; 32][..], &e, &n, &[0x21; 32], &[0x41; 64]].concat(),
            ),
            (
                StateLeaf::EpochActivate {
                    header: h(),
                    epoch,
                    coord_sig: sig,
                },
                [&e[..], &[0x41; 64]].concat(),
            ),
        ]
    }

    #[test]
    fn data_tiles_preserve_canonical_leaves_of_different_lengths() {
        use super::{build_data_tile, parse_data_tile};
        let leaves = leaf_examples().map(|(leaf, _)| leaf);
        let encoded = leaves.each_ref().map(encode_state_leaf);
        let parts = encoded.each_ref().map(Vec::as_slice);
        let mut log = vec![parts[0]; 256];
        log.extend(parts);
        let full = build_data_tile(&log, 0, None).unwrap();
        assert_eq!(
            parse_data_tile(&full).unwrap(),
            vec![leaves[0].clone(); 256]
        );
        let mut tail = build_data_tile(&log, 1, Some(10)).unwrap();
        assert_eq!(tail, parts.concat());
        assert_eq!(parse_data_tile(&tail).unwrap(), leaves);
        assert!(parse_data_tile(&[]).is_err());
        assert!(parse_data_tile(&tail[..tail.len() - 1]).is_err());
        tail.push(255);
        assert!(parse_data_tile(&tail).is_err());
        assert!(parse_data_tile(&[full.as_slice(), parts[0]].concat()).is_err());
        assert_eq!(
            build_data_tile(&log, 0, Some(10)).unwrap(),
            parts[0].repeat(10)
        );
        assert_eq!(
            build_data_tile(&log, 1, Some(5)).unwrap(),
            parts[..5].concat()
        );
        for (index, width) in [(1, None), (1, Some(11)), (2, Some(1)), (u64::MAX, None)] {
            assert_eq!(
                build_data_tile(&log, index, width),
                Err(crate::Rejection::new(404, "Tile outside snapshot"))
            );
        }
        log[257] = &[255];
        assert!(build_data_tile(&log, 1, Some(10)).is_err());
    }

    #[test]
    fn all_leaf_variants_match_their_binary_layout() {
        let sizes = [
            546,
            546,
            554,
            629,
            MAX_STATE_LEAF_BYTES,
            633,
            649,
            601,
            629,
            561,
        ];
        for (class, ((leaf, tail), size)) in leaf_examples().into_iter().zip(sizes).enumerate() {
            let wire = encode_state_leaf(&leaf);
            assert_eq!(wire.len(), size);
            assert_eq!(usize::from(wire[0]), class);
            assert_eq!(&wire[1..9], &0x0102_0304_0506_0708_u64.to_be_bytes());
            for (idx, head) in wire[9..HEADER_BYTES].chunks_exact(48).enumerate() {
                if idx == 0 {
                    assert_eq!(&head[..8], &0x0102_0304_0506_0708_u64.to_be_bytes());
                    assert_eq!(&head[8..16], &0x0102_0304_0506_0707_u64.to_be_bytes());
                    assert_eq!(&head[16..], &[0x21; 32]);
                } else {
                    assert_eq!(&head[..8], &[0; 8]);
                    assert_eq!(&head[8..16], &[0xff; 8]);
                    assert_eq!(&head[16..], &[0; 32]);
                }
            }
            assert_eq!(&wire[HEADER_BYTES..], tail);
            assert_eq!(decode_state_leaf(&wire).unwrap(), leaf);
            assert!(decode_state_leaf(&wire[..wire.len() - 1]).is_err());
            let mut extra = wire;
            extra.push(0);
            assert!(decode_state_leaf(&extra).is_err());
        }
    }

    #[test]
    fn decoding_rejects_bad_discriminants_keys_scalars_and_epochs() {
        let samples = leaf_examples().map(|(leaf, _)| encode_state_leaf(&leaf));
        assert!(decode_state_leaf(&[]).is_err());
        let mut invalid_class = samples[0].clone();
        invalid_class[0] = 10;
        assert!(decode_state_leaf(&invalid_class).is_err());
        let mut invalid_head = samples[0].clone();
        invalid_head[9..17].fill(0);
        invalid_head[17..25].fill(0);
        assert!(decode_state_leaf(&invalid_head).is_err());
        let mut invalid_chain_hash = samples[0].clone();
        invalid_chain_hash[9..17].fill(0);
        invalid_chain_hash[17..25].fill(0xff);
        invalid_chain_hash[25] = 1;
        assert!(decode_state_leaf(&invalid_chain_hash).is_err());
        let mut invalid_nonzero_max = samples[0].clone();
        invalid_nonzero_max[17..25].fill(0xff);
        assert!(decode_state_leaf(&invalid_nonzero_max).is_err());
        let mut invalid_nonzero_eq_seq = samples[0].clone();
        invalid_nonzero_eq_seq[17..25].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
        assert!(decode_state_leaf(&invalid_nonzero_eq_seq).is_err());
        let mut invalid_sum = samples[0].clone();
        invalid_sum[9..17].copy_from_slice(&0x0102_0304_0506_0709_u64.to_be_bytes());
        assert!(decode_state_leaf(&invalid_sum).is_err());

        for (class, offset, invalid) in [(0, 8, 14), (1, 8, 6), (2, 0, 3), (4, 8, 2)] {
            let mut wire = samples[class].clone();
            wire[HEADER_BYTES + offset] = invalid;
            assert!(decode_state_leaf(&wire).is_err());
        }
        for (class, offset) in [(1, 0), (3, 0), (4, 0), (5, 40), (8, 32), (9, 0)] {
            for invalid in [0_u64, 9_007_199_254_740_992] {
                let mut wire = samples[class].clone();
                wire[HEADER_BYTES + offset..][..8].copy_from_slice(&invalid.to_be_bytes());
                assert!(decode_state_leaf(&wire).is_err());
            }
        }
        let modulus =
            hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
                .unwrap();
        for (class, offset) in [
            (2, 1),
            (3, 44),
            (4, 41),
            (4, 73),
            (4, 105),
            (4, 137),
            (4, 169),
            (4, 201),
        ] {
            let mut wire = samples[class].clone();
            wire[HEADER_BYTES + offset..][..32].copy_from_slice(&modulus);
            assert!(decode_state_leaf(&wire).is_err());
        }
        for (class, offset) in [(4, 9), (5, 0)] {
            let mut wire = samples[class].clone();
            wire[HEADER_BYTES + offset..][..32].fill(0);
            assert!(decode_state_leaf(&wire).is_err());
        }
    }

    #[test]
    fn type_heads_step_hashes_only_the_leaf_class_and_checks_adjacency() {
        let genesis = TypeHead::genesis_array();
        let first = activation(header(0));
        assert_eq!(
            state_leaf_hash(&first).to_hex(),
            "8becebd4d0e2eacd47d12c899259f9a7ecf3681542a61d948dcdc56a09be48a6"
        );
        let updated = step_type_heads(&genesis, &first).unwrap();
        assert_eq!(updated[..9], genesis[..9]);
        assert_eq!(updated[9].count, 1);
        assert_eq!(updated[9].last_seq, 0);
        assert_eq!(
            updated[9].chain_hash.to_hex(),
            "2fb77263337cdbd11bb82bdc17384494204097d1a45694144d96bd49e4c39944"
        );

        let second = StateLeaf::Admission {
            header: LeafHeader {
                log_seq: LogSeq::new(1),
                type_heads_pre: updated,
            },
            admit_kind: AdmitKind::InviteClaim,
            directory_id: Bn254Scalar::ZERO,
            cert_digest: Sha256Digest::ZERO,
        };
        assert!(verify_adjacent_step(&first, &second).is_ok());
        assert_eq!(
            decode_state_leaf(&encode_state_leaf(&second)).unwrap(),
            second
        );
        let heads = step_type_heads(&updated, &second).unwrap();
        assert_eq!(heads[9], updated[9]);
        assert_eq!(heads[2].count, 1);
        assert_eq!(heads[2].last_seq, 1);

        assert!(verify_adjacent_step(&first, &activation(header(1))).is_err());
        assert!(
            verify_adjacent_step(
                &first,
                &activation(LeafHeader {
                    log_seq: LogSeq::new(2),
                    type_heads_pre: updated
                })
            )
            .is_err()
        );
        assert!(verify_adjacent_step(&activation(header(u64::MAX)), &first).is_err());
        let mut overflow = genesis;
        overflow[9].count = u64::MAX;
        assert!(step_type_heads(&overflow, &first).is_err());
        let bad_genesis = activation(LeafHeader {
            log_seq: LogSeq::new(0),
            type_heads_pre: updated,
        });
        let stepped_bad_genesis = step_type_heads(&updated, &bad_genesis).unwrap();
        assert!(
            verify_adjacent_step(
                &bad_genesis,
                &activation(LeafHeader {
                    log_seq: LogSeq::new(1),
                    type_heads_pre: stepped_bad_genesis
                })
            )
            .is_err()
        );
    }
}
