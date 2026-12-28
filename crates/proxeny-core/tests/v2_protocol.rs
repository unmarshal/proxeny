//! End-to-end signed replay against the pinned interop circuit keys.
#![warn(clippy::pedantic, clippy::nursery)]

use ark_bn254::Bn254;
use ark_groth16::PreparedVerifyingKey;
use ed25519_dalek::SigningKey;
use proxeny_core::{
    Rejection,
    crypto::{DeploymentId, Mldsa65SigningKey, sign_value},
    v2::{
        audit::*,
        crypto as c,
        groth16::{
            ClaimGatePublicInputs, PreparedV2VerifyingKeys, V2Groth16Proof, parse_snarkjs_vkey,
        },
        payloads::*,
        state::*,
        state_log::{self, LeafHeader, StateLeaf, TypeHead},
        tlog,
        types::*,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

static F: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../interop/v2/vectors.json")).unwrap()
});
static KEYS: LazyLock<[PreparedVerifyingKey<Bn254>; 4]> = LazyLock::new(|| {
    ["join_gate", "claim_gate", "ban_chunk_gate", "member_gate"]
        .map(|k| parse_snarkjs_vkey(&F["vkeys"][k]).unwrap())
});
fn keys() -> V2VerifyingKeys<'static> {
    V2VerifyingKeys {
        proof_system: ProofSystem::Bn254Groth16,
        join_gate: &KEYS[0],
        claim_gate: &KEYS[1],
        ban_chunk_gate: &KEYS[2],
        member_gate: &KEYS[3],
    }
}

fn d() -> DeploymentId {
    F["inputs"]["deployment"].as_str().unwrap().parse().unwrap()
}

fn e(n: u64) -> Epoch {
    Epoch::new(n).unwrap()
}

const fn n(s: u64) -> LogSeq {
    LogSeq::new(s)
}

fn scalar(v: &Value) -> Bn254Scalar {
    serde_json::from_value(v.clone()).unwrap()
}

fn key_scalar(k: &str) -> Bn254Scalar {
    scalar(&F["keys"][k])
}

fn hash(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(bytes).into())
}

fn ed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pk(seed: u8) -> Ed25519PubKeyBytes {
    Ed25519PubKeyBytes::from_bytes(ed(seed).verifying_key().to_bytes()).unwrap()
}

fn sig(seed: u8, v: &Value) -> Ed25519SigBytes {
    Ed25519SigBytes::from_hex(&sign_value(&ed(seed), v)).unwrap()
}

fn hybrid(seed: u8) -> HybridPubKey {
    HybridPubKey::new(
        pk(seed),
        Mldsa65SigningKey::from_seed(&[seed; 32]).public_key(),
    )
    .unwrap()
}

fn hs(seed: u8, v: &Value) -> HybridSignature {
    HybridSignature::new(
        sig(seed, v),
        Mldsa65SigningKey::from_seed(&[seed; 32])
            .sign_value(v, &[0; 32])
            .unwrap(),
    )
    .unwrap()
}

fn indexed(index: u16, seed: u8, v: &Value) -> IndexedHybridSig {
    IndexedHybridSig {
        signer_index: index,
        signature: hs(seed, v),
    }
}

fn cert(v: &Value) -> AdminQuorumCert {
    AdminQuorumCert {
        signatures: vec![indexed(0, 1, v), indexed(1, 2, v)],
    }
}

fn admins(seeds: &[u8], m: u16, version: u8) -> AdminSetConfig {
    AdminSetConfig::new(
        seeds
            .iter()
            .map(|&seed| AdminMember {
                signing: hybrid(seed),
                admin_kem_pub: XWingPublicKey(Box::new([seed; 1216])),
            })
            .collect(),
        m,
        u64::from(version),
        hash(&[version]),
    )
    .unwrap()
}

fn raw<T: serde::Serialize>(value: &T) -> Vec<u8> {
    canonical_json_bytes(value).unwrap()
}

fn board_key(epoch: Epoch) -> [u8; 32] {
    Sha256::digest(epoch.get().to_be_bytes()).into()
}

fn admin_wrap(member_index: u16) -> AdminKeyWrap {
    AdminKeyWrap {
        member_index,
        xwing_ct: XWingCiphertext(Box::new([0; 1120])),
        aead_nonce: [0; 12],
        wrapped_board_key: [0; 48],
    }
}

fn name_ciphertext(claim_seq: LogSeq, seed: u8) -> Vec<u8> {
    let epoch = e(42);
    let key = c::derive_persona_log_key(&board_key(epoch), &d(), epoch).unwrap();
    c::seal_persona_name(
        &key,
        &Handle::parse("owner").unwrap(),
        &d(),
        epoch,
        claim_seq,
        &hash(pk(seed).as_bytes()),
        [seed; 12],
    )
    .unwrap()
}

fn kem() -> XWingPublicKey {
    serde_json::from_value(F["keys"]["adminKemPub"].clone()).unwrap()
}

fn witnesses(k: u8) -> WitnessSetPayload {
    WitnessSetPayload::new(
        vec![WitnessEntry {
            name: "w".into(),
            pub_key: pk(0x55),
        }],
        k,
    )
    .unwrap()
}

fn fixture_bans() -> Vec<BanEntry> {
    serde_json::from_value(F["bans"][2]["entries"].clone()).unwrap()
}

fn genesis(k: u8) -> GenesisConfig {
    GenesisConfig {
        deployment_id: d(),
        origin: "old".into(),
        proof_system: ProofSystem::Bn254Groth16,
        coord_checkpoint_pk: pk(0x44),
        admin_set: admins(&[1, 2], 2, 1),
        policy: Policy {
            mod_ban_cap: 3,
            mod_hide_cap: 1,
            mod_mute_cap: 1,
            pow_bits_default: 18,
            mod_badge_cap: 1,
            recovery_lock_secs: 1_209_600,
            open_epoch_lead_secs_min: 2,
            open_epoch_lead_secs_max: 10,
        },
        witnesses: witnesses(k),
        transport_mode: TransportMode::Tor,
        recovery_root_pk: Some(hybrid(4)),
        initial_epoch: Some(e(42)),
        directory: vec![],
        bans: fixture_bans(),
        verifying_key_digests: None,
    }
}
#[derive(Clone)]
struct Replay {
    state: V2ProtocolState,
    leaves: Vec<StateLeaf>,
    now: u64,
}

impl Replay {
    fn new(k: u8) -> Self {
        Self::from_genesis(genesis(k))
    }

    fn from_genesis(config: GenesisConfig) -> Self {
        Self {
            state: V2ProtocolState::new(config).unwrap(),
            leaves: vec![],
            now: 0,
        }
    }

    fn append(&mut self, leaf: StateLeaf, evidence: LeafEvidence<'_>) -> Result<(), ApplyError> {
        let before = self.state.next_header();
        let rev = self.state.auth_seq();
        let live = self.state.live_epoch();
        if let Err(err) = self
            .state
            .apply(&leaf, evidence, TimeCheck::Enforce(self.now), &keys())
        {
            assert_eq!(self.state.next_header(), before);
            assert_eq!(self.state.auth_seq(), rev);
            assert_eq!(self.state.live_epoch(), live);
            return Err(err);
        }
        assert_eq!(*leaf.header(), before);
        if let Some(prev) = self.leaves.last() {
            state_log::verify_adjacent_step(prev, &leaf).unwrap();
        }
        assert_eq!(
            self.state.next_header().type_heads_pre,
            state_log::step_type_heads(&before.type_heads_pre, &leaf).unwrap()
        );
        let next = match &leaf {
            StateLeaf::AuthorityGov { auth_seq, .. } => *auth_seq,
            _ => rev,
        };
        assert_eq!(self.state.auth_seq(), next);
        assert_eq!(
            self.state.live_epoch(),
            match &leaf {
                StateLeaf::EpochActivate { epoch, .. } => Some(*epoch),
                _ => live,
            }
        );
        self.leaves.push(leaf);
        Ok(())
    }

    fn record(&self, payload: AuthorityGovPayload) -> AuthorityGovRecord {
        let mut nonce = [0; 16];
        nonce[..8].copy_from_slice(&self.state.next_header().log_seq.get().to_be_bytes());
        AuthorityGovRecord {
            payload,
            expected_auth_seq: self.state.auth_seq(),
            nonce,
        }
    }

    fn gov_leaf(&self, r: &AuthorityGovRecord) -> StateLeaf {
        use AuthorityGovKind as K;
        let seq = match r.payload.kind() {
            K::RecoveryPropose | K::RecoveryCancel => r.expected_auth_seq,
            _ => r.expected_auth_seq.next().unwrap(),
        };
        StateLeaf::AuthorityGov {
            header: self.state.next_header(),
            auth_seq: seq,
            kind: r.payload.kind(),
            payload_digest: canonical_json_digest(r).unwrap(),
            nonce: r.nonce,
        }
    }

    fn gov(&mut self, p: AuthorityGovPayload) -> Result<(), ApplyError> {
        let r = self.record(p);
        let leaf = self.gov_leaf(&r);
        let v = authority_gov_sig_preimage(
            &d(),
            r.payload.kind(),
            r.expected_auth_seq.next().unwrap(),
            r.expected_auth_seq,
            canonical_json_digest(&r).unwrap(),
        );
        self.append(
            leaf,
            LeafEvidence::Governance(&raw(&r), GovAuthorization::Quorum(&cert(&v))),
        )
    }

    fn open(
        &mut self,
        epoch: Epoch,
        mode: EmergencyMode,
        opens: u64,
        base: Bn254Scalar,
    ) -> Result<(), ApplyError> {
        let (record, note) = self.open_record(epoch, mode, opens, base)?;
        self.apply_open(&record, &note)
    }

    fn open_record(
        &self,
        epoch: Epoch,
        mode: EmergencyMode,
        opens: u64,
        base: Bn254Scalar,
    ) -> Result<(AuthorityGovRecord, EpochAuditNote), ApplyError> {
        let h = self.state.next_header();
        let size = h.log_seq.get();
        let note = EpochAuditNote {
            type_heads: h.type_heads_pre,
            r_base_root: base,
            next_open_deadline_secs: opens + 100,
            mode,
        };
        let payload = AuthorityGovPayload::OpenEpoch {
            epoch,
            opens_at_secs: opens,
            audit_checkpoint_size: size,
            audit_checkpoint_root: tlog::rfc6962_merkle_root(self.state.leaf_hashes()),
            audit_note_digest: note.digest().unwrap(),
            ban_entries: self.state.global_bans().to_vec(),
            ban_list_digest: c::ban_list_digest(self.state.global_bans()),
            read_token_hash: c::read_token_hash(&c::derive_read_token(
                &board_key(epoch),
                &d(),
                epoch,
            )),
            epoch_key_commit: epoch_key_commit_e(&d(), epoch, &board_key(epoch)),
            prev_key_wrap: if self.state.epoch(e(epoch.get() - 1)).is_some() {
                let key = c::derive_backchain_wrap_key(&board_key(epoch), &d(), epoch)?;
                Some(c::seal_prev_key_wrap(
                    &key,
                    &board_key(e(epoch.get() - 1)),
                    &d(),
                    epoch,
                    [1; 12],
                )?)
            } else {
                None
            },
            admin_key_wraps: (0..self.state.admin_set().members().len())
                .map(|i| admin_wrap(u16::try_from(i).unwrap()))
                .collect(),
            admission_cutoff_seq: h.log_seq,
        };
        Ok((self.record(payload), note))
    }

    fn apply_open(
        &mut self,
        record: &AuthorityGovRecord,
        note: &EpochAuditNote,
    ) -> Result<(), ApplyError> {
        let leaf = self.gov_leaf(record);
        let value = authority_gov_sig_preimage(
            &d(),
            record.payload.kind(),
            record.expected_auth_seq.next().unwrap(),
            record.expected_auth_seq,
            canonical_json_digest(record)?,
        );
        self.append(
            leaf,
            LeafEvidence::Governance(
                &raw(record),
                GovAuthorization::OpenEpoch(&cert(&value), note),
            ),
        )
    }

    fn activate(&mut self, epoch: Epoch) -> Result<(), ApplyError> {
        let header = self.state.next_header();
        let coord_sig = sig(
            0x44,
            &c::epoch_activate_sig_preimage(&d(), header.log_seq, epoch),
        );
        self.append(
            StateLeaf::EpochActivate {
                header,
                epoch,
                coord_sig,
            },
            LeafEvidence::Inline,
        )
    }

    fn admission(&mut self, id: Bn254Scalar) -> Result<(), ApplyError> {
        let epoch = self.state.live_epoch().unwrap_or_else(|| e(42));
        self.admission_signed(id, epoch, 1)
    }

    fn admission_signed(
        &mut self,
        id: Bn254Scalar,
        epoch: Epoch,
        seed: u8,
    ) -> Result<(), ApplyError> {
        let cert = admission_cert(id, epoch, seed);
        self.append(
            self.admission_leaf(&cert),
            LeafEvidence::Admission(&raw(&cert)),
        )
    }

    fn admission_leaf(&self, cert: &AdmissionCertPayload) -> StateLeaf {
        StateLeaf::Admission {
            header: self.state.next_header(),
            admit_kind: cert.admit_kind,
            directory_id: cert.directory_id_hash,
            cert_digest: canonical_json_digest(cert).unwrap(),
        }
    }

    fn seal(&mut self, records: Vec<JoinProofRecord>, root: Bn254Scalar) -> Result<(), ApplyError> {
        self.seal_epoch(e(42), records, root)
    }

    fn seal_epoch(
        &mut self,
        epoch: Epoch,
        records: Vec<JoinProofRecord>,
        root: Bn254Scalar,
    ) -> Result<(), ApplyError> {
        let blob = EnrollmentSealBlob(records);
        let count = u32::try_from(blob.records().len()).unwrap();
        let leaf = self.seal_leaf(epoch, root, &blob, count);
        self.append(leaf, LeafEvidence::Enrollment(&raw(&blob)))
    }

    fn seal_leaf(
        &self,
        epoch: Epoch,
        root: Bn254Scalar,
        blob: &EnrollmentSealBlob,
        batch_count: u32,
    ) -> StateLeaf {
        let header = self.state.next_header();
        let batch_digest = canonical_json_digest(blob).unwrap();
        let coord_sig = sig(
            0x44,
            &c::enrollment_seal_sig_preimage(
                &d(),
                header.log_seq,
                epoch,
                batch_count,
                batch_digest,
                root,
            ),
        );
        StateLeaf::EnrollmentSeal {
            header,
            epoch,
            batch_count,
            batch_digest,
            merkle_root_e: root,
            coord_sig,
        }
    }

    fn claim(
        &mut self,
        blob: &PersonaClaimProofBlob,
        slot: PersonaSlot,
        seed: u8,
    ) -> Result<(), ApplyError> {
        let leaf = self.claim_leaf(e(42), blob, slot, seed);
        self.append(leaf, LeafEvidence::Claim(&raw(blob)))
    }

    fn claim_leaf(
        &self,
        epoch: Epoch,
        blob: &PersonaClaimProofBlob,
        slot: PersonaSlot,
        seed: u8,
    ) -> StateLeaf {
        let i = &blob.claim_gate_inputs;
        let persona_sig = sig(
            seed,
            &c::persona_claim_sig_preimage(
                &d(),
                epoch,
                slot,
                i.link_tag_l,
                i.nullifier,
                i.persona_tag,
                i.tag_nonce,
                i.persona_pk_field,
                i.kem_pub_field,
                i.merkle_root_e,
            ),
        );
        StateLeaf::PersonaClaim {
            header: self.state.next_header(),
            epoch,
            slot,
            persona_pk: pk(seed),
            tag_nonce: i.tag_nonce,
            persona_tag: i.persona_tag,
            kem_pub_field: i.kem_pub_field,
            nullifier: i.nullifier,
            link_tag_l: i.link_tag_l,
            merkle_root_e: i.merkle_root_e,
            claim_proof_digest: canonical_json_digest(blob).unwrap(),
            persona_sig,
        }
    }

    fn name(&mut self, claim_seq: LogSeq, seed: u8) -> Result<(), ApplyError> {
        let raw = name_ciphertext(claim_seq, seed);
        let leaf = self.name_leaf(claim_seq, e(42), seed, hash(&raw));
        self.append(leaf, LeafEvidence::PersonaName(&raw))
    }

    fn name_leaf(
        &self,
        claim_seq: LogSeq,
        epoch: Epoch,
        seed: u8,
        ciphertext_digest: Sha256Digest,
    ) -> StateLeaf {
        let persona_pk = pk(seed);
        StateLeaf::PersonaName {
            header: self.state.next_header(),
            claim_seq,
            claim_epoch: epoch,
            persona_pk,
            ciphertext_digest,
            persona_sig: sig(
                seed,
                &c::persona_name_sig_preimage(
                    &d(),
                    hash(persona_pk.as_bytes()),
                    claim_seq,
                    epoch,
                    ciphertext_digest,
                ),
            ),
        }
    }
}

fn admission_cert(id: Bn254Scalar, epoch: Epoch, seed: u8) -> AdmissionCertPayload {
    let kind = AdmitKind::DirectQr;
    let zero = Sha256Digest::ZERO;
    AdmissionCertPayload {
        admit_kind: kind,
        code_hash_or_zero: AdmissionCode::DirectQr,
        directory_id_hash: id,
        e_mint: epoch,
        valid_epochs: 2,
        admin_pk: pk(seed),
        admin_sig: sig(
            seed,
            &c::admission_cert_preimage(&d(), kind, zero, id, epoch, 2),
        ),
        bearer_pk: None,
        bearer_sig: None,
    }
}

#[test]
fn bearer_invite_verifies_both_signatures_and_prevents_replay() {
    let mut r = Replay::new(0);
    let e42 = e(42);
    let code = "0123456789abcdef0123456789abcdef";
    let code_hash = c::derive_invite_code_hash(&d(), code).unwrap();
    let bearer_seed = c::derive_bearer_claim_seed(&d(), code).unwrap();
    let bearer_key = SigningKey::from_bytes(&bearer_seed);
    let bearer_pk = Ed25519PubKeyBytes::from_bytes(bearer_key.verifying_key().to_bytes()).unwrap();
    let admin_sig = sig(
        1,
        &c::bearer_cert_preimage(&d(), *code_hash.as_digest(), &bearer_pk, e42, 2),
    );

    let make_cert = |dir_num: u64, sign_key: &SigningKey| -> AdmissionCertPayload {
        let dir_id = Bn254Scalar::from_decimal(&dir_num.to_string()).unwrap();
        let preimage = c::bearer_claim_sig_preimage(&d(), *code_hash.as_digest(), dir_id, e42, 2);
        let bsig = Ed25519SigBytes::from_bytes(
            ed25519_dalek::Signer::sign(sign_key, &raw(&preimage)).to_bytes(),
        );
        AdmissionCertPayload {
            admit_kind: AdmitKind::BearerInvite,
            code_hash_or_zero: AdmissionCode::Invite(code_hash),
            directory_id_hash: dir_id,
            e_mint: e42,
            valid_epochs: 2,
            admin_pk: pk(1),
            admin_sig,
            bearer_pk: Some(bearer_pk),
            bearer_sig: Some(bsig),
        }
    };

    // Forged bearer_sig (wrong signing key) MUST be rejected.
    let wrong_key = SigningKey::from_bytes(&[99u8; 32]);
    let forged = make_cert(701, &wrong_key);
    rejected(
        r.append(
            r.admission_leaf(&forged),
            LeafEvidence::Admission(&raw(&forged)),
        ),
        "Invalid Ed25519 signature",
    );

    // Valid bearer claim admits directory_id 701.
    let valid = make_cert(701, &bearer_key);
    r.append(
        r.admission_leaf(&valid),
        LeafEvidence::Admission(&raw(&valid)),
    )
    .expect("Valid bearer invite must admit member");

    // Replaying the exact same bearer card for a second directory_id 702 MUST fail closed!
    let replay = make_cert(702, &bearer_key);
    rejected(
        r.append(
            r.admission_leaf(&replay),
            LeafEvidence::Admission(&raw(&replay)),
        ),
        "Bearer invite already redeemed",
    );
}

const fn corrupt(signature: &mut Ed25519SigBytes) {
    let mut bytes = *signature.as_bytes();
    bytes[0] ^= 1;
    *signature = Ed25519SigBytes::from_bytes(bytes);
}

fn proof(v: &Value) -> ProofBytes {
    serde_json::from_value(v.clone()).unwrap()
}

fn overflow(p: &Value) -> Vec<BanChunkBlob> {
    vec![BanChunkBlob {
        chunk_index: 1,
        entries: c::pack_ban_chunks(&fixture_bans()).1[0],
        proof: proof(p),
    }]
}

fn extra_join(i: usize) -> JoinProofRecord {
    let v = &SUPPLEMENT["extra"][i];
    JoinProofRecord {
        commitment_c: scalar(&v["c"]),
        r_root: scalar(&v["r"]),
        link_tag_l: scalar(&v["l"]),
        ban_list_digest: c::ban_list_digest(&fixture_bans()),
        proof: proof(&v["proof"]),
        ban_chunks: overflow(&v["chunk"]),
    }
}

fn joins() -> Vec<JoinProofRecord> {
    let j = JoinProofRecord {
        commitment_c: key_scalar("commitment"),
        r_root: key_scalar("directoryRoot"),
        link_tag_l: key_scalar("joinL"),
        ban_list_digest: c::ban_list_digest(&fixture_bans()),
        proof: proof(&F["gates"][0]["compact"]),
        ban_chunks: overflow(&F["gates"][3]["compact"]),
    };
    vec![
        extra_join(0),
        extra_join(1),
        extra_join(2),
        j,
        extra_join(3),
    ]
}

fn claim_blob(slot: PersonaSlot) -> PersonaClaimProofBlob {
    let i = usize::from(slot.as_u8());
    let gate = &F["gates"][i + 1];
    let s = &gate["publicSignals"];
    let stmt = ClaimGatePublicInputs {
        d_hash: scalar(&s[0]),
        epoch: scalar(&s[1]),
        slot: scalar(&s[2]),
        merkle_root_e: scalar(&s[3]),
        tag_nonce: scalar(&s[4]),
        persona_tag: scalar(&s[5]),
        persona_pk_field: scalar(&s[6]),
        kem_pub_field: scalar(&s[7]),
        nullifier: scalar(&s[8]),
        link_tag_l: scalar(&s[9]),
        packed_tag_nonce: std::array::from_fn(|j| scalar(&s[10 + j])),
        banned_tag: std::array::from_fn(|j| scalar(&s[26 + j])),
    };
    let (kem_pub_e, wrap_owner_pk_e) = match slot {
        PersonaSlot::Primary => (
            Some(serde_json::from_value(F["keys"]["kemPub"].clone()).unwrap()),
            Some(serde_json::from_value(F["keys"]["ownerPk"].clone()).unwrap()),
        ),
        PersonaSlot::Secondary => (None, None),
    };
    PersonaClaimProofBlob {
        claim_gate_inputs: stmt,
        kem_pub_e,
        wrap_owner_pk_e,
        proof: proof(&gate["compact"]),
        ban_chunks: overflow(&SUPPLEMENT["claimChunks"][i]),
    }
}

fn sealed_before_activation() -> Replay {
    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    for id in F["keys"]["directoryMembers"].as_array().unwrap() {
        r.admission(scalar(id)).unwrap();
    }
    let root = key_scalar("commitmentRoot");
    let alarm = ApplyError::CompromiseAlarm(AuditAlarm::InvalidEnrollmentSeal {
        log_seq: n(6),
        epoch: e(42),
    });
    assert_eq!(r.seal(joins(), Bn254Scalar::ZERO), Err(alarm));
    r.seal(joins(), root).unwrap();
    r
}

fn enrolled() -> Replay {
    let mut r = sealed_before_activation();
    r.now = 2;
    r.activate(e(42)).unwrap();
    r
}

fn claimed() -> Replay {
    let mut r = enrolled();
    r.claim(
        &claim_blob(PersonaSlot::Primary),
        PersonaSlot::Primary,
        0x33,
    )
    .unwrap();
    r.claim(
        &claim_blob(PersonaSlot::Secondary),
        PersonaSlot::Secondary,
        0x33,
    )
    .unwrap();
    r
}

fn reason() -> Reason {
    "test".to_owned().try_into().unwrap()
}

#[track_caller]
fn rejected<T>(result: Result<T, ApplyError>, message: &'static str) {
    assert_eq!(
        result.err(),
        Some(ApplyError::Rejected(Rejection::bad(message)))
    );
}

#[test]
fn claim_publication_and_uniqueness() {
    let mut r = enrolled();
    let primary = claim_blob(PersonaSlot::Primary);
    let secondary = claim_blob(PersonaSlot::Secondary);
    let mut bad = primary.clone();
    bad.kem_pub_e = Some(kem());
    rejected(
        r.claim(&bad, PersonaSlot::Primary, 0x33),
        "Claim wrap target mismatch",
    );
    bad = primary.clone();
    bad.wrap_owner_pk_e = Some(pk(23));
    rejected(
        r.claim(&bad, PersonaSlot::Primary, 0x33),
        "Claim wrap target mismatch",
    );
    bad = secondary.clone();
    bad.kem_pub_e = primary.kem_pub_e.clone();
    bad.wrap_owner_pk_e = primary.wrap_owner_pk_e;
    rejected(
        r.claim(&bad, PersonaSlot::Secondary, 0x33),
        "Invalid wrap target keys for persona slot",
    );
    bad = primary.clone();
    bad.ban_chunks = secondary.ban_chunks.clone();
    rejected(
        r.claim(&bad, PersonaSlot::Primary, 0x33),
        "Invalid overflow ban proof",
    );
    r.claim(&primary, PersonaSlot::Primary, 0x33).unwrap();
    assert_eq!(
        r.claim(&primary, PersonaSlot::Primary, 0x33),
        Err(ApplyError::Rejected(
            Rejection::bad("Repeated claim link tag").with_code("claim_link_tag_replayed")
        ))
    );
    r.claim(&secondary, PersonaSlot::Secondary, 0x33).unwrap();
    rejected(r.name(n(9), 0x33), "Persona name claim mismatch");
    assert_eq!(r.state.slot0_claims(e(42)), &[n(8)]);
}

impl Replay {
    fn appoint(&mut self) {
        self.accept_mod(0x33, 12, 12).unwrap();
        self.gov(AuthorityGovPayload::SetModeratorRoster {
            moderators: vec![pk(12)],
        })
        .unwrap();
    }

    fn accept_mod(&mut self, seed: u8, signing_seed: u8, pq_seed: u8) -> Result<(), ApplyError> {
        self.accept_mod_as(seed, signing_seed, pq_seed, pk(seed))
    }

    fn accept_mod_as(
        &mut self,
        seed: u8,
        signing_seed: u8,
        pq_seed: u8,
        evidence_pk: Ed25519PubKeyBytes,
    ) -> Result<(), ApplyError> {
        let persona = pk(seed);
        let persona_pk_hash = hash(persona.as_bytes());
        let mod_key = hybrid(signing_seed);
        let mod_signing_pks_digest = canonical_json_digest(&mod_key).unwrap();
        let v = c::mod_accept_sig_preimage(&d(), persona_pk_hash, mod_signing_pks_digest);
        let mut signature = hs(pq_seed, &v);
        signature.ed25519 = sig(signing_seed, &v);
        let leaf = StateLeaf::ModAccept {
            header: self.state.next_header(),
            persona_pk_hash,
            mod_signing_pks_digest,
            persona_sig: sig(seed, &v),
            mod_sigs_digest: canonical_json_digest(&signature).unwrap(),
        };
        self.append(
            leaf,
            LeafEvidence::ModAccept {
                persona: evidence_pk,
                keys: &canonical_json_bytes(&mod_key).unwrap(),
                signatures: &canonical_json_bytes(&signature).unwrap(),
            },
        )
    }

    fn moderate(
        &mut self,
        p: &ModerationPayload,
        role: ModerationActorRole,
    ) -> Result<(), ApplyError> {
        let header = self.state.next_header();
        let mut nonce = [0; 16];
        nonce[8..].copy_from_slice(&header.log_seq.get().to_be_bytes());
        self.moderate_with(p, role, nonce, 0)
    }

    fn moderate_with(
        &mut self,
        p: &ModerationPayload,
        role: ModerationActorRole,
        nonce: [u8; 16],
        actor_index: u16,
    ) -> Result<(), ApplyError> {
        let (leaf, v) = self.moderation_leaf(p, role, nonce);
        match role {
            ModerationActorRole::Admin => self.append(
                leaf,
                LeafEvidence::Moderation(
                    &raw(p),
                    ModerationAuthorization::Quorum {
                        actor_index,
                        cert: &cert(&v),
                    },
                ),
            ),
            ModerationActorRole::BoundModerator => self.append(
                leaf,
                LeafEvidence::Moderation(
                    &raw(p),
                    ModerationAuthorization::Moderator(pk(12), &hs(12, &v)),
                ),
            ),
        }
    }

    fn moderation_leaf(
        &self,
        p: &ModerationPayload,
        role: ModerationActorRole,
        nonce: [u8; 16],
    ) -> (StateLeaf, Value) {
        let epoch = p.epoch();
        let header = self.state.next_header();
        let kind = p.kind();
        let payload_digest = canonical_json_digest(p).unwrap();
        let statement = moderation_sig_preimage(&d(), epoch, kind, role, payload_digest, &nonce);
        let leaf = StateLeaf::Moderation {
            header,
            epoch,
            kind,
            payload_digest,
            nonce,
        };
        (leaf, statement)
    }

    fn gateway(&mut self) {
        let (leaf, bytes) = self.gateway_entry();
        self.append(leaf, LeafEvidence::Gateway(&bytes)).unwrap();
    }

    fn gateway_entry(&self) -> (StateLeaf, Vec<u8>) {
        let seq = self.state.next_header().log_seq;
        let config = GatewayConfigPayload {
            key_id: [7; 8],
            hpke_config: vec![1, 2],
            valid_from_seq: seq,
        };
        (self.gateway_leaf(&config, config.key_id, seq), raw(&config))
    }

    fn gateway_leaf(
        &self,
        config: &GatewayConfigPayload,
        key_id: [u8; 8],
        valid_from_seq: LogSeq,
    ) -> StateLeaf {
        let header = self.state.next_header();
        let digest = canonical_json_digest(config).unwrap();
        let coord_sig = sig(
            0x44,
            &c::gateway_config_sig_preimage(&d(), header.log_seq, key_id, digest, valid_from_seq),
        );
        StateLeaf::GatewayConfig {
            header,
            key_id,
            hpke_config_digest: digest,
            valid_from_seq,
            coord_sig,
        }
    }

    fn poll(&mut self, votes: &[VoteRecord]) -> Result<(), ApplyError> {
        self.poll_signed(votes, 0x44)
    }

    fn poll_signed(&mut self, votes: &[VoteRecord], seed: u8) -> Result<(), ApplyError> {
        let epoch = e(42);
        let header = self.state.next_header();
        let poll = [0x16; 32];
        let digest = canonical_json_digest(&votes).unwrap();
        let count = u32::try_from(votes.len()).unwrap();
        let coord_sig = sig(
            seed,
            &c::poll_seal_sig_preimage(&d(), header.log_seq, poll, epoch, count, digest),
        );
        let leaf = StateLeaf::PollSeal {
            header,
            poll_id: poll,
            epoch,
            vote_count: count,
            sorted_votes_digest: digest,
            coord_sig,
        };
        let history = PollHistory { votes };
        self.append(
            leaf,
            LeafEvidence::Poll {
                raw: &canonical_json_bytes(&votes).unwrap(),
                history,
            },
        )
    }
}

fn hide(epoch: Epoch) -> ModerationPayload {
    ModerationPayload::HideObject {
        epoch,
        object_kind: ModeratedObjectKind::Post,
        object_id: hash(&[2]),
        reason: reason(),
    }
}

fn ban(persona_seed: u8, actor: u8) -> ModerationPayload {
    ban_at(persona_seed, actor, n(8), key_scalar("tag"), 17)
}

fn ban_at(
    persona_seed: u8,
    actor: u8,
    seq: LogSeq,
    target_tag: Bn254Scalar,
    index: u64,
) -> ModerationPayload {
    let target_persona_pk_hash = hash(pk(persona_seed).as_bytes());
    let epoch = e(42);
    ModerationPayload::BanHandleTag {
        epoch,
        target_claim_log_seq: seq,
        target_tag,
        target_persona_pk_hash,
        ban_cert_sig: sig(
            actor,
            &ban_cert_preimage(&d(), epoch, seq, target_tag, target_persona_pk_hash, index),
        ),
        reason: reason(),
    }
}

#[test]
fn replay_all_classes_and_preserve_first_name_through_ban() {
    let mut r = claimed();
    let first = r.state.next_header().log_seq;
    r.name(n(8), 0x33).unwrap();
    rejected(r.name(n(8), 0x33), "Persona already named");
    let other = competitor();
    let later_claim = r.state.next_header().log_seq;
    r.claim(&other, PersonaSlot::Primary, 13).unwrap();
    let later_name = r.state.next_header().log_seq;
    r.name(later_claim, 13).unwrap();
    let ciphertexts = BTreeMap::from([
        (later_name, name_ciphertext(later_claim, 13)),
        (first, name_ciphertext(n(8), 0x33)),
    ]);
    let epoch = e(42);
    let log_keys = BTreeMap::from([(
        epoch,
        c::derive_persona_log_key(&board_key(epoch), &d(), epoch).unwrap(),
    )]);
    let owner = Handle::parse("owner").unwrap();
    let active = HandleStatus::Active {
        owner_name_seq: first,
        owner_claim_seq: n(8),
        persona_pk: pk(0x33),
    };
    assert_eq!(
        resolve_handles(&r.state, &ciphertexts, &log_keys)
            .unwrap()
            .owners[&owner],
        active
    );
    r.appoint();
    r.gateway();
    let moderator = ModerationActorRole::BoundModerator;
    let admin = ModerationActorRole::Admin;
    r.moderate(&hide(e(42)), moderator).unwrap();
    rejected(
        r.moderate(&hide(e(42)), moderator),
        "Moderation cap exceeded",
    );
    rejected(r.moderate(&ban(13, 1), admin), "Ban claim key mismatch");
    rejected(
        r.moderate(&ban(0x33, 12), moderator),
        "Bound moderator ban requires quorum",
    );
    r.moderate(&ban(0x33, 1), admin).unwrap();
    assert_eq!(r.state.global_bans().len(), 18);
    assert!(
        matches!(resolve_handles(&r.state, &ciphertexts, &log_keys).unwrap().owners[&owner],HandleStatus::SuspendedByBan{owner_name_seq,..} if owner_name_seq==first)
    );
    let badge = ModerationPayload::SetHandleBadge {
        epoch: e(42),
        target_claim_log_seq: n(8),
        badge_label: BadgeUpdate::Clear,
    };
    rejected(r.moderate(&badge, moderator), "Inactive moderator");
    r.gov(AuthorityGovPayload::RevokeBan {
        target_ban_id: 17,
        reason: reason(),
    })
    .unwrap();
    assert_eq!(r.state.global_bans()[17], BanEntry::tombstone());
    assert_eq!(&r.state.global_bans()[..17], fixture_bans());
    assert_eq!(
        resolve_handles(&r.state, &ciphertexts, &log_keys)
            .unwrap()
            .owners[&owner],
        active
    );
    rejected(r.moderate(&badge, moderator), "Inactive moderator");
    r.gov(AuthorityGovPayload::SetModeratorRoster {
        moderators: vec![pk(12)],
    })
    .unwrap();
    close_and_seal_poll(&mut r);
    assert!(
        r.state
            .next_header()
            .type_heads_pre
            .iter()
            .all(|head| head.count > 0)
    );
}

fn close_and_seal_poll(r: &mut Replay) {
    let v = VoteRecord {
        poll_id: Sha256Digest::from_bytes([0x16; 32]),
        epoch: e(42),
        merkle_root_e_p: key_scalar("commitmentRoot"),
        nullifier: scalar(&SUPPLEMENT["vote"]["nullifier"]),
        encrypted_choice: vec![1],
        member_proof: proof(&SUPPLEMENT["vote"]["proof"]),
    };
    assert_eq!(r.poll(std::slice::from_ref(&v)), Err(poll_alarm(r)));
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    rejected(
        r.moderate(&hide(e(43)), ModerationActorRole::BoundModerator),
        "Missing live moderator claim",
    );
    assert_eq!(r.poll(&[v.clone(), v.clone()]), Err(poll_alarm(r)));
    let mut changed = v.clone();
    changed.encrypted_choice = vec![2];
    assert_eq!(r.poll(&[changed]), Err(poll_alarm(r)));
    r.poll(&[v]).unwrap();
}

fn note(
    state: &V2ProtocolState,
    origin: &str,
    seed: u8,
    witness_time: Option<u64>,
) -> tlog::SignedNote {
    let body = tlog::CheckpointBody {
        origin: origin.into(),
        tree_size: state.next_header().log_seq.get(),
        root_hash: tlog::rfc6962_merkle_root(state.leaf_hashes()),
    };
    let mut signatures = vec![tlog::sign_checkpoint_ed25519(origin, &ed(seed), &body)];
    if let Some(ts) = witness_time {
        signatures.push(tlog::sign_cosignature_v1("w", &ed(0x55), ts, &body));
    }
    tlog::SignedNote {
        body: body.format_body(),
        signatures,
    }
}

fn member_batch() -> WrapBatchBlob {
    let rec = WrapRecord {
        epoch: e(42),
        claim_seq: n(8),
        kem_pub_field: key_scalar("kemPubField"),
        wrapper_role: WrapperRole::Member,
        xwing_ct: XWingCiphertext(Box::new([0; 1120])),
        aead_nonce: [0; 12],
        wrapped_board_key: [0; 48],
    };
    WrapBatchBlob {
        epoch: e(42),
        records: vec![rec],
        auth: WrapBatchAuth::Member {
            batch_slot: 0,
            merkle_root_e: key_scalar("commitmentRoot"),
            nullifier: scalar(&SUPPLEMENT["wrap"]["nullifier"]),
            member_proof: proof(&SUPPLEMENT["wrap"]["proof"]),
        },
    }
}

fn admin_batch(
    mut batch: WrapBatchBlob,
    seed: u8,
    auth_seq: AuthSeq,
    batch_nonce: [u8; 16],
) -> WrapBatchBlob {
    for r in &mut batch.records {
        r.wrapper_role = WrapperRole::Admin;
    }
    let v = admin_wrap_batch_sig_preimage(
        &d(),
        batch.epoch,
        auth_seq,
        &batch_nonce,
        &batch.records_digest().unwrap(),
    );
    batch.auth = WrapBatchAuth::Admin {
        auth_seq,
        batch_nonce,
        signer: indexed(0, seed, &v),
    };
    batch
}

#[test]
fn wrap_precedence_caps_owner_signature_and_epoch_rotation() {
    let r = claimed();
    let head = note(&r.state, "old", 0x44, None);
    let mut seen_nullifiers = BTreeSet::new();
    let mut seen_admin_nonces = BTreeSet::new();
    let mut wraps = BTreeMap::new();
    let batch = member_batch();
    let member = || WrapUploader::Member { checkpoint: &head };
    let admin = || WrapUploader::Admin { checkpoint: &head };
    let keys = keys();
    let ab = admin_batch(batch.clone(), 1, r.state.auth_seq(), [1; 16]);
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&ab),
            admin(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::Inserted]
    );
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            member(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::SkippedExistingForMember]
    );
    assert_eq!(wraps[&(e(42), n(8))], WrapperRole::Admin);
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            member(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        ),
        Err(Rejection::bad("Repeated wrap batch nullifier"))
    );
    seen_nullifiers.clear();
    seen_admin_nonces.clear();
    wraps.clear();
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            member(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::Inserted]
    );
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&ab),
            admin(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::AdminOverwroteMember]
    );
    let mut oversized_member_batch = batch.clone();
    while oversized_member_batch.records.len() < 4 {
        oversized_member_batch
            .records
            .push(batch.records[0].clone());
    }
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&oversized_member_batch),
            member(),
            &mut BTreeSet::new(),
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        ),
        Err(Rejection::bad("Too many member wrap records"))
    );
    assert_eq!(wraps[&(e(42), n(8))], WrapperRole::Admin);
}

#[test]
fn wrap_delete_signature_and_removed_admin_losing_override() {
    let mut r = claimed();
    let head = note(&r.state, "old", 0x44, None);
    let mut seen_nullifiers = BTreeSet::new();
    let mut seen_admin_nonces = BTreeSet::new();
    let mut wraps = BTreeMap::new();
    let batch = member_batch();
    let ab = admin_batch(batch.clone(), 1, r.state.auth_seq(), [1; 16]);
    let keys = keys();
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&ab),
            WrapUploader::Admin { checkpoint: &head },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::Inserted]
    );
    let stored = &ab.records[0];
    let wrap_digest = wrap_record_digest(stored).unwrap();
    let delete_v =
        wrap_delete_sig_preimage(&d(), e(42), n(8), key_scalar("kemPubField"), &wrap_digest);
    let mut delete = WrapDeletePayload {
        epoch: e(42),
        claim_seq: n(8),
        kem_pub_field: key_scalar("kemPubField"),
        wrap_digest,
        owner_sig: sig(1, &delete_v),
    };
    assert_eq!(
        verify_wrap_delete(&r.state, &delete, stored),
        Err(Rejection::bad("Invalid Ed25519 signature"))
    );
    let bytes = hex::decode(F["keys"]["ownerSeed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    delete.owner_sig =
        Ed25519SigBytes::from_hex(&sign_value(&SigningKey::from_bytes(&bytes), &delete_v)).unwrap();
    verify_wrap_delete(&r.state, &delete, stored).unwrap();
    delete.wrap_digest = hash(b"substitute");
    assert_eq!(
        verify_wrap_delete(&r.state, &delete, stored),
        Err(Rejection::bad("Wrap deletion digest mismatch"))
    );
    r.gov(AuthorityGovPayload::SetAdminSet {
        new_admin_set: admins(&[3, 2], 2, 2),
        open_epoch_key_wraps: vec![OpenEpochKeyWrap {
            epoch: e(42),
            wrap: admin_wrap(0),
        }],
    })
    .unwrap();
    // The earlier checkpoint still covers this recipient after the roster change.
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&ab),
            WrapUploader::Admin { checkpoint: &head },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        ),
        Err(Rejection::bad("Stale admin wrap authority sequence"))
    );
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&admin_batch(batch, 3, r.state.auth_seq(), [3; 16])),
            WrapUploader::Admin { checkpoint: &head },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys
        )
        .unwrap(),
        [WrapSlotOutcome::AdminUpdated]
    );
}

#[test]
fn bitmap_indexes_ascending_primary_claims() {
    let r = claimed();
    let stored = BTreeSet::from([n(8), n(9), n(999)]);
    let bitmap = compute_wrap_bitmap(&r.state, e(42), &stored);
    assert_eq!(bitmap, [1]);
    assert_eq!(
        compute_wrap_bitmap(&r.state, e(42), &BTreeSet::from([n(9)])),
        [0]
    );
    assert_eq!(wrap_bitmap_bit(&bitmap, 0), WrapBit::Stored);
    for (slot, expected) in [
        (7, WrapBit::Stored),
        (8, WrapBit::Pending),
        (9, WrapBit::Stored),
        (usize::MAX, WrapBit::Pending),
    ] {
        assert_eq!(wrap_bitmap_bit(&[0x81, 0x02], slot), expected);
    }
}

fn lean_root(leaves: &[Bn254Scalar]) -> Bn254Scalar {
    use ark_bn254::Fr;
    use light_poseidon::{Poseidon, PoseidonHasher};
    let mut h = Poseidon::<Fr>::new_circom(2).unwrap();
    let mut level: Vec<_> = leaves.iter().map(Bn254Scalar::to_fr).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    h.hash(p).unwrap()
                } else {
                    p[0]
                }
            })
            .collect();
    }
    Bn254Scalar::from_fr(level[0])
}

#[test]
fn member_proof_requires_a_recent_seal_in_the_target_epoch() {
    let mut r = claimed();
    let mut commitments: Vec<_> = F["keys"]["commitmentMembers"]
        .as_array()
        .unwrap()
        .iter()
        .map(scalar)
        .collect();
    for i in 4..7 {
        append_extra_enrollment(&mut r, &mut commitments, i);
    }
    let head = note(&r.state, "old", 0x44, None);
    let mut seen_nullifiers = BTreeSet::new();
    let mut seen_admin_nonces = BTreeSet::new();
    let mut wraps = BTreeMap::new();
    let actor = |head| WrapUploader::Member { checkpoint: head };
    let mut batch = member_batch();
    let result = evaluate_wrap_batch(
        &r.state,
        &raw(&batch),
        actor(&head),
        &mut seen_nullifiers,
        &mut seen_admin_nonces,
        &mut wraps,
        &keys(),
    );
    assert_eq!(
        result,
        Err(Rejection::bad("Wrap outside target epoch seal window"))
    );
    let base = scalar(&SUPPLEMENT["extra"][6]["r"]);
    r.open(e(43), EmergencyMode::Normal, 4, base).unwrap();
    batch.epoch = e(43);
    batch.records[0].epoch = e(43);
    let head = note(&r.state, "old", 0x44, None);
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            actor(&head),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        ),
        Err(Rejection::bad("Wrap outside target epoch seal window"))
    );
    assert!(seen_nullifiers.is_empty());
    assert!(wraps.is_empty());
}

#[test]
fn emergency_opening_in_the_past_is_only_accepted_on_historical_replay() {
    let mut r = Replay::new(0);
    // Opening 25 is also beyond the lead limit if replay substitutes a zero clock.
    r.now = 26;
    let (record, note) = r
        .open_record(e(42), EmergencyMode::Emergency, 25, Bn254Scalar::ZERO)
        .unwrap();
    let leaf = r.gov_leaf(&record);
    let quorum = cert(
        &record
            .signing_value(&d(), &leaf, r.state.auth_seq())
            .unwrap(),
    );
    rejected(r.apply_open(&record, &note), "Past epoch opening");
    r.state
        .apply(
            &leaf,
            LeafEvidence::Governance(&raw(&record), GovAuthorization::OpenEpoch(&quorum, &note)),
            TimeCheck::HistoricalReplay,
            &keys(),
        )
        .unwrap();
    assert_eq!(r.state.epoch(e(42)).unwrap().opens_at_secs, 25);
}

#[test]
fn activation_at_opening_requires_the_coordinator_signature() {
    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 2;
    let mut control = r.clone();
    control.activate(e(42)).unwrap();
    let mut leaf = control.leaves.pop().unwrap();
    let StateLeaf::EpochActivate { coord_sig, .. } = &mut leaf else {
        unreachable!()
    };
    corrupt(coord_sig);
    assert_eq!(
        r.append(leaf, LeafEvidence::Inline),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEpochActivate {
                epoch: e(42),
                log_seq: n(1)
            }
        ))
    );
}

#[test]
fn supersede_skips_only_unactivated_epochs() {
    let mut r = Replay::new(0);
    let zero = Bn254Scalar::ZERO;
    r.open(e(42), EmergencyMode::Normal, 2, zero).unwrap();
    assert_eq!(
        r.activate(e(42)),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEpochActivate {
                log_seq: n(1),
                epoch: e(42)
            }
        ))
    );
    let mut offline = r.state.clone();
    r.now = 2;
    r.activate(e(42)).unwrap();
    offline
        .apply(
            r.leaves.last().unwrap(),
            LeafEvidence::Inline,
            TimeCheck::HistoricalReplay,
            &keys(),
        )
        .unwrap();
    assert_eq!(offline.next_header(), r.state.next_header());
    assert_eq!(offline.live_epoch(), r.state.live_epoch());
    // Quorum can trigger zero-lead Emergency rollover from live epoch 42 before next_open_deadline,
    // whereas Normal mode still enforces open_epoch_lead_secs_min.
    rejected(
        r.open(e(43), EmergencyMode::Normal, r.now, zero),
        "Insufficient epoch lead",
    );
    r.open(e(43), EmergencyMode::Normal, 5, zero).unwrap();
    r.open(e(44), EmergencyMode::Emergency, 2, zero).unwrap();
    assert_eq!(
        r.state.epoch(e(43)).unwrap().lifecycle,
        EpochLifecycle::Superseded
    );
    r.now = r.state.epoch(e(43)).unwrap().opens_at_secs;
    assert_eq!(
        r.activate(e(43)),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEpochActivate {
                epoch: e(43),
                log_seq: n(4)
            }
        ))
    );
    r.activate(e(44)).unwrap();
    assert_live_tokens(&r.state, &[42, 44], &[43]);
    // Zero-lead Emergency rollover directly from live epoch 44 before deadline succeeds.
    r.open(e(45), EmergencyMode::Emergency, r.now, zero)
        .unwrap();
    r.activate(e(45)).unwrap();
    for epoch in 46..=48 {
        r.open(e(epoch), EmergencyMode::Normal, r.now + 2, zero)
            .unwrap();
        r.now += 2;
        r.activate(e(epoch)).unwrap();
        if epoch == 46 {
            assert_live_tokens(&r.state, &[42, 44, 45, 46], &[43]);
        }
    }
    assert_live_tokens(&r.state, &[45, 46, 47, 48], &[42, 43, 44]);
    verify_unwrapped_board_key(&r.state, e(48), &board_key(e(48))).unwrap();
    for epoch in (43..=48).map(e) {
        verify_backchain_step(
            &r.state,
            epoch,
            &board_key(epoch),
            &board_key(e(epoch.get() - 1)),
        )
        .unwrap();
    }
}

fn assert_live_tokens(state: &V2ProtocolState, active: &[u64], expired: &[u64]) {
    let window = state.live_read_token_window().unwrap();
    let check = |number| {
        let epoch = e(number);
        let token = c::derive_read_token(&board_key(epoch), &d(), epoch);
        proxeny_core::v2::pow::verify_read_token_in_window(&token, &window)
    };
    for &number in active {
        assert_eq!(check(number), Ok(e(number)));
    }
    for &number in expired {
        assert_eq!(
            check(number),
            Err(Rejection::bad("Expected one matching read token"))
        );
    }
}

impl Replay {
    fn proposal(&self) -> AuthorityGovRecord {
        let new = admins(&[3, 4], 2, 2);
        let mut nonce = [0; 16];
        nonce[..8].copy_from_slice(&self.state.next_header().log_seq.get().to_be_bytes());
        let v = recovery_propose_sig_preimage(&d(), self.state.auth_seq(), &nonce, &new, self.now)
            .unwrap();
        self.record(AuthorityGovPayload::RecoveryPropose {
            proposed_admin_set: new,
            proposed_at_secs: self.now,
            recovery_sig: hs(4, &v),
        })
    }

    fn propose(&mut self) -> Result<Sha256Digest, ApplyError> {
        let r = self.proposal();
        let digest = canonical_json_digest(&r)?;
        self.append(
            self.gov_leaf(&r),
            LeafEvidence::Governance(&raw(&r), GovAuthorization::RecoveryRoot),
        )?;
        Ok(digest)
    }

    fn execute(
        &mut self,
        proposal_digest: Sha256Digest,
        checkpoints: Option<RecoveryCheckpoints>,
    ) -> Result<(), ApplyError> {
        let r = self.record(AuthorityGovPayload::RecoveryExecute {
            proposal_digest,
            executed_at_secs: self.now,
            checkpoints,
        });
        self.append(
            self.gov_leaf(&r),
            LeafEvidence::Governance(&raw(&r), GovAuthorization::Execute),
        )
    }
}

#[test]
fn quorum_and_recovery_time_lock() {
    let mut r = Replay::new(0);
    let invalid = AuthorityGovPayload::SetAdminSet {
        new_admin_set: admins(&[1, 2], 1, 1),
        open_epoch_key_wraps: vec![],
    };
    rejected(r.gov(invalid), "Invalid typed payload");
    let first = r.propose().unwrap();
    rejected(r.propose(), "Recovery already pending");
    let cancel = r.record(AuthorityGovPayload::RecoveryCancel {
        proposal_digest: first,
        reason: reason(),
    });
    let leaf = r.gov_leaf(&cancel);
    let v = cancel
        .signing_value(&d(), &leaf, r.state.auth_seq())
        .unwrap();
    r.append(
        leaf,
        LeafEvidence::Governance(&raw(&cancel), GovAuthorization::Cancel(&indexed(1, 2, &v))),
    )
    .unwrap();
    let proposal = r.proposal();
    let second = canonical_json_digest(&proposal).unwrap();
    r.now = 30; // Delivery after signing must preserve the root-signed lock start.
    r.append(
        r.gov_leaf(&proposal),
        LeafEvidence::Governance(&raw(&proposal), GovAuthorization::RecoveryRoot),
    )
    .unwrap();
    assert_ne!(first, second);
    assert_eq!(r.state.auth_seq(), AuthSeq::new(0));
    let stale = r.record(AuthorityGovPayload::SetRecoveryRoot {
        recovery_root_pk: None,
    });
    let old = r.gov_leaf(&stale);
    let old_cert = cert(&stale.signing_value(&d(), &old, r.state.auth_seq()).unwrap());
    r.now = 1_209_599;
    rejected(
        r.execute(second, None),
        "Recovery time lock has not elapsed",
    );
    r.now += 1;
    r.execute(second, None).unwrap();
    assert_eq!(r.state.admin_set().members()[0].signing, hybrid(3));
    assert_eq!(r.state.auth_seq(), AuthSeq::new(1));
    rejected(
        r.append(
            r.gov_leaf(&stale),
            LeafEvidence::Governance(&raw(&stale), GovAuthorization::Quorum(&old_cert)),
        ),
        "Stale governance action",
    );
    rejected(r.execute(second, None), "No pending recovery");
}

#[test]
fn witnessed_recovery_checks_signed_times_and_actual_log_prefixes() {
    let mut r = Replay::new(1);
    r.now = 100;
    let p = r.propose().unwrap();
    let anchor = tlog::format_signed_note(&note(&r.state, "old", 0x44, Some(1)));
    r.gateway();
    // Only the witnessed interval measures the lock, even with a skewed local clock.
    r.now = 101;
    rejected(r.execute(p, None), "Missing witnessed recovery checkpoints");
    let checkpoints = |replay: &Replay, ts| {
        Some(RecoveryCheckpoints {
            covering_proposal: anchor.clone(),
            before_execution: tlog::format_signed_note(&note(&replay.state, "old", 0x44, Some(ts))),
        })
    };
    rejected(
        r.execute(p, checkpoints(&r, 1_209_600)),
        "Recovery time lock has not elapsed",
    );
    let foreign = RecoveryCheckpoints {
        covering_proposal: anchor.clone(),
        before_execution: tlog::format_signed_note(&note(&r.state, "other", 0x44, Some(1_209_601))),
    };
    rejected(r.execute(p, Some(foreign)), "Checkpoint origin mismatch");
    let wrong = checkpoints(&Replay::new(1), 1_209_601);
    rejected(r.execute(p, wrong), "Recovery checkpoint prefix mismatch");
    r.execute(p, checkpoints(&r, 1_209_601)).unwrap();
}

fn genesis_pin(k: u8) -> ClientSyncPin {
    ClientSyncPin {
        origin: "old".into(),
        coord_pk: pk(0x44),
        tree_size: 0,
        root_hash: tlog::EMPTY_TREE_ROOT,
        latest_audit_tree_size: 0,
        latest_audit_root: tlog::EMPTY_TREE_ROOT,
        latest_audit_type_heads: TypeHead::genesis_array(),
        witnesses: witnesses(k),
    }
}

#[test]
fn client_sync_authenticates_both_prefixes_tiles_and_complete_class_walks() {
    let mut r = Replay::new(0);
    r.gateway();
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let short_head = note(&r.state, "old", 0x44, None);
    let short_proof = tlog::prove_consistency(r.state.leaf_hashes(), 1).unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let first = r.leaves[0].clone();
    let head = note(&r.state, "old", 0x44, None);
    let audit = tlog::prove_consistency(r.state.leaf_hashes(), 1).unwrap();
    let steps = [PerTypeInclusionStep {
        leaf: &first,
        inclusion: &[],
    }];
    let walks = [PerTypeWalk {
        class: StateLeafClass::GatewayConfig,
        steps: &steps,
    }];
    let mut u = SyncUpdate {
        state: &r.state,
        note: &head,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &audit,
        tail: &r.leaves[1..],
        now_secs: 2,
    };
    let pin = genesis_pin(0);
    // The entire replay tail is present and the proof is valid for the two-leaf note.
    let short_update = SyncUpdate {
        note: &short_head,
        audit_consistency: &short_proof,
        ..u
    };
    assert_eq!(
        verify_client_sync(&pin, &short_update),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ContiguousTileReplayFailed { at_seq: 2 }
        ))
    );
    let advanced = verify_client_sync(&pin, &u).unwrap();
    assert_eq!(advanced.latest_audit_tree_size, 1);
    assert_eq!(advanced.tree_size, 3);
    u.now_secs = 103;
    assert_eq!(
        verify_client_sync(&advanced, &u),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::StaleOpenEpochDeadline {
                epoch: e(42),
                deadline_secs: 102,
                now_secs: 103
            }
        ))
    );
    u.now_secs = 2;
    verify_single_gateway_walk(&r, &advanced, &walks, &first);
    let mut tail = r.leaves[1..].to_vec();
    if let StateLeaf::AuthorityGov { header, .. } = &mut tail[0] {
        header.type_heads_pre = TypeHead::genesis_array();
    }
    u.tail = &tail;
    assert_eq!(
        verify_client_sync(&pin, &u),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: n(1) }
        ))
    );
    let mut broken = r.leaves[1..].to_vec();
    if let StateLeaf::EpochActivate { header, .. } = &mut broken[1] {
        header.type_heads_pre = TypeHead::genesis_array();
    }
    u.tail = &broken;
    assert_eq!(
        verify_client_sync(&pin, &u),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: n(2) }
        ))
    );
    u.tail = &r.leaves[1..2];
    assert_eq!(
        verify_client_sync(&pin, &u),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ContiguousTileReplayFailed { at_seq: 2 }
        ))
    );
    u.tail = &r.leaves[1..];
    u.audit_consistency = &[];
    assert_eq!(
        verify_client_sync(&pin, &u),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ConsistencyProofFailed
        ))
    );
}

#[test]
fn replay_rejects_wrong_leaf_index() {
    let mut r = Replay::new(0);
    r.gateway();
    let invalid = StateLeaf::EpochActivate {
        header: LeafHeader {
            log_seq: n(0),
            type_heads_pre: TypeHead::genesis_array(),
        },
        epoch: e(42),
        coord_sig: sig(0x44, &Value::Null),
    };
    assert_eq!(
        r.append(invalid, LeafEvidence::Inline),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: n(0) }
        ))
    );
}

impl Replay {
    fn migrate(&mut self) {
        let size = self.state.next_header().log_seq.get();
        let r = self.record(AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(7),
            audited_prefix_size: size,
            audited_prefix_root: tlog::rfc6962_merkle_root(self.state.leaf_hashes()),
            migration_reason: reason(),
        });
        let leaf = self.gov_leaf(&r);
        let v = r.signing_value(&d(), &leaf, self.state.auth_seq()).unwrap();
        let origin_cert = cert(&migration_origin_preimage(&v, "new"));
        rejected(
            self.append(
                leaf.clone(),
                LeafEvidence::Governance(
                    &raw(&r),
                    GovAuthorization::Migration {
                        origin: "other",
                        cert: &cert(&v),
                        origin_cert: &origin_cert,
                    },
                ),
            ),
            "Invalid Ed25519 signature",
        );
        self.append(
            leaf,
            LeafEvidence::Governance(
                &raw(&r),
                GovAuthorization::Migration {
                    origin: "new",
                    cert: &cert(&v),
                    origin_cert: &origin_cert,
                },
            ),
        )
        .unwrap();
    }
}

#[test]
fn migration_can_roll_back_to_the_audit_boundary_and_requires_witnesses() {
    let mut r = Replay::new(1);
    r.gateway();
    let mut rollback = Replay {
        state: r.state.clone(),
        leaves: r.leaves.clone(),
        now: 0,
    };
    let mut below = Replay::new(1);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let proof = tlog::prove_consistency(r.state.leaf_hashes(), 1).unwrap();
    let head = note(&r.state, "old", 0x44, Some(2));
    let sync = SyncUpdate {
        state: &r.state,
        note: &head,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &proof,
        tail: &r.leaves[1..],
        now_secs: 200,
    };
    let pin = verify_client_sync(&genesis_pin(1), &sync).unwrap();
    rollback.migrate();
    let mhead = note(&rollback.state, "new", 7, Some(3));
    let proof = tlog::prove_consistency(rollback.state.leaf_hashes(), 1).unwrap();
    let mut sync = SyncUpdate {
        state: &rollback.state,
        note: &mhead,
        migration: Some(n(1)),
        pinned_consistency: &proof,
        audit_consistency: &proof,
        tail: &rollback.leaves[1..],
        now_secs: 200,
    };
    let migrated = verify_client_sync(&pin, &sync).unwrap();
    assert_eq!(
        (migrated.tree_size, migrated.latest_audit_tree_size),
        (2, 1)
    );
    assert_eq!(migrated.coord_pk, pk(7));
    let next_sync = SyncUpdate {
        migration: None,
        pinned_consistency: &[],
        ..sync
    };
    assert_eq!(verify_client_sync(&migrated, &next_sync).unwrap(), migrated);
    let unsigned = note(&rollback.state, "new", 7, None);
    sync.note = &unsigned;
    rejected(
        verify_client_sync(&pin, &sync),
        "Insufficient witness cosignatures",
    );
    below.migrate();
    let bhead = note(&below.state, "new", 7, Some(3));
    let bad = SyncUpdate {
        state: &below.state,
        note: &bhead,
        migration: Some(n(0)),
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &below.leaves,
        now_secs: 200,
    };
    assert_eq!(
        verify_client_sync(&pin, &bad),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::CheckpointKeyRollbackBelowAudit {
                rollback_size: 0,
                audit_size: 1
            }
        ))
    );
}

#[test]
fn authority_changes_take_effect_only_at_their_specified_boundary() {
    let mut r = Replay::new(0);
    let id = key_scalar("directoryId");
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let revoke = |epoch| AuthorityGovPayload::RevokeMember {
        target_directory_id_hash: id,
        effective_epoch: e(epoch),
        reason: reason(),
    };
    rejected(
        r.gov(revoke(43)),
        "Membership change precedes admission cutoff",
    );
    r.gov(revoke(44)).unwrap();
    r.gov(AuthorityGovPayload::SetTransport {
        mode: TransportMode::Direct,
        ohttp_gateway_key_digest: None,
        ohttp_relay_url: None,
    })
    .unwrap();
    assert_eq!(r.state.transport_mode(), TransportMode::Direct);
    let mut policy = r.state.policy().clone();
    policy.mod_ban_cap = 9;
    r.gov(AuthorityGovPayload::SetPolicy(policy)).unwrap();
    assert_eq!(r.state.policy().mod_ban_cap, 9);
    r.gov(AuthorityGovPayload::SetRecoveryRoot {
        recovery_root_pk: None,
    })
    .unwrap();
    rejected(r.propose(), "No recovery root");
    r.open(e(43), EmergencyMode::Normal, 4, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    r.open(e(44), EmergencyMode::Normal, 6, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 6;
    r.activate(e(44)).unwrap();
    rejected(r.admission(id), "Admission revoked");
    r.gov(AuthorityGovPayload::UnrevokeMember {
        target_directory_id_hash: id,
        effective_epoch: e(46),
        reason: reason(),
    })
    .unwrap();
    r.open(e(45), EmergencyMode::Normal, 8, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 8;
    r.activate(e(45)).unwrap();
    rejected(r.admission(id), "Admission revoked");
    r.open(e(46), EmergencyMode::Normal, 10, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 10;
    r.activate(e(46)).unwrap();
    r.admission(id).unwrap();
    assert!(r.state.epoch(e(46)).unwrap().r_roots.contains(&id));
    let size = r.state.next_header().log_seq.get();
    let root = tlog::rfc6962_merkle_root(r.state.leaf_hashes());
    r.gov(AuthorityGovPayload::SetWitnesses {
        new_witnesses: witnesses(1),
        freeze_tree_size: size,
        prev_checkpoint_root: root,
    })
    .unwrap();
    assert_eq!(r.state.witnesses().threshold_k(), 1);
}

#[test]
fn audit_anchor_failures_are_atomic_and_distinct() {
    let mut r = Replay::new(0);
    r.gateway();
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let seq = r.state.next_header().log_seq;
    let root = tlog::rfc6962_merkle_root(r.state.leaf_hashes());
    let mut check = |size: u64, root: Sha256Digest, heads: [TypeHead; 10]| {
        let note = EpochAuditNote {
            type_heads: heads,
            r_base_root: Bn254Scalar::ZERO,
            next_open_deadline_secs: 50,
            mode: EmergencyMode::Normal,
        };
        let record = r.record(AuthorityGovPayload::OpenEpoch {
            epoch: e(43),
            opens_at_secs: 4,
            audit_checkpoint_size: size,
            audit_checkpoint_root: root,
            audit_note_digest: note.digest().unwrap(),
            ban_list_digest: c::ban_list_digest(r.state.global_bans()),
            ban_entries: r.state.global_bans().to_vec(),
            read_token_hash: Sha256Digest::ZERO,
            epoch_key_commit: Sha256Digest::ZERO,
            prev_key_wrap: Some([0; 60]),
            admin_key_wraps: vec![admin_wrap(0), admin_wrap(1)],
            admission_cutoff_seq: seq,
        });
        let leaf = r.gov_leaf(&record);
        let value = record
            .signing_value(&d(), &leaf, r.state.auth_seq())
            .unwrap();
        r.append(
            leaf,
            LeafEvidence::Governance(
                &raw(&record),
                GovAuthorization::OpenEpoch(&cert(&value), &note),
            ),
        )
    };
    let zero = Sha256Digest::ZERO;
    assert_eq!(
        check(1, zero, TypeHead::genesis_array()),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::NonMonotonicAuditCheckpoint {
                prev_size: 1,
                next_size: 1
            }
        ))
    );
    assert_eq!(
        check(seq.get(), zero, TypeHead::genesis_array()),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: root,
                observed: zero
            }
        ))
    );
    assert_eq!(
        check(seq.get(), root, TypeHead::genesis_array()),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: seq }
        ))
    );
}

#[test]
fn enrollment_seal_authenticates_count_and_coordinator_signature() {
    let r = Replay::new(0);
    let blob = EnrollmentSealBlob(joins());
    let count = u32::try_from(blob.records().len()).unwrap();
    let signed = |count| r.seal_leaf(e(42), key_scalar("commitmentRoot"), &blob, count);
    let verify = |leaf: &StateLeaf| blob.verify_leaf(&d(), leaf, &pk(0x44));
    let mut leaf = signed(count);
    verify(&leaf).unwrap();
    assert_eq!(
        verify(&signed(count + 1)),
        Err(Rejection::bad("Seal count mismatch"))
    );
    let StateLeaf::EnrollmentSeal { coord_sig, .. } = &mut leaf else {
        unreachable!()
    };
    corrupt(coord_sig);
    assert_eq!(
        verify(&leaf),
        Err(Rejection::bad("Invalid Ed25519 signature"))
    );
}

#[test]
fn pending_join_uses_the_open_snapshot_before_and_after_activation() {
    let epoch = e(42);
    let mut r = Replay::new(0);
    let first = extra_join(0);
    assert!(
        r.state
            .validate_pending_join(epoch, &first, &keys())
            .is_err()
    );
    r.open(epoch, EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    assert_eq!(
        r.state.validate_pending_join(epoch, &first, &keys()),
        Err(Rejection::bad("Unknown admission prefix"))
    );
    for id in F["keys"]["directoryMembers"].as_array().unwrap() {
        r.admission(scalar(id)).unwrap();
    }
    r.admission(scalar(&SUPPLEMENT["extra"][4]["id"])).unwrap();
    let header = r.state.next_header();
    assert_ne!(first.r_root, r.state.current_r_root(epoch).unwrap());
    r.state
        .validate_pending_join(epoch, &first, &keys())
        .unwrap();
    let mut bad_chunk = first.clone();
    bad_chunk.ban_chunks.clear();
    assert!(
        r.state
            .validate_pending_join(epoch, &bad_chunk, &keys())
            .is_err()
    );
    let mut wrong_proof = first.clone();
    wrong_proof.commitment_c = extra_join(1).commitment_c;
    assert!(
        r.state
            .validate_pending_join(epoch, &wrong_proof, &keys())
            .is_err()
    );
    assert_eq!(r.state.next_header(), header);
    assert!(!r.state.has_seen_link_tag(first.link_tag_l));
    r.now = 2;
    r.activate(epoch).unwrap();
    r.state
        .validate_pending_join(epoch, &first, &keys())
        .unwrap();
    r.seal(vec![first.clone()], first.commitment_c).unwrap();
    assert!(r.state.has_seen_link_tag(first.link_tag_l));
    assert_eq!(
        r.state.validate_pending_join(epoch, &first, &keys()),
        Err(Rejection::bad("Repeated enrollment link tag").with_code("join_link_tag_replayed"))
    );
    let wrong_keys = V2VerifyingKeys {
        claim_gate: keys().join_gate,
        ..keys()
    };
    assert_eq!(
        r.state
            .validate_pending_join(epoch, &extra_join(1), &wrong_keys),
        Err(Rejection::bad(
            "Verifying keys differ from authenticated replay"
        ))
    );
}

#[test]
fn enrollment_preview_extends_only_a_copy_of_the_current_tree() {
    let (r, _) = first_seal_with_secondary_claim();
    let commitments: Vec<_> = joins().iter().map(|record| record.commitment_c).collect();
    for invalid in [
        &[][..],
        &[Bn254Scalar::ZERO],
        &commitments[..1],
        &[commitments[1], commitments[1]],
    ] {
        assert!(
            r.state
                .compute_next_enrollment_root(e(42), invalid)
                .is_err()
        );
    }
    assert!(
        r.state
            .compute_next_enrollment_root(e(43), &commitments[1..])
            .is_err()
    );
    for _ in 0..2 {
        assert_eq!(
            r.state
                .compute_next_enrollment_root(e(42), &commitments[1..])
                .unwrap(),
            key_scalar("commitmentRoot")
        );
    }
    assert_eq!(r.state.epoch(e(42)).unwrap().seal_roots, [commitments[0]]);
}

#[test]
fn failed_seals_do_not_consume_links_or_change_the_tree() {
    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let root = key_scalar("commitmentRoot");
    let invalid = |seq| {
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEnrollmentSeal {
                log_seq: n(seq),
                epoch: e(42),
            },
        ))
    };
    assert_eq!(r.seal(joins(), root), invalid(1));
    for id in F["keys"]["directoryMembers"].as_array().unwrap() {
        r.admission(scalar(id)).unwrap();
    }
    let mut duplicate = joins();
    duplicate[4].link_tag_l = duplicate[0].link_tag_l;
    let bytes = raw(&EnrollmentSealBlob(duplicate.clone()));
    assert_eq!(
        decode_verified_json_payload::<EnrollmentSealBlob>(&bytes, &hash(&bytes)).unwrap_err(),
        Rejection::bad("Repeated enrollment link tag")
    );
    assert_eq!(r.seal(duplicate, root), invalid(6));
    let mut wrong = joins();
    wrong[4].proof = wrong[0].proof.clone();
    assert_eq!(r.seal(wrong, root), invalid(6));
    let mut missing = joins();
    missing[4].ban_chunks.clear();
    assert_eq!(r.seal(missing, root), invalid(6));
    let mut wrong = joins();
    wrong[4].ban_chunks = wrong[0].ban_chunks.clone();
    assert_eq!(r.seal(wrong, root), invalid(6));
    let before = r.state.leaf_hashes().to_vec();
    assert_eq!(r.seal(joins(), key_scalar("directoryRoot")), invalid(6));
    assert_eq!(r.state.leaf_hashes(), before);
    assert!(r.state.epoch(e(42)).unwrap().seal_roots.is_empty());
    r.seal(joins(), root).unwrap();
    assert_eq!(r.state.epoch(e(42)).unwrap().seal_roots, [root]);
    assert_eq!(r.seal(joins(), root), invalid(7));
}

#[test]
fn wrap_authentication_precedes_any_slot_write() {
    let r = claimed();
    let head = note(&r.state, "old", 0x44, None);
    let mut seen_nullifiers = BTreeSet::new();
    let mut seen_admin_nonces = BTreeSet::new();
    let mut wraps = BTreeMap::new();
    let mut batch = member_batch();
    let actor = || WrapUploader::Member { checkpoint: &head };
    if let WrapBatchAuth::Member { batch_slot, .. } = &mut batch.auth {
        *batch_slot = 1;
    }
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            actor(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        ),
        Err(Rejection::bad("Invalid membership proof"))
    );
    if let WrapBatchAuth::Member { batch_slot, .. } = &mut batch.auth {
        *batch_slot = 16;
    }
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            actor(),
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        ),
        Err(Rejection::bad("Wrap batch slot out of range"))
    );
    let mut wrong = batch.records[0].clone();
    wrong.claim_seq = n(9);
    batch.records.push(wrong);
    let admin = admin_batch(batch, 1, r.state.auth_seq(), [1; 16]);
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&admin),
            WrapUploader::Admin { checkpoint: &head },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        ),
        Err(Rejection::bad("Wrap recipient is not a primary claim"))
    );
    assert!(wraps.is_empty());
    assert!(seen_nullifiers.is_empty());
}

#[test]
fn wrappers_require_the_witness_threshold_and_the_replayed_circuit_keys() {
    let mut r = claimed();
    let size = r.state.next_header().log_seq.get();
    r.gov(AuthorityGovPayload::SetWitnesses {
        new_witnesses: witnesses(1),
        freeze_tree_size: size,
        prev_checkpoint_root: tlog::rfc6962_merkle_root(r.state.leaf_hashes()),
    })
    .unwrap();
    let batch = admin_batch(member_batch(), 1, r.state.auth_seq(), [1; 16]);
    let mut wraps = BTreeMap::new();
    let mut seen_nullifiers = BTreeSet::new();
    let mut seen_admin_nonces = BTreeSet::new();
    let unwitnessed = note(&r.state, "old", 0x44, None);
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            WrapUploader::Admin {
                checkpoint: &unwitnessed
            },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        ),
        Err(Rejection::bad("Insufficient witness cosignatures"))
    );
    let signed = note(&r.state, "old", 0x44, Some(2));
    let wrong_keys = V2VerifyingKeys {
        claim_gate: &KEYS[0],
        ..keys()
    };
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            WrapUploader::Admin {
                checkpoint: &signed
            },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &wrong_keys
        ),
        Err(Rejection::bad(
            "Verifying keys differ from authenticated replay"
        ))
    );
    assert!(wraps.is_empty());
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            WrapUploader::Admin {
                checkpoint: &signed
            },
            &mut seen_nullifiers,
            &mut seen_admin_nonces,
            &mut wraps,
            &keys()
        )
        .unwrap(),
        [WrapSlotOutcome::Inserted]
    );
}

#[test]
fn same_origin_key_rotation_uses_the_governance_certificate() {
    let mut r = Replay::new(0);
    r.gov(AuthorityGovPayload::SetCheckpointKey {
        new_coord_checkpoint_pk: pk(7),
        audited_prefix_size: 0,
        audited_prefix_root: tlog::EMPTY_TREE_ROOT,
        migration_reason: reason(),
    })
    .unwrap();
    let signed = note(&r.state, "old", 7, None);
    let update = SyncUpdate {
        state: &r.state,
        note: &signed,
        migration: Some(n(0)),
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    assert_eq!(
        verify_client_sync(&genesis_pin(0), &update)
            .unwrap()
            .coord_pk,
        pk(7)
    );
}

fn competitor() -> PersonaClaimProofBlob {
    let mut other = claim_blob(PersonaSlot::Primary);
    let inputs = &SUPPLEMENT["competitor"]["inputs"];
    let s = &mut other.claim_gate_inputs;
    s.tag_nonce = scalar(&inputs[0]);
    s.persona_tag = scalar(&inputs[1]);
    s.nullifier = scalar(&inputs[2]);
    s.link_tag_l = scalar(&inputs[3]);
    s.persona_pk_field = scalar(&inputs[4]);
    other.proof = proof(&SUPPLEMENT["competitor"]["proof"]);
    other.ban_chunks = overflow(&SUPPLEMENT["competitor"]["chunk"]);
    other
}

#[test]
fn claim_uniqueness_distinguishes_join_links_from_spent_nullifiers() {
    let mut r = enrolled();
    let slot = PersonaSlot::Primary;
    let primary = claim_blob(slot);
    let mut reused = primary.clone();
    reused.claim_gate_inputs.link_tag_l = key_scalar("joinL");
    reused.proof = proof(&SUPPLEMENT["bannedMember"]["joinLinkedClaim"]);
    reused.ban_chunks = overflow(&F["gates"][3]["compact"]);
    let leaf = r.claim_leaf(e(42), &reused, slot, 0x33);
    reused
        .verify_claim(
            ProofSystem::Bn254Groth16,
            &d(),
            &leaf,
            &fixture_bans(),
            keys().claim_gate,
            keys().ban_chunk_gate,
        )
        .unwrap();
    assert_eq!(
        r.claim(&reused, slot, 0x33),
        Err(ApplyError::Rejected(
            Rejection::bad("Repeated claim link tag").with_code("claim_link_tag_replayed")
        ))
    );

    let vector = &F["extraProofs"]["claim0DuplicateNullifier"];
    let mut fresh = primary.clone();
    fresh.claim_gate_inputs.link_tag_l = scalar(&vector["publicSignals"][9]);
    fresh.proof = proof(&vector["compact"]);
    fresh.ban_chunks = serde_json::from_value(vector["ban_chunks"].clone()).unwrap();
    assert_eq!(
        scalar(&vector["publicSignals"][8]),
        primary.claim_gate_inputs.nullifier
    );
    assert_ne!(
        fresh.claim_gate_inputs.link_tag_l,
        primary.claim_gate_inputs.link_tag_l
    );
    r.clone().claim(&fresh, slot, 0x33).unwrap();
    r.claim(&primary, slot, 0x33).unwrap();
    assert_eq!(
        r.claim(&fresh, slot, 0x33),
        Err(ApplyError::Rejected(
            Rejection::bad("Repeated claim nullifier").with_code("claim_nullifier_spent")
        ))
    );
    assert_eq!(r.state.slot0_claims(e(42)), &[n(8)]);
}

#[test]
fn claim_requires_matching_raw_digest_signature_gate_and_overflow() {
    let mut r = enrolled();
    let slot = PersonaSlot::Primary;
    let original = claim_blob(slot);
    let mut blob = original.clone();
    let mut bytes: [u8; 256] = blob.proof.as_bytes().try_into().unwrap();
    bytes[31] ^= 1;
    assert_eq!(
        V2Groth16Proof::from_bytes(&bytes).unwrap_err(),
        Rejection::bad("Groth16 G1 point is off curve")
    );
    // Empty or malformed base64 proof fails at typed payload decode.
    let mut bad_b64_wire = serde_json::to_value(&original).unwrap();
    bad_b64_wire["proof"] = Value::String(String::new());
    let bad_b64_wire = raw(&bad_b64_wire);
    let mut bad_b64_leaf = r.claim_leaf(e(42), &original, slot, 0x33);
    let StateLeaf::PersonaClaim {
        claim_proof_digest, ..
    } = &mut bad_b64_leaf
    else {
        unreachable!()
    };
    *claim_proof_digest = hash(&bad_b64_wire);
    rejected(
        r.append(bad_b64_leaf, LeafEvidence::Claim(&bad_b64_wire)),
        "Invalid typed payload",
    );

    // Off-curve bytes decode as opaque ProofBytes and fail BN254 verification.
    blob.proof = ProofBytes::from_bytes(bytes.to_vec()).unwrap();
    rejected(r.claim(&blob, slot, 0x33), "Invalid persona claim proof");

    // Wrong-length ProofBytes also fails BN254 verification.
    blob.proof = ProofBytes::from_bytes(bytes[..255].to_vec()).unwrap();
    rejected(r.claim(&blob, slot, 0x33), "Invalid persona claim proof");

    // Substitute a well-formed A point to reach the pairing check.
    bytes[..64].copy_from_slice(&claim_blob(PersonaSlot::Secondary).proof.as_bytes()[..64]);
    blob.proof = V2Groth16Proof::from_bytes(&bytes).unwrap().to_proof_bytes();
    rejected(r.claim(&blob, slot, 0x33), "Invalid persona claim proof");
    let mut blob = original.clone();
    blob.ban_chunks[0].entries[0] = BanEntry::tombstone();
    rejected(r.claim(&blob, slot, 0x33), "Ban chunk entries mismatch");
    let mut blob = original.clone();
    blob.ban_chunks[0].chunk_index = 2;
    rejected(r.claim(&blob, slot, 0x33), "Out-of-order ban chunk");
    let mut leaf = r.claim_leaf(e(42), &original, slot, 0x33);
    let StateLeaf::PersonaClaim { persona_sig, .. } = &mut leaf else {
        unreachable!()
    };
    *persona_sig = sig(1, &Value::Null);
    rejected(
        r.append(leaf, LeafEvidence::Claim(&raw(&original))),
        "Invalid Ed25519 signature",
    );
    let mut leaf = r.claim_leaf(e(42), &original, slot, 0x33);
    let StateLeaf::PersonaClaim {
        claim_proof_digest, ..
    } = &mut leaf
    else {
        unreachable!()
    };
    *claim_proof_digest = Sha256Digest::ZERO;
    rejected(
        r.append(leaf, LeafEvidence::Claim(&raw(&original))),
        "Payload digest mismatch",
    );
    r.claim(&original, slot, 0x33).unwrap();
}

fn append_extra_enrollment(r: &mut Replay, commitments: &mut Vec<Bn254Scalar>, index: usize) {
    let join = extra_join(index);
    r.admission(scalar(&SUPPLEMENT["extra"][index]["id"]))
        .unwrap();
    commitments.push(join.commitment_c);
    r.seal(vec![join], lean_root(commitments)).unwrap();
}

fn first_seal_with_secondary_claim() -> (Replay, PersonaClaimProofBlob) {
    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let records = joins();
    for id in F["keys"]["directoryMembers"].as_array().unwrap() {
        r.admission(scalar(id)).unwrap();
    }
    r.seal(records[..1].to_vec(), records[0].commitment_c)
        .unwrap();
    // s=1001 has a valid secondary claim against this one-member seal.
    let first = &SUPPLEMENT["firstSealClaim"];
    let shared = &SUPPLEMENT["epoch43"];
    let secondary = PersonaSlot::Secondary;
    let mut oldest = claim_blob(secondary);
    let inputs = &mut oldest.claim_gate_inputs;
    inputs.merkle_root_e = records[0].commitment_c;
    inputs.nullifier = scalar(&first["nullifier"]);
    inputs.persona_tag = scalar(&shared["tag"]);
    inputs.link_tag_l = scalar(&shared["claimL"]);
    oldest.proof = proof(&first["proof"]);
    oldest.ban_chunks = overflow(&shared["oldTail"]);
    (r, oldest)
}

#[test]
fn claim_seal_window_includes_third_but_excludes_fourth_oldest() {
    let (mut r, oldest) = first_seal_with_secondary_claim();
    let records = joins();
    let mut commitments: Vec<_> = records.iter().map(|j| j.commitment_c).collect();
    let secondary = PersonaSlot::Secondary;
    r.clone().claim(&oldest, secondary, 0x33).unwrap();
    r.seal(records[1..].to_vec(), lean_root(&commitments))
        .unwrap();
    for i in 4..6 {
        append_extra_enrollment(&mut r, &mut commitments, i);
    }
    let slot = PersonaSlot::Primary;
    let blob = claim_blob(slot);
    let roots = &r.state.epoch(e(42)).unwrap().seal_roots;
    assert_eq!(roots.len(), 4);
    assert_eq!(roots[1], blob.claim_gate_inputs.merkle_root_e);
    assert_eq!(roots[0], oldest.claim_gate_inputs.merkle_root_e);
    rejected(
        r.claim(&oldest, secondary, 0x33),
        "Claim outside seal window",
    );
    r.clone().claim(&blob, slot, 0x33).unwrap();
    append_extra_enrollment(&mut r, &mut commitments, 6);
    rejected(r.claim(&blob, slot, 0x33), "Claim outside seal window");
}

#[test]
fn earlier_live_and_superseded_epochs_reject_seals_and_claims() {
    let mut pending = sealed_before_activation();
    let slot = PersonaSlot::Primary;
    let blob = claim_blob(slot);
    let extra = extra_join(4);
    pending
        .admission(scalar(&SUPPLEMENT["extra"][4]["id"]))
        .unwrap();
    let mut commitments: Vec<_> = joins().iter().map(|j| j.commitment_c).collect();
    commitments.push(extra.commitment_c);
    let root = lean_root(&commitments);
    let mut control = pending.clone();
    control.claim(&blob, slot, 0x33).unwrap();
    control.seal(vec![extra.clone()], root).unwrap();

    let mut older = pending.clone();
    older.now = 2;
    older.activate(e(42)).unwrap();
    older
        .open(e(43), EmergencyMode::Normal, 4, extra.r_root)
        .unwrap();
    older.now = 4;
    older.activate(e(43)).unwrap();
    pending
        .open(e(43), EmergencyMode::Emergency, 2, extra.r_root)
        .unwrap();
    assert_eq!(
        pending.state.epoch(e(42)).unwrap().lifecycle,
        EpochLifecycle::Superseded
    );
    for mut r in [older, pending] {
        assert_eq!(
            r.state.validate_pending_join(e(42), &extra, &keys()),
            Err(Rejection::bad("Inactive epoch"))
        );
        rejected(r.claim(&blob, slot, 0x33), "Inactive epoch");
        let seq = r.state.next_header().log_seq;
        assert_eq!(
            r.seal(vec![extra.clone()], root),
            Err(ApplyError::CompromiseAlarm(
                AuditAlarm::InvalidEnrollmentSeal {
                    epoch: e(42),
                    log_seq: seq
                }
            ))
        );
    }
}

#[test]
fn open_epoch_checks_signed_cutoff_bans_audit_and_recipients() {
    let mut r = Replay::new(0);
    let (base, mut note) = r
        .open_record(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch {
        ban_entries,
        ban_list_digest,
        ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    ban_entries.pop().unwrap();
    *ban_list_digest = c::ban_list_digest(ban_entries);
    rejected(r.apply_open(&record, &note), "Frozen bans do not match log");

    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch {
        admission_cutoff_seq,
        ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    *admission_cutoff_seq = n(1);
    rejected(
        r.apply_open(&record, &note),
        "Admission cutoff does not match opening leaf",
    );
    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch {
        audit_checkpoint_size,
        ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    *audit_checkpoint_size = 1;
    rejected(r.apply_open(&record, &note), "Audit prefix exceeds log");
    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch {
        admin_key_wraps, ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    admin_key_wraps.pop().unwrap();
    rejected(
        r.apply_open(&record, &note),
        "Missing or extra admin key wraps",
    );
    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch {
        admin_key_wraps, ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    admin_key_wraps.swap(0, 1);
    assert_eq!(
        record.payload.validate(),
        Err(Rejection::bad("Invalid admin key wrap order"))
    );
    rejected(r.apply_open(&record, &note), "Invalid typed payload");

    let mut record = base.clone();
    let AuthorityGovPayload::OpenEpoch { prev_key_wrap, .. } = &mut record.payload else {
        unreachable!()
    };
    *prev_key_wrap = Some([1; 60]);
    rejected(
        r.apply_open(&record, &note),
        "Invalid previous epoch key wrap presence",
    );
    note.next_open_deadline_secs = 1;
    rejected(
        r.apply_open(&base, &note),
        "Epoch audit note digest mismatch",
    );
    let mut record = base;
    let AuthorityGovPayload::OpenEpoch {
        audit_note_digest, ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    *audit_note_digest = note.digest().unwrap();
    rejected(r.apply_open(&record, &note), "Deadline precedes opening");
}

#[test]
fn open_epoch_binds_time_order_previous_wrap_and_unrevoked_base() {
    let mut r = Replay::new(0);
    let zero = Bn254Scalar::ZERO;
    let id = key_scalar("directoryId");
    r.admission(id).unwrap();
    r.gov(AuthorityGovPayload::RevokeMember {
        target_directory_id_hash: id,
        effective_epoch: e(42),
        reason: reason(),
    })
    .unwrap();
    rejected(
        r.open(e(43), EmergencyMode::Normal, 2, zero),
        "Nonsequential OpenEpoch",
    );
    rejected(
        r.open(e(42), EmergencyMode::Normal, 2, id),
        "Admission base root mismatch",
    );
    rejected(
        r.open(e(42), EmergencyMode::Normal, 11, zero),
        "Excessive epoch lead",
    );
    r.open(e(42), EmergencyMode::Normal, 10, zero).unwrap();
    r.now = 1;
    rejected(
        r.open(e(43), EmergencyMode::Emergency, 11, zero),
        "Superseding epoch opens too late",
    );
    let (mut record, note) = r
        .open_record(e(43), EmergencyMode::Emergency, 10, zero)
        .unwrap();
    let AuthorityGovPayload::OpenEpoch { prev_key_wrap, .. } = &mut record.payload else {
        unreachable!()
    };
    *prev_key_wrap = None;
    rejected(
        r.apply_open(&record, &note),
        "Invalid previous epoch key wrap presence",
    );
    rejected(
        r.open(e(43), EmergencyMode::Normal, r.now, zero),
        "Insufficient epoch lead",
    );
    r.clone()
        .open(e(43), EmergencyMode::Emergency, r.now, zero)
        .unwrap();
    r.open(e(43), EmergencyMode::Normal, 10, zero).unwrap();
    assert_eq!(
        r.state.epoch(e(42)).unwrap().lifecycle,
        EpochLifecycle::Superseded
    );
}

#[test]
fn admission_binds_the_directory_id_kind_and_admin_signature() {
    let mut r = Replay::new(0);
    let mut cert = admission_cert(key_scalar("directoryId"), e(42), 1);
    let bytes = raw(&cert);
    let leaf = r.admission_leaf(&cert);
    let mut other_id = leaf.clone();
    let StateLeaf::Admission { directory_id, .. } = &mut other_id else {
        unreachable!()
    };
    *directory_id = scalar(&SUPPLEMENT["extra"][4]["id"]);
    rejected(
        r.append(other_id, LeafEvidence::Admission(&bytes)),
        "Admission target mismatch",
    );
    let mut other_kind = leaf.clone();
    let StateLeaf::Admission { admit_kind, .. } = &mut other_kind else {
        unreachable!()
    };
    *admit_kind = AdmitKind::InviteClaim;
    rejected(
        r.append(other_kind, LeafEvidence::Admission(&bytes)),
        "Admission kind mismatch",
    );
    corrupt(&mut cert.admin_sig);
    rejected(
        r.append(
            r.admission_leaf(&cert),
            LeafEvidence::Admission(&raw(&cert)),
        ),
        "Invalid Ed25519 signature",
    );
    r.append(leaf, LeafEvidence::Admission(&bytes)).unwrap();
}

#[test]
fn admission_and_name_bind_active_authority_epoch_and_claim() {
    let mut r = claimed();
    let id = key_scalar("directoryId");
    rejected(r.admission(id), "Invalid or repeated directory ID");
    let fresh = scalar(&SUPPLEMENT["extra"][4]["id"]);
    rejected(
        r.admission_signed(fresh, e(40), 1),
        "Admission outside validity window",
    );
    rejected(
        r.admission_signed(fresh, e(42), 3),
        "Inactive admission signer",
    );
    r.gov(AuthorityGovPayload::SetAdminSet {
        new_admin_set: admins(&[3, 2], 2, 2),
        open_epoch_key_wraps: vec![OpenEpochKeyWrap {
            epoch: e(42),
            wrap: admin_wrap(0),
        }],
    })
    .unwrap();
    rejected(
        r.admission_signed(fresh, e(42), 1),
        "Inactive admission signer",
    );
    r.admission_signed(fresh, e(41), 3).unwrap();
    rejected(r.name(n(8), 13), "Persona name claim mismatch");
    let mut r = claimed();
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    rejected(r.name(n(8), 0x33), "Persona name outside live epoch");
    let raw = name_ciphertext(n(8), 0x33);
    rejected(
        r.append(
            r.name_leaf(n(8), e(43), 0x33, hash(&raw)),
            LeafEvidence::PersonaName(&raw),
        ),
        "Persona name claim mismatch",
    );
}

#[test]
fn name_requires_ciphertext_evidence_with_matching_length_and_digest() {
    let base = claimed();
    for size in [27, 28, 256, 257] {
        let mut r = base.clone();
        let raw = vec![0x42; size];
        let leaf = r.name_leaf(n(8), e(42), 0x33, hash(&raw));
        rejected(
            r.append(leaf.clone(), LeafEvidence::Inline),
            "Incorrect leaf evidence",
        );
        let result = r.append(leaf, LeafEvidence::PersonaName(&raw));
        match size {
            27 | 257 => rejected(result, "Invalid PersonaName ciphertext length"),
            _ => result.unwrap(),
        }
    }

    let mut r = base;
    let raw = name_ciphertext(n(8), 0x33);
    let leaf = r.name_leaf(n(8), e(42), 0x33, hash(&raw));
    let mut forged = leaf.clone();
    let StateLeaf::PersonaName { persona_sig, .. } = &mut forged else {
        unreachable!()
    };
    corrupt(persona_sig);
    rejected(
        r.append(forged, LeafEvidence::PersonaName(&raw)),
        "Invalid Ed25519 signature",
    );
    let mut wrong = raw.clone();
    wrong[0] ^= 1;
    rejected(
        r.append(leaf.clone(), LeafEvidence::PersonaName(&wrong)),
        "Payload digest mismatch",
    );
    r.append(leaf, LeafEvidence::PersonaName(&raw)).unwrap();
}

#[test]
fn gateway_payload_verifier_checks_metadata_config_and_signature() {
    let mut r = Replay::new(0);
    let (leaf, bytes) = r.gateway_entry();
    let config: GatewayConfigPayload = decode_verified_json_payload(&bytes, &hash(&bytes)).unwrap();
    let verify =
        |config: &GatewayConfigPayload, leaf: &StateLeaf| config.verify_leaf(&d(), leaf, &pk(0x44));
    verify(&config, &leaf).unwrap();
    let mut forged = leaf.clone();
    let StateLeaf::GatewayConfig { coord_sig, .. } = &mut forged else {
        unreachable!()
    };
    corrupt(coord_sig);
    assert_eq!(
        verify(&config, &forged),
        Err(Rejection::bad("Invalid Ed25519 signature"))
    );
    for (id, seq, reason) in [
        ([8; 8], n(0), "Gateway key ID mismatch"),
        (config.key_id, n(1), "Gateway validity mismatch"),
    ] {
        let mismatch = r.gateway_leaf(&config, id, seq);
        assert_eq!(
            verify(&config, &mismatch),
            Err(Rejection::bad("Gateway metadata mismatch"))
        );
        rejected(r.append(mismatch, LeafEvidence::Gateway(&bytes)), reason);
    }
    let mut empty = config;
    empty.hpke_config.clear();
    let empty_leaf = r.gateway_leaf(&empty, empty.key_id, empty.valid_from_seq);
    assert_eq!(
        verify(&empty, &empty_leaf),
        Err(Rejection::bad("Empty HPKE configuration"))
    );
    rejected(
        r.append(empty_leaf, LeafEvidence::Gateway(&raw(&empty))),
        "Empty HPKE configuration",
    );
    r.append(leaf, LeafEvidence::Gateway(&bytes)).unwrap();
}

#[test]
fn gateway_authenticates_exact_raw_json_bytes_and_coordinator() {
    let mut r = Replay::new(0);
    let canonical = br#"{"hpke_config":"AQI=","key_id":"0707070707070707","valid_from_seq":"0"}"#;
    let noncanonical: &[&[u8]] = &[
        br#"{"key_id":"0707070707070707","hpke_config":"AQI=","valid_from_seq":"0"}"#,
        br#"{"hpke_config": "AQI=","key_id":"0707070707070707","valid_from_seq":"0"}"#,
        br#"{"hpke_config":"AQI=","hpke_config":"AQI=","key_id":"0707070707070707","valid_from_seq":"0"}"#,
    ];
    let mut submit = |bytes: &[u8], digest, seed| {
        let seq = r.state.next_header().log_seq;
        let leaf = StateLeaf::GatewayConfig {
            header: r.state.next_header(),
            key_id: [7; 8],
            hpke_config_digest: digest,
            valid_from_seq: seq,
            coord_sig: sig(
                seed,
                &c::gateway_config_sig_preimage(&d(), seq, [7; 8], digest, seq),
            ),
        };
        r.append(leaf, LeafEvidence::Gateway(bytes))
    };
    for &bytes in noncanonical {
        rejected(
            submit(bytes, hash(bytes), 0x44),
            "Noncanonical JSON payload",
        );
        rejected(
            submit(bytes, hash(canonical), 0x44),
            "Payload digest mismatch",
        );
    }
    rejected(
        submit(canonical, hash(canonical), 7),
        "Invalid Ed25519 signature",
    );
    submit(canonical, hash(canonical), 0x44).unwrap();
}

// Epoch 43 uses public fixture member s=1001, directory index 0, a one-member
// enrollment tree, and fresh join/claim nonces 43001/43002. Only the overflow
// proof changes between the two claims, since the new ban occupies index 17.
#[test]
fn seals_and_claims_use_the_epoch_snapshot_through_ban_and_revocation() {
    let mut r = enrolled();
    r.claim(
        &claim_blob(PersonaSlot::Primary),
        PersonaSlot::Primary,
        0x33,
    )
    .unwrap();
    r.moderate(&ban(0x33, 1), ModerationActorRole::Admin)
        .unwrap();
    let bans = r.state.global_bans().to_vec();
    assert_eq!(bans.len(), 18);
    assert_eq!(r.state.epoch(e(42)).unwrap().frozen_bans, fixture_bans());
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    assert_eq!(r.state.epoch(e(43)).unwrap().frozen_bans, bans);
    let mut commitments: Vec<_> = joins().iter().map(|j| j.commitment_c).collect();
    append_extra_enrollment(&mut r, &mut commitments, 4);
    let slot = PersonaSlot::Secondary;
    r.claim(&claim_blob(slot), slot, 0x33).unwrap();
    r.gov(AuthorityGovPayload::RevokeBan {
        target_ban_id: 17,
        reason: reason(),
    })
    .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    let v = &SUPPLEMENT["epoch43"];
    let root = scalar(&v["commitment"]);
    let chunk = |which: &str| BanChunkBlob {
        chunk_index: 1,
        entries: c::pack_ban_chunks(&bans).1[0],
        proof: proof(&v[which]),
    };
    let join = JoinProofRecord {
        commitment_c: root,
        r_root: key_scalar("directoryRoot"),
        link_tag_l: scalar(&v["joinL"]),
        ban_list_digest: c::ban_list_digest(&bans),
        proof: proof(&v["join"]),
        ban_chunks: vec![chunk("joinTail")],
    };
    r.seal_epoch(e(43), vec![join], root).unwrap();
    let mut blob = claim_blob(slot);
    let i = &mut blob.claim_gate_inputs;
    i.merkle_root_e = root;
    i.epoch = Bn254Scalar::from_decimal("43").unwrap();
    i.link_tag_l = scalar(&v["claimL"]);
    i.nullifier = scalar(&v["nullifier"]);
    i.persona_tag = scalar(&v["tag"]);
    blob.proof = proof(&v["claim"]);
    blob.ban_chunks = overflow(&v["oldTail"]);
    let leaf = r.claim_leaf(e(43), &blob, slot, 0x33);
    blob.verify_claim(
        ProofSystem::Bn254Groth16,
        &d(),
        &leaf,
        &fixture_bans(),
        keys().claim_gate,
        keys().ban_chunk_gate,
    )
    .unwrap();
    rejected(
        r.append(leaf, LeafEvidence::Claim(&raw(&blob))),
        "Ban chunk entries mismatch",
    );
    blob.ban_chunks = vec![chunk("newTail")];
    let leaf = r.claim_leaf(e(43), &blob, slot, 0x33);
    r.append(leaf, LeafEvidence::Claim(&raw(&blob))).unwrap();
}

fn one_admin(value: &Value) -> AdminQuorumCert {
    AdminQuorumCert {
        signatures: vec![indexed(0, 1, value)],
    }
}

#[test]
fn open_epoch_requires_a_quorum_over_the_signed_record() {
    let mut r = Replay::new(0);
    let (record, note) = r
        .open_record(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let leaf = r.gov_leaf(&record);
    let value = record
        .signing_value(&d(), &leaf, r.state.auth_seq())
        .unwrap();
    rejected(
        r.append(
            leaf,
            LeafEvidence::Governance(
                &raw(&record),
                GovAuthorization::OpenEpoch(&one_admin(&value), &note),
            ),
        ),
        "Insufficient admin signatures",
    );
    r.apply_open(&record, &note).unwrap();
}

#[test]
fn set_policy_requires_a_quorum_over_the_signed_record() {
    let mut r = Replay::new(0);
    let mut policy = r.state.policy().clone();
    policy.mod_hide_cap += 1;
    let record = r.record(AuthorityGovPayload::SetPolicy(policy.clone()));
    let leaf = r.gov_leaf(&record);
    let value = record
        .signing_value(&d(), &leaf, r.state.auth_seq())
        .unwrap();
    rejected(
        r.append(
            leaf,
            LeafEvidence::Governance(&raw(&record), GovAuthorization::Quorum(&one_admin(&value))),
        ),
        "Insufficient admin signatures",
    );
    r.gov(record.payload).unwrap();
    assert_eq!(r.state.policy().mod_hide_cap, policy.mod_hide_cap);
}

#[test]
fn ban_quorum_must_include_more_than_the_named_actor() {
    let mut r = claimed();
    let payload = ban(0x33, 1);
    let role = ModerationActorRole::Admin;
    let (leaf, value) = r.moderation_leaf(&payload, role, [7; 16]);
    rejected(
        r.append(
            leaf,
            LeafEvidence::Moderation(
                &raw(&payload),
                ModerationAuthorization::Quorum {
                    actor_index: 0,
                    cert: &one_admin(&value),
                },
            ),
        ),
        "Insufficient admin signatures",
    );
    r.moderate_with(&payload, role, [7; 16], 0).unwrap();
}

#[test]
fn two_of_three_quorum_counts_distinct_signers_and_checks_surplus() {
    let admins = admins(&[1, 2, 3], 2, 1);
    let value = serde_json::json!("quorum");
    let verify =
        |signatures| verify_admin_quorum_cert(&AdminQuorumCert { signatures }, &admins, &value);
    let a = indexed(0, 1, &value);
    let b = indexed(1, 2, &value);
    let c = indexed(2, 3, &value);
    assert_eq!(
        verify(vec![a.clone()]),
        Err(Rejection::bad("Insufficient admin signatures"))
    );
    assert_eq!(
        verify(vec![a.clone(), a.clone()]),
        Err(Rejection::bad("Duplicate admin signer"))
    );
    assert_eq!(
        verify(vec![a.clone(), b.clone(), c.clone(), a.clone()]),
        Err(Rejection::bad("Too many admin signatures"))
    );
    verify(vec![a.clone(), b.clone()]).unwrap();
    verify(vec![a, b, c]).unwrap();
}

#[test]
fn governance_authenticates_leaf_bindings_and_prefix_positions() {
    let mut r = Replay::new(0);
    let rec = r.record(AuthorityGovPayload::SetRecoveryRoot {
        recovery_root_pk: None,
    });
    let good = r.gov_leaf(&rec);
    let signature = cert(&rec.signing_value(&d(), &good, r.state.auth_seq()).unwrap());
    let mut submit = |leaf| {
        r.append(
            leaf,
            LeafEvidence::Governance(&raw(&rec), GovAuthorization::Quorum(&signature)),
        )
    };
    let mut leaf = good.clone();
    let StateLeaf::AuthorityGov { payload_digest, .. } = &mut leaf else {
        unreachable!()
    };
    *payload_digest = Sha256Digest::ZERO;
    assert_eq!(
        rec.signing_value(&d(), &leaf, rec.expected_auth_seq),
        Err(Rejection::bad("Governance payload digest mismatch"))
    );
    rejected(submit(leaf), "Payload digest mismatch");
    let mut leaf = good.clone();
    let StateLeaf::AuthorityGov { nonce, .. } = &mut leaf else {
        unreachable!()
    };
    nonce[0] ^= 1;
    rejected(submit(leaf), "Governance nonce mismatch");
    let mut leaf = good.clone();
    let StateLeaf::AuthorityGov { kind, .. } = &mut leaf else {
        unreachable!()
    };
    *kind = AuthorityGovKind::SetPolicy;
    rejected(submit(leaf), "Governance kind mismatch");
    submit(good).unwrap();
    rejected(
        r.append(
            r.gov_leaf(&rec),
            LeafEvidence::Governance(&raw(&rec), GovAuthorization::Quorum(&signature)),
        ),
        "Stale governance action",
    );
    rejected(
        r.gov(AuthorityGovPayload::SetWitnesses {
            new_witnesses: witnesses(1),
            freeze_tree_size: 0,
            prev_checkpoint_root: tlog::EMPTY_TREE_ROOT,
        }),
        "Governance prefix size mismatch",
    );
    rejected(
        r.gov(AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(7),
            audited_prefix_size: 0,
            audited_prefix_root: tlog::EMPTY_TREE_ROOT,
            migration_reason: reason(),
        }),
        "Governance prefix size mismatch",
    );
}

#[test]
fn recovery_proposal_authenticates_the_root_signature() {
    let mut r = Replay::new(0);
    let mut record = r.proposal();
    let AuthorityGovPayload::RecoveryPropose { recovery_sig, .. } = &mut record.payload else {
        unreachable!()
    };
    corrupt(&mut recovery_sig.ed25519);
    rejected(
        r.append(
            r.gov_leaf(&record),
            LeafEvidence::Governance(&raw(&record), GovAuthorization::RecoveryRoot),
        ),
        "Invalid Ed25519 signature",
    );
    r.propose().unwrap();
}

#[test]
fn recovery_veto_requires_active_signer_and_cannot_refresh_the_proposal_nonce() {
    let mut r = Replay::new(0);
    let proposal = r.proposal();
    let bytes = raw(&proposal);
    let digest = hash(&bytes);
    r.append(
        r.gov_leaf(&proposal),
        LeafEvidence::Governance(&bytes, GovAuthorization::RecoveryRoot),
    )
    .unwrap();
    let rec = r.record(AuthorityGovPayload::RecoveryCancel {
        proposal_digest: digest,
        reason: reason(),
    });
    let leaf = r.gov_leaf(&rec);
    let value = rec.signing_value(&d(), &leaf, r.state.auth_seq()).unwrap();
    let mut submit = |auth| r.append(leaf.clone(), LeafEvidence::Governance(&raw(&rec), auth));
    rejected(
        submit(GovAuthorization::RecoveryRoot),
        "Incorrect governance authorization",
    );
    let foreign = indexed(0, 90, &value);
    let outside = indexed(99, 1, &value);
    let valid = indexed(0, 1, &value);
    rejected(
        submit(GovAuthorization::Cancel(&foreign)),
        "Invalid Ed25519 signature",
    );
    rejected(
        submit(GovAuthorization::Cancel(&outside)),
        "Unknown admin signer",
    );
    submit(GovAuthorization::Cancel(&valid)).unwrap();
    assert_eq!(r.state.auth_seq(), proposal.expected_auth_seq);
    rejected(
        r.append(
            r.gov_leaf(&proposal),
            LeafEvidence::Governance(&bytes, GovAuthorization::RecoveryRoot),
        ),
        "Repeated governance nonce",
    );
}

fn propose_set(r: &mut Replay, next: AdminSetConfig) -> Result<Sha256Digest, ApplyError> {
    let mut proposal = r.proposal();
    let value = recovery_propose_sig_preimage(
        &d(),
        proposal.expected_auth_seq,
        &proposal.nonce,
        &next,
        r.now,
    )?;
    proposal.payload = AuthorityGovPayload::RecoveryPropose {
        proposed_admin_set: next,
        proposed_at_secs: r.now,
        recovery_sig: hs(4, &value),
    };
    let digest = canonical_json_digest(&proposal)?;
    r.append(
        r.gov_leaf(&proposal),
        LeafEvidence::Governance(&raw(&proposal), GovAuthorization::RecoveryRoot),
    )?;
    Ok(digest)
}

#[test]
fn recovery_compares_full_members_and_threshold_independently_of_order_and_notes() {
    let mut g = genesis(0);
    g.admin_set = admins(&[1, 2, 3], 2, 1);
    let mut r = Replay::from_genesis(g);
    for same in [admins(&[3, 1, 2], 2, 1), admins(&[1, 2, 3], 2, 2)] {
        rejected(
            propose_set(&mut r, same),
            "Recovery proposal matches active admin set",
        );
    }
    propose_set(&mut r, admins(&[1, 2, 3], 3, 1)).unwrap();
}

#[test]
fn recovery_observes_root_replacement_execution_time_and_minimum_lock() {
    let mut g = genesis(0);
    g.policy.recovery_lock_secs = 1;
    let mut r = Replay::from_genesis(g);
    let same = r.state.admin_set().clone();
    rejected(
        propose_set(&mut r, same),
        "Recovery proposal matches active admin set",
    );
    let digest = r.propose().unwrap();
    r.now = 1_209_599;
    rejected(
        r.execute(digest, None),
        "Recovery time lock has not elapsed",
    );
    r.now += 1;
    rejected(
        r.execute(hash(b"other"), None),
        "Recovery proposal mismatch",
    );
    let future = r.record(AuthorityGovPayload::RecoveryExecute {
        proposal_digest: digest,
        executed_at_secs: r.now + 1,
        checkpoints: None,
    });
    rejected(
        r.append(
            r.gov_leaf(&future),
            LeafEvidence::Governance(&raw(&future), GovAuthorization::Execute),
        ),
        "Future recovery execution",
    );
    r.clone().execute(digest, None).unwrap();
    r.gov(AuthorityGovPayload::SetRecoveryRoot {
        recovery_root_pk: Some(hybrid(5)),
    })
    .unwrap();
    rejected(r.execute(digest, None), "No pending recovery");
}

#[test]
fn fresh_boot_replays_both_recovery_clocks_from_genesis() {
    for k in [0, 1] {
        let mut r = Replay::new(k);
        r.now = 1700;
        let proposal = r.proposal();
        let digest = canonical_json_digest(&proposal).unwrap();
        let first = r.gov_leaf(&proposal);
        let bytes = raw(&proposal);
        r.append(
            first.clone(),
            LeafEvidence::Governance(&bytes, GovAuthorization::RecoveryRoot),
        )
        .unwrap();
        let covering_proposal = tlog::format_signed_note(&note(&r.state, "old", 0x44, Some(1700)));
        let (gateway, config) = r.gateway_entry();
        r.append(gateway.clone(), LeafEvidence::Gateway(&config))
            .unwrap();
        let notes = (k == 1).then(|| RecoveryCheckpoints {
            covering_proposal,
            before_execution: tlog::format_signed_note(&note(
                &r.state,
                "old",
                0x44,
                Some(1_211_300),
            )),
        });
        r.now += 1_209_600;
        let rec = r.record(AuthorityGovPayload::RecoveryExecute {
            proposal_digest: digest,
            executed_at_secs: r.now,
            checkpoints: notes,
        });
        let second = r.gov_leaf(&rec);
        let exec = raw(&rec);
        r.append(
            second.clone(),
            LeafEvidence::Governance(&exec, GovAuthorization::Execute),
        )
        .unwrap();
        let mut boot = V2ProtocolState::new(genesis(k)).unwrap();
        for (leaf, evidence) in [
            (
                &first,
                LeafEvidence::Governance(&bytes, GovAuthorization::RecoveryRoot),
            ),
            (&gateway, LeafEvidence::Gateway(&config)),
            (
                &second,
                LeafEvidence::Governance(&exec, GovAuthorization::Execute),
            ),
        ] {
            boot.apply(leaf, evidence, TimeCheck::HistoricalReplay, &keys())
                .unwrap();
        }
        assert_eq!(boot.leaf_hashes(), r.state.leaf_hashes());
        assert_eq!(boot.admin_set(), r.state.admin_set());
        assert_eq!(boot.admin_set(), &admins(&[3, 4], 2, 2));
        assert_eq!(boot.auth_seq(), AuthSeq::new(1));
        assert_eq!(boot.auth_seq(), r.state.auth_seq());
    }
}

#[test]
fn old_covering_checkpoint_expires_at_each_trust_transition() {
    for change in [
        AuthorityGovPayload::SetWitnesses {
            new_witnesses: WitnessSetPayload::new(
                vec![
                    WitnessEntry {
                        name: "w".into(),
                        pub_key: pk(0x55),
                    },
                    WitnessEntry {
                        name: "other".into(),
                        pub_key: pk(8),
                    },
                ],
                1,
            )
            .unwrap(),
            freeze_tree_size: 1,
            prev_checkpoint_root: Sha256Digest::ZERO,
        },
        AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(7),
            audited_prefix_size: 1,
            audited_prefix_root: Sha256Digest::ZERO,
            migration_reason: reason(),
        },
    ] {
        let mut r = Replay::new(1);
        let digest = r.propose().unwrap();
        let covering = tlog::format_signed_note(&note(&r.state, "old", 0x44, Some(0)));
        let mut change = change;
        let root = r.state.prefix_root(1).unwrap();
        let seed = match &mut change {
            AuthorityGovPayload::SetWitnesses {
                prev_checkpoint_root,
                ..
            } => {
                *prev_checkpoint_root = root;
                0x44
            }
            AuthorityGovPayload::SetCheckpointKey {
                audited_prefix_root,
                ..
            } => {
                *audited_prefix_root = root;
                7
            }
            _ => unreachable!(),
        };
        r.gov(change).unwrap();
        let before = tlog::format_signed_note(&note(&r.state, "old", seed, Some(1_209_600)));
        let checkpoints = |covering| {
            Some(RecoveryCheckpoints {
                covering_proposal: covering,
                before_execution: before.clone(),
            })
        };
        rejected(
            r.execute(digest, checkpoints(covering)),
            "Recovery checkpoint precedes active trust configuration",
        );
        let active = tlog::format_signed_note(&note(&r.state, "old", seed, Some(0)));
        r.execute(digest, checkpoints(active)).unwrap();
    }
}

#[test]
fn admin_removal_requires_notes_key_and_version_rotation_on_both_paths() {
    let mut g = genesis(0);
    g.admin_set = admins(&[1, 2, 3], 2, 5);
    let base = Replay::from_genesis(g);
    let mut unrotated = admins(&[1, 2], 2, 6);
    unrotated.admin_notes_key_hash = hash(&[5]);
    let mut same_version = admins(&[1, 2], 2, 5);
    same_version.admin_notes_key_hash = hash(&[6]);
    for (next, msg) in [
        (
            admins(&[1, 2], 2, 5),
            "Admin membership change requires notes key rotation",
        ),
        (same_version, "Invalid admin notes key rotation version"),
        (
            unrotated,
            "Admin notes key version changed without rotation",
        ),
        (
            admins(&[1, 2], 2, 1),
            "Invalid admin notes key rotation version",
        ),
    ] {
        let mut r = base.clone();
        rejected(
            r.gov(AuthorityGovPayload::SetAdminSet {
                new_admin_set: next.clone(),
                open_epoch_key_wraps: vec![],
            }),
            msg,
        );
        let digest = propose_set(&mut r, next).unwrap();
        r.now = 1_209_600;
        rejected(r.execute(digest, None), msg);
        assert_eq!(r.state.admin_set(), base.state.admin_set());
    }
}

#[test]
fn admin_kem_rotation_requires_a_wrap_for_the_existing_index() {
    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let mut members = r.state.admin_set().members().to_vec();
    members[1].admin_kem_pub = kem();
    let rotated = AdminSetConfig::new(members, 2, 2, hash(&[2])).unwrap();
    let set = |wraps| AuthorityGovPayload::SetAdminSet {
        new_admin_set: rotated.clone(),
        open_epoch_key_wraps: wraps,
    };
    rejected(r.gov(set(vec![])), "Missing open epoch key wrap");
    r.gov(set(vec![OpenEpochKeyWrap {
        epoch: e(42),
        wrap: admin_wrap(1),
    }]))
    .unwrap();
}

#[test]
fn admin_set_wraps_cover_each_available_epoch_and_new_index() {
    let mut r = Replay::new(0);
    let zero = Bn254Scalar::ZERO;
    r.open(e(42), EmergencyMode::Normal, 2, zero).unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    r.open(e(43), EmergencyMode::Normal, 4, zero).unwrap();
    let wrap = |epoch, index| OpenEpochKeyWrap {
        epoch: e(epoch),
        wrap: admin_wrap(index),
    };
    let set = |wraps| AuthorityGovPayload::SetAdminSet {
        new_admin_set: admins(&[1, 2, 3], 2, 2),
        open_epoch_key_wraps: wraps,
    };
    for epoch in [42, 43] {
        rejected(
            r.gov(set(vec![wrap(epoch, 2)])),
            "Missing open epoch key wrap",
        );
    }
    rejected(
        r.gov(set(vec![wrap(42, 2), wrap(43, 2), wrap(43, 2)])),
        "Duplicate open epoch key wrap",
    );
    rejected(
        r.gov(set(vec![wrap(42, 2), wrap(43, 2), wrap(43, 1)])),
        "Unexpected open epoch key wrap",
    );
    // Epoch 43 is superseded but still above live 42, isolating the lifecycle check.
    r.open(e(44), EmergencyMode::Emergency, 2, zero).unwrap();
    rejected(
        r.gov(set(vec![wrap(42, 2), wrap(43, 2), wrap(44, 2)])),
        "Unexpected open epoch key wrap",
    );
    let mut before_activation = r.clone();
    before_activation
        .gov(set(vec![wrap(42, 2), wrap(44, 2)]))
        .unwrap();
    r.activate(e(44)).unwrap();
    rejected(
        r.gov(set(vec![wrap(42, 2), wrap(44, 2)])),
        "Unexpected open epoch key wrap",
    );
    r.gov(set(vec![wrap(44, 2)])).unwrap();
}

#[test]
fn checkpoint_changes_require_correct_prefix_and_origin_certificate() {
    let mut r = Replay::new(0);
    let empty = tlog::EMPTY_TREE_ROOT;
    let zero = Sha256Digest::ZERO;
    assert_eq!(
        r.gov(AuthorityGovPayload::SetWitnesses {
            new_witnesses: witnesses(1),
            freeze_tree_size: 0,
            prev_checkpoint_root: zero
        }),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: empty,
                observed: zero
            }
        ))
    );
    let change = |key| AuthorityGovPayload::SetCheckpointKey {
        new_coord_checkpoint_pk: key,
        audited_prefix_size: 0,
        audited_prefix_root: empty,
        migration_reason: reason(),
    };
    rejected(r.gov(change(pk(0x44))), "Unchanged checkpoint identity");
    let rec = r.record(change(pk(7)));
    let leaf = r.gov_leaf(&rec);
    let value = rec.signing_value(&d(), &leaf, r.state.auth_seq()).unwrap();
    let quorum = cert(&value);
    let submit = |r: &mut Replay, main_cert: &AdminQuorumCert, origin_cert: &AdminQuorumCert| {
        r.append(
            leaf.clone(),
            LeafEvidence::Governance(
                &raw(&rec),
                GovAuthorization::Migration {
                    cert: main_cert,
                    origin: "new",
                    origin_cert,
                },
            ),
        )
    };
    let origin_quorum = cert(&migration_origin_preimage(&value, "new"));
    rejected(
        submit(&mut r, &one_admin(&value), &origin_quorum),
        "Insufficient admin signatures",
    );
    rejected(
        submit(&mut r, &quorum, &AdminQuorumCert { signatures: vec![] }),
        "Insufficient admin signatures",
    );
    rejected(
        submit(
            &mut r,
            &quorum,
            &cert(&migration_origin_preimage(&value, "other")),
        ),
        "Invalid Ed25519 signature",
    );
    submit(&mut r, &quorum, &origin_quorum).unwrap();
}

fn mute_target(seq: LogSeq) -> ModerationPayload {
    ModerationPayload::MutePersona {
        epoch: e(42),
        target_persona_pk: pk(0x33),
        target_claim_log_seq: seq,
        reason: reason(),
    }
}

fn badge_target(seq: LogSeq) -> ModerationPayload {
    ModerationPayload::SetHandleBadge {
        epoch: e(42),
        target_claim_log_seq: seq,
        badge_label: BadgeUpdate::Clear,
    }
}

#[test]
fn banning_a_secondary_claim_also_suspends_its_personas_live_primary() {
    let (mut r, secondary_claim) = first_seal_with_secondary_claim();
    let secondary_seq = r.state.next_header().log_seq;
    r.claim(&secondary_claim, PersonaSlot::Secondary, 0x33)
        .unwrap();
    let remaining = joins().into_iter().skip(1).collect();
    r.seal(remaining, key_scalar("commitmentRoot")).unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let primary_seq = r.state.next_header().log_seq;
    r.claim(
        &claim_blob(PersonaSlot::Primary),
        PersonaSlot::Primary,
        0x33,
    )
    .unwrap();
    let primary = r.state.claim_at(primary_seq).unwrap();
    let secondary = r.state.claim_at(secondary_seq).unwrap();
    assert_eq!(primary.persona_pk, secondary.persona_pk);
    let primary_entry = primary.ban_entry;
    assert_ne!(primary_entry, secondary.ban_entry);
    let ban_secondary = ban_at(0x33, 1, secondary_seq, secondary.ban_entry.banned_tag, 17);
    let mut control = r.clone();
    control.accept_mod(0x33, 12, 12).unwrap();
    r.moderate(&ban_secondary, ModerationActorRole::Admin)
        .unwrap();
    assert!(!r.state.global_bans().contains(&primary_entry));
    rejected(
        r.accept_mod(0x33, 12, 12),
        "Moderator lacks live primary claim",
    );
    rejected(
        r.moderate(
            &ban_at(0x33, 1, primary_seq, primary_entry.banned_tag, 18),
            ModerationActorRole::Admin,
        ),
        "Target already banned",
    );
}

#[test]
fn moderator_acceptance_and_unrostered_ban_protection() {
    let mut r = enrolled();
    rejected(
        r.accept_mod(0x33, 12, 12),
        "Moderator lacks live primary claim",
    );
    r.claim(
        &claim_blob(PersonaSlot::Secondary),
        PersonaSlot::Secondary,
        0x33,
    )
    .unwrap();
    rejected(
        r.accept_mod(0x33, 12, 12),
        "Moderator lacks live primary claim",
    );
    let mut r = claimed();
    rejected(
        r.accept_mod_as(0x33, 12, 12, pk(13)),
        "Moderator persona mismatch",
    );
    rejected(r.accept_mod(0x33, 12, 13), "Invalid ML-DSA-65 signature");
    r.appoint();
    rejected(
        r.accept_mod(0x33, 13, 13),
        "Moderator persona already bound",
    );
    let seq = r.state.next_header().log_seq;
    let other = competitor();
    r.claim(&other, PersonaSlot::Primary, 13).unwrap();
    rejected(
        r.accept_mod(13, 12, 12),
        "Moderator signing key already bound",
    );
    r.accept_mod(13, 14, 14).unwrap();
    let tag = other.claim_gate_inputs.persona_tag;
    // Unappointed self-registered ModAccept MUST NOT grant ban immunity against active moderators,
    // while appointing that candidate into active_mods MUST still be rejected after ban.
    r.moderate(
        &ban_at(13, 12, seq, tag, 17),
        ModerationActorRole::BoundModerator,
    )
    .unwrap();
    rejected(
        r.gov(AuthorityGovPayload::SetModeratorRoster {
            moderators: vec![pk(14)],
        }),
        "Banned moderator",
    );
    rejected(
        r.moderate(&ban_at(13, 1, seq, tag, 18), ModerationActorRole::Admin),
        "Target already banned",
    );
    let revoke = || AuthorityGovPayload::RevokeBan {
        target_ban_id: 17,
        reason: reason(),
    };
    r.gov(revoke()).unwrap();
    rejected(r.gov(revoke()), "Ban already revoked");
}

#[test]
fn muted_moderator_cannot_act_or_self_unmute_and_cannot_mute_active_mod() {
    let mut r = claimed();
    r.appoint();
    let mod_pk = pk(0x33);
    let mod_claim_seq = *r
        .state
        .claims()
        .iter()
        .find(|(_, c)| c.persona_pk == mod_pk)
        .unwrap()
        .0;
    let mute_mod = ModerationPayload::MutePersona {
        epoch: e(42),
        target_persona_pk: mod_pk,
        target_claim_log_seq: mod_claim_seq,
        reason: reason(),
    };
    let unmute_mod = ModerationPayload::UnmutePersona {
        epoch: e(42),
        target_persona_pk: mod_pk,
        target_claim_log_seq: mod_claim_seq,
        reason: reason(),
    };
    // Moderator cannot mute an active bound moderator.
    rejected(
        r.moderate(&mute_mod, ModerationActorRole::BoundModerator),
        "Bound moderator mute requires quorum",
    );
    // Admin can mute an active bound moderator.
    r.moderate(&mute_mod, ModerationActorRole::Admin).unwrap();
    // While muted, the moderator cannot self-unmute OR perform any other moderation action.
    rejected(
        r.moderate(&unmute_mod, ModerationActorRole::BoundModerator),
        "Moderator persona muted",
    );
    rejected(
        r.moderate(&hide(e(42)), ModerationActorRole::BoundModerator),
        "Moderator persona muted",
    );
    // Once Admin unmutes them, the moderator can act again.
    r.moderate(&unmute_mod, ModerationActorRole::Admin).unwrap();
    r.moderate(&hide(e(42)), ModerationActorRole::BoundModerator)
        .unwrap();
}

#[test]
fn moderation_binds_nonce_epoch_quorum_actor_and_target_evidence() {
    let mut r = claimed();
    let admin = ModerationActorRole::Admin;
    let h = hide(e(42));
    r.moderate_with(&h, admin, [42; 16], 0).unwrap();
    rejected(
        r.moderate_with(&h, admin, [42; 16], 0),
        "Repeated moderation nonce",
    );
    rejected(r.moderate(&hide(e(43)), admin), "Moderation epoch mismatch");
    r.gov(AuthorityGovPayload::SetAdminSet {
        new_admin_set: admins(&[1, 2, 3], 2, 2),
        open_epoch_key_wraps: vec![OpenEpochKeyWrap {
            epoch: e(42),
            wrap: admin_wrap(2),
        }],
    })
    .unwrap();
    for outside in [2, 99] {
        rejected(
            r.moderate_with(&ban(0x33, 1), admin, [3; 16], outside),
            "Ban actor outside signing quorum",
        );
    }
    let wrong_seq = ban_at(0x33, 1, n(99), key_scalar("tag"), 17);
    assert_eq!(
        wrong_seq.verify_ban_target(&d(), &r.leaves[8], &pk(1), 17),
        Err(Rejection::bad("Ban claim index mismatch"))
    );
    rejected(r.moderate(&wrong_seq, admin), "Unknown ban target");
    rejected(
        r.moderate(&ban_at(0x33, 1, n(8), key_scalar("commitment"), 17), admin),
        "Ban claim tag mismatch",
    );
    rejected(
        r.moderate(&ban(0x33, 2), admin),
        "Invalid Ed25519 signature",
    );
    let mut mute = mute_target(n(8));
    let ModerationPayload::MutePersona {
        target_persona_pk, ..
    } = &mut mute
    else {
        unreachable!()
    };
    *target_persona_pk = pk(13);
    rejected(r.moderate(&mute, admin), "Mute target mismatch");
    rejected(
        r.moderate(&mute_target(n(99)), admin),
        "Unknown mute target",
    );
    rejected(
        r.moderate(&badge_target(n(99)), admin),
        "Unknown badge target",
    );
    r.moderate(&ban(0x33, 1), admin).unwrap();
}

#[test]
fn moderator_caps_are_independent_and_zero_disables_every_class() {
    let mut r = claimed();
    r.appoint();
    let other = competitor();
    let seq = r.state.next_header().log_seq;
    r.claim(&other, PersonaSlot::Primary, 13).unwrap();
    let tag = other.claim_gate_inputs.persona_tag;
    let moderator = ModerationActorRole::BoundModerator;
    for caps in [
        [0, 0, 0, 0],
        [1, 1, 1, 1],
        [1, 0, 0, 0],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1],
    ] {
        let [hide_cap, mute_cap, badge_cap, ban_cap] = caps;
        let mut r = r.clone();
        let mut policy = r.state.policy().clone();
        policy.mod_ban_cap = ban_cap;
        policy.mod_hide_cap = hide_cap;
        policy.mod_mute_cap = mute_cap;
        policy.mod_badge_cap = badge_cap;
        r.gov(AuthorityGovPayload::SetPolicy(policy)).unwrap();
        for (action, cap) in [
            hide(e(42)),
            ModerationPayload::MutePersona {
                epoch: e(42),
                target_persona_pk: pk(13),
                target_claim_log_seq: seq,
                reason: reason(),
            },
            badge_target(n(8)),
            ban_at(13, 12, seq, tag, 17),
        ]
        .into_iter()
        .zip(caps)
        {
            if cap == 1 {
                r.moderate(&action, moderator).unwrap();
            }
            rejected(r.moderate(&action, moderator), "Moderation cap exceeded");
        }
        if caps == [0; 4] {
            let ban = ban_at(13, 1, seq, tag, 17);
            let role = ModerationActorRole::Admin;
            let (leaf, statement) = r.moderation_leaf(&ban, role, [42; 16]);
            r.clone()
                .append(
                    leaf,
                    LeafEvidence::Moderation(
                        &raw(&ban),
                        ModerationAuthorization::Admin(&indexed(0, 1, &statement)),
                    ),
                )
                .unwrap();
            r.moderate(&ban, role).unwrap();
        }
    }
}

fn poll_alarm(r: &Replay) -> ApplyError {
    ApplyError::CompromiseAlarm(AuditAlarm::InvalidPollSeal {
        log_seq: r.state.next_header().log_seq,
        epoch: e(42),
        poll_id: Sha256Digest::from_bytes([0x16; 32]),
    })
}

#[test]
fn poll_seal_binds_close_boundary_known_root_and_coordinator() {
    let mut r = claimed();
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    let mut delayed = r.clone();
    delayed.gateway();
    assert_eq!(delayed.poll(&[]), Err(poll_alarm(&delayed)));
    assert_eq!(r.poll_signed(&[], 7), Err(poll_alarm(&r)));
    // The vote proof is valid at its own root. Only the replayed poll epoch's
    // root history differs in the branch without enrollment.
    let vote = VoteRecord {
        poll_id: Sha256Digest::from_bytes([0x16; 32]),
        epoch: e(42),
        merkle_root_e_p: key_scalar("commitmentRoot"),
        nullifier: scalar(&SUPPLEMENT["vote"]["nullifier"]),
        encrypted_choice: vec![1],
        member_proof: proof(&SUPPLEMENT["vote"]["proof"]),
    };
    let mut empty = Replay::new(0);
    empty
        .open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    empty.now = 2;
    empty.activate(e(42)).unwrap();
    empty
        .open(e(43), EmergencyMode::Normal, 4, Bn254Scalar::ZERO)
        .unwrap();
    empty.now = 4;
    empty.activate(e(43)).unwrap();
    let votes = std::slice::from_ref(&vote);
    assert_eq!(empty.poll(votes), Err(poll_alarm(&empty)));
    r.poll(votes).unwrap();
    assert_eq!(r.poll(votes), Err(poll_alarm(&r)));
}

#[test]
fn client_sync_compares_authenticated_head_and_persisted_audit_to_replay() {
    let mut r = Replay::new(0);
    r.gateway();
    let mut pin = genesis_pin(0);
    let head = note(&r.state, "old", 0x44, None);
    let mut update = SyncUpdate {
        state: &r.state,
        note: &head,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    let observed = r.state.prefix_root(1).unwrap();
    let wrong = hash(b"other tree");
    let body = tlog::CheckpointBody {
        origin: "old".into(),
        tree_size: 1,
        root_hash: wrong,
    };
    let fork = tlog::SignedNote {
        body: body.format_body(),
        signatures: vec![tlog::sign_checkpoint_ed25519("old", &ed(0x44), &body)],
    };
    update.note = &fork;
    assert_eq!(
        verify_client_sync(&pin, &update),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: wrong,
                observed
            }
        ))
    );
    update.note = &head;
    pin.latest_audit_root = wrong;
    assert_eq!(
        verify_client_sync(&pin, &update),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: wrong,
                observed: tlog::EMPTY_TREE_ROOT
            }
        ))
    );
    pin.latest_audit_root = tlog::EMPTY_TREE_ROOT;
    pin.latest_audit_type_heads = r.state.next_header().type_heads_pre;
    assert_eq!(
        verify_client_sync(&pin, &update),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: n(0) }
        ))
    );
    verify_client_sync(&genesis_pin(0), &update).unwrap();
}

#[test]
fn sync_checks_pinned_origin_consistency_and_tail_leaf_identity() {
    let mut r = Replay::new(0);
    r.gateway();
    let first_head = note(&r.state, "old", 0x44, None);
    let first = SyncUpdate {
        state: &r.state,
        note: &first_head,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    let pin = verify_client_sync(&genesis_pin(0), &first).unwrap();
    r.gateway();
    let head = note(&r.state, "old", 0x44, None);
    let proof = tlog::prove_consistency(r.state.leaf_hashes(), pin.tree_size).unwrap();
    let update = SyncUpdate {
        state: &r.state,
        note: &head,
        migration: None,
        pinned_consistency: &proof,
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    verify_client_sync(&pin, &update).unwrap();
    let mut fork = pin.clone();
    fork.root_hash = hash(b"different pinned prefix");
    assert_eq!(
        verify_client_sync(&fork, &update),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ConsistencyProofFailed
        ))
    );
    let mut other = pin.clone();
    other.origin = "other".into();
    rejected(
        verify_client_sync(&other, &update),
        "Uncertified checkpoint origin change",
    );

    let mut tail = r.leaves.clone();
    let StateLeaf::GatewayConfig { header, .. } = &mut tail[0] else {
        unreachable!()
    };
    header.log_seq = n(1);
    assert_eq!(
        verify_client_sync(
            &pin,
            &SyncUpdate {
                tail: &tail,
                ..update
            }
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::TypeHeadsStepMismatch { log_seq: n(0) }
        ))
    );
    let mut tail = r.leaves.clone();
    let StateLeaf::GatewayConfig { key_id, .. } = &mut tail[1] else {
        unreachable!()
    };
    key_id[0] ^= 1;
    assert_eq!(
        verify_client_sync(
            &pin,
            &SyncUpdate {
                tail: &tail,
                ..update
            }
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ContiguousTileReplayFailed { at_seq: 1 }
        ))
    );
}

#[test]
fn older_migration_cannot_preserve_a_later_pinned_audit_floor() {
    let mut r = Replay::new(0);
    r.migrate();
    let head = note(&r.state, "new", 7, None);
    let sync = SyncUpdate {
        state: &r.state,
        note: &head,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    let base = ClientSyncPin {
        origin: "new".into(),
        coord_pk: pk(7),
        ..genesis_pin(0)
    };
    let mut pin = verify_client_sync(&base, &sync).unwrap();
    pin.latest_audit_tree_size = 1;
    pin.latest_audit_root = r.state.prefix_root(1).unwrap();
    pin.latest_audit_type_heads = r.state.heads_at(1).unwrap();
    assert_eq!(
        verify_client_sync(&pin, &sync),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::NonMonotonicAuditCheckpoint {
                prev_size: 1,
                next_size: 0
            }
        ))
    );
}

#[test]
fn sync_requires_migration_to_replace_pinned_identity_and_witness_change_after_pin() {
    let mut r = Replay::new(0);
    r.gov(AuthorityGovPayload::SetCheckpointKey {
        new_coord_checkpoint_pk: pk(7),
        audited_prefix_size: 0,
        audited_prefix_root: tlog::EMPTY_TREE_ROOT,
        migration_reason: reason(),
    })
    .unwrap();
    let signed = note(&r.state, "old", 7, None);
    let mut sync = SyncUpdate {
        state: &r.state,
        note: &signed,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    let mut pin = genesis_pin(0);
    rejected(
        verify_client_sync(&pin, &sync),
        "Uncertified checkpoint key change",
    );
    sync.migration = Some(n(0));
    pin.coord_pk = pk(3);
    rejected(
        verify_client_sync(&pin, &sync),
        "Migration does not replace pinned key",
    );
    pin.origin = "other".into();
    rejected(
        verify_client_sync(&pin, &sync),
        "Migration does not replace pinned origin",
    );
    let mut r = Replay::new(0);
    r.gov(AuthorityGovPayload::SetWitnesses {
        new_witnesses: witnesses(1),
        freeze_tree_size: 0,
        prev_checkpoint_root: tlog::EMPTY_TREE_ROOT,
    })
    .unwrap();
    let signed = note(&r.state, "old", 0x44, Some(1));
    let sync = SyncUpdate {
        state: &r.state,
        note: &signed,
        migration: None,
        pinned_consistency: &[],
        audit_consistency: &[],
        tail: &r.leaves,
        now_secs: 0,
    };
    let mut pin = verify_client_sync(&genesis_pin(0), &sync).unwrap();
    pin.witnesses = witnesses(0);
    rejected(
        verify_client_sync(&pin, &sync),
        "Missing witness transition after pin",
    );
}

#[test]
fn class_walk_authenticates_complete_history_in_ascending_order() {
    let mut r = Replay::new(0);
    r.gateway();
    r.gov(AuthorityGovPayload::SetRecoveryRoot {
        recovery_root_pk: None,
    })
    .unwrap();
    r.gateway();
    let size = 3;
    let root = r.state.prefix_root(size).unwrap();
    let heads = r.state.next_header().type_heads_pre;
    let proofs: Vec<_> = (0..size)
        .map(|i| tlog::prove_inclusion(r.state.leaf_hashes(), i).unwrap())
        .collect();
    let step = |i: usize| PerTypeInclusionStep {
        leaf: &r.leaves[i],
        inclusion: &proofs[i],
    };
    let class = StateLeafClass::GatewayConfig;
    let verify = |class, steps: &[PerTypeInclusionStep<'_>]| {
        verify_below_checkpoint_walks(size, &root, &heads, &[PerTypeWalk { class, steps }])
    };
    assert_eq!(
        verify(class, &[step(2), step(0)]).unwrap(),
        BTreeMap::from([(class, vec![r.leaves[0].clone(), r.leaves[2].clone()])])
    );
    assert_eq!(
        verify(class, &[step(2)]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(0) })
    );
    // Leaf zero has a valid inclusion proof, but the cursor still points to leaf two.
    assert_eq!(
        verify(class, &[step(0)]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(0) })
    );
    let bad_proof = PerTypeInclusionStep {
        leaf: &r.leaves[0],
        inclusion: &proofs[2],
    };
    assert_eq!(
        verify(class, &[step(2), bad_proof]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(0) })
    );
    let complete = [step(2), step(0)];
    let walk = || PerTypeWalk {
        class,
        steps: &complete,
    };
    assert_eq!(
        verify_below_checkpoint_walks(size, &root, &heads, &[walk(), walk()]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(size) })
    );
    // Correct leaf, position, class and inclusion; only the chain hash differs.
    let mut broken = heads;
    broken[usize::from(class.as_u8())].chain_hash = hash(b"other chain");
    assert_eq!(
        verify_below_checkpoint_walks(size, &root, &broken, &[walk()]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(2) })
    );
}

#[test]
fn class_walk_rejects_a_forward_link_even_with_valid_inclusions_and_type_heads() {
    let mut r = Replay::new(0);
    r.gateway();
    r.gateway();
    // The Merkle tree orders these leaves 0, 1. Their authenticated type chain orders them 1, 0.
    let (first, second) = r.leaves.split_at_mut(1);
    let earlier = &mut first[0];
    let later = &mut second[0];
    let genesis = TypeHead::genesis_array();
    let StateLeaf::GatewayConfig { header, .. } = later else {
        unreachable!()
    };
    header.type_heads_pre = genesis;
    let pre = state_log::step_type_heads(&genesis, later).unwrap();
    let StateLeaf::GatewayConfig { header, .. } = earlier else {
        unreachable!()
    };
    header.type_heads_pre = pre;
    let heads = state_log::step_type_heads(&pre, earlier).unwrap();
    assert_eq!(
        verify_two_leaf_walk(
            [earlier, later],
            &heads,
            StateLeafClass::GatewayConfig,
            [0, 1]
        ),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(1) })
    );
}

#[test]
fn class_walk_reports_the_wrong_class_at_its_own_position() {
    let mut r = Replay::new(0);
    r.gateway();
    r.gateway();
    let class = StateLeafClass::Admission;
    let slot = usize::from(class.as_u8());
    let heads = r.state.next_header().type_heads_pre;
    let StateLeaf::GatewayConfig { header, .. } = &mut r.leaves[1] else {
        unreachable!()
    };
    // A gateway step preserves the admission head. Give it the expected cursor
    // so omitting the class check would continue to leaf zero.
    let mut substituted = heads;
    substituted[slot] = heads[usize::from(StateLeafClass::GatewayConfig.as_u8())];
    header.type_heads_pre[slot] = substituted[slot];
    assert_eq!(
        verify_two_leaf_walk([&r.leaves[0], &r.leaves[1]], &substituted, class, [1, 0]),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(1) })
    );
}

fn verify_two_leaf_walk(
    leaves: [&StateLeaf; 2],
    heads: &[TypeHead; 10],
    class: StateLeafClass,
    order: [usize; 2],
) -> Result<BTreeMap<StateLeafClass, Vec<StateLeaf>>, AuditAlarm> {
    let hashes = leaves.map(state_log::state_leaf_hash);
    let proofs = [0, 1].map(|i| tlog::prove_inclusion(&hashes, i).unwrap());
    let steps = order.map(|i| PerTypeInclusionStep {
        leaf: leaves[i],
        inclusion: &proofs[i],
    });
    verify_below_checkpoint_walks(
        2,
        &tlog::rfc6962_merkle_root(&hashes),
        heads,
        &[PerTypeWalk {
            class,
            steps: &steps,
        }],
    )
}

fn encrypt_name_bytes(text: &str, key: &[u8; 32], nonce: [u8; 12]) -> Vec<u8> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
    let aad = c::persona_name_aad(&d(), e(42), n(8), &hash(pk(0x33).as_bytes()));
    let aes = Aes256Gcm::new(key.into());
    let mut body = text.as_bytes().to_vec();
    aes.encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut body)
        .unwrap();
    [nonce.as_slice(), &body].concat()
}

#[test]
fn invalid_or_undecryptable_earlier_name_never_reserves_owner() {
    let mut base = claimed();
    let slot = PersonaSlot::Primary;
    let later = base.state.next_header().log_seq;
    base.claim(&competitor(), slot, 13).unwrap();
    let epoch = e(42);
    let key = c::derive_persona_log_key(&board_key(epoch), &d(), epoch).unwrap();
    let keys = BTreeMap::from([(epoch, key)]);
    let owner = Handle::parse("owner").unwrap();
    for (i, text) in [
        "@owner",
        "\u{feff}owner",
        "owner\u{200b}",
        "\u{043e}wner",
        "   \t ",
        "owner",
    ]
    .iter()
    .enumerate()
    {
        let mut r = base.clone();
        let mut bad = encrypt_name_bytes(text, &key, [u8::try_from(100 + i).unwrap(); 12]);
        let outcome = if *text == "owner" {
            *bad.last_mut().unwrap() ^= 1;
            c::NameDecryption::Undecryptable
        } else {
            c::NameDecryption::InvalidHandle
        };
        let first = r.state.next_header().log_seq;
        let leaf = r.name_leaf(n(8), epoch, 0x33, hash(&bad));
        r.append(leaf, LeafEvidence::PersonaName(&bad)).unwrap();
        let second = r.state.next_header().log_seq;
        r.name(later, 13).unwrap();
        let ciphertexts = BTreeMap::from([(first, bad), (second, name_ciphertext(later, 13))]);
        let result = resolve_handles(&r.state, &ciphertexts, &keys).unwrap();
        assert_eq!(
            result.by_name_leaf,
            BTreeMap::from([
                (first, outcome),
                (second, c::NameDecryption::Valid(owner.clone()))
            ])
        );
        assert_eq!(
            result.owners,
            BTreeMap::from([(
                owner.clone(),
                HandleStatus::Active {
                    owner_name_seq: second,
                    owner_claim_seq: later,
                    persona_pk: pk(13)
                }
            )])
        );
    }
}

#[test]
fn handle_resolution_requires_exact_ciphertext_coverage_and_digest() {
    let mut r = claimed();
    let first = r.state.next_header().log_seq;
    r.name(n(8), 0x33).unwrap();
    let keys = BTreeMap::from([(
        e(42),
        c::derive_persona_log_key(&board_key(e(42)), &d(), e(42)).unwrap(),
    )]);
    let verify = |map| resolve_handles(&r.state, &map, &keys);
    let raw = name_ciphertext(n(8), 0x33);
    let wrong_epoch = BTreeMap::from([(e(41), keys[&e(42)])]);
    assert_eq!(
        resolve_handles(
            &r.state,
            &BTreeMap::from([(first, raw.clone())]),
            &wrong_epoch
        ),
        Err(Rejection::bad("Missing persona log key"))
    );
    assert_eq!(
        verify(BTreeMap::new()),
        Err(Rejection::bad("Incorrect PersonaName ciphertext count"))
    );
    assert_eq!(
        verify(BTreeMap::from([(first, raw.clone()), (n(99), raw.clone())])),
        Err(Rejection::bad("Incorrect PersonaName ciphertext count"))
    );
    assert_eq!(
        verify(BTreeMap::from([(n(99), raw)])),
        Err(Rejection::bad("Missing PersonaName ciphertext"))
    );
    assert_eq!(
        verify(BTreeMap::from([(first, vec![7])])),
        Err(Rejection::bad("PersonaName ciphertext digest mismatch"))
    );
}

#[test]
fn wrap_checkpoints_cover_recipients_without_requiring_current_head() {
    let mut r = enrolled();
    let before = note(&r.state, "old", 0x44, None);
    r.claim(
        &claim_blob(PersonaSlot::Primary),
        PersonaSlot::Primary,
        0x33,
    )
    .unwrap();
    let covering = note(&r.state, "old", 0x44, None);
    r.claim(
        &claim_blob(PersonaSlot::Secondary),
        PersonaSlot::Secondary,
        0x33,
    )
    .unwrap();
    let mut wraps = BTreeMap::new();
    let mut nonces = BTreeSet::new();
    let mut nullifiers = BTreeSet::new();
    let mut submit = |batch: &WrapBatchBlob, actor| {
        evaluate_wrap_batch(
            &r.state,
            &raw(batch),
            actor,
            &mut nullifiers,
            &mut nonces,
            &mut wraps,
            &keys(),
        )
    };
    let batch = member_batch();
    let member = |checkpoint| WrapUploader::Member { checkpoint };
    assert_eq!(
        submit(&batch, member(&before)),
        Err(Rejection::bad("Wrap checkpoint omits recipient claim"))
    );
    assert_eq!(
        submit(&batch, member(&covering)),
        Ok(vec![WrapSlotOutcome::Inserted])
    );
    let admin = |checkpoint| WrapUploader::Admin { checkpoint };
    let forged = admin_batch(batch.clone(), 9, r.state.auth_seq(), [7; 16]);
    assert_eq!(
        submit(&forged, admin(&covering)),
        Err(Rejection::bad("Invalid Ed25519 signature"))
    );
    let batch = admin_batch(batch, 1, r.state.auth_seq(), [7; 16]);
    assert_eq!(
        submit(&batch, member(&covering)),
        Err(Rejection::bad("Incorrect wrap authentication mode"))
    );
    assert_eq!(
        submit(&batch, admin(&covering)),
        Ok(vec![WrapSlotOutcome::AdminOverwroteMember])
    );
    assert_eq!(
        submit(&batch, admin(&covering)),
        Err(Rejection::bad("Repeated admin wrap batch nonce"))
    );
    let stale = admin_batch(batch, 1, AuthSeq::new(0), [8; 16]);
    assert_eq!(
        submit(&stale, admin(&covering)),
        Err(Rejection::bad("Stale admin wrap authority sequence"))
    );
}

#[test]
fn wraps_require_a_matching_checkpoint_root_and_an_available_epoch() {
    let mut r = claimed();
    let batch = member_batch();
    let body = tlog::CheckpointBody {
        origin: "old".into(),
        tree_size: r.state.next_header().log_seq.get(),
        root_hash: hash(b"other checkpoint"),
    };
    let fork = tlog::SignedNote {
        body: body.format_body(),
        signatures: vec![tlog::sign_checkpoint_ed25519("old", &ed(0x44), &body)],
    };
    let submit = |r: &Replay, head: &tlog::SignedNote| {
        evaluate_wrap_batch(
            &r.state,
            &raw(&batch),
            WrapUploader::Member { checkpoint: head },
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
            &keys(),
        )
    };
    assert_eq!(
        submit(&r, &fork),
        Err(Rejection::bad("Wrap checkpoint root mismatch"))
    );
    let head = |r: &Replay| note(&r.state, "old", 0x44, None);
    assert_eq!(submit(&r, &head(&r)), Ok(vec![WrapSlotOutcome::Inserted]));
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    r.now = 4;
    r.activate(e(43)).unwrap();
    assert_eq!(submit(&r, &head(&r)), Err(Rejection::bad("Inactive epoch")));
}

#[test]
fn wrap_batch_record_shape_and_authenticated_recipient_are_bound() {
    let mut r = claimed();
    r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
        .unwrap();
    let head = note(&r.state, "old", 0x44, None);
    let submit = |batch: &WrapBatchBlob, actor| {
        evaluate_wrap_batch(
            &r.state,
            &raw(batch),
            actor,
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
            &keys(),
        )
    };
    let member = || WrapUploader::Member { checkpoint: &head };
    let mut empty = member_batch();
    empty.records.clear();
    assert_eq!(
        submit(&empty, member()),
        Err(Rejection::bad("Empty wrap batch"))
    );
    let mut zero_root = member_batch();
    let WrapBatchAuth::Member { merkle_root_e, .. } = &mut zero_root.auth else {
        unreachable!()
    };
    *merkle_root_e = Bn254Scalar::ZERO;
    assert_eq!(
        submit(&zero_root, member()),
        Err(Rejection::bad("Zero wrap batch root"))
    );
    let mut batch = member_batch();
    batch.records[0].wrapper_role = WrapperRole::Admin;
    assert_eq!(
        submit(&batch, member()),
        Err(Rejection::bad("Wrap record role mismatch"))
    );
    let mut batch = member_batch();
    batch.records[0].epoch = e(43);
    assert_eq!(
        submit(&batch, member()),
        Err(Rejection::bad("Wrap record epoch mismatch"))
    );
    let mut batch = member_batch();
    batch.records.push(batch.records[0].clone());
    assert_eq!(
        submit(&batch, member()),
        Err(Rejection::bad(
            "Duplicate recipient claim_seq in wrap batch"
        ))
    );
    let mut batch = member_batch();
    let WrapBatchAuth::Member { nullifier, .. } = &mut batch.auth else {
        unreachable!()
    };
    *nullifier = Bn254Scalar::ZERO;
    assert_eq!(
        submit(&batch, member()),
        Err(Rejection::bad("Zero wrap batch nullifier"))
    );
    for (epoch, seq, kem, msg) in [
        (
            e(42),
            n(9),
            key_scalar("kemPubField"),
            "Wrap recipient is not a primary claim",
        ),
        (
            e(42),
            n(8),
            Bn254Scalar::ZERO,
            "Invalid wrap recipient binding",
        ),
        (
            e(43),
            n(8),
            key_scalar("kemPubField"),
            "Wrap recipient epoch mismatch",
        ),
    ] {
        let mut batch = member_batch();
        batch.epoch = epoch;
        batch.records[0].epoch = epoch;
        batch.records[0].claim_seq = seq;
        batch.records[0].kem_pub_field = kem;
        let batch = admin_batch(batch, 1, r.state.auth_seq(), [1; 16]);
        assert_eq!(
            submit(&batch, WrapUploader::Admin { checkpoint: &head }),
            Err(Rejection::bad(msg))
        );
    }
    assert_suspended_wrap_recipient_rejected(&mut r, member_batch());
}

fn assert_suspended_wrap_recipient_rejected(r: &mut Replay, base_batch: WrapBatchBlob) {
    // Mid-term banned / suspended persona claims must be rejected as wrap recipients.
    let claim = r.state.claims().get(&n(8)).unwrap();
    let target_tag = claim.ban_entry.banned_tag;
    let target_pk_hash = hash(claim.persona_pk.as_bytes());
    let ban_index = r.state.global_bans().len() as u64;
    let ban_payload = ModerationPayload::BanHandleTag {
        epoch: e(42),
        target_claim_log_seq: n(8),
        target_tag,
        target_persona_pk_hash: target_pk_hash,
        ban_cert_sig: sig(
            1,
            &ban_cert_preimage(&d(), e(42), n(8), target_tag, target_pk_hash, ban_index),
        ),
        reason: "wrap suspension test".to_owned().try_into().unwrap(),
    };
    let ban_leaf = StateLeaf::Moderation {
        header: r.state.next_header(),
        epoch: e(42),
        kind: ban_payload.kind(),
        payload_digest: canonical_json_digest(&ban_payload).unwrap(),
        nonce: [0x66; 16],
    };
    let ban_msg = ban_payload
        .signing_value(&d(), &ban_leaf, e(42), ModerationActorRole::Admin)
        .unwrap();
    let ban_raw = canonical_json_bytes(&ban_payload).unwrap();
    let ban_sig = indexed(0, 1, &ban_msg);
    r.state
        .apply(
            &ban_leaf,
            LeafEvidence::Moderation(&ban_raw, ModerationAuthorization::Admin(&ban_sig)),
            TimeCheck::HistoricalReplay,
            &keys(),
        )
        .unwrap();
    let head_after_ban = note(&r.state, "old", 0x44, None);
    let suspended_batch = admin_batch(base_batch, 1, r.state.auth_seq(), [2; 16]);
    let raw_suspended = canonical_json_bytes(&suspended_batch).unwrap();
    assert_eq!(
        evaluate_wrap_batch(
            &r.state,
            &raw_suspended,
            WrapUploader::Admin {
                checkpoint: &head_after_ban,
            },
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
            &keys(),
        ),
        Err(Rejection::bad("Wrap recipient is suspended"))
    );
}

#[test]
fn board_key_audit_checks_read_token_and_opened_predecessor_commitment() {
    let mut r = Replay::new(0);
    let (mut record, note) = r
        .open_record(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let AuthorityGovPayload::OpenEpoch {
        read_token_hash, ..
    } = &mut record.payload
    else {
        unreachable!()
    };
    *read_token_hash = hash(b"other token");
    r.apply_open(&record, &note).unwrap();
    assert_eq!(
        verify_unwrapped_board_key(&r.state, e(42), &board_key(e(42))),
        Err(Rejection::bad("Read token hash mismatch"))
    );

    let (mut record, note) = r
        .open_record(e(43), EmergencyMode::Emergency, 2, Bn254Scalar::ZERO)
        .unwrap();
    let AuthorityGovPayload::OpenEpoch { prev_key_wrap, .. } = &mut record.payload else {
        unreachable!()
    };
    let other_key = [7; 32];
    let wrap_key = c::derive_backchain_wrap_key(&board_key(e(43)), &d(), e(43)).unwrap();
    *prev_key_wrap =
        Some(c::seal_prev_key_wrap(&wrap_key, &other_key, &d(), e(43), [1; 12]).unwrap());
    r.apply_open(&record, &note).unwrap();
    assert_eq!(
        verify_backchain_step(&r.state, e(43), &board_key(e(43)), &other_key),
        Err(Rejection::bad("Previous board key commitment mismatch"))
    );
}

#[test]
fn backchain_authenticates_the_immediate_predecessor_even_when_superseded() {
    let mut r = Replay::new(0);
    let zero = Bn254Scalar::ZERO;
    r.open(e(42), EmergencyMode::Normal, 2, zero).unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    r.open(e(43), EmergencyMode::Normal, 4, zero).unwrap();
    let (record, note) = r
        .open_record(e(44), EmergencyMode::Emergency, 2, zero)
        .unwrap();
    let mut broken = r.clone();
    let mut altered = record.clone();
    let AuthorityGovPayload::OpenEpoch { prev_key_wrap, .. } = &mut altered.payload else {
        unreachable!()
    };
    prev_key_wrap.as_mut().unwrap()[59] ^= 1;
    broken.apply_open(&altered, &note).unwrap();
    assert_eq!(
        verify_backchain_step(&broken.state, e(44), &board_key(e(44)), &board_key(e(43))),
        Err(Rejection::bad("Invalid previous board key wrap"))
    );
    r.apply_open(&record, &note).unwrap();
    for epoch in [e(43), e(44)] {
        verify_unwrapped_board_key(&r.state, epoch, &board_key(epoch)).unwrap();
        assert_eq!(
            verify_unwrapped_board_key(&r.state, epoch, &[0; 32]),
            Err(Rejection::bad("Board key commitment mismatch"))
        );
        verify_backchain_step(
            &r.state,
            epoch,
            &board_key(epoch),
            &board_key(e(epoch.get() - 1)),
        )
        .unwrap();
        assert_eq!(
            verify_backchain_step(&r.state, epoch, &board_key(epoch), &[0; 32]),
            Err(Rejection::bad("Previous board key mismatch"))
        );
    }
}

fn verify_single_gateway_walk(
    r: &Replay,
    advanced: &ClientSyncPin,
    walks: &[PerTypeWalk<'_>],
    first: &StateLeaf,
) {
    let outside = [PerTypeInclusionStep {
        leaf: &r.leaves[1],
        inclusion: &[],
    }];
    let bad_walk = [PerTypeWalk {
        class: StateLeafClass::AuthorityGov,
        steps: &outside,
    }];
    let verify_walks = |walks: &[PerTypeWalk<'_>]| {
        verify_below_checkpoint_walks(
            advanced.latest_audit_tree_size,
            &advanced.latest_audit_root,
            &advanced.latest_audit_type_heads,
            walks,
        )
    };
    assert_eq!(
        verify_walks(walks).unwrap()[&StateLeafClass::GatewayConfig],
        std::slice::from_ref(first)
    );
    assert_eq!(
        verify_walks(&bad_walk),
        Err(AuditAlarm::BelowCheckpointWalkFailed { log_seq: n(1) })
    );
}

// In the control log the same public member can enroll and claim at 43.
// Its old overflow proofs bind unused links from the secondary and fresh-L vectors.
#[test]
fn banned_members_next_epoch_claim_cannot_reuse_the_pre_ban_witness() {
    let mut banned = enrolled();
    banned
        .claim(
            &claim_blob(PersonaSlot::Primary),
            PersonaSlot::Primary,
            0x33,
        )
        .unwrap();
    let mut control = banned.clone();
    banned
        .moderate(&ban(0x33, 1), ModerationActorRole::Admin)
        .unwrap();
    for r in [&mut control, &mut banned] {
        r.open(e(43), EmergencyMode::Normal, 4, key_scalar("directoryRoot"))
            .unwrap();
        r.now = 4;
        r.activate(e(43)).unwrap();
    }
    let v = &SUPPLEMENT["bannedMember"];
    let root = scalar(&v["commitment"]);
    let join = JoinProofRecord {
        commitment_c: root,
        link_tag_l: key_scalar("claim1L"),
        r_root: key_scalar("directoryRoot"),
        proof: proof(&v["join"]),
        ban_list_digest: c::ban_list_digest(&fixture_bans()),
        ban_chunks: overflow(&SUPPLEMENT["claimChunks"][1]),
    };
    let seq = banned.state.next_header().log_seq;
    assert_eq!(
        banned.seal_epoch(e(43), vec![join.clone()], root),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEnrollmentSeal {
                epoch: e(43),
                log_seq: seq
            }
        ))
    );
    control.seal_epoch(e(43), vec![join], root).unwrap();
    let duplicate = &F["extraProofs"]["claim0DuplicateNullifier"];
    let slot = PersonaSlot::Primary;
    let mut blob = claim_blob(slot);
    blob.kem_pub_e = Some(serde_json::from_value(v["kemPub"].clone()).unwrap());
    blob.wrap_owner_pk_e = Some(serde_json::from_value(v["ownerPk"].clone()).unwrap());
    let i = &mut blob.claim_gate_inputs;
    i.epoch = Bn254Scalar::from_decimal("43").unwrap();
    i.merkle_root_e = root;
    i.nullifier = scalar(&v["nullifier"]);
    i.link_tag_l = scalar(&duplicate["publicSignals"][9]);
    i.kem_pub_field = scalar(&v["kemField"]);
    blob.proof = proof(&v["claim"]);
    blob.ban_chunks = serde_json::from_value(duplicate["ban_chunks"].clone()).unwrap();
    let leaf = control.claim_leaf(e(43), &blob, slot, 0x33);
    control
        .append(leaf, LeafEvidence::Claim(&raw(&blob)))
        .unwrap();
    let leaf = banned.claim_leaf(e(43), &blob, slot, 0x33);
    assert_eq!(
        blob.verify_claim(
            ProofSystem::Bn254Groth16,
            &d(),
            &leaf,
            &banned.state.epoch(e(43)).unwrap().frozen_bans,
            keys().claim_gate,
            keys().ban_chunk_gate
        ),
        Err(Rejection::bad("Ban chunk entries mismatch"))
    );
    rejected(
        banned.append(leaf, LeafEvidence::Claim(&raw(&blob))),
        "Claim outside seal window",
    );
}

#[test]
fn wrap_bitmap_reports_each_primary_claim_in_log_order() {
    let mut r = claimed();
    let later = r.state.next_header().log_seq;
    r.claim(&competitor(), PersonaSlot::Primary, 13).unwrap();
    assert_eq!(r.state.slot0_claims(e(42)), [n(8), later]);
    let bits = compute_wrap_bitmap(&r.state, e(42), &BTreeSet::from([n(9), later]));
    assert_eq!(bits, [0b10]);
    assert_eq!(wrap_bitmap_bit(&bits, 0), WrapBit::Pending);
    assert_eq!(wrap_bitmap_bit(&bits, 1), WrapBit::Stored);
}

fn sync_replay_fixture() -> (
    Replay,
    ClientTrustAnchor,
    ClientSyncPin,
    tlog::SignedNote,
    Replay,
    tlog::SignedNote,
) {
    let mut r = Replay::new(0);
    r.gateway();
    let short_state = r.clone();
    let short_head = note(&short_state.state, "old", 0x44, None);
    r.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 2;
    r.activate(e(42)).unwrap();
    let head = note(&r.state, "old", 0x44, None);
    let anchor = ClientTrustAnchor {
        origin: "old".into(),
        coord_pk: pk(0x44),
        witnesses: witnesses(0),
    };
    let pin = verify_client_sync_replay(&genesis_pin(0), &r.state, &head, &anchor, 5, Some(&head))
        .unwrap();
    assert_eq!(pin.tree_size, 3);
    assert_eq!(pin.latest_audit_tree_size, 1);
    (r, anchor, pin, head, short_state, short_head)
}

#[test]
fn verify_client_sync_replay_guards_anchor_checkpoint_and_rollback() {
    let (r, anchor, pin, head, short_state, short_head) = sync_replay_fixture();

    let mut bad_anchor = anchor.clone();
    bad_anchor.origin = "other".into();
    rejected(
        verify_client_sync_replay(&genesis_pin(0), &r.state, &head, &bad_anchor, 5, None),
        "Replay differs from trusted community anchor",
    );
    let mut bad_anchor_pk = anchor.clone();
    bad_anchor_pk.coord_pk = pk(0x99);
    rejected(
        verify_client_sync_replay(&genesis_pin(0), &r.state, &head, &bad_anchor_pk, 5, None),
        "Replay differs from trusted community anchor",
    );
    let mut bad_anchor_wit = anchor.clone();
    bad_anchor_wit.witnesses = witnesses(1);
    rejected(
        verify_client_sync_replay(&genesis_pin(0), &r.state, &head, &bad_anchor_wit, 5, None),
        "Replay differs from trusted community anchor",
    );

    let mut bad_note = head.clone();
    bad_note.signatures[0] = tlog::sign_checkpoint_ed25519(
        "old",
        &ed(0x45),
        &tlog::CheckpointBody::parse_body(&head.body).unwrap(),
    );
    assert!(verify_client_sync_replay(&pin, &r.state, &bad_note, &anchor, 5, None).is_err());
    assert_eq!(
        verify_client_sync_replay(&genesis_pin(0), &r.state, &short_head, &anchor, 5, None),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ContiguousTileReplayFailed { at_seq: 1 }
        ))
    );
    let forged_root_body = tlog::CheckpointBody {
        origin: "old".into(),
        tree_size: 3,
        root_hash: Sha256Digest::from_bytes([0xee; 32]),
    };
    let forged_root_note = tlog::SignedNote {
        body: forged_root_body.format_body(),
        signatures: vec![tlog::sign_checkpoint_ed25519(
            "old",
            &ed(0x44),
            &forged_root_body,
        )],
    };
    assert_eq!(
        verify_client_sync_replay(&pin, &r.state, &forged_root_note, &anchor, 5, None),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: Sha256Digest::from_bytes([0xee; 32]),
                observed: r.state.root_hash(),
            }
        ))
    );

    assert_eq!(
        verify_client_sync_replay(&pin, &short_state.state, &short_head, &anchor, 5, None),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ConsistencyProofFailed
        ))
    );
    let mut bad_pin = pin;
    bad_pin.root_hash = Sha256Digest::from_bytes([0x11; 32]);
    assert_eq!(
        verify_client_sync_replay(&bad_pin, &r.state, &head, &anchor, 5, None),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ConsistencyProofFailed
        ))
    );
}

#[test]
fn verify_client_sync_replay_guards_migration() {
    let anchor = ClientTrustAnchor {
        origin: "old".into(),
        coord_pk: pk(0x44),
        witnesses: witnesses(0),
    };
    let mut rm = Replay::new(0);
    rm.gateway();
    rm.open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    rm.now = 2;
    rm.activate(e(42)).unwrap();
    let rm_pin = verify_client_sync_replay(
        &genesis_pin(0),
        &rm.state,
        &note(&rm.state, "old", 0x44, None),
        &anchor,
        5,
        None,
    )
    .unwrap();
    rm.migrate();
    let migrated_note = note(&rm.state, "new", 7, None);
    let migrated_anchor = ClientTrustAnchor {
        origin: "new".into(),
        coord_pk: pk(7),
        witnesses: witnesses(0),
    };
    assert_eq!(
        verify_client_sync_replay(
            &rm_pin,
            &rm.state,
            &migrated_note,
            &migrated_anchor,
            5,
            Some(&migrated_note)
        )
        .unwrap()
        .tree_size,
        4
    );
    let mut wrong_prev_pin = rm_pin.clone();
    wrong_prev_pin.coord_pk = pk(0x46);
    rejected(
        verify_client_sync_replay(
            &wrong_prev_pin,
            &rm.state,
            &migrated_note,
            &migrated_anchor,
            5,
            None,
        ),
        "Missing migration replacing pinned checkpoint key",
    );
    let mut same_origin_old_pk_pin = rm_pin.clone();
    same_origin_old_pk_pin.origin = "new".into();
    rejected(
        verify_client_sync_replay(
            &same_origin_old_pk_pin,
            &rm.state,
            &migrated_note,
            &migrated_anchor,
            5,
            None,
        ),
        "Missing migration replacing pinned checkpoint key",
    );
    let mut eq_audit_pin = rm_pin.clone();
    eq_audit_pin.latest_audit_tree_size = 3;
    eq_audit_pin.latest_audit_root = rm.state.prefix_root(3).unwrap();
    eq_audit_pin.latest_audit_type_heads = rm.state.heads_at(3).unwrap();
    assert_eq!(
        verify_client_sync_replay(
            &eq_audit_pin,
            &rm.state,
            &migrated_note,
            &migrated_anchor,
            5,
            None,
        )
        .unwrap()
        .latest_audit_tree_size,
        3
    );
    assert_migrated_pin_guards(&rm_pin, &rm.state, &migrated_note, &migrated_anchor);
}

fn assert_migrated_pin_guards(
    pin: &ClientSyncPin,
    state: &V2ProtocolState,
    migrated_note: &tlog::SignedNote,
    migrated_anchor: &ClientTrustAnchor,
) {
    let mut tampered_root_pin = pin.clone();
    tampered_root_pin.root_hash = Sha256Digest::from_bytes([0xaa; 32]);
    assert_eq!(
        verify_client_sync_replay(
            &tampered_root_pin,
            state,
            migrated_note,
            migrated_anchor,
            5,
            None,
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::ConsistencyProofFailed
        ))
    );
    let mut rollback_pin = pin.clone();
    rollback_pin.latest_audit_tree_size = 4;
    assert_eq!(
        verify_client_sync_replay(
            &rollback_pin,
            state,
            migrated_note,
            migrated_anchor,
            5,
            None,
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::CheckpointKeyRollbackBelowAudit {
                rollback_size: 3,
                audit_size: 4,
            }
        ))
    );
}

#[test]
fn verify_client_sync_replay_guards_bootstrap_sth_and_deadline() {
    let (r, anchor, pin, head, short_state, short_head) = sync_replay_fixture();
    let deadline = r.state.epoch(e(42)).unwrap().next_open_deadline_secs;
    assert!(
        verify_client_sync_replay(&pin, &r.state, &head, &anchor, deadline, Some(&head)).is_ok()
    );
    assert_eq!(
        verify_client_sync_replay(&pin, &r.state, &head, &anchor, deadline + 1, Some(&head)),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::StaleOpenEpochDeadline {
                epoch: e(42),
                deadline_secs: deadline,
                now_secs: deadline + 1,
            }
        ))
    );
    let mut conflict_boot_body = tlog::CheckpointBody::parse_body(&short_head.body).unwrap();
    conflict_boot_body.root_hash = Sha256Digest::from_bytes([0xaa; 32]);
    let conflict_boot = tlog::SignedNote {
        body: conflict_boot_body.format_body(),
        signatures: vec![tlog::sign_checkpoint_ed25519(
            "old",
            &ed(0x44),
            &conflict_boot_body,
        )],
    };
    assert_eq!(
        verify_client_sync_replay(&pin, &r.state, &head, &anchor, 5, Some(&conflict_boot)),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::AuditCheckpointMismatch {
                expected: Sha256Digest::from_bytes([0xaa; 32]),
                observed: r.state.prefix_root(1).unwrap(),
            }
        ))
    );
    rejected(
        verify_client_sync_replay(
            &genesis_pin(0),
            &short_state.state,
            &short_head,
            &anchor,
            5,
            Some(&head),
        ),
        "Checkpoint predates the signed bootstrap checkpoint",
    );
    let mut bad_note = head.clone();
    bad_note.signatures[0] = tlog::sign_checkpoint_ed25519(
        "old",
        &ed(0x45),
        &tlog::CheckpointBody::parse_body(&head.body).unwrap(),
    );
    assert!(verify_client_sync_replay(&pin, &r.state, &head, &anchor, 5, Some(&bad_note)).is_err());
    assert_eq!(
        verify_client_sync_replay(
            &pin,
            &r.state,
            &head,
            &anchor,
            deadline + 1,
            Some(&bad_note),
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::StaleOpenEpochDeadline {
                epoch: e(42),
                deadline_secs: deadline,
                now_secs: deadline + 1,
            }
        ))
    );
}

#[test]
fn genesis_verifying_key_digests_must_be_bound_and_exact() {
    let prepared = PreparedV2VerifyingKeys::from_snarkjs_values(
        &F["vkeys"]["join_gate"],
        &F["vkeys"]["claim_gate"],
        &F["vkeys"]["ban_chunk_gate"],
        &F["vkeys"]["member_gate"],
    )
    .unwrap();
    let expected = prepared.digests();

    let mut zero_cfg = genesis(0);
    zero_cfg.verifying_key_digests =
        Some([Sha256Digest::ZERO, expected[1], expected[2], expected[3]]);
    assert_eq!(
        V2ProtocolState::new(zero_cfg).err(),
        Some(Rejection::bad("Zero verifying key digest"))
    );

    let mut bad_cfg = genesis(0);
    bad_cfg.verifying_key_digests = Some([
        Sha256Digest::from_bytes([0xaa; 32]),
        expected[1],
        expected[2],
        expected[3],
    ]);
    let mut bad_state = V2ProtocolState::new(bad_cfg).unwrap();
    assert_eq!(
        bad_state.bind_verifying_keys(&prepared),
        Err(Rejection::bad("Verifying keys differ from genesis pins"))
    );

    // Tampering the 4th (member_gate) pin also fails closed.
    let mut bad_member_cfg = genesis(0);
    bad_member_cfg.verifying_key_digests = Some([
        expected[0],
        expected[1],
        expected[2],
        Sha256Digest::from_bytes([0xbb; 32]),
    ]);
    let mut bad_member_state = V2ProtocolState::new(bad_member_cfg).unwrap();
    assert_eq!(
        bad_member_state.bind_verifying_keys(&prepared),
        Err(Rejection::bad("Verifying keys differ from genesis pins"))
    );

    let mut pinned_cfg = genesis(0);
    pinned_cfg.verifying_key_digests = Some(expected);
    let mut unbound_replay = Replay::from_genesis(pinned_cfg);
    unbound_replay
        .open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    unbound_replay.now = 2;
    unbound_replay.activate(e(42)).unwrap();
    rejected(
        unbound_replay.seal(vec![], Bn254Scalar::ZERO),
        "Genesis verifying-key pins require bound verifying keys",
    );

    let mut bound_cfg = genesis(0);
    bound_cfg.verifying_key_digests = Some(expected);
    let mut bound_replay = Replay::from_genesis(bound_cfg);
    bound_replay.state.bind_verifying_keys(&prepared).unwrap();
    assert_eq!(bound_replay.state.verifying_key_digests(), Some(expected));

    let offline_cfg = genesis(0);
    assert_eq!(offline_cfg.verifying_key_digests, None);
    let mut offline_state = V2ProtocolState::new(offline_cfg).unwrap();
    assert_eq!(offline_state.verifying_key_digests(), None);
    offline_state.bind_verifying_keys(&prepared).unwrap();
    assert_eq!(offline_state.verifying_key_digests(), Some(expected));
    offline_state.bind_verifying_keys(&prepared).unwrap();
    let mut alt_join = F["vkeys"]["join_gate"].clone();
    alt_join["vk_alpha_1"] = alt_join["IC"][0].clone();
    let alt_prepared = PreparedV2VerifyingKeys::from_snarkjs_values(
        &alt_join,
        &F["vkeys"]["claim_gate"],
        &F["vkeys"]["ban_chunk_gate"],
        &F["vkeys"]["member_gate"],
    )
    .unwrap();
    assert_eq!(
        offline_state.bind_verifying_keys(&alt_prepared),
        Err(Rejection::bad("Verifying keys differ from genesis pins"))
    );
    bound_replay
        .open(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    bound_replay.now = 2;
    bound_replay.activate(e(42)).unwrap();
    let sealed = bound_replay.seal(vec![], Bn254Scalar::ZERO);
    assert!(!matches!(
        sealed,
        Err(ApplyError::Rejected(Rejection {
            message: "Genesis verifying-key pins require bound verifying keys",
            ..
        }))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Exercises Slice B core APIs and negative cases across multiple epochs"
)]
fn slice_b_core_apis_projections_and_optional_keys() {
    let mut r = enrolled();
    let epoch = e(42);
    let state_epoch = r.state.epoch(epoch).unwrap();
    let expected_admissions: Vec<Bn254Scalar> = F["keys"]["directoryMembers"]
        .as_array()
        .unwrap()
        .iter()
        .map(scalar)
        .collect();
    assert_eq!(state_epoch.admission_tree_leaves(), &expected_admissions);
    assert_eq!(r.state.admission_roster(epoch), expected_admissions);

    let expected_enrollments: Vec<Bn254Scalar> =
        joins().into_iter().map(|join| join.commitment_c).collect();
    assert_eq!(state_epoch.enrollment_members(), &expected_enrollments);
    assert_eq!(state_epoch.admin_key_wraps().len(), 2);

    // Optional keys in apply_wire: non-proof leaves succeed with None; proof leaves reject.
    let mut no_keys_state = V2ProtocolState::new(genesis(0)).unwrap();
    let mut no_keys_replay = Replay::new(0);
    let (open_rec, open_note) = no_keys_replay
        .open_record(e(42), EmergencyMode::Normal, 2, Bn254Scalar::ZERO)
        .unwrap();
    let open_leaf = no_keys_replay.gov_leaf(&open_rec);
    let open_raw = raw(&open_rec);
    let open_val = authority_gov_sig_preimage(
        &d(),
        open_rec.payload.kind(),
        open_rec.expected_auth_seq.next().unwrap(),
        open_rec.expected_auth_seq,
        canonical_json_digest(&open_rec).unwrap(),
    );
    let open_aux = proxeny_core::v2::wire_evidence::governance_aux(GovAuthorization::OpenEpoch(
        &cert(&open_val),
        &open_note,
    ));
    let mut blobs = BTreeMap::from([(hash(&open_raw), open_raw.clone())]);
    no_keys_state
        .apply_wire(
            &state_log::encode_state_leaf(&open_leaf),
            &blobs,
            &open_aux,
            TimeCheck::HistoricalReplay,
            None,
        )
        .unwrap();
    no_keys_replay.apply_open(&open_rec, &open_note).unwrap();
    for id in &expected_admissions {
        let adm_cert = admission_cert(*id, e(42), 1);
        let adm_leaf = no_keys_replay.admission_leaf(&adm_cert);
        let adm_raw = raw(&adm_cert);
        blobs.insert(hash(&adm_raw), adm_raw);
        no_keys_state
            .apply_wire(
                &state_log::encode_state_leaf(&adm_leaf),
                &blobs,
                &Value::Null,
                TimeCheck::HistoricalReplay,
                None,
            )
            .unwrap();
        no_keys_replay.admission(*id).unwrap();
    }
    let seal_blob = EnrollmentSealBlob(joins());
    let seal_leaf = no_keys_replay.seal_leaf(
        e(42),
        key_scalar("commitmentRoot"),
        &seal_blob,
        u32::try_from(seal_blob.records().len()).unwrap(),
    );
    let seal_raw = raw(&seal_blob);
    blobs.insert(hash(&seal_raw), seal_raw);
    rejected(
        no_keys_state.apply_wire(
            &state_log::encode_state_leaf(&seal_leaf),
            &blobs,
            &Value::Null,
            TimeCheck::HistoricalReplay,
            None,
        ),
        "Missing pinned verification keys",
    );

    // root_with_suffix predicts the tree root without mutating state.
    let mut after_suffix = r.clone();
    after_suffix
        .claim(
            &claim_blob(PersonaSlot::Primary),
            PersonaSlot::Primary,
            0x33,
        )
        .unwrap();
    let next_raw_leaf = state_log::encode_state_leaf(after_suffix.leaves.last().unwrap());
    let predicted = r.state.root_with_suffix(&[&next_raw_leaf]).unwrap();
    assert_eq!(predicted, after_suffix.state.root_hash());
    assert_eq!(r.state.tree_size(), after_suffix.state.tree_size() - 1);

    // SetAdminSet rotates admin_key_wraps on live/opened epochs.
    let next_admins = admins(&[1, 3], 2, 2);
    let wraps = vec![OpenEpochKeyWrap {
        epoch,
        wrap: admin_wrap(1),
    }];
    let set_admin_rec = r.record(AuthorityGovPayload::SetAdminSet {
        new_admin_set: next_admins,
        open_epoch_key_wraps: wraps,
    });
    let set_admin_leaf = r.gov_leaf(&set_admin_rec);
    let set_admin_raw = raw(&set_admin_rec);
    let set_admin_val = authority_gov_sig_preimage(
        &d(),
        set_admin_rec.payload.kind(),
        set_admin_rec.expected_auth_seq.next().unwrap(),
        set_admin_rec.expected_auth_seq,
        canonical_json_digest(&set_admin_rec).unwrap(),
    );
    let set_admin_aux = serde_json::json!(["quorum", cert(&set_admin_val)]);
    let set_admin_blobs = BTreeMap::from([(hash(&set_admin_raw), set_admin_raw.clone())]);

    // bootstrap_checkpoint_authority & verify_checkpoint_transitions before applying locally.
    let base_state = r.state.clone();
    let bad_leaf_err = base_state.bootstrap_checkpoint_authority(&[BootstrapAuthorityRecord {
        leaf: &r.leaves[1],
        raw_payload: &set_admin_raw,
        aux: &set_admin_aux,
    }]);
    assert_eq!(
        bad_leaf_err,
        Err(Rejection::bad("Expected governance leaf"))
    );

    let rec_exec_leaf = StateLeaf::AuthorityGov {
        header: base_state.next_header(),
        auth_seq: base_state.auth_seq().next().unwrap(),
        kind: AuthorityGovKind::RecoveryExecute,
        payload_digest: Sha256Digest::ZERO,
        nonce: [7; 16],
    };
    assert_eq!(
        base_state
            .bootstrap_checkpoint_authority(&[BootstrapAuthorityRecord {
                leaf: &rec_exec_leaf,
                raw_payload: &[],
                aux: &Value::Null,
            }])
            .unwrap(),
        None
    );

    let mut gap_rec = set_admin_rec;
    gap_rec.expected_auth_seq = AuthSeq::new(99);
    let gap_leaf = r.gov_leaf(&gap_rec);
    let gap_raw = raw(&gap_rec);
    assert_eq!(
        base_state
            .bootstrap_checkpoint_authority(&[BootstrapAuthorityRecord {
                leaf: &gap_leaf,
                raw_payload: &gap_raw,
                aux: &set_admin_aux,
            }])
            .unwrap(),
        None
    );

    let mut bad_sig_aux = set_admin_aux.clone();
    bad_sig_aux[1]["signatures"][0]["signature"]["ed25519"] = Value::String("00".repeat(64));
    assert!(
        base_state
            .bootstrap_checkpoint_authority(&[BootstrapAuthorityRecord {
                leaf: &set_admin_leaf,
                raw_payload: &set_admin_raw,
                aux: &bad_sig_aux,
            }])
            .is_err()
    );

    // Partial transition evidence must be rejected fail-closed.
    let set_admin_wire = state_log::encode_state_leaf(&set_admin_leaf);
    rejected(
        base_state.verify_checkpoint_transitions(&[TransitionWindowEntry {
            raw_leaf: &set_admin_wire,
            raw_payload: Some(&set_admin_raw),
            aux: None,
        }]),
        "Incomplete governance evidence",
    );
    rejected(
        base_state.verify_checkpoint_transitions(&[TransitionWindowEntry {
            raw_leaf: &set_admin_wire,
            raw_payload: None,
            aux: Some(&set_admin_aux),
        }]),
        "Incomplete governance evidence",
    );

    // Apply SetAdminSet then SetCheckpointKey migration and verify both projections.
    r.state
        .apply_wire(
            &set_admin_wire,
            &set_admin_blobs,
            &set_admin_aux,
            TimeCheck::HistoricalReplay,
            Some(&keys()),
        )
        .unwrap();
    assert_eq!(r.state.epoch(epoch).unwrap().admin_key_wraps().len(), 3);

    let rot_rec = r.record(AuthorityGovPayload::SetCheckpointKey {
        new_coord_checkpoint_pk: pk(7),
        audited_prefix_size: r.state.tree_size(),
        audited_prefix_root: r.state.root_hash(),
        migration_reason: reason(),
    });
    let rot_leaf = r.gov_leaf(&rot_rec);
    let rot_raw = raw(&rot_rec);
    let rot_val = authority_gov_sig_preimage(
        &d(),
        rot_rec.payload.kind(),
        rot_rec.expected_auth_seq.next().unwrap(),
        rot_rec.expected_auth_seq,
        canonical_json_digest(&rot_rec).unwrap(),
    );
    let rot_cert = |msg: &Value| AdminQuorumCert {
        signatures: vec![indexed(0, 1, msg), indexed(1, 3, msg)],
    };
    let origin_val = migration_origin_preimage(&rot_val, "new");
    let rot_aux = serde_json::json!([
        "migration",
        rot_cert(&rot_val),
        "new",
        rot_cert(&origin_val)
    ]);
    let rot_wire = state_log::encode_state_leaf(&rot_leaf);

    let anchor_from_bootstrap = base_state
        .bootstrap_checkpoint_authority(&[
            BootstrapAuthorityRecord {
                leaf: &set_admin_leaf,
                raw_payload: &set_admin_raw,
                aux: &set_admin_aux,
            },
            BootstrapAuthorityRecord {
                leaf: &rot_leaf,
                raw_payload: &rot_raw,
                aux: &rot_aux,
            },
        ])
        .unwrap()
        .unwrap();
    assert_eq!(anchor_from_bootstrap.origin, "new");
    assert_eq!(anchor_from_bootstrap.coord_pk, pk(7));

    let anchor_from_window = base_state
        .verify_checkpoint_transitions(&[
            TransitionWindowEntry {
                raw_leaf: &set_admin_wire,
                raw_payload: Some(&set_admin_raw),
                aux: Some(&set_admin_aux),
            },
            TransitionWindowEntry {
                raw_leaf: &rot_wire,
                raw_payload: Some(&rot_raw),
                aux: Some(&rot_aux),
            },
        ])
        .unwrap();
    assert_eq!(anchor_from_window, anchor_from_bootstrap);

    // Handles through epoch & board-key backchaining.
    let mut nr = claimed();
    let claim_seq = LogSeq::new(8);
    nr.name(claim_seq, 0x33).unwrap();
    let name_seq = LogSeq::new(10);
    let ct = name_ciphertext(claim_seq, 0x33);
    let name_blobs = BTreeMap::from([(name_seq, ct)]);
    // Open & activate epoch 43 so resolve_handles_from_board_key walks back across 43 -> 42.
    nr.open(
        e(43),
        EmergencyMode::Normal,
        12,
        key_scalar("directoryRoot"),
    )
    .unwrap();
    nr.now = 12;
    nr.activate(e(43)).unwrap();
    let key42 = c::derive_persona_log_key(&board_key(e(42)), &d(), e(42)).unwrap();
    let by_epoch = resolve_handles_through_epoch(
        &nr.state,
        e(42),
        &name_blobs,
        &BTreeMap::from([(e(42), key42)]),
    )
    .unwrap();
    let by_board =
        resolve_handles_from_board_key(&nr.state, e(43), &board_key(e(43)), &name_blobs).unwrap();
    assert_eq!(by_epoch, by_board);
    assert_eq!(by_board.owners.len(), 1);
    assert_eq!(
        resolve_handles_through_epoch(&nr.state, e(99), &name_blobs, &BTreeMap::new()),
        Err(Rejection::bad("Unknown naming epoch"))
    );

    // bind_replay_verifying_keys rejects unpinned genesis.
    let prepared_keys = PreparedV2VerifyingKeys::from_snarkjs_values(
        &F["vkeys"]["join_gate"],
        &F["vkeys"]["claim_gate"],
        &F["vkeys"]["ban_chunk_gate"],
        &F["vkeys"]["member_gate"],
    )
    .unwrap();
    let mut unpinned_replay_state = V2ProtocolState::new(genesis(0)).unwrap();
    assert_eq!(
        unpinned_replay_state.bind_replay_verifying_keys(&prepared_keys),
        Err(Rejection::bad(
            "Replay requires independently pinned verification keys"
        ))
    );

    // verify_epoch_board_key and unwrap_backchain_board_keys.
    let bk42 = board_key(e(42));
    let bk43 = board_key(e(43));
    nr.state.verify_epoch_board_key(e(42), &bk42).unwrap();
    nr.state.verify_epoch_board_key(e(43), &bk43).unwrap();
    let mut bad_bk = bk43;
    bad_bk[0] ^= 1;
    assert_eq!(
        nr.state.verify_epoch_board_key(e(43), &bad_bk),
        Err(Rejection::bad("Wrong epoch key commitment"))
    );
    let backchained = nr.state.unwrap_backchain_board_keys(e(43), &bk43).unwrap();
    assert_eq!(backchained.get(&e(43)), Some(&bk43));
    assert_eq!(backchained.get(&e(42)), Some(&bk42));

    // unpack_padded_wrap_page_envelope retains unparsed records while validating envelope.
    let mut padded_env = canonical_json_bytes(&serde_json::json!({
        "epoch": "42",
        "page_index": "0",
        "total_pages": "1",
        "records": [{"arbitrary": true}],
    }))
    .unwrap();
    padded_env.resize(WRAP_PAGE_BYTES, b' ');
    let env = unpack_padded_wrap_page_envelope(&padded_env).unwrap();
    assert_eq!(env.epoch, e(42));
    assert_eq!(env.records.len(), 1);
    let mut bad_idx = canonical_json_bytes(&serde_json::json!({
        "epoch": "42",
        "page_index": "1",
        "total_pages": "1",
        "records": [],
    }))
    .unwrap();
    bad_idx.resize(WRAP_PAGE_BYTES, b' ');
    assert_eq!(
        unpack_padded_wrap_page_envelope(&bad_idx),
        Err(Rejection::bad("Page index out of range"))
    );

    // solve_pow_submission matches verify_pow_submission.
    let tpl = proxeny_core::v2::pow::PowSubmission {
        deployment_id: d(),
        epoch: e(42),
        scope: proxeny_core::v2::pow::PowScope::WrapsFetch,
        target: proxeny_core::v2::pow::PowTarget::WrapsFetch {
            minute_bucket: 100,
            client_nonce: [7; 16],
        },
        bits: 18,
        solution_nonce: 0,
    };
    let solved = proxeny_core::v2::pow::solve_pow_submission(&tpl).unwrap();
    proxeny_core::v2::pow::verify_pow_submission(
        &solved,
        &d(),
        e(42),
        proxeny_core::v2::pow::PowScope::WrapsFetch,
        18,
        100 * 60,
    )
    .unwrap();
    assert_eq!(
        resolve_handles_from_board_key(&nr.state, e(43), &[0xaa; 32], &name_blobs),
        Err(Rejection::bad("Invalid previous board key wrap"))
    );
    assert_eq!(
        resolve_handles_from_board_key(&nr.state, e(43), &board_key(e(43)), &BTreeMap::new()),
        Err(Rejection::bad("Incorrect PersonaName ciphertext count"))
    );
}

#[test]
fn enrollment_seal_rejects_oversized_batch_with_alarm_and_caps_root_computation() {
    use ark_bn254::Fr;
    use proxeny_core::v2::payloads::{MAX_ENROLLMENT_SEAL_BLOB_BYTES, MAX_ENROLLMENT_SEAL_RECORDS};

    let mut r = Replay::new(0);
    r.open(e(42), EmergencyMode::Normal, 10, Bn254Scalar::ZERO)
        .unwrap();
    r.now = 10;
    r.activate(e(42)).unwrap();

    // compute_next_enrollment_root rejects > MAX_ENROLLMENT_SEAL_RECORDS commitments.
    let too_many_commitments: Vec<Bn254Scalar> = (1..=(MAX_ENROLLMENT_SEAL_RECORDS + 1))
        .map(|i| Bn254Scalar::from_fr(Fr::from(u64::try_from(i).unwrap())))
        .collect();
    assert_eq!(
        r.state
            .compute_next_enrollment_root(e(42), &too_many_commitments),
        Err(Rejection::bad("Enrollment batch exceeds limit"))
    );

    // An EnrollmentSeal leaf declaring batch_count > MAX_ENROLLMENT_SEAL_RECORDS triggers InvalidEnrollmentSeal.
    let over_count = u32::try_from(MAX_ENROLLMENT_SEAL_RECORDS + 1).unwrap();
    let dummy_raw = b"[]";
    let dummy_digest = hash(dummy_raw);
    let log_seq = r.state.next_header().log_seq;
    let one = Bn254Scalar::from_fr(Fr::from(1u64));
    let leaf_over_count = StateLeaf::EnrollmentSeal {
        header: r.state.next_header(),
        epoch: e(42),
        batch_count: over_count,
        batch_digest: dummy_digest,
        merkle_root_e: one,
        coord_sig: sig(
            0x44,
            &c::enrollment_seal_sig_preimage(&d(), log_seq, e(42), over_count, dummy_digest, one),
        ),
    };
    assert_eq!(
        r.state.apply(
            &leaf_over_count,
            LeafEvidence::Enrollment(dummy_raw),
            TimeCheck::HistoricalReplay,
            &keys(),
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEnrollmentSeal {
                log_seq,
                epoch: e(42),
            }
        ))
    );

    // A companion blob exceeding MAX_ENROLLMENT_SEAL_BLOB_BYTES triggers InvalidEnrollmentSeal before JSON parsing.
    let huge_raw = vec![b' '; MAX_ENROLLMENT_SEAL_BLOB_BYTES + 1];
    let huge_digest = hash(&huge_raw);
    let leaf_over_bytes = StateLeaf::EnrollmentSeal {
        header: r.state.next_header(),
        epoch: e(42),
        batch_count: 1,
        batch_digest: huge_digest,
        merkle_root_e: one,
        coord_sig: sig(
            0x44,
            &c::enrollment_seal_sig_preimage(&d(), log_seq, e(42), 1, huge_digest, one),
        ),
    };
    assert_eq!(
        r.state.apply(
            &leaf_over_bytes,
            LeafEvidence::Enrollment(&huge_raw),
            TimeCheck::HistoricalReplay,
            &keys(),
        ),
        Err(ApplyError::CompromiseAlarm(
            AuditAlarm::InvalidEnrollmentSeal {
                log_seq,
                epoch: e(42),
            }
        ))
    );
}

#[test]
fn poll_seal_rejects_oversized_vote_count_and_blob_with_alarm() {
    use proxeny_core::v2::payloads::{MAX_POLL_SEAL_BLOB_BYTES, MAX_POLL_SEAL_VOTES};

    let mut r = enrolled();
    r.open(
        e(43),
        EmergencyMode::Normal,
        12,
        key_scalar("directoryRoot"),
    )
    .unwrap();
    r.now = 12;
    r.activate(e(43)).unwrap();

    let poll_id = [0x55; 32];
    let log_seq = r.state.next_header().log_seq;
    let over_count = u32::try_from(MAX_POLL_SEAL_VOTES + 1).unwrap();
    let empty_raw = b"[]";
    let empty_digest = hash(empty_raw);
    let leaf_over_count = StateLeaf::PollSeal {
        header: r.state.next_header(),
        poll_id,
        epoch: e(42),
        vote_count: over_count,
        sorted_votes_digest: empty_digest,
        coord_sig: sig(
            0x44,
            &c::poll_seal_sig_preimage(&d(), log_seq, poll_id, e(42), over_count, empty_digest),
        ),
    };
    let expected_alarm = Err(ApplyError::CompromiseAlarm(AuditAlarm::InvalidPollSeal {
        log_seq,
        poll_id: Sha256Digest::from_bytes(poll_id),
        epoch: e(42),
    }));
    assert_eq!(
        r.state.apply(
            &leaf_over_count,
            LeafEvidence::Poll {
                raw: empty_raw,
                history: PollHistory { votes: &[] },
            },
            TimeCheck::HistoricalReplay,
            &keys(),
        ),
        expected_alarm
    );
    let wire_over_count = state_log::encode_state_leaf(&leaf_over_count);
    let blobs_over_count = BTreeMap::from([(empty_digest, empty_raw.to_vec())]);
    assert_eq!(
        r.state.apply_wire(
            &wire_over_count,
            &blobs_over_count,
            &Value::Null,
            TimeCheck::HistoricalReplay,
            Some(&keys()),
        ),
        expected_alarm
    );

    let huge_raw = vec![b' '; MAX_POLL_SEAL_BLOB_BYTES + 1];
    let huge_digest = hash(&huge_raw);
    let leaf_over_bytes = StateLeaf::PollSeal {
        header: r.state.next_header(),
        poll_id,
        epoch: e(42),
        vote_count: 1,
        sorted_votes_digest: huge_digest,
        coord_sig: sig(
            0x44,
            &c::poll_seal_sig_preimage(&d(), log_seq, poll_id, e(42), 1, huge_digest),
        ),
    };
    assert_eq!(
        r.state.apply(
            &leaf_over_bytes,
            LeafEvidence::Poll {
                raw: &huge_raw,
                history: PollHistory { votes: &[] },
            },
            TimeCheck::HistoricalReplay,
            &keys(),
        ),
        expected_alarm
    );
    let wire_over_bytes = state_log::encode_state_leaf(&leaf_over_bytes);
    let blobs_over_bytes = BTreeMap::from([(huge_digest, huge_raw)]);
    assert_eq!(
        r.state.apply_wire(
            &wire_over_bytes,
            &blobs_over_bytes,
            &Value::Null,
            TimeCheck::HistoricalReplay,
            Some(&keys()),
        ),
        expected_alarm
    );
}

// Additional proofs use the public interop witnesses and the same circuit keys.
// Extra members use secrets 1001..1007 and join nonces 10000 + directory index.
static SUPPLEMENT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(r#"{
  "extra": [
    {
      "id": "10061890079532316132541051670100546314195645076141415767956416250545692122578",
      "c": "9839244475388349938937787280534669092743654965191137383663280401598473133322",
      "l": "20320819697322277280949654323286328813864673648858405815524422567159533329537",
      "r": "15677836484688926074617374322410984007780805374885371617115331671026507510760",
      "proof": "HAwRTH468yRu4wsCAtzdhtPOmV0yhXMk/SkzDtk+OhErb9/fEDvtfXUIupmumAJURasuDyqfBboLqFILyxXcZCUmVCPI1hsEHXdncpa+3aRcG7CUeYrcDYvZJH9plxFlDUwscVDSTSIDmKhyJFf0pJQCVegKBawXBpMPojQcqZce2Axz1YyVT+8PLUcnjbhkaaGJcGBkTZErJLlJOTt5mwvu/vES37R+nN2zNcfen8TkCiYt4HBzaLLN3aweXPLhL9JO52QkfI+czVGyAyY5Wvzgue4x1NKiLFJubMq0q80BwOzzASSZBc+OCkpolF0pT9jQnSaRmd6DMXYmpVwWeg==",
      "chunk": "J+DPNN86G0bpCZCxkvMA9hkGbXZpe1SMG3EHMVgiSzgG7mhBhVDBXFgqrk2xuMc3OQvNiG04IIdTV2X2M4P7shem+NEVq5VUDpcuojkyDGnrhBOFcx4vvebP67/YddT9GVc4LSq/gR5il5+ZCw7UGWdbVvvDkEAHmTU8cyfiUd4oZ3yCiRb7A3sUA15ujgbtN4B4MQuKkR8tox9rPjqegBSKyuCGxkrHSJKsGDEc0uTbc4Phyp/jmQ6x1vCVwg8LDubD6scqjdY2xtnL90G4wBjVUXI4xT+PsXYjnt34PPUIKVv+jm9MhUa2qFkVMfKRD8P+a9lrVguZlKVoBGkS6g=="
    },
    {
      "id": "5075983119444119104573635125581414482242616456140118286679784099218828781824",
      "c": "5837101828418785818519293080185103053835750262426045612999828445873038386720",
      "l": "8399008305899568428596226483895247242266774424400655428575814000806498815048",
      "r": "15677836484688926074617374322410984007780805374885371617115331671026507510760",
      "proof": "D776FgWAZD8N38z2FADVWUcCnEKSOCmSeRchZMGJhcgIJ9NcCE/ixDArhwikFFeUWZPRfbUXP71Qa1WoWo4YPjACPjvyqfP8WNN/TfPKh+ckEmfmqrH5lCiYlraOvObVE8lzK2uFG6TX8Jc2IhDU1PB1zRpcDpIzs39CtRFO7FEhAuv+gJYiGfzjyvN17DdbpIXbPaMEcODATpQz1nKq6AGQG64hiiCwKiyqqbYUEhVNZIyCbEk/S8O+9KEWrhDtDRxCovXJ7eq7PvK6STdD97kKfyNYFP/kEE7mEokCCcoG21+CXI7J56LPa1pZgLwjNfYiqfUak8+GuEImoaT/DA==",
      "chunk": "BMB2cd6kxhYCuID4wsJPmD9EGPwq+vhB75/lfFiz1DkYrnElw8wvkcIMnfa8+6ocKC5rk8nlVi2SvirUm/cEmxA+Ph8nyKVIaoklEP3zPLkV4s5rYKyurUSFLeAyKkwyLvym6RBqVhpLuL7d+7GrEPPR/Rlk3OJKqz9rSJGcYpkQ3fY2cmgWdS8W0blx67FUM9G29O+7TkFKkG4iNp44TCmM2PWLYvKjh8EM7EK9ERSpT7OxHxOgQjhffBJsPiErHx06ouNkcBkbUM2MtxcxHy7mye6a1cfp2riXosMmOTMdJRudQVuv9dplhElWbks6O90lySVNwRGj4gDqZZfQpg=="
    },
    {
      "id": "16059855640360544758882235600441849218376274993564533319395955290207432427857",
      "c": "7201322401293782949064865260021574879799513313427740739129213566861089239675",
      "l": "13658484447825660739703268575281796410591247458674840848518925013564779484963",
      "r": "15677836484688926074617374322410984007780805374885371617115331671026507510760",
      "proof": "J9U2pndT6sKskAqwSUyY/pPKQoKzX12SWpJ7XtAZyRwnMK4Yji8a3UsNYJ2OJkMla1Vim0O5U/gGgafbxFUWUhNr7xzZbhwfra5RsjbyjRS4Qj34ok1OfZYpNy9XlGL2BUyr7u7Yzy14TaNwYNfTwr3MuqFS6lVc5nEDgyLr9+oimRkMtGkfSXx7OsC4TK4Ai/FGczxyINo3pBi2HvuGaCJLN/8TGSd1ChiZcTV+6v07sNeYHbTH/Pgqy/Pl+KhvFximxKaV2PDo3kehQwuufIhbP/rdSj2ZNqw1YTKCSGMVtcyZq7lVKyCuh21TrFqpafb8vkde78yeSw05ChPCaw==",
      "chunk": "GminPe+x2NF12No//8B75kqwRlQnOTo7SaaeatoSkmInCURTBPtsiBIShK2PAJNMUwE6NBJUO/mdNNGEdMY/LCZv086MTl0rvTRz88Ti5toPYDb19BiuwJsslssxT7iDEQ9XeAHTDDesPckxUwR6WJ8GXgDjkpqAoIdjX8pUtxgvTRvNJ2hiro4AaCj65MhHFS6r7MLlDZqm2tzmVHBBABHvO67kAvkp9T/DDQj2u3tFzxXLqHzvySSvbungOwbSJWbxF1XRP3MW+ZE0olwhwntVjf1znbdWoWdCsUwn64sP52VOzWJf5/5UlXidMjwxqITZ7O01QVbU2lGiahGUag=="
    },
    {
      "id": "13252762074157514286270487659325748751532169593411926367946706098207440340775",
      "c": "16116549952043102455476480125799301831940186684521517217716142577885957145521",
      "l": "6296417443082061011462251526662913276259194271332239677924335406549517603832",
      "r": "15677836484688926074617374322410984007780805374885371617115331671026507510760",
      "proof": "HMA4pupE5qRAIU1ogPfX80Yf6wil/N9/Zx2puu2lBbgdJI+uE2Fa2TtD3+DMELw/24NGPBl5h2jeQVJMjSlz0QGEwutnBOQO3lyXMPFZZuzKWjsI3OnIrvyXgNmziP17CXh9D01ojLuvyRtz7KwPHjPfwos4w3rUhElhP7nxrOMFx52DqLX13a7QPaXVgGoq3eVq44rAw3bWBjPRAYB+VB9DhdYPCf8vIGFli//awOZ3GXDwNSrnqge5aNg48OK9EjWCx1tpyD9dtmB6W5AsI2sSZr0sO3v3xIlSY5TldGkq9BLCgMXYtx/59HQnJ26gKhSbWKHhtk6AVzApZRuLRQ==",
      "chunk": "AjLIubBdWqTkQyHiUw7zRu4BKiDNGCbQ+mkRuCsA7t4kXp77HVUyAqyE+fsxHu4Xc0BJ4pCDyjaptTxhS279XgWbTAGIjN2QcgwHSoI+q3UJlTuWlCc7+SZiwx5lmLGNC6oyS1+XYs9A9CZHSEcp+RNdy0DkWgJHzAamScF6uKYOnLdLy8KpNqr/kIKIopMcGO5uRQd3hmq8kpAGXMOj2RnLl7v0+V+QOl5ruui3NZOoyl7/NhR+JHgi0ZKn0hnNGa2JT9+wPnb88W2b2fGILXjpi9qMBsubxPpBJ3sDEywaUfeVHzu6eg/GG3GjeYJaVUuc/dK3H/XDYrjPzwQ3Fg=="
    },
    {
      "id": "14216312943898601885682343827281797208600602869711895402452384108792628313660",
      "c": "3815897792186360282950310386015931307565231121035094297525766631980870668620",
      "l": "16264905542171253535344992244103168994116491405823445246257095926625924904167",
      "r": "16306540034658527937519729857904132971733787342255536139683266810828483654114",
      "proof": "GgqMwXNGY0jqTr/igxE/XZ7Lh2QKGlvFEsPvtvg6hUckcLE5V0SAgJhS6lpgXkc7A/PsJAEfAViVcbZp5WKYdClFuhIfcbcnV++bnqF53r2wEHp1Rn34+1O7q/Fto5hFEsGg0Xc4LDoO5jt34IP5xHgGgx2JvFuS+pZCSmqOoWYsUJzNWQ+20IX270if3DGWTqTWBvK26LyQFlrtWISuyQFMIAeV8paAS47lR1EhL9PhoEX7/0pW1IFVPwIXcFW3ITxkqwlrZc+dpHRPpFb7HH2e/k999Y5lg/H3Vi2MWVoent78U9gUVOGHXkTFB87YWiQsnkF/MFIg6jakjQO4wA==",
      "chunk": "JyXz3lcSy2TizRj0bkeCTEU6sFpXK5aJ+WxqZoMPt+cmRtADWSAjRrUsHistj9oPovQFrbdng8+NBlm/BTrc6Cnbi0GwHT1OEHRmgn8UpRIwnBgf3pb3H3ycd5trmqfOEmw7FPHK8+Lb+NloDfFq1tFjvyg+l/wtG+aJ6g2k2iMnlt/6Wm9p2YkyC3cWx6+JXJvF88QnI4gRGNYwU/NQfCJa1GaAnGkAbsqWKyI7lWLsYkopeENS0Js5Va4nOYLDAq1Vs+TTBzHvvhomFLnr0x/uPPFkHZWVfgYmxdhEXxIpdEhuOfarICcmAjgEweVfHLaj8hV4q+30+oKxTYXNAA=="
    },
    {
      "id": "21718542602362163495139963209600883655168258672053736991065225730295283541809",
      "c": "17452167942277182864941760796180745297465936623021563608743228549347391103941",
      "l": "4095851329958312523412434236236479687633535992465925262431039210653112499103",
      "r": "7762709040971228762261408643174513635213754872177742736381601890905899109639",
      "proof": "LZwWfwNws9mLimZG/5GarTEQzPv5M9LPy6lzqXU9mU8HtXY0AtOMUN9IHjXGx0J0jGnI2FuT5Yg7LRo+60r3qhL1avgdaHPj5mfqyGUIKGpSrEkEdfQCabgD2Jh3bVO4LYPb8rqLf1wwKSOn313KMgRgMqQ9F7TE8c9QOGXgGYAiICL8+tTnVFaAJDIIb42tU41eaa+TeLdXyVzFoc50giJ9CsXZTjVciwIKE5beVAQ2uUwSIc2UCfqArQjZPEngAkwIohOmasza7hxA8dt7h35f9Tc5EvcHKBUfA2D9hworAt36SFUVRO4M3OV/mYKIMrDcD5/NDTNxj9k1eUI22w==",
      "chunk": "DyidkM7xM0RBEJs7Z7FdGtTsrWcjkpqCfFzhFrKzkzgYveBVl6fhjFZEry6HWHV+Q+4ehgxvO+T2o23IAxT+ZCI9nX+3n5aWsD393XVcIshMZb/vDgABD8E8eX6xmPANLYzvMxeaagSoSpIcRiTldH7iJvbUeBhC+MjjNgclNCQbVmU2tNxqx1jKOnu+LLhUKexGBI08uEJbpisFBhATvR88Gr3MUfQROD+HJuYew8VLzdVbAjaNlVVJqW0/mHLMFX+XYW6atgS2Aj79o5+ZHcm/SBGud/q0+gPzr3iQ2qsmKRXj2ccQAnr/x9kFwpVVeZk63oeCrJRkxTjX/lMdCA=="
    },
    {
      "id": "15988250481960917627760838387279128067274031711666028387021535912271136858808",
      "c": "18932659266003121149839609881973308887914374180437114956299123933059750439028",
      "l": "8451744925267787993129127282968159642280453118080408374354249531564112073214",
      "r": "14899129421848607258668697764042794083202142025779943521467307903721251508553",
      "proof": "CKxTPX4Pit9URdbdIGMMM2f7nC8effZxRDDK9RB8ahQlaZ8NzeuF2pdRVR8sEqjojNlPfjYR0uivuanTDGjBZiWEo+6G5bhen+N3dMx9J4cZ854RfT8LZlT9egDBiVH/FnFn79XVMeWFh+Kaqm/ud23NRUwMFV7ztkapUy3FlxQMmDeTQEab6dyftptxmFODqlMOTyx6H7YhmlOWMGtbsRS/xAal9hmfJX+DTiPYXWVMlteVm75ycOl/gJa0pzNyIAdiGUHHqtET4ktOXvM2nbkUI93UZYbBihT0xrk2SDURDiS6e6YPc7WH5g8LQ86/viLjZy2frB5XFlVpmnfbKw==",
      "chunk": "C+B09YAZPNtFpwK1P8B01zrQky6wpRg68aGE3ceywDQP1oOMX6uy2Q0K3kRrjSGAgxjQaApaflbVzklwD1EpGSyjaJwHSth7lh0PWz+4ZfErF1khbKjBQJnFUCA/6VOuI+27W4jYzMjOyKspOtU/ouO5RDONevLUoDlUEO/XyzoM4Uxk+Iup+va6X7yol1OH3R8mViVGZVNvxVCIO/PZqCGQC6gH6QmkwXzXcEMd//wGLXHP2+JlMT5SOzC/ikbsGYwj7rqlmjC+wSO1CERPYaOB7Pxk9t58rgSZlt6LyBwhUAnzVZTNWFUihJPXEOJoxtCWYnY+IGBPAMN9OMyTzA=="
    }
  ],
  "bannedMember": {
    "commitment": "13824123607973742844359010277010208302611305441296714610318342907015277414637",
    "nullifier": "17918338108772536784593617929514100336447377241018140133534657196640568527286",
    "kemPub": "grVN3uuFz3CcA6RGNOMyXXWZdOHMimVThNxHZeQt9yubsHWnGSDDDkGOOxEFSBmsHreW2wQ+Vww8ghMz52kajaEDNMoIRDU9NIE2ogYok1ecH7jLw/E4AUYUvilpk8HDnjJrBnEQTUFtxLm67UK+tyJ2jgpoTGkzL+W3xUAO3KIbW+edwzy6H5expwbOuESWQwAp6UgpKHITXdBg+yEyk0FQ5FoaYJhvE6JDpgZhIAY+djG9Q5ihOTphzUJW9RSdraeOXXY7i1pg/bcxJvGqKbY+HnlRqiJdnNVB6CVEOCmbHsqy7CUCT+nF/XA/Ekw+0rXGncuGFWJQABuQnjpXGptTWWwXYudwQKcrlRHKBdOl4rCbZ5I3yWqtx0Gyc9sqtkaQKJqinTPA2RAD82lz8lgSUPAuvVppPlMKs6rAf6J0c5Yibxq5teiRKKU2b0RDP7VsT1IzXKU7YFCZErkHyzJxoORgDekdP5gKpMA6EinLQlDPZ/MpQIiG9ER2YMIsrFI63EOAH1SEj7eYdOpXAsILXELAmoYI4+gAUoDB4PREOguVIKglfawAMWwjJ7QCzLmFuHTAYKZkHaN7gmWRFpZhngwsNOY7I7y9U9Bwa3U1Y+oLJeoz1HKaXvDGdEG0v3saHzd22AwCy5FP6vOYhUkr7afHOLOfizrCjOqy8GhprcM3g6E3Eux/Are3hNsnBGsaaGuu2ItsOwXBlrNwP/QW/mw1sTCWbpEirvcSK1pRKmFcP6vPFrViT+W7dEIBtVB4beJjWKu0IjfIgwlGnwyFSoCaWuBwukhooeIjNaEn1egVcxAj4geIVVBXsFmHgqBE1AjKjAhC6ObFqCUgJcCcVzjKywcpQ8AZ9qpp9TG89ozKppmqM0UPCKxo39IH40GDimk4isNZgEqiNwcvWRS8+QmyQnVUvqdoIHWC/VWviVRGG3ddlVBLoBUFvgQCB8Sk3Ix+4QMDVrtE+GYGfesYWTekl6qe6Xt2bozMSfgRZsp/XEHOVacGoxVc88Z3XJauCuSO+OQFZ5K9Q7MQ10gklsUbkke6AYWbn1lynxKSlBZgp7F4idAtXzdO3bstfmMMbnm3zAAasLdprmsJGptxfaUN6NnFuLvOEfYMGAE/F+tluuKzGLt1EjjIbOtrImoXppey41ICrlTBWId+SGg1DmFiiIA5jHg7xwwQeRtVuZgSdoi/MRRAHJsdgYCMAzpr7WGCI5umT/QqAGNhc7KNcBNDUwUBJuwbaim5uqqYTlwQ27tZjlw4cTp0pbcnqamlJkCQKbiGOdVPyHoCjgDLppxsHJMTJitWRyS10jfAn3k4RKU6xCSno2BwLphHl6SmCjZeRrYI5LyM4EekGwpW8QY0e3LEnMF8hIB2xsM4f5St2+oBHguyLjkPJoirBsa6cyfLBTJ98dKb7+FcJVjGpHAb8JWWZZOL7YTMunIWCVAv/vSyy5nIr3kg6RCXJoIorzFY4+ojYNrJRWhRTHprc+CLVGmZ0IkcAGDLcPRM8KlNofmFJmho37NOK3JWyH0WpHGVAI1s7eUMLpKfMOxwFwrIkihVtZC27WK0S0jKybrymHzipTt+x8hoSmS2vahaBsATzzMJvecutNXnCw==",
    "ownerPk": "f99f3a6d92c2dd7a8425d720e33b808d74748e003c167a4f53a6da32ddb7102a",
    "kemField": "3500236024598719909239965522396386177088369099984382517631218563292827043353",
    "join": "AwOuj8LcuuObnIAi4oeXAqwtCWqzkhlnVO3Ip9O471gYQzH3tSjTV92dnEZn5iPieGfzCrph9fKN32LXbEjojhCUQ+RYp3BhXXExZreBuPe34/DDxRQFdJIdv/SGPXBmLeiGYQA3bSWbt+yw0oXj++gFIKX8ZdN8lBydYXxYtEchXB5ykmYYcQnwJ8EcH7bMgXcZNmyqLikcsVT31Xv77iPR1tVKEehpL2mTxkQQMrjfmmhaQSkVAdQWIYnmaqucHg6sWwhO+QZ1ZRxRZOx47XJVG5zzGuFzAazVVG25hjoDjZCrwauomp+ZA8Xco44VkvE6nCeoQS6OunTc2p3bZQ==",
    "claim": "C1ahfl3lpnXAzNrqEBsTrmXoqKjPzBXFPp/QbsGZa10fjEuCJtmmEV96IKwbqlq/18Af5Pj9QeUTNTu8LfbaeB/rSjpwkJGdPyF+aTCCLm735sWvGyufT2/t/efqQ4baFKEW2bbCLKVAEKKdCOR1gR0i3hPxddP55Aex9zK+/J8Kcb8LY5uDqu0X/Hl/AMb1y7/m0qRW7oidlwwN6MByBw0CQFrbnWzpY4oEssu1bo3Ci1RZLFQ51h/2D0Ivz9aBL/rHrftotb0gYZsZwawnri2U/fjFlPwrPzsOVz1c6B4avFhlrxQZVNgGaopBRgmn1JdFShSPX32yG04l4hRq6A==",
    "joinLinkedClaim": "J8lK2+DD/Snw7tVQfXxV2biMmWCwsh0rBxdZHVPYv/oLDQNe1oZePcOhfTj+pAqhB3gw+jXW/XdqO2zM9N9+WgTl0vlp/ug2XPabT4DVqiNMPhLXq++LqO7q6APb9g/oLknHHqZPZcUbeAErdFg3pPNLbeZuIRB8ChCavumikzUkLHN+Lo8YjdOxBfjfaqrDHs27KwLmrWu6FQilTPdCcyJKvdrpAYdeskr1KUsfAX6IcHkWdvDeiCu/QntPzP/YLpmyie9L0LyEAsG6BneUOEfa8iavM1wN7YZ+iiajiGcmCP5286DBCGs5rf2TKjhvq4jJPEBVLjk8i1leWvXUqw=="
  },
  "firstSealClaim": {
    "nullifier": "4081382935119963138480991809828232339712707780159744017807608555121544919188",
    "proof": "BJgaCoAUXHrLYmroBGihoEC4LVxbhVWHzyXAQV8V73oXPzeIquyulFbq48NrH+gwDaPCF1e82sFm7TGBUFs9OAeAu/9+vRHSNByKlkqNwWLdWO6dBfQPD/cLC6aP60hXG9aXM5v0ZbeHS7agzDpvaKTtgqc8INcwHyaU1emZEB0iVJoAsE/qEAfy3HorJMh2ZtCYNt2vrvWfljTxjEKPjA2aFnEuYiQSl4Pt6lbsPFix+DeUhcJ63nFwDsJlROGLLeGnQmFHJ8IVp+e4aJcUx8shBUGKyMDhl83WrM42rjgRjAQSMeg6czmh/hGFgx5doQnj5eudCd6omsFbbZBw2A=="
  },
  "epoch43": {
    "commitment": "2601283299237401677192390578472121836943809543761731753289472406076738244874",
    "joinL": "14040888560953989230951255950489289237866252191580452736012033822593792984911",
    "claimL": "4897369528660325830572516811083431969923879446256019807442798282340481040872",
    "tag": "8685941813396077728734818099550501174262549351761239463922845408834413716466",
    "nullifier": "8583464313529770500201573490697196480790290818569058816183669582772536032761",
    "join": "D4kany/x8yoCnzsZyXUgmTIpJdthhuYFD0IUd/nzsLYP6e1dlMF9TjJlRLuL6gFwEEOrtn+f6UziM+rM4qVu+xJH4UJ1oQEjONcVyu6EEa41OqkQiRHergrGDdh3h1xDGcMZqyRec1C3fP/lIZpIKcK/zx/OVSZIQHYdAo34/MoGeRHLR4t+4mykzmabeORtFtDR97MKk/8cs8QXUfiygBupNbFwGYebE6qHHxiyHDEGsmOD+LPIwSS+dq25/dQdKu/q5Dis+rTnk5YJVk3kuo/Ffez0WMTJSNwqHNtr78sNwowaQ43mmgy0YYbxdDiZ6VFSqZIWFVwntW7P14GSCQ==",
    "joinTail": "KPa1yCV1kJAFDBekEIKJ6Ncs6ACpri65IkUUYs8Wq0wvH7yTFBacVleZC0CA2oA+s4rhjrTNtFBRHj8DfKttxwP9N7MxMAll4f2txS5wR80Tu+wf42OaWf4ZF3F9ekHVDdDbC3FzLcrS/toZ2AZjMxe2FkU0Hf/nx30OLTm5Y5YOC77AK0COAQuBJY38huoA4cuuESBo2TaevFyAG3tDiBpCrbKfwbF1mFK0RKcCDHsQRheVvYmhtBkObXElISVVFcFkQ2gN5DBOU6MR48VPiN+Q2eg4GEda2f/Z3b39CNsHg9XjBp+6R3siR5ggd0jiwZH711sclrIxvLVuPXuxYg==",
    "claim": "A9C7lyNnR6VsCmQF+e0OM+Lxa2PU0Rp/KOhp0bYXaTIcTMrwwopW3SkhAnVOATgg4yI7WLIYBUjbwCgPnDQXpyjWpNob6/bejTEp0yZeCXjfC8v4rpoZ7IeMtwHPAeWILsLNgxasAeoliFlgWSbqSC6JTxgJCuqPtvB1l20fpv8dpX4Tk7orUMcMkfOzljI3M5GNIexPsHE9YAPlHyrjyC+bCSkyBqbDU4rhKyhhD0L4QdwH9To8lz4gb5PQ4zqjIV2cFJjhdFdxf2GjIXnaj/CLU3Yuw7DYvhNfv9N4Dr0K9bdawcFEkCQqtrTXrDbj4tYBgKieqoz5mohVKQeOpw==",
    "oldTail": "JcLc1ojLF/eNISD+1t8JdvOqhuD+DPGXJfZruHRdhLQDs+Z7DhzV/znUo4wozlwfHKN/mqv0Y+4FlPkFKOL02Ru0GIVYmeYS5sd1rigdbaxuD3r2JfkWxpMAB5vWSV7YGZbk0bKk4WhdJ0OWpQQb+bxzRR9vWhQYqzzbjH6NpzoA4qSytehUs85g6YLYIQn70un2Jptu+arhtOkcY6IXlSHkc4+38AHK1rPMmvXs9Rw+G2MKGcJmoRiwImLTR6/zLuq7eRFnDbyuWT/XRFjp1E1hKPgm8GzeziIYGfAtA+0HOq6YjpnUlm2UG//nD+vDUZRG65ONymVFYr3FX7sUWA==",
    "newTail": "E4yfEHgjGrGiwAWyTNaoiNkv26BM31m2C0UYAYiiFooW+8/SRqQYnw+T2+9Q1YYaq9kuIaOeBcynVLtYGibbKAjCPMyo2lDuSa7DZr1gd5PJeEOFZmYTYsYeoJSNtibNLkwuRvb37QI/VIbifH7Oav3mHM0+QiPkmHi/1ug36sonlFJqUECmS/PMFutzzJPKoEmcWZ99hm/sT6qvlZaFwwHT+9xrwEnR8QRYrTMLYX63ELNG3etqGAIjsUblziX4G8ovitep2j+L2T1ggS4g7ZFTmoSpFy3a5yKrJbaR+gYH4v7WzpLc2+XDeKOK54BHOkeYvJKsXW6DdHMY/81Fpg=="
  },
  "claimChunks": [
    "FzjwjIZeX2GaovUesyON2ooFwSrhtthmBQ28Kh5V5XoJCJKrbNvd4HceknhW8t+8nJILkaYpEa/tKmEQHb6IHiFaFF2uvgqTvQ3z4ywRxfs+Z+zpVkg4cMHEzU3EvJJGI+hbGptk1xURepbjugDAt18gpz1UFtD+aD66GLbNw+Esam6jeW0hx2tSQMMOLntGlKmiYUdFsDUI6mEcpgJiFio9rIZGqUQGRDDkeniGjMM7U8W8Vn7nUE0WkS84w3RHJs5xtICJz8GJ1IQhWFcC+3VG02+cHgDziW5fF+Uvk1gXOk0LkLEXOK65xLom7SxSqillHyjSWLAcf24E/mc6Ag==",
    "Cwa7+kbRAiY7Sd+gUCWF8OQZ2z+dTXsAw6pyEu7qUlwnV7hkPC37Gc5MtjLvhqjt1fhWDY+kcDHm5e5JcmAJ5wjZawxESyoYEoZsRDhgD3Sn4tyjZoJBo+4CyBVNllqYENUtmqJ/c0ALvQ57QobnxB84yefyrQDIhruRUZWB2sAVFn8TB8z2YdX1evqvWk/TgFJ854PK60oWB5nGSRYCzRki6AwA9o3lE80DL90R4YfJjWcCXSiZ3SKf2RHhcOBzCH1zYmb1SLdf/2cjNTb0p2enPJ+TGBVFkHX+JftmXuoudwogzhbGiESBnGeHhqku1iqBwWIA7vm0rFE1W9aZzw=="
  ],
  "wrap": {
    "nullifier": "14208674888186656022231357835393210280764646985318959751278623555749893734151",
    "proof": "ID9tVp8UHmbkWTHjdlz1UticJVdmdr0xHZJ202+hWHgsKYFsPjFi5VV+TiBOJoYROen69As1odxTJD526sP0Twq5lzj2AkGOn2l8RhKezn8aIX0TiKGXwYdrRKmNQzU5Jn79UnEXepPq9qb/usNaDHqnI0NWW8wFbUMGJhUrFoYkBJf/7ZIPO86I7GDqVJHJI6I/JTvEi3TZBdZIufvKJw41tNrV29CfQkFD8mh/ihWO0KTYy3F2wYpakr/q406BIeHluEvT3H17qsIaSonasAPkj3f7OgoOyBFAX1PAuiUntAjDgHL6coJNS4o65tGPNGyi6k/TTJK+RspkS0n58Q=="
  },
  "vote": {
    "nullifier": "12361147355396446055208559096151525831827504269548817801258771875024213019301",
    "proof": "HInRIrCKZN5OD0S72DBRr+KinuveuTtFW+KQ8HZe+EknJ+HRYu6C/PIETtNzgzLPt5e/jquE1OXjdb7u6IOXRSXiJduZjK3/mNZ3trOloNOwOQO0BKeedfGgXBP3FUBLH9gLBHK/Of4JzpK+aGi3etDlxBoa/Sbs1zw4mXdmeUQHC08BlsS/YH/fVT71yHjq0bbWDOeBDe/rNWyB0X9dZR3yUkcIovuvOcaA+1D3rXNMdKS49y55r+e5naOGYwkuIjLQB01CG+50b3SIQ++zMotYmsP0ALG4XtUog4cm4CUGewMyfTYGrL/pvSiMoXxM+czMCCdtlZoANMIEpdAq5Q=="
  },
  "competitor": {
    "inputs": [
      "990",
      "13124377761796623248619485611217964140973071684404030944861882239331079112416",
      "1421566182315866512039178183227932180377449768377293526111272021772212560754",
      "10784067647169671216676482612252452548620490350171640392197872294597037966562",
      "13309944645618809996662060256778036562008259151326544355648642869312547178679"
    ],
    "proof": "L0CHzWvIUpSqQ/1AvL40mU4JE5tepXwh7eAL8UIRyuYm7UCI+6iy/Ct/+w9W1MpdWpHCl+vLT+bU5uTWWTWxJBFT9fmGzOU/GONDPj1p6aa3zfNcuYp/GgKxwnilA8s7Cc1SRMCfpKMrGTgEK8Qzfc7S2O7jJpHR8gsS5Hy75QwJ9jStUdWpDTCzDLReTsgUMDPA6o6Y1fwuRE7dcDL2vB6WdHBhaMJXFNuMjn5E3r1QZwfKqKHP+Do48LAEFb0tJ4Qm6bqINJ9mQ59VInBjoegxWBDvKIlA0ZGu6lSB9B4XDGpySWesS9cJniQ7hWHxE430KfR+OG0cU6/4r0YV7g==",
    "chunk": "JO0EHGaoJo4NO1cUuIjDybdgY8nq8hj2S+NoFI59+jwaFbFatEprEJ8Cm73iBu/qu+qGssREusVcQgtibfyoKAsmsVoTyPlnPVoZdcIYOTglCmct73cE+ZhbYhTPOU2BHcuRrjTeboD1t/bNDpzxiDAfjUJhZVmu1cUOtXrr5bgezOUSNIFLYNm/GeBGWUt/drIvg4hrOSv9U36jQSTegRVjz/TYPH4Hk+6i7FvNH0s9mYUtgXgqTJMzvwyUx8AUK+rV3B2Ebp3t99rWfGfUs7mlJ4URzqKNKpiYJbzJJnwsvJfLGPjYs3zaH8cZCmyQFXiGIXTliM0Xzc6/yatTwQ=="
  }
}"#)
    .unwrap()
});
