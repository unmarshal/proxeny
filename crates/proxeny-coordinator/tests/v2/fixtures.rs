use super::*;
pub static VECTORS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../interop/v2/vectors.json")).unwrap()
});
pub static KEYS: LazyLock<Arc<PreparedV2VerifyingKeys>> = LazyLock::new(|| {
    let keys = &VECTORS["vkeys"];
    Arc::new(
        PreparedV2VerifyingKeys::from_snarkjs_values(
            &keys["join_gate"],
            &keys["claim_gate"],
            &keys["ban_chunk_gate"],
            &keys["member_gate"],
        )
        .unwrap(),
    )
});
pub fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn pk(n: u8) -> Ed25519PubKeyBytes {
    Ed25519PubKeyBytes::from_bytes(key(n).verifying_key().to_bytes()).unwrap()
}

pub fn sig(n: u8, v: &Value) -> Ed25519SigBytes {
    use ed25519_dalek::Signer;
    Ed25519SigBytes::from_bytes(key(n).sign(&canonical_json_bytes(v).unwrap()).to_bytes())
}

pub fn indexed(v: &Value) -> IndexedHybridSig {
    let pq = Mldsa65SigningKey::from_seed(&[1; 32]);
    IndexedHybridSig {
        signer_index: 0,
        signature: HybridSignature::new(sig(1, v), pq.sign_value(v, &[0; 32]).unwrap()).unwrap(),
    }
}

pub fn config() -> GenesisConfig {
    let signer =
        HybridPubKey::new(pk(1), Mldsa65SigningKey::from_seed(&[1; 32]).public_key()).unwrap();
    GenesisConfig {
        deployment_id: "slice-test".parse().unwrap(),
        origin: "test-log".into(),
        proof_system: ProofSystem::Bn254Groth16,
        coord_checkpoint_pk: pk(2),
        admin_set: AdminSetConfig::new(
            vec![AdminMember {
                signing: signer,
                admin_kem_pub: XWingPublicKey(Box::new([1; 1216])),
            }],
            1,
            1,
            Sha256Digest::ZERO,
        )
        .unwrap(),
        witnesses: WitnessSetPayload::new(
            vec![WitnessEntry {
                name: "witness".into(),
                pub_key: pk(3),
            }],
            1,
        )
        .unwrap(),
        policy: Policy {
            mod_ban_cap: 2,
            mod_hide_cap: 2,
            mod_mute_cap: 2,
            mod_badge_cap: 2,
            pow_bits_default: 18,
            recovery_lock_secs: 1_209_600,
            open_epoch_lead_secs_min: 1,
            open_epoch_lead_secs_max: 10,
        },
        transport_mode: TransportMode::Tor,
        recovery_root_pk: None,
        initial_epoch: None,
        directory: vec![],
        bans: vec![],
        verifying_key_digests: None,
    }
}

pub fn gateway(seq: u64) -> GatewayConfigPayload {
    GatewayConfigPayload {
        key_id: [7; 8],
        hpke_config: vec![8],
        valid_from_seq: LogSeq::new(seq),
    }
}

pub static PROOFS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../src/v2/service/tests/proofs.json")).unwrap()
});
pub fn fixture() -> GenesisConfig {
    GenesisConfig {
        deployment_id: from_value(VECTORS["inputs"]["deployment"].clone()).unwrap(),
        initial_epoch: Some(Epoch::new(42).unwrap()),
        directory: from_value(VECTORS["keys"]["directoryMembers"].clone()).unwrap(),
        bans: from_value(VECTORS["bans"][2]["entries"].clone()).unwrap(),
        ..config()
    }
}

pub fn root(key: &str) -> Bn254Scalar {
    from_value(VECTORS["keys"][key].clone()).unwrap()
}

pub fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_hex(&proxeny_core::crypto::digest(bytes)).unwrap()
}

pub fn reseed_sig(
    deployment_id: &DeploymentId,
    signed_checkpoint: &str,
    signer_seed: u8,
) -> String {
    let note = tlog::parse_signed_note(signed_checkpoint).unwrap();
    let body = tlog::CheckpointBody::parse_body(&note.body).unwrap();
    let stmt = operator_control_statement(
        deployment_id,
        body.tree_size,
        body.root_hash,
        &json!(["reseed"]),
    );
    sig(signer_seed, &stmt).to_hex()
}

pub fn migration_request(origin: &str) -> Value {
    use proxeny_core::v2::state::{V2ProtocolState, migration_origin_preimage};
    let g = config();
    let old = tlog::CheckpointBody {
        origin: g.origin.clone(),
        tree_size: 0,
        root_hash: tlog::EMPTY_TREE_ROOT,
    };
    let note = tlog::SignedNote {
        body: old.format_body(),
        signatures: vec![
            tlog::sign_checkpoint_ed25519(&g.origin, &key(2), &old),
            tlog::sign_cosignature_v1("witness", &key(3), 120, &old),
        ],
    };
    let record = AuthorityGovRecord {
        nonce: [2; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(8),
            audited_prefix_size: 0,
            audited_prefix_root: old.root_hash,
            migration_reason: "relocation".to_owned().try_into().unwrap(),
        },
    };
    let digest = canonical_json_digest(&record).unwrap();
    let seq = AuthSeq::new(1);
    let kind = record.payload.kind();
    let endorsement = authority_gov_sig_preimage(
        &g.deployment_id,
        kind,
        seq,
        record.expected_auth_seq,
        digest,
    );
    let origin_cert = AdminQuorumCert {
        signatures: vec![indexed(&migration_origin_preimage(&endorsement, origin))],
    };
    let auth = json!([
        "migration",
        authority::quorum(&g.deployment_id, &record),
        origin,
        origin_cert
    ]);
    let leaf = StateLeaf::AuthorityGov {
        header: V2ProtocolState::new(g).unwrap().next_header(),
        auth_seq: seq,
        kind,
        payload_digest: digest,
        nonce: record.nonce,
    };
    json!({
        "leaves":[{"raw_leaf":hex::encode(state_log::encode_state_leaf(&leaf)), "aux_json":auth}],
        "blobs":[{"digest":digest,"payload":hex::encode(canonical_json_bytes(&record).unwrap())}],
        "signed_checkpoint":tlog::format_signed_note(&note)
    })
}
