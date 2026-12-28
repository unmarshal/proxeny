use super::*;

pub(super) fn config() -> GenesisConfig {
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
