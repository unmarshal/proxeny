use super::*;

#[test]
fn historical_cosign_uses_the_witness_set_at_signature_time() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let genesis = head(&n);
    let record = AuthorityGovRecord {
        nonce: [1; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetWitnesses {
            new_witnesses: WitnessSetPayload::new(
                vec![WitnessEntry {
                    name: "replacement".into(),
                    pub_key: pk(4),
                }],
                1,
            )
            .unwrap(),
            freeze_tree_size: 0,
            prev_checkpoint_root: genesis.root_hash,
        },
    };
    n.submit_governance(&record, GovAuthorization::Quorum(&quorum(&n, &record)))
        .unwrap();
    let head = head(&n);
    rejected(
        n.ingest_witness_cosignature(
            0,
            tlog::sign_cosignature_v1("replacement", &key(4), 120, &genesis),
        ),
        StatusCode::BAD_REQUEST.as_u16(),
        "Unknown witness",
    );
    n.ingest_witness_cosignature(
        0,
        tlog::sign_cosignature_v1("witness", &key(3), 120, &genesis),
    )
    .unwrap();
    assert_eq!(
        n.latest_witnessed_checkpoint().unwrap(),
        n.checkpoint_at(0).unwrap()
    );
    assert!(n.bootstrap_bundle().unwrap().governance.is_empty());
    n.ingest_witness_cosignature(
        1,
        tlog::sign_cosignature_v1("replacement", &key(4), 120, &head),
    )
    .unwrap();
    assert_eq!(n.bootstrap_bundle().unwrap().governance.len(), 1);
    assert_eq!(
        n.latest_witnessed_checkpoint().unwrap(),
        n.head_checkpoint().unwrap()
    );
}

#[test]
fn zero_threshold_serves_the_latest_signed_head_and_filters_bootstrap() {
    let dir = Dir::new();
    let mut g = config();
    g.witnesses = WitnessSetPayload::new(vec![], 0).unwrap();
    let n = dir.node(&g);
    assert_eq!(
        n.latest_witnessed_checkpoint().unwrap(),
        n.checkpoint_at(0).unwrap()
    );
    let record = AuthorityGovRecord {
        nonce: [1; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetPolicy(g.policy.clone()),
    };
    n.submit_governance(&record, GovAuthorization::Quorum(&quorum(&n, &record)))
        .unwrap();
    let bundle = n.bootstrap_bundle().unwrap();
    assert_eq!(bundle.signed_checkpoint, n.checkpoint_at(1).unwrap());
    // Bootstrap includes all auth_seq-advancing AuthorityGov leaves so checkpoint
    // authority replay never hits an auth_seq gap across SetPolicy/OpenEpoch.
    assert_eq!(bundle.governance.len(), 1);

    let after_policy = head(&n);
    let rotate = AuthorityGovRecord {
        nonce: [2; 16],
        expected_auth_seq: AuthSeq::new(1),
        payload: AuthorityGovPayload::SetWitnesses {
            new_witnesses: WitnessSetPayload::new(
                vec![WitnessEntry {
                    name: "replacement".into(),
                    pub_key: pk(4),
                }],
                0,
            )
            .unwrap(),
            freeze_tree_size: after_policy.tree_size,
            prev_checkpoint_root: after_policy.root_hash,
        },
    };
    n.submit_governance(&rotate, GovAuthorization::Quorum(&quorum(&n, &rotate)))
        .unwrap();
    let rotated_bundle = n.bootstrap_bundle().unwrap();
    assert_eq!(rotated_bundle.governance.len(), 2);
    let decoded = rotated_bundle
        .governance
        .iter()
        .map(|item| {
            (
                state_log::decode_state_leaf(&item.leaf.raw_leaf).unwrap(),
                item.payload.as_slice(),
                item.leaf.aux_json.as_ref().expect("bootstrap aux json"),
            )
        })
        .collect::<Vec<_>>();
    let steps = decoded
        .iter()
        .map(
            |(leaf, raw_payload, aux)| proxeny_core::v2::state::BootstrapAuthorityRecord {
                leaf,
                raw_payload,
                aux,
            },
        )
        .collect::<Vec<_>>();
    let authority = V2ProtocolState::new(g)
        .unwrap()
        .bootstrap_checkpoint_authority(&steps)
        .unwrap()
        .expect("bootstrap authority should advance across SetPolicy");
    assert_eq!(authority.witnesses.witnesses().len(), 1);
    assert_eq!(authority.witnesses.witnesses()[0].name, "replacement");
}

#[test]
fn bootstrap_authority_advances_across_open_epoch_and_revoke_ban() {
    use crate::v2::service::tests::epoch::open_lead;
    let dir = Dir::new();
    let mut g = config();
    g.witnesses = WitnessSetPayload::new(vec![], 0).unwrap();
    g.bans = vec![BanEntry {
        tag_nonce: Bn254Scalar::from_decimal("1").unwrap(),
        banned_tag: Bn254Scalar::from_decimal("12345").unwrap(),
    }];
    let n = dir.node(&g);
    let base = Bn254Scalar::from_decimal("0").unwrap();
    open_lead(&n, Epoch::new(1).unwrap(), base);
    let revoke = AuthorityGovRecord {
        nonce: [9; 16],
        expected_auth_seq: AuthSeq::new(1),
        payload: AuthorityGovPayload::RevokeBan {
            target_ban_id: 0,
            reason: "cleared".to_owned().try_into().unwrap(),
        },
    };
    n.submit_governance(&revoke, GovAuthorization::Quorum(&quorum(&n, &revoke)))
        .unwrap();
    let after_revoke = head(&n);
    let rotate = AuthorityGovRecord {
        nonce: [10; 16],
        expected_auth_seq: AuthSeq::new(2),
        payload: AuthorityGovPayload::SetWitnesses {
            new_witnesses: WitnessSetPayload::new(
                vec![WitnessEntry {
                    name: "after-open-and-revoke".into(),
                    pub_key: pk(5),
                }],
                0,
            )
            .unwrap(),
            freeze_tree_size: after_revoke.tree_size,
            prev_checkpoint_root: after_revoke.root_hash,
        },
    };
    n.submit_governance(&rotate, GovAuthorization::Quorum(&quorum(&n, &rotate)))
        .unwrap();
    let bundle = n.bootstrap_bundle().unwrap();
    assert_eq!(bundle.governance.len(), 3);
    let decoded = bundle
        .governance
        .iter()
        .map(|item| {
            (
                state_log::decode_state_leaf(&item.leaf.raw_leaf).unwrap(),
                item.payload.as_slice(),
                item.leaf.aux_json.as_ref().expect("bootstrap aux json"),
            )
        })
        .collect::<Vec<_>>();
    let steps = decoded
        .iter()
        .map(
            |(leaf, raw_payload, aux)| proxeny_core::v2::state::BootstrapAuthorityRecord {
                leaf,
                raw_payload,
                aux,
            },
        )
        .collect::<Vec<_>>();
    let authority = V2ProtocolState::new(g)
        .unwrap()
        .bootstrap_checkpoint_authority(&steps)
        .unwrap()
        .expect("bootstrap authority should advance across OpenEpoch and RevokeBan");
    assert_eq!(authority.witnesses.witnesses().len(), 1);
    assert_eq!(
        authority.witnesses.witnesses()[0].name,
        "after-open-and-revoke"
    );
}

#[test]
fn freeze_authorizes_the_published_checkpoint_while_an_append_is_batched() {
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let published = head(&node);
    append_admission(&node, 0).unwrap();
    assert_eq!(head(&node), published);
    let op = serde_json::json!([
        "proxeny-operator-control-v2",
        g.deployment_id,
        published.tree_size.to_string(),
        published.root_hash,
        ["freeze", "witness_transition", "0"]
    ]);
    node.operator_control(&OperatorAction::FreezeWitnessTransition, sig(2, &op))
        .unwrap();
    assert_eq!(head(&node).tree_size, published.tree_size + 1);
}
