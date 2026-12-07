use super::*;

#[test]
fn fresh_host_import_requires_witnessed_prefix_and_local_migration_key() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    append_admission(&n, 0).unwrap();
    NOW.set(135);
    let unsigned = n.head_checkpoint().unwrap();
    cosign(&n);
    let previous = n.latest_witnessed_checkpoint().unwrap();
    let prefix = head(&n);
    let record = AuthorityGovRecord {
        nonce: [2; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(8),
            audited_prefix_size: prefix.tree_size,
            audited_prefix_root: prefix.root_hash,
            migration_reason: "relocation".to_owned().try_into().unwrap(),
        },
    };
    let cert = quorum(&n, &record);
    let endorsement = authority_gov_sig_preimage(
        &g.deployment_id,
        record.payload.kind(),
        AuthSeq::new(1),
        record.expected_auth_seq,
        canonical_json_digest(&record).unwrap(),
    );
    let origin_cert = AdminQuorumCert {
        signatures: vec![indexed(&migration_origin_preimage(&endorsement, "new-log"))],
    };
    let auth = GovAuthorization::Migration {
        cert: &cert,
        origin: "new-log",
        origin_cert: &origin_cert,
    };
    n.submit_governance(&record, auth).unwrap();
    assert_eq!(n.freeze(), AppendFreeze::BackupRestore);
    let data = n.get_tile("tile/data/000.p/2").unwrap();
    let mut leaves = Vec::new();
    for leaf in state_log::parse_data_tile(&data).unwrap() {
        let aux = n
            .lock()
            .db
            .query_row(
                "SELECT aux_json FROM v2_state_log WHERE log_seq=?",
                [leaf.header().log_seq.get()],
                |r| r.get::<_, Option<String>>(0),
            )
            .unwrap();
        leaves.push(RetainedLeaf {
            raw_leaf: state_log::encode_state_leaf(&leaf),
            aux_json: aux.map(|s| serde_json::from_str(&s).unwrap()),
        });
    }
    let blobs = [
        canonical_json_digest(&certificate(0)).unwrap(),
        canonical_json_digest(&record).unwrap(),
    ]
    .map(|d| (d, n.get_blob(&d).unwrap()));
    let backup = Dir::new();
    let doc = V2GenesisDoc::from(&g);
    let restored =
        V2Node::create_for_migration_import(&backup.0, &doc, key(8), Arc::clone(&KEYS), clock)
            .unwrap();
    assert!(restored.reseed(&leaves, &blobs, &unsigned).is_err());
    assert!(restored.reseed(&leaves[..1], &blobs, &previous).is_err());
    assert!(restored.head_checkpoint().is_err());
    restored.reseed(&leaves, &blobs, &previous).unwrap();
    assert_eq!(restored.freeze(), AppendFreeze::Active);
    assert_eq!(restored.checkpoint_at(1).unwrap(), previous);
    drop(restored);
    assert!(backup.reopen(&g.deployment_id).is_err());
    let reopened = V2Node::open(
        &backup.0,
        &g.deployment_id,
        key(8),
        OpenPolicy::Normal,
        Arc::clone(&KEYS),
        clock,
    )
    .unwrap();
    assert_eq!(head(&reopened).origin, "new-log");
    assert_eq!(head(&reopened).tree_size, 2);
}
