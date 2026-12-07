use super::*;

#[test]
fn reseed_requires_the_witnessed_root_and_replays_missing_leaves() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    let raw = n.get_tile("tile/data/000.p/1").unwrap();
    let blob = canonical_json_digest(&certificate(0)).unwrap();
    let blobs = vec![(blob, n.get_blob(&blob).unwrap())];
    let single = n.head_checkpoint().unwrap();
    cosign(&n);
    let signed = n.head_checkpoint().unwrap();
    assert!(
        n.ingest_witness_cosignature(1, signed.signatures[1].clone())
            .is_err()
    );
    n.lock().db.execute_batch("DELETE FROM v2_state_log; DELETE FROM v2_blobs; DELETE FROM v2_checkpoints WHERE tree_size=1;").unwrap();
    drop(n);
    let n = dir.reopen(&g.deployment_id).unwrap();
    assert_eq!(n.freeze(), AppendFreeze::BackupRestore);
    assert_eq!(
        n.set_freeze(AppendFreeze::Active).unwrap_err().status(),
        503
    );
    let leaves = [RetainedLeaf {
        raw_leaf: raw,
        aux_json: None,
    }];
    assert!(n.reseed(&leaves, &blobs, &single).is_err());
    assert_eq!(head(&n).tree_size, 0);
    n.reseed(&leaves, &blobs, &signed).unwrap();
    assert_eq!(n.freeze(), AppendFreeze::Active);
    drop(n);
    let n = dir.reopen(&g.deployment_id).unwrap();
    assert_eq!(n.head_checkpoint().unwrap(), signed);
    n.lock()
        .db
        .execute("UPDATE v2_state_log SET leaf_hash='corrupt'", [])
        .unwrap();
    drop(n);
    assert!(dir.reopen(&g.deployment_id).is_err());
}
