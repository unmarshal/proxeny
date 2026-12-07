use super::*;

fn open(dir: &Dir, policy: OpenPolicy) -> V2Node {
    V2Node::open(
        &dir.0,
        &config().deployment_id,
        key(2),
        policy,
        Arc::clone(&KEYS),
        clock,
    )
    .unwrap()
}

#[test]
fn whole_database_rollback_preserves_the_external_floor() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let path = n.db_path().to_owned();
    let sidecar = path.with_extension("hwm");
    let genesis = fs::read(&sidecar).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&genesis).unwrap()["tree_size"],
        0
    );
    let backup = dir.0.join("snapshot");
    n.lock()
        .db
        .execute("VACUUM INTO ?", [backup.to_str().unwrap()])
        .unwrap();
    cosign(&n);
    let old = n.latest_witnessed_checkpoint().unwrap();
    append_admission(&n, 0).unwrap();
    NOW.set(134);
    assert_eq!(n.flush_checkpoint().unwrap(), old);
    assert_eq!(fs::read(&sidecar).unwrap(), genesis);
    NOW.set(135);
    assert_eq!(head(&n).tree_size, 1);
    assert_eq!(n.latest_witnessed_checkpoint().unwrap(), old);
    let high = fs::read(&sidecar).unwrap();
    assert_ne!(high, genesis);
    drop(n);
    fs::copy(backup, path).unwrap();
    let n = open(&dir, OpenPolicy::Normal);
    assert_eq!(n.freeze(), AppendFreeze::BackupRestore);
    assert!(matches!(
        n.flush_checkpoint(),
        Err(ServiceError::Frozen(AppendFreeze::BackupRestore))
    ));
    assert!(matches!(
        append_admission(&n, 1),
        Err(ServiceError::Frozen(AppendFreeze::BackupRestore))
    ));
    rejected(
        n.reseed(&[], &[], &old),
        400,
        "Reseed conflicts with high-water mark",
    );
    assert_eq!(fs::read(sidecar).unwrap(), high);
    drop(n);
    assert_eq!(
        open(&dir, OpenPolicy::Normal).freeze(),
        AppendFreeze::BackupRestore
    );
}

#[test]
fn conflicting_witness_floor_refuses_startup_without_poisoning_database() {
    let dir = Dir::new();
    let n = dir.node(&config());
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    cosign(&n);
    append_admission(&n, 1).unwrap();
    let path = n.db_path().to_owned();
    drop(n);
    let Err(err) = V2Node::open(
        &dir.0,
        &config().deployment_id,
        key(2),
        OpenPolicy::WitnessFloor {
            tree_size: 1,
            root_hash: Sha256Digest::ZERO,
        },
        Arc::clone(&KEYS),
        clock,
    ) else {
        panic!("conflicting witness floor must fail open");
    };
    assert!(
        matches!(
            err,
            ServiceError::Inconsistent("Witness floor conflicts with local log root")
        ),
        "unexpected error: {err}"
    );
    let db = Connection::open(path).unwrap();
    let count: u64 = db
        .query_row("SELECT count(*) FROM v2_restore_floors", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(db);
    assert_eq!(
        open(&dir, OpenPolicy::Normal).freeze(),
        AppendFreeze::Active
    );
}

#[test]
fn future_witness_floor_survives_reopen_and_blocks_short_reseed() {
    let dir = Dir::new();
    let n = dir.node(&config());
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    cosign(&n);
    let old = n.latest_witnessed_checkpoint().unwrap();
    assert_eq!(
        tlog::CheckpointBody::parse_body(&old.body)
            .unwrap()
            .tree_size,
        1
    );
    let backup = dir.0.join("backup.db");
    n.lock()
        .db
        .execute("VACUUM INTO ?", [backup.to_str().unwrap()])
        .unwrap();
    append_admission(&n, 1).unwrap();
    NOW.set(150);
    n.flush_checkpoint().unwrap();
    cosign(&n);
    let head_note = n.latest_witnessed_checkpoint().unwrap();
    let head = tlog::CheckpointBody::parse_body(&head_note.body).unwrap();
    assert_eq!(head.tree_size, 2);
    let path = n.db_path().to_owned();
    drop(n);
    fs::remove_file(path.with_extension("hwm")).unwrap();
    fs::copy(backup, path).unwrap();
    let policy = OpenPolicy::WitnessFloor {
        tree_size: head.tree_size,
        root_hash: head.root_hash,
    };
    assert_eq!(open(&dir, policy).freeze(), AppendFreeze::BackupRestore);
    let n = open(&dir, OpenPolicy::Normal);
    assert_eq!(n.freeze(), AppendFreeze::BackupRestore);
    rejected(
        n.reseed(&[], &[], &old),
        StatusCode::BAD_REQUEST.as_u16(),
        "Reseed below required checkpoint",
    );
}

#[test]
fn explicit_restore_requires_reseed_even_at_an_identical_head() {
    let dir = Dir::new();
    let n = dir.node(&config());
    cosign(&n);
    let note = n.latest_witnessed_checkpoint().unwrap();
    drop(n);
    let n = open(&dir, OpenPolicy::RestoredFromBackup);
    assert!(matches!(
        n.flush_checkpoint(),
        Err(ServiceError::Frozen(AppendFreeze::BackupRestore))
    ));
    n.reseed(&[], &[], &note).unwrap();
    assert_eq!(n.freeze(), AppendFreeze::Active);
    drop(n);
    assert_eq!(
        open(&dir, OpenPolicy::Normal).freeze(),
        AppendFreeze::Active
    );
}

#[test]
fn same_size_database_fork_freezes_without_replacing_sidecar() {
    let dir = Dir::new();
    let fork = Dir::new();
    let n = dir.node(&config());
    let other = fork.node(&config());
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    append_admission(&other, 1).unwrap();
    let path = n.db_path().to_owned();
    let fork_path = other.db_path().to_owned();
    let hwm = path.with_extension("hwm");
    let expected = fs::read(&hwm).unwrap();
    drop((n, other));
    fs::copy(fork_path, path).unwrap();
    assert_eq!(
        open(&dir, OpenPolicy::Normal).freeze(),
        AppendFreeze::BackupRestore
    );
    assert_eq!(fs::read(hwm).unwrap(), expected);
}

#[test]
fn scheduled_tick_flushes_at_fifteen_seconds_and_skips_empty_seals() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let epoch = Epoch::new(1).unwrap();
    open_epoch(&n, epoch, Bn254Scalar::ZERO);
    let size = head(&n).tree_size + 1;
    let signed_at = clock().unwrap();
    append_admission(&n, 0).unwrap();
    NOW.set(signed_at + 14);
    n.run_scheduled_tick().unwrap();
    rejected(n.checkpoint_at(size), 404, "Record not found");
    NOW.set(signed_at + 15);
    n.run_scheduled_tick().unwrap();
    assert_eq!(
        tlog::CheckpointBody::parse_body(&n.checkpoint_at(size).unwrap().body)
            .unwrap()
            .tree_size,
        size
    );
    NOW.set(signed_at + 300);
    n.run_scheduled_tick().unwrap();
    assert_eq!(n.lock().image.state.tree_size(), size);
}
