use super::*;

#[test]
fn secure_initialization_is_exclusive_and_tenant_scoped() {
    let dir = Dir::new();
    let g = config();
    let registry =
        MultiTenantV2Registry::new(dir.0.clone(), (**KEYS).clone(), clock, |_| Ok(key(2)));
    let n = registry.create(&V2GenesisDoc::from(&g), key(2)).unwrap();
    assert!(Arc::ptr_eq(&n, &registry.get(&g.deployment_id).unwrap()));
    assert!(matches!(
        dir.reopen(&g.deployment_id),
        Err(ServiceError::Inconsistent(
            "Database already owned or unavailable"
        ))
    ));
    assert_eq!(head(&n).tree_size, 0);
    assert_eq!(
        fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(n.db_path()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rt = n.lock();
    let db = &rt.db;
    for (setting, expected) in [
        ("synchronous", 2),
        ("foreign_keys", 1),
        ("secure_delete", 1),
    ] {
        assert_eq!(
            db.pragma_query_value(None, setting, |r| r.get::<_, u32>(0))
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        db.pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    let loose: u32 = db
        .query_row(
            "SELECT count(*) FROM pragma_table_list WHERE name LIKE 'v2_%' AND strict!=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(loose, 0);
    drop(rt);
    rejected(
        registry.get(&"../outside".parse().unwrap()),
        StatusCode::BAD_REQUEST.as_u16(),
        "Deployment ID contains a path separator",
    );
    let mut second = config();
    second.deployment_id = "second".parse().unwrap();
    let other = registry
        .create(&V2GenesisDoc::from(&second), key(2))
        .unwrap();
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    assert_eq!(head(&other).tree_size, 0);
    assert_eq!(
        n.get_tile("tile/0/000.p/1").unwrap(),
        head(&n).root_hash.as_bytes()
    );
    let genesis = tlog::CheckpointBody {
        origin: g.origin,
        tree_size: 0,
        root_hash: tlog::EMPTY_TREE_ROOT,
    };
    let line = tlog::sign_cosignature_v1("witness", &key(3), 120, &genesis);
    n.ingest_witness_cosignature(0, line.clone()).unwrap();
    rejected(
        n.ingest_witness_cosignature(0, line),
        StatusCode::BAD_REQUEST.as_u16(),
        "Duplicate witness",
    );
    assert_eq!(n.head_checkpoint().unwrap(), n.flush_checkpoint().unwrap());
}

fn use_legacy_schema(db: &Connection) {
    db.execute_batch(
        "DROP INDEX v2_witnessed;
        ALTER TABLE v2_checkpoints DROP COLUMN witnesses_json;
        ALTER TABLE v2_checkpoints ADD COLUMN created_at INTEGER NOT NULL DEFAULT 120;
        ALTER TABLE v2_meta ADD COLUMN obsolete TEXT;
        ALTER TABLE v2_invites ADD COLUMN claimed_at INTEGER;
        ALTER TABLE v2_wraps ADD COLUMN updated_at INTEGER;
        ALTER TABLE v2_pending_joins ADD COLUMN queued_at INTEGER;
        ALTER TABLE v2_direct_admits ADD COLUMN admission_seq INTEGER;",
    )
    .unwrap();
}

#[test]
fn legacy_storage_rebuilds_public_metadata_and_scrubs_obsolete_bytes() {
    let dir = Dir::new();
    let n = dir.node(&config());
    cosign(&n);
    let checkpoint = n.latest_witnessed_checkpoint().unwrap();
    let path = n.db_path().to_owned();
    drop(n);
    fs::remove_file(path.with_extension("hwm")).unwrap();
    let db = Connection::open(&path).unwrap();
    use_legacy_schema(&db);
    let canary = "obsolete material from the previous schema";
    db.execute("UPDATE v2_meta SET obsolete=?", [canary])
        .unwrap();
    drop(db);
    let wrong = V2Node::open(
        &dir.0,
        &config().deployment_id,
        key(5),
        OpenPolicy::RestoredFromBackup,
        Arc::clone(&KEYS),
        clock,
    );
    let error = wrong
        .err()
        .expect("legacy upgrade must verify the checkpoint signer");
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR.as_u16());
    assert!(matches!(
        error,
        ServiceError::Inconsistent("Checkpoint seed differs from replayed key")
    ));
    assert_eq!(
        Connection::open(&path)
            .unwrap()
            .query_row("SELECT obsolete FROM v2_meta", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        canary
    );
    let n = dir.reopen(&config().deployment_id).unwrap();
    assert_eq!(n.latest_witnessed_checkpoint().unwrap(), checkpoint);
    assert!(path.with_extension("hwm").is_file());
    assert_eq!(
        fs::metadata(path.with_extension("db-wal")).unwrap().len(),
        0
    );
    assert!(
        !fs::read(path)
            .unwrap()
            .windows(canary.len())
            .any(|s| s == canary.as_bytes())
    );
}

#[test]
fn cold_replay_compares_the_authenticated_root_at_the_stored_size() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let mut body = head(&n);
    body.root_hash = digest(b"different tree").unwrap();
    let note = tlog::SignedNote {
        body: body.format_body(),
        signatures: vec![tlog::sign_checkpoint_ed25519(&g.origin, &key(2), &body)],
    };
    n.lock()
        .db
        .execute(
            "UPDATE v2_checkpoints SET root_hash=?,signed_note=? WHERE tree_size=0",
            params![body.root_hash.to_hex(), tlog::format_signed_note(&note)],
        )
        .unwrap();
    drop(n);
    assert!(matches!(
        dir.reopen(&g.deployment_id),
        Err(ServiceError::Inconsistent("Checkpoint differs from replay"))
    ));
}

#[test]
fn cold_replay_rejects_an_extra_unrecognized_signature() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let mut note = n.head_checkpoint().unwrap();
    note.signatures.push(tlog::sign_cosignature_v1(
        "unknown",
        &key(5),
        120,
        &head(&n),
    ));
    n.lock()
        .db
        .execute(
            "UPDATE v2_checkpoints SET signed_note=? WHERE tree_size=0",
            [tlog::format_signed_note(&note)],
        )
        .unwrap();
    drop(n);
    rejected(
        dir.reopen(&g.deployment_id),
        400,
        "Unexpected checkpoint signature",
    );
}

#[test]
fn sidecar_schema_upgrade_preserves_ballots_and_quantizes_existing_deadlines() {
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let path = node.db_path().to_owned();
    drop(node);
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "ALTER TABLE v2_meta DROP COLUMN control_seq;
        UPDATE v2_meta SET last_signed_at=137;
        DROP TABLE v2_direct_admits;
        CREATE TABLE v2_direct_admits(handoff_key_hash TEXT PRIMARY KEY,epoch INTEGER NOT NULL,
            wrapped_board_key BLOB NOT NULL,expires_at INTEGER NOT NULL) STRICT;
        INSERT INTO v2_direct_admits VALUES('key',1,x'01',1037);
        DROP INDEX v2_poll_author;
        ALTER TABLE v2_polls DROP COLUMN persona_pk_hash;
        ALTER TABLE v2_polls ADD COLUMN persona_pk_hash TEXT NOT NULL;
        CREATE INDEX v2_poll_author ON v2_polls(epoch,persona_pk_hash);
        INSERT INTO v2_polls VALUES(1,'poll',NULL,x'02',120,'author');
        INSERT INTO v2_poll_votes VALUES(1,'poll','vote','{}',120);",
    )
    .unwrap();
    drop(db);
    let node = dir.reopen(&g.deployment_id).unwrap();
    let rt = node.lock();
    let values = rt
        .db
        .query_row(
            "SELECT last_signed_at, control_seq, expires_at, persona_pk_hash
        FROM v2_meta, v2_direct_admits, v2_polls JOIN v2_poll_votes ON object_id=poll_id",
            [],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(values, (120, 0, 1080, "author".to_owned()));
    rt.db
        .execute("UPDATE v2_polls SET persona_pk_hash=NULL", [])
        .unwrap();
    let error = rt
        .db
        .execute("UPDATE v2_direct_admits SET expires_at=1037", [])
        .unwrap_err();
    assert!(
        matches!(error, rusqlite::Error::SqliteFailure(code, Some(message))
        if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK &&
           message == "CHECK constraint failed: expires_at % 60 = 0")
    );
    let violations: usize = rt
        .db
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0);
}

#[test]
fn legacy_upgrade_preserves_the_root_of_a_checkpoint_beyond_the_retained_log() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    let floor = head(&n);
    let path = n.db_path().to_owned();
    drop(n);
    fs::remove_file(path.with_extension("hwm")).unwrap();
    let db = Connection::open(path).unwrap();
    use_legacy_schema(&db);
    db.execute("DELETE FROM v2_state_log", []).unwrap();
    drop(db);

    let n = dir.reopen(&g.deployment_id).unwrap();
    let error = n.flush_checkpoint().unwrap_err();
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE.as_u16());
    assert!(matches!(
        error,
        ServiceError::Frozen(AppendFreeze::BackupRestore)
    ));
    let saved: Vec<(String, String)> = n
        .lock()
        .db
        .prepare("SELECT tree_size, root_hash FROM v2_restore_floors")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        saved,
        [(floor.tree_size.to_string(), floor.root_hash.to_hex())]
    );
}
