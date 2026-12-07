use super::*;

#[test]
fn expired_handoffs_are_erased_at_the_exclusive_deadline() {
    let dir = Dir::new();
    let node = dir.node(&config());
    NOW.set(179);
    let invite = invite(&node, b"code");
    node.claim_invite_at(Epoch::new(1).unwrap(), code_hash(b"code"), &invite)
        .unwrap();
    let qr = cert(AdmissionCode::DirectQr, "7");
    let wrap = Handoff {
        key_hash: digest(b"handoff").unwrap(),
        wrapped_board_key: b"encrypted key",
    };
    let signature = indexed(
        &wrap
            .direct_signing_value(&config().deployment_id, &qr)
            .unwrap(),
    );
    node.direct_admit(&qr, &wrap, &signature).unwrap();
    assert!(wal_contains(&node, wrap.wrapped_board_key));
    NOW.set(1079);
    assert_eq!(
        node.direct_admit_at(qr.e_mint, wrap.key_hash).unwrap(),
        wrap.wrapped_board_key
    );
    NOW.set(1080);
    node.run_scheduled_tick().unwrap();
    assert!(!wal_contains(&node, wrap.wrapped_board_key));
    rejected(
        node.direct_admit_at(qr.e_mint, wrap.key_hash),
        404,
        "Record not found",
    );
    rejected(
        node.claim_invite_at(Epoch::new(1).unwrap(), code_hash(b"code"), &invite),
        410,
        "Invite wrap expired or acknowledged",
    );
    assert_eq!(
        node.lock()
            .db
            .query_row("SELECT count(wrapped_board_key) FROM v2_invites", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
}

#[test]
fn activation_erases_expired_unclaimed_invites_and_stale_pending_joins() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let one = Epoch::new(1).unwrap();
    open_epoch(&n, one, Bn254Scalar::ZERO);
    let code = b"expires at epoch three";
    let cert = invite(&n, code);
    assert!(wal_contains(&n, b"opaque invite wrap"));
    open_epoch(&n, Epoch::new(2).unwrap(), Bn254Scalar::ZERO);
    n.lock()
        .db
        .execute("INSERT INTO v2_pending_joins VALUES(2,'1','1','{}')", [])
        .unwrap();
    open_epoch(&n, Epoch::new(3).unwrap(), Bn254Scalar::ZERO);
    assert!(!wal_contains(&n, b"opaque invite wrap"));
    {
        let rt = n.lock();
        let (state, count): (String, usize) = rt
            .db
            .query_row(
                "SELECT claim_state,(SELECT count(*) FROM v2_pending_joins) FROM v2_invites",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "erased");
        assert_eq!(count, 0);
    }
    assert_eq!(
        fs::metadata(n.db_path().with_extension("db-wal"))
            .unwrap()
            .len(),
        0
    );
    rejected(
        n.claim_invite_at(Epoch::new(3).unwrap(), code_hash(code), &cert),
        StatusCode::GONE.as_u16(),
        "Invite wrap expired or acknowledged",
    );
}

#[test]
fn committed_erasure_retries_wal_scrub_after_a_reader_releases_its_snapshot() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let secret = b"ack while reader holds snapshot";
    let cert = invite(&n, secret);
    n.claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &cert)
        .unwrap();
    let reader = Connection::open(n.db_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT wrapped_board_key FROM v2_invites")
        .unwrap();
    let started = std::time::Instant::now();
    n.ack_invite_at(
        Epoch::new(1).unwrap(),
        code_hash(secret),
        cert.directory_id_hash,
        canonical_json_digest(&cert).unwrap(),
    )
    .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(n.wal_scrub_pending());
    assert_eq!(
        n.lock()
            .db
            .pragma_query_value(None, "busy_timeout", |row| row.get::<_, u64>(0))
            .unwrap(),
        5000
    );
    invite(&n, b"new invite while scrub pending");
    n.set_freeze(AppendFreeze::WitnessTransition).unwrap();
    n.run_scheduled_tick().unwrap();
    assert!(n.wal_scrub_pending());
    reader.execute_batch("COMMIT").unwrap();
    n.run_scheduled_tick().unwrap();
    assert!(!n.wal_scrub_pending());
    assert_eq!(
        fs::metadata(n.db_path().with_extension("db-wal"))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn ack_and_expiry_erase_claims_during_either_freeze() {
    for reason in [AppendFreeze::WitnessTransition, AppendFreeze::BackupRestore] {
        let dir = Dir::new();
        let node = dir.node(&config());
        let epoch = Epoch::new(1).unwrap();
        let ack = invite(&node, b"ack");
        node.claim_invite_at(epoch, code_hash(b"ack"), &ack)
            .unwrap();
        // Each admission needs a distinct directory identity.
        let second = invite(&node, b"expire");
        let second = cert(second.code_hash_or_zero, "6");
        node.claim_invite_at(epoch, code_hash(b"expire"), &second)
            .unwrap();
        node.set_freeze(reason).unwrap();
        node.ack_invite_at(
            epoch,
            code_hash(b"ack"),
            ack.directory_id_hash,
            canonical_json_digest(&ack).unwrap(),
        )
        .unwrap();
        NOW.set(clock().unwrap() + 960);
        node.run_scheduled_tick().unwrap();
        let remaining: usize = node
            .lock()
            .db
            .query_row(
                "SELECT count(wrapped_board_key) FROM v2_invites",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
        assert!(!node.wal_scrub_pending());
    }
}
