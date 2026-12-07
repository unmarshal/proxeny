use super::*;

#[test]
fn panic_and_sql_errors_publish_neither_leaf_nor_blob() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<()> = n.write(|w| {
            w.freeze(AppendFreeze::WitnessTransition)?;
            panic!("interrupt before commit")
        });
    }));
    assert!(unwind.is_err());
    assert_eq!(n.freeze(), AppendFreeze::Active);
    NOW.set(135);
    n.lock().db.execute_batch("CREATE TRIGGER abort_append BEFORE INSERT ON v2_checkpoints BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(append_admission(&n, 0).is_err());
    assert_eq!(head(&n).tree_size, 0);
    assert!(
        n.get_blob(&canonical_json_digest(&certificate(0)).unwrap())
            .is_err()
    );
    n.lock()
        .db
        .execute_batch("DROP TRIGGER abort_append")
        .unwrap();
    append_admission(&n, 0).unwrap();
    drop(n);
    assert_eq!(
        head(&dir.reopen(&config().deployment_id).unwrap()).tree_size,
        1
    );
}
