use super::*;
use std::io::{Error, Read as _};

#[test]
fn sidecar_sync_failures_preserve_atomic_publication_order() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let path = n.db_path().with_extension("hwm");
    let mut original = File::open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    NOW.set(135);
    append_admission(&n, 0).unwrap();
    let after = fs::read(&path).unwrap();
    let mut pinned = Vec::new();
    original.read_to_end(&mut pinned).unwrap();
    assert_eq!(pinned, before);
    assert_ne!(before, after);

    let mark = hwm::HighWater::from_note(&n.head_checkpoint().unwrap()).unwrap();
    let target = dir.0.join("snapshot.hwm");
    fs::write(&target, &before).unwrap();
    // A file sync failure must leave the old name intact. A directory sync
    // failure happens after the complete replacement is visible.
    let file_kind = original.metadata().unwrap().file_type();
    let dir_kind = fs::metadata(&dir.0).unwrap().file_type();
    for (fail_on, expected) in [(file_kind, &before), (dir_kind, &after)] {
        let error = mark
            .persist_with_sync(&target, |file| {
                if file.metadata()?.file_type() == fail_on {
                    return Err(Error::other("injected sync failure"));
                }
                file.sync_all()
            })
            .unwrap_err();
        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR.as_u16());
        assert!(matches!(error, ServiceError::Io(e) if e.to_string() == "injected sync failure"));
        assert_eq!(&fs::read(&target).unwrap(), expected);
    }
}

#[test]
fn sidecar_regression_rolls_back_the_append_and_freezes_the_running_node() {
    let dir = Dir::new();
    let n = dir.node(&config());
    let ahead = Dir::new();
    let other = ahead.node(&config());
    append_admission(&other, 0).unwrap();
    NOW.set(135);
    append_admission(&other, 1).unwrap();
    assert_eq!(head(&other).tree_size, 2);
    let floor = fs::read(other.db_path().with_extension("hwm")).unwrap();
    let path = n.db_path().with_extension("hwm");
    fs::write(&path, &floor).unwrap();
    let error = append_admission(&n, 0).unwrap_err();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR.as_u16());
    assert!(matches!(
        error,
        ServiceError::Inconsistent("High-water mark would decrease")
    ));
    let retry = append_admission(&n, 0).unwrap_err();
    assert_eq!(retry.status(), StatusCode::SERVICE_UNAVAILABLE.as_u16());
    assert!(matches!(
        retry,
        ServiceError::Frozen(AppendFreeze::BackupRestore)
    ));
    rejected(
        n.checkpoint_at(1),
        StatusCode::NOT_FOUND.as_u16(),
        "Record not found",
    );
    assert_eq!(n.lock().image.state.tree_size(), 0);
    assert_eq!(fs::read(path).unwrap(), floor);
}

#[test]
fn create_rejects_a_surviving_sidecar_after_database_loss() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let path = n.db_path().to_owned();
    let sidecar = path.with_extension("hwm");
    let floor = fs::read(&sidecar).unwrap();
    drop(n);
    fs::remove_file(path).unwrap();
    let error = V2Node::create(
        &dir.0,
        &V2GenesisDoc::from(&g),
        key(2),
        Arc::clone(&KEYS),
        clock,
    )
    .err()
    .expect("surviving genesis sidecar must prevent a new deployment");
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR.as_u16());
    assert!(matches!(
        error,
        ServiceError::Inconsistent("Existing deployment high-water mark")
    ));
    assert_eq!(fs::read(sidecar).unwrap(), floor);
}
