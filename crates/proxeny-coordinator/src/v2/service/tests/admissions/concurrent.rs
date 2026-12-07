use super::*;

#[test]
fn concurrent_claims_and_restored_suffix_consume_one_invite() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let secret = b"test code";
    let first = invite(&n, secret);
    let second = cert(first.code_hash_or_zero, "6");
    let barrier = std::sync::Barrier::new(2);
    let successes = std::thread::scope(|scope| {
        let calls = [&first, &second].map(|c| {
            scope.spawn(|| {
                barrier.wait();
                n.claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), c)
            })
        });
        calls
            .map(|c| c.join().unwrap())
            .into_iter()
            .filter(Result::is_ok)
            .count()
    });
    assert_eq!(successes, 1);
    NOW.set(135);
    assert_eq!(head(&n).tree_size, 1);
    cosign(&n);
    let note = n.head_checkpoint().unwrap();
    let raw = n.get_tile("tile/data/000.p/1").unwrap();
    let StateLeaf::Admission { cert_digest, .. } = state_log::decode_state_leaf(&raw).unwrap()
    else {
        panic!("expected admission");
    };
    let blobs = [(cert_digest, n.get_blob(&cert_digest).unwrap())];
    let leaves = [RetainedLeaf {
        raw_leaf: raw,
        aux_json: None,
    }];
    let backup = Dir::new();
    let restored = backup.node(&g);
    invite(&restored, secret);
    restored.set_freeze(AppendFreeze::BackupRestore).unwrap();
    restored.reseed(&leaves, &blobs, &note).unwrap();
    assert!(
        restored
            .claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &first)
            .is_err()
    );
    assert!(
        restored
            .claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &second)
            .is_err()
    );
    assert_eq!(head(&restored).tree_size, 1);
}
