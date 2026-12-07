use super::*;

#[test]
fn migration_batch_binds_each_handoff_and_expires() {
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let epoch = Epoch::new(1).unwrap();
    open_epoch(&node, epoch, Bn254Scalar::ZERO);
    let wraps = [Handoff {
        key_hash: digest(b"handoff").unwrap(),
        wrapped_board_key: b"migration ciphertext",
    }];
    let issued = 30 * 86_400 + clock().unwrap();
    NOW.set(issued);
    for invalid_time in [issued + 1, issued - 30 * 86_400] {
        let sig = indexed(
            &migration_signing_value(&g.deployment_id, epoch, &wraps, invalid_time).unwrap(),
        );
        rejected(
            node.upload_migration_wraps(epoch, &wraps, invalid_time, &sig),
            400,
            "Invalid migration issue time",
        );
    }
    let signature =
        indexed(&migration_signing_value(&g.deployment_id, epoch, &wraps, issued).unwrap());
    node.upload_migration_wraps(epoch, &wraps, issued, &signature)
        .unwrap();
    let auth = CallerCredential::ReadToken(&[4; 32]);
    let page = || {
        unpack_padded_json_page::<Value>(&node.get_migration_wraps(epoch, 0, auth).unwrap())
            .unwrap()
    };
    assert_eq!(
        page().items,
        vec![serde_json::json!({
            "handoff_key_hash": wraps[0].key_hash, "wrapped_board_key": hex::encode(wraps[0].wrapped_board_key)
        })]
    );
    let cached = node.migration_page(epoch, 0, auth).unwrap();
    let cert = invite(&node, b"independent invite");
    node.claim_invite_at(epoch, code_hash(b"independent invite"), &cert)
        .unwrap();
    assert!(Arc::ptr_eq(
        &cached,
        &node.migration_page(epoch, 0, auth).unwrap()
    ));
    NOW.set(issued + 30 * 86400);
    assert!(page().items.is_empty());
}
