use super::*;

pub(super) fn upload_member(node: &V2Node, epoch: Epoch, seq: LogSeq) -> WrapBatchBlob {
    let record = WrapRecord {
        epoch,
        claim_seq: seq,
        kem_pub_field: root("kemPubField"),
        wrapper_role: WrapperRole::Member,
        xwing_ct: XWingCiphertext(Box::new([0; 1120])),
        aead_nonce: [0; 12],
        wrapped_board_key: [0; 48],
    };
    let batch = WrapBatchBlob {
        epoch,
        records: vec![record],
        auth: WrapBatchAuth::Member {
            batch_slot: 0,
            merkle_root_e: root("commitmentRoot"),
            nullifier: serde_json::from_value(PROOFS["wrap"]["nullifier"].clone()).unwrap(),
            semaphore_proof: Box::new(
                serde_json::from_value(PROOFS["wrap"]["proof"].clone()).unwrap(),
            ),
        },
    };
    let raw = canonical_json_bytes(&batch).unwrap();
    let head = node.head_checkpoint().unwrap();
    assert_eq!(
        node.upload_wrap_batch(epoch, &raw, &head, TOKEN).unwrap(),
        vec![WrapSlotOutcome::Inserted]
    );
    batch
}

pub(super) fn override_and_delete(node: &V2Node, mut batch: WrapBatchBlob) {
    let epoch = batch.epoch;
    let note = node.head_checkpoint().unwrap();
    assert!(
        node.upload_wrap_batch(epoch, &canonical_json_bytes(&batch).unwrap(), &note, TOKEN)
            .is_err()
    );
    batch.records[0].wrapper_role = WrapperRole::Admin;
    let auth_seq = node.lock().image.state.auth_seq();
    let nonce = [5; 16];
    let id = fixture_config().deployment_id;
    let msg = admin_wrap_batch_sig_preimage(
        &id,
        epoch,
        auth_seq,
        &nonce,
        &batch.records_digest().unwrap(),
    );
    batch.auth = WrapBatchAuth::Admin {
        signer: indexed(&msg),
        auth_seq,
        batch_nonce: nonce,
    };
    let raw = canonical_json_bytes(&batch).unwrap();
    assert_eq!(
        node.upload_wrap_batch(epoch, &raw, &note, TOKEN).unwrap(),
        vec![WrapSlotOutcome::AdminOverwroteMember]
    );
    assert!(node.upload_wrap_batch(epoch, &raw, &note, TOKEN).is_err());
    let page = node.get_wrap_page(epoch, 0, TOKEN).unwrap();
    assert_eq!(
        unpack_padded_wrap_page(&page).unwrap().records,
        batch.records
    );
    let bitmap = node.get_wrap_bitmap(epoch, TOKEN).unwrap();
    assert_eq!(
        unpack_padded_bitmap_bucket(&bitmap)
            .unwrap()
            .bitmap_bytes()
            .unwrap(),
        vec![1]
    );
    let r = &batch.records[0];
    let hash = wrap_record_digest(r).unwrap();
    let msg = wrap_delete_sig_preimage(&id, epoch, r.claim_seq, r.kem_pub_field, &hash);
    let seed = proxeny_core::crypto::unhex(VECTORS["keys"]["ownerSeed"].as_str().unwrap()).unwrap();
    let owner = SigningKey::from_bytes(&seed);
    let delete = WrapDeletePayload {
        epoch,
        claim_seq: r.claim_seq,
        kem_pub_field: r.kem_pub_field,
        wrap_digest: hash,
        owner_sig: Ed25519SigBytes::from_hex(&sign_value(&owner, &msg)).unwrap(),
    };
    node.delete_wrap(&delete, TOKEN).unwrap();
    assert!(node.delete_wrap(&delete, TOKEN).is_err());
}
