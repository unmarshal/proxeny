use super::*;
fn member(seq: LogSeq) -> WrapBatchBlob {
    let record = WrapRecord {
        epoch: epoch(),
        claim_seq: seq,
        kem_pub_field: root("kemPubField"),
        wrapper_role: WrapperRole::Member,
        xwing_ct: XWingCiphertext(Box::new([0; 1120])),
        aead_nonce: [0; 12],
        wrapped_board_key: [0; 48],
    };
    WrapBatchBlob {
        epoch: epoch(),
        records: vec![record],
        auth: WrapBatchAuth::Member {
            batch_slot: 0,
            merkle_root_e: root("commitmentRoot"),
            nullifier: from_value(PROOFS["wrap"]["nullifier"].clone()).unwrap(),
            semaphore_proof: Box::new(from_value(PROOFS["wrap"]["proof"].clone()).unwrap()),
        },
    }
}

fn admin(id: &DeploymentId, mut batch: WrapBatchBlob) -> WrapBatchBlob {
    batch.records[0].wrapper_role = WrapperRole::Admin;
    batch.records[0].wrapped_board_key = [1; 48];
    let auth_seq = AuthSeq::new(1);
    let batch_nonce = [5; 16];
    let msg = admin_wrap_batch_sig_preimage(
        id,
        epoch(),
        auth_seq,
        &batch_nonce,
        &batch.records_digest().unwrap(),
    );
    batch.auth = WrapBatchAuth::Admin {
        signer: indexed(&msg),
        auth_seq,
        batch_nonce,
    };
    batch
}

fn upload(app: &Client, b: &WrapBatchBlob, label: &str) {
    assert_eq!(
        app.post("epochs/42/wraps", &json!(b), &[TOKEN], 200)["outcomes"],
        json!([label])
    );
}

pub(super) fn exercise(app: &Client, dir: &Dir, id: &DeploymentId, seq: LogSeq, clock: Clock) {
    let member = member(seq);
    let admin = admin(id, member.clone());
    // The same valid member proof can be consumed once on each independent branch.
    let snapshot = Dir::new();
    let file = snapshot.0.join(format!("{}.db", id.as_str()));
    dir.db(id)
        .execute("VACUUM INTO ?", [file.to_str().unwrap()])
        .unwrap();
    let other = snapshot.open(id, clock);
    upload(&other, &admin, "inserted");
    upload(&other, &member, "skipped_existing_for_member");
    let witnessed = app.note();
    hide_fixture_post(app, id, 9);
    // A new head may still be waiting for witnesses. The older note covers the recipient.
    NOW.fetch_add(15, Ordering::SeqCst);
    let head = app.head();
    let old = tlog::CheckpointBody::parse_body(&witnessed.body).unwrap();
    assert!(head.tree_size > old.tree_size);
    assert_eq!(app.note(), witnessed);
    let signed = tlog::format_signed_note(&witnessed);
    assert_eq!(
        app.get(&format!("checkpoints/{}", old.tree_size), &[], 200)
            .bytes,
        signed.as_bytes()
    );
    assert_eq!(
        app.get("bootstrap", &[], 200).json()["signed_checkpoint"],
        signed
    );
    let mut wrong = member.clone();
    wrong.epoch = Epoch::new(43).unwrap();
    wrong.records[0].epoch = wrong.epoch;
    assert_eq!(
        app.post("epochs/42/wraps", &json!(wrong), &[TOKEN], 400)["error"],
        "Wrong wrap epoch"
    );
    assert_eq!(
        app.post("epochs/42/wraps", &json!(member), &[TOKEN], 200)["outcomes"],
        json!(["inserted"])
    );
    let covering = tlog::encode_base64(signed.as_bytes());
    assert_eq!(
        app.post(
            "epochs/42/wraps",
            &json!(admin),
            &[TOKEN, ("x-proxeny-checkpoint", &covering)],
            200
        )["outcomes"],
        json!(["admin_overwrote_member"])
    );
    NOW.fetch_add(15, Ordering::SeqCst);
    authority::witness(app, "witness", 200);
    for client in [app, &other] {
        let page = client.get("epochs/42/wraps/0", &[TOKEN], 200);
        assert_eq!(page.binary().len(), 524_288);
        assert_eq!(
            unpack_padded_wrap_page(page.binary()).unwrap().records,
            admin.records
        );
    }
    let bitmap = app.get("epochs/42/wrap-bitmap", &[TOKEN], 200);
    assert_eq!(bitmap.binary().len(), 2048);
    assert_eq!(
        unpack_padded_bitmap_bucket(bitmap.binary())
            .unwrap()
            .bitmap_bytes()
            .unwrap(),
        vec![1]
    );
    let capacity =
        proxeny_core::v2::pow::RateLimiterConfig::default().read_token_egress_capacity_bytes;
    assert_eq!(
        other.get("epochs/42/wraps/999", &[TOKEN], 404).json()["error"],
        "Missing wrap page"
    );
    for _ in 1..(capacity / 524_288) {
        other.get("epochs/42/wraps/0", &[TOKEN], 200);
    }
    let denied = other.get("epochs/42/wraps/0", &[TOKEN], 429);
    assert_eq!(denied.json()["error"], "Rate limited");
    assert_eq!(denied.headers[header::RETRY_AFTER], "1");
    delete(app, id, &admin.records[0]);
}

fn delete(app: &Client, id: &DeploymentId, r: &WrapRecord) {
    let digest = wrap_record_digest(r).unwrap();
    let msg = wrap_delete_sig_preimage(id, epoch(), r.claim_seq, r.kem_pub_field, &digest);
    let seed = proxeny_core::crypto::unhex(VECTORS["keys"]["ownerSeed"].as_str().unwrap()).unwrap();
    let owner_sig =
        Ed25519SigBytes::from_hex(&sign_value(&SigningKey::from_bytes(&seed), &msg)).unwrap();
    let delete = WrapDeletePayload {
        epoch: epoch(),
        claim_seq: r.claim_seq,
        kem_pub_field: r.kem_pub_field,
        wrap_digest: digest,
        owner_sig,
    };
    let mut wrong = json!(delete);
    wrong["owner_sig"] = json!(sig(21, &msg));
    assert_eq!(
        app.post("epochs/42/wraps/delete", &wrong, &[TOKEN], 400)["error"],
        "Invalid Ed25519 signature"
    );
    let page = app.get("epochs/42/wraps/0", &[TOKEN], 200);
    assert_eq!(
        unpack_padded_wrap_page(page.binary()).unwrap().records,
        std::slice::from_ref(r)
    );
    app.post("epochs/42/wraps/delete", &json!(delete), &[TOKEN], 200);
    assert_eq!(
        app.post("epochs/42/wraps/delete", &json!(delete), &[TOKEN], 404)["error"],
        "Missing wrap"
    );
}
