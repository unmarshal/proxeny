use super::*;
use v2::service::content::{ContentKind, ContentSubmission};

fn secondary_claim(branch: &str) -> Value {
    let mut blob = VECTORS["blobDigests"]["personaClaimProof"]["value"].clone();
    let inputs = &mut blob["claim_gate_inputs"];
    let keys = &VECTORS["keys"];
    let evidence = &PROOFS["secondary_bans"][branch];
    for field in ["tag_nonce", "persona_tag", "persona_pk_field"] {
        inputs[field] = evidence[field].clone();
    }
    inputs["slot"] = json!("1");
    inputs["merkle_root_e"] = keys["commitmentRoot"].clone();
    inputs["link_tag_l"] = keys["claim1L"].clone();
    inputs["nullifier"] = keys["nullifiers"][1].clone();
    inputs["kem_pub_field"] = keys["secondaryKemField"].clone();
    blob["kem_pub_e"] = Value::Null;
    blob["wrap_owner_pk_e"] = Value::Null;
    blob["proof"] = evidence["proof"].clone();
    blob["ban_chunks"][0]["proof"] = PROOFS["secondary_bans"]["chunk"].clone();
    blob
}

fn ban_claim(app: &Client, g: &GenesisConfig, seq: LogSeq, seed: u8, tag: Bn254Scalar) {
    let id = &g.deployment_id;
    let hash = digest(pk(seed).as_bytes());
    let index = g.bans.len().try_into().unwrap();
    let action = ModerationPayload::BanHandleTag {
        epoch: epoch(),
        target_claim_log_seq: seq,
        target_tag: tag,
        target_persona_pk_hash: hash,
        ban_cert_sig: sig(1, &ban_cert_preimage(id, epoch(), seq, tag, hash, index)),
        reason: "moderation test".to_owned().try_into().unwrap(),
    };
    let nonce = [11; 16];
    let msg = moderation_sig_preimage(
        id,
        epoch(),
        action.kind(),
        ModerationActorRole::Admin,
        canonical_json_digest(&action).unwrap(),
        &nonce,
    );
    app.post("moderation",&json!({"action":action,"nonce":hex::encode(nonce),"authorization":["admin",indexed(&msg)]}),&[],200);
}

#[test]
fn banned_persona_and_global_ban_entry_independently_prevent_content_writes() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    // One secondary shares only the primary's public key, the other shares only its ban entry.
    for (branch, seed) in [("persona", 0x33), ("entry", 13)] {
        let dir = Dir::new();
        let g = fixture();
        let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
        let primary = enroll_primary(&app, &dir, &g, &TIME);
        let secondary = secondary_claim(branch);
        let seq = claim_as(&app, &g.deployment_id, &secondary, seed);
        let tag = from_value(secondary["claim_gate_inputs"]["persona_tag"].clone()).unwrap();
        ban_claim(&app, &g, seq, seed, tag);
        let post = content::submission(
            &g,
            primary,
            ContentKind::BoardPost,
            "post",
            root("commitmentRoot"),
        );
        assert_eq!(
            app.post("content/board", &post, &[TOKEN], 400)["error"],
            "Inactive author claim"
        );
    }
}

#[test]
fn comments_require_a_parent_post_in_the_same_epoch() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let seq = enroll_primary(&app, &dir, &g, &TIME);
    let comment = content::submission(
        &g,
        seq,
        ContentKind::BoardComment,
        "comment",
        root("commitmentRoot"),
    );
    let submit = || app.post("content/comments", &comment, &[TOKEN], 404);
    assert_eq!(submit()["error"], "Record not found");
    dir.db(&g.deployment_id)
        .execute(
            "INSERT INTO v2_board_posts VALUES(41,?,NULL,X'01',120)",
            [comment["target_hash"].as_str().unwrap()],
        )
        .unwrap();
    assert_eq!(submit()["error"], "Record not found");
    let post = content::submission(
        &g,
        seq,
        ContentKind::BoardPost,
        "post",
        root("commitmentRoot"),
    );
    app.post("content/board", &post, &[TOKEN], 200);
    app.post("content/comments", &comment, &[TOKEN], 200);
}

#[test]
fn closed_epochs_reject_content_and_votes_and_poll_ids_stay_sealed() {
    use proxeny_core::v2::pow::CallerCredential;
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let node = Arc::new(
        V2Node::create(
            &dir.0,
            &V2GenesisDoc::from(&g),
            key(2),
            Arc::clone(&KEYS),
            || Ok(TIME.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let app = Client::new(v2::http::router(Arc::clone(&node), CLIENT.into()).unwrap());
    let seq = enroll_primary(&app, &dir, &g, &TIME);
    let mut poll = content::submission(&g, seq, ContentKind::Poll, "poll", root("commitmentRoot"));
    app.post("content/polls", &poll, &[TOKEN], 200);
    let vote = &VECTORS["blobDigests"]["pollSeal"]["value"][0];
    let next = Epoch::new(43).unwrap();
    poll["epoch"] = json!(next);
    assert_eq!(
        app.post("content/polls", &poll, &[TOKEN], 400)["error"],
        "Wrong content epoch"
    );
    TIME.fetch_add(15, Ordering::SeqCst);
    authority::open_epoch(&app, &g, next, &TIME);
    assert_eq!(
        app.post("content/polls", &poll, &[TOKEN], 400)["error"],
        "Poll ID already sealed"
    );
    let auth = CallerCredential::ReadToken(&[5; 32]);
    let check = |e| {
        assert!(
            matches!(e,v2::ServiceError::Rejected(r) if r == proxeny_core::Rejection::bad("Epoch is not live"))
        );
    };
    check(
        node.cast_poll_vote(epoch(), &canonical_json_bytes(vote).unwrap(), auth)
            .unwrap_err(),
    );
    let v = &PROOFS["content"]["post"];
    let mut post = ContentSubmission {
        epoch: epoch(),
        object_id: from_value(v["id"].clone()).unwrap(),
        target_hash: None,
        ciphertext: &[7; 32],
        claim_seq: seq,
        persona_sig: sig(0x33, &Value::Null),
        merkle_root: root("commitmentRoot"),
        nullifier: from_value(v["nullifier"].clone()).unwrap(),
        proof: &from_value(v["proof"].clone()).unwrap(),
    };
    post.persona_sig = sig(
        0x33,
        &post
            .signing_value(&g.deployment_id, ContentKind::BoardPost)
            .unwrap(),
    );
    check(node.create_board_post(&post, auth).unwrap_err());
}

#[test]
fn board_post_rejects_a_previous_epochs_author_claim() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let claim = enroll_primary(&app, &dir, &g, &TIME);
    let post = |e| {
        content::signed_submission(
            &g.deployment_id,
            (e, claim),
            0x33,
            ContentKind::BoardPost,
            &PROOFS["content"]["post"],
            root("commitmentRoot"),
            &[7; 32],
        )
    };
    app.post(
        "content/board",
        &post(epoch()),
        &[TOKEN],
        StatusCode::OK.as_u16(),
    );
    TIME.fetch_add(15, Ordering::SeqCst);
    let next = Epoch::new(43).unwrap();
    authority::open_epoch(&app, &g, next, &TIME);
    let token = hex::encode(authority::epoch_token(&g, next));
    assert_eq!(
        app.post(
            "content/board",
            &post(next),
            &[("x-proxeny-read-token", &token)],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Inactive author claim"
    );
}
