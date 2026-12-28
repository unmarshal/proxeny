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
            "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at) VALUES(41,?,NULL,X'01',120)",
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

#[test]
fn server_muted_persona_is_rejected_until_unmuted() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let claim = enroll_primary(&app, &dir, &g, &TIME);
    let submit_mod = |action: ModerationPayload, nonce_byte: u8| {
        let nonce = [nonce_byte; 16];
        let msg = moderation_sig_preimage(
            &g.deployment_id,
            epoch(),
            action.kind(),
            ModerationActorRole::Admin,
            canonical_json_digest(&action).unwrap(),
            &nonce,
        );
        app.post(
            "moderation",
            &json!({
                "action": action,
                "nonce": hex::encode(nonce),
                "authorization": ["admin", indexed(&msg)]
            }),
            &[],
            StatusCode::OK.as_u16(),
        );
    };

    submit_mod(
        ModerationPayload::MutePersona {
            epoch: epoch(),
            target_persona_pk: pk(0x33),
            target_claim_log_seq: claim,
            reason: "cooldown".to_owned().try_into().unwrap(),
        },
        21,
    );
    let post = content::submission(
        &g,
        claim,
        ContentKind::BoardPost,
        "post",
        root("commitmentRoot"),
    );
    assert_eq!(
        app.post(
            "content/board",
            &post,
            &[TOKEN],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Persona muted by moderation"
    );

    submit_mod(
        ModerationPayload::UnmutePersona {
            epoch: epoch(),
            target_persona_pk: pk(0x33),
            target_claim_log_seq: claim,
            reason: "restored".to_owned().try_into().unwrap(),
        },
        22,
    );
    app.post("content/board", &post, &[TOKEN], StatusCode::OK.as_u16());
}

#[test]
fn secondary_slot_claim_cannot_bypass_content_or_mute_gates() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let _primary = enroll_primary(&app, &dir, &g, &TIME);
    // Secondary (slot 1) claim uses a distinct fresh keypair (seed 13) not on the mute list.
    let secondary = secondary_claim("entry");
    let secondary_seq = claim_as(&app, &g.deployment_id, &secondary, 13);

    let mut post = content::submission(
        &g,
        secondary_seq,
        ContentKind::BoardPost,
        "post",
        root("commitmentRoot"),
    );
    // Re-sign the content submission with the secondary claim's keypair (seed 13).
    let object_id = from_value(post["object_id"].clone()).unwrap();
    let ciphertext = hex::decode(post["ciphertext"].as_str().unwrap()).unwrap();
    let signing_val = ContentSubmission {
        epoch: epoch(),
        claim_seq: secondary_seq,
        object_id,
        target_hash: None,
        ciphertext: &ciphertext,
        persona_sig: Ed25519SigBytes::from_bytes([0; 64]),
        merkle_root: root("commitmentRoot"),
        nullifier: from_value(post["nullifier"].clone()).unwrap(),
        proof: &from_value(post["proof"].clone()).unwrap(),
    }
    .signing_value(&g.deployment_id, ContentKind::BoardPost)
    .unwrap();
    post["persona_sig"] = json!(sig(13, &signing_val));

    assert_eq!(
        app.post(
            "content/board",
            &post,
            &[TOKEN],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Content requires primary persona claim"
    );
}

fn ordered_intro_seeds() -> (u8, u8, [Ed25519PubKeyBytes; 2]) {
    if pk(0x33).as_bytes() < pk(0x44).as_bytes() {
        (0x33, 0x44, [pk(0x33), pk(0x44)])
    } else {
        (0x44, 0x33, [pk(0x44), pk(0x33)])
    }
}

fn intro_record_for_signing(
    hid: Sha256Digest,
    keys: [Ed25519PubKeyBytes; 2],
    req_hash: Option<Sha256Digest>,
    resp_hash: Option<Sha256Digest>,
) -> proxeny_core::v2::intro::IntroRecord {
    use proxeny_core::v2::intro::{IntroParty, IntroRecord};
    IntroRecord {
        epoch: epoch(),
        hid,
        parties: [
            IntroParty {
                public_key: keys[0],
                package_hash: req_hash,
                ciphertext: None,
                key_wrap: None,
                accepted: false,
                acked: false,
            },
            IntroParty {
                public_key: keys[1],
                package_hash: resp_hash,
                ciphertext: None,
                key_wrap: None,
                accepted: false,
                acked: false,
            },
        ],
        committed: false,
    }
}

fn signed_intro_list_body(g: &GenesisConfig, seed: u8, timestamp: u64) -> Value {
    use proxeny_core::v2::intro::intro_list_signing_value;
    let pk_val = pk(seed);
    let msg = intro_list_signing_value(&g.deployment_id, epoch(), pk_val, timestamp);
    json!({
        "persona_pk": pk_val,
        "timestamp": timestamp,
        "signature": sign_value(&key(seed), &msg),
    })
}

fn seed_intro_row(
    dir: &Dir,
    g: &GenesisConfig,
    hid: Sha256Digest,
    keys: [Ed25519PubKeyBytes; 2],
    req: Option<(Sha256Digest, &[u8])>,
    resp: Option<(Sha256Digest, &[u8])>,
) {
    dir.db(&g.deployment_id)
        .execute(
            "INSERT INTO v2_intros(epoch,hid,req_pk,resp_pk,req_pkg_hash,resp_pkg_hash,req_ciphertext,resp_ciphertext,created_at)
             VALUES(?,?,?,?,?,?,?,?,120)",
            rusqlite::params![
                epoch().get(),
                hid.to_hex(),
                keys[0].to_hex(),
                keys[1].to_hex(),
                req.map(|(h, _)| h.to_hex()),
                resp.map(|(h, _)| h.to_hex()),
                req.map(|(_, c)| c),
                resp.map(|(_, c)| c),
            ],
        )
        .unwrap();
}

#[test]
fn intro_escrow_http_authenticates_list_rejects_bad_inputs_and_cancels() {
    use proxeny_core::v2::intro::{
        INTRO_LIST_FRESHNESS_SECS, IntroAction, IntroRole, MIN_INTRO_CIPHERTEXT_BYTES,
        derive_intro_hid, hash_intro_ciphertext, intro_action_signing_value,
        intro_list_signing_value,
    };
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let _claim = enroll_primary(&app, &dir, &g, &TIME);
    let (req_seed, resp_seed, keys) = ordered_intro_seeds();
    let hid = derive_intro_hid(&g.deployment_id, epoch(), keys).unwrap();
    let ep_path = format!("epochs/{}/intros", epoch().get());
    let now = TIME.load(Ordering::SeqCst);

    let bad_list_msg = intro_list_signing_value(&g.deployment_id, epoch(), keys[0], now);
    assert_eq!(
        app.post(
            &format!("{ep_path}/list"),
            &json!({"persona_pk": keys[0], "timestamp": now, "signature": sign_value(&key(resp_seed), &bad_list_msg)}),
            &[TOKEN],
            403
        )["error"],
        "Invalid introduction list signature"
    );
    assert_eq!(
        app.post(
            &format!("{ep_path}/list"),
            &signed_intro_list_body(&g, req_seed, now + INTRO_LIST_FRESHNESS_SECS + 1),
            &[TOKEN],
            400
        )["error"],
        "Expired introduction list timestamp"
    );
    let empty_list = app.post(
        &format!("{ep_path}/list"),
        &signed_intro_list_body(&g, req_seed, now),
        &[TOKEN],
        200,
    );
    assert_eq!(empty_list["intros"].as_array().unwrap().len(), 0);

    let bad_deposit = json!({
        "hid": hex::encode([0xaa; 32]), "role": "requester", "req_pk": keys[0], "resp_pk": keys[1],
        "ciphertext": hex::encode([1u8; 32]), "claim_seq": "0", "persona_sig": hex::encode([0u8; 64]),
        "merkle_root": root("commitmentRoot"), "nullifier": "1", "proof": PROOFS["content"]["post"]["proof"],
    });
    assert_eq!(
        app.post(&format!("{ep_path}/deposit"), &bad_deposit, &[TOKEN], 400)["error"],
        "Introduction handshake ID mismatch"
    );

    let ct_req = vec![0xab; MIN_INTRO_CIPHERTEXT_BYTES + 32];
    let hash_req = hash_intro_ciphertext(&ct_req).unwrap();
    seed_intro_row(&dir, &g, hid, keys, Some((hash_req, &ct_req)), None);

    let bystander_list = app.post(
        &format!("{ep_path}/list"),
        &signed_intro_list_body(&g, 0x55, now),
        &[TOKEN],
        200,
    );
    assert_eq!(bystander_list["intros"].as_array().unwrap().len(), 0);
    let req_list = app.post(
        &format!("{ep_path}/list"),
        &signed_intro_list_body(&g, req_seed, now),
        &[TOKEN],
        200,
    );
    assert_eq!(req_list["intros"][0]["has_req_deposit"], true);
    assert_eq!(req_list["intros"][0]["committed"], false);
    assert!(req_list["intros"][0]["req_ciphertext"].is_null());
    assert!(req_list["intros"][0]["req_key_wrap"].is_null());

    let row = intro_record_for_signing(hid, keys, Some(hash_req), None);
    let cancel_msg = intro_action_signing_value(
        &g.deployment_id,
        IntroRole::Requester,
        IntroAction::Cancel,
        &row,
        None,
    )
    .unwrap();
    assert_eq!(
        app.post(
            &format!("{ep_path}/cancel"),
            &json!({"hid": hid, "role": "requester", "signature": sign_value(&key(resp_seed), &cancel_msg)}),
            &[TOKEN],
            403
        )["error"],
        "Invalid introduction signature"
    );
    let cancelled = app.post(
        &format!("{ep_path}/cancel"),
        &json!({"hid": hid, "role": "requester", "signature": sign_value(&key(req_seed), &cancel_msg)}),
        &[TOKEN],
        200,
    );
    assert_eq!(cancelled["exists"], false);
}

struct IntroTestActor<'a> {
    app: &'a Client,
    g: &'a GenesisConfig,
    row: proxeny_core::v2::intro::IntroRecord,
}

impl IntroTestActor<'_> {
    fn send(
        &self,
        action: proxeny_core::v2::intro::IntroAction,
        role: proxeny_core::v2::intro::IntroRole,
        seed: u8,
        wrap: Option<&[u8]>,
        status: u16,
    ) -> Value {
        use proxeny_core::v2::intro::{hash_intro_key_wrap, intro_action_signing_value};
        let wrap_hash = wrap.map(|w| hash_intro_key_wrap(w).unwrap());
        let msg =
            intro_action_signing_value(&self.g.deployment_id, role, action, &self.row, wrap_hash)
                .unwrap();
        let mut body = json!({
            "hid": self.row.hid,
            "role": role.label(),
            "signature": sign_value(&key(seed), &msg),
        });
        if let Some(w) = wrap {
            body["key_wrap"] = json!(hex::encode(w));
        }
        let path = format!("epochs/{}/intros/{}", epoch().get(), action.label());
        self.app.post(&path, &body, &[TOKEN], status)
    }
}

#[test]
fn intro_escrow_http_requires_key_wraps_releases_simultaneously_and_deletes_row_on_double_ack() {
    use proxeny_core::v2::intro::{
        INTRO_KEY_WRAP_BYTES, IntroAction, IntroRole, MIN_INTRO_CIPHERTEXT_BYTES, derive_intro_hid,
        hash_intro_ciphertext,
    };
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let _claim = enroll_primary(&app, &dir, &g, &TIME);
    let (req_seed, resp_seed, keys) = ordered_intro_seeds();
    let hid = derive_intro_hid(&g.deployment_id, epoch(), keys).unwrap();

    let ct_req = vec![0xab; MIN_INTRO_CIPHERTEXT_BYTES + 32];
    let ct_resp = vec![0xcd; MIN_INTRO_CIPHERTEXT_BYTES + 32];
    let wrap_req = vec![0x11u8; INTRO_KEY_WRAP_BYTES];
    let wrap_resp = vec![0x22u8; INTRO_KEY_WRAP_BYTES];
    let hash_req = hash_intro_ciphertext(&ct_req).unwrap();
    let hash_resp = hash_intro_ciphertext(&ct_resp).unwrap();
    seed_intro_row(
        &dir,
        &g,
        hid,
        keys,
        Some((hash_req, &ct_req)),
        Some((hash_resp, &ct_resp)),
    );
    let actor = IntroTestActor {
        app: &app,
        g: &g,
        row: intro_record_for_signing(hid, keys, Some(hash_req), Some(hash_resp)),
    };

    assert_eq!(
        app.post(
            &format!("epochs/{}/intros/accept", epoch().get()),
            &json!({"hid": hid, "role": "requester", "signature": hex::encode([0u8; 64])}),
            &[TOKEN],
            400
        )["error"],
        "Missing introduction key wrap"
    );
    let half = actor.send(
        IntroAction::Accept,
        IntroRole::Requester,
        req_seed,
        Some(&wrap_req),
        200,
    );
    assert_eq!(half["committed"], false);
    assert!(half["req_ciphertext"].is_null() && half["req_key_wrap"].is_null());
    assert_eq!(
        actor.send(IntroAction::Ack, IntroRole::Requester, req_seed, None, 409)["error"],
        "Both parties must accept first"
    );

    let committed = actor.send(
        IntroAction::Accept,
        IntroRole::Responder,
        resp_seed,
        Some(&wrap_resp),
        200,
    );
    assert_eq!(committed["committed"], true);
    assert_eq!(committed["req_ciphertext"], hex::encode(&ct_req));
    assert_eq!(committed["resp_ciphertext"], hex::encode(&ct_resp));
    assert_eq!(committed["req_key_wrap"], hex::encode(&wrap_req));
    assert_eq!(committed["resp_key_wrap"], hex::encode(&wrap_resp));
    assert_eq!(
        actor.send(
            IntroAction::Cancel,
            IntroRole::Requester,
            req_seed,
            None,
            409
        )["error"],
        "Cannot cancel a committed introduction"
    );

    let after_req = actor.send(IntroAction::Ack, IntroRole::Requester, req_seed, None, 200);
    assert_eq!(after_req["req_ciphertext"], hex::encode(&ct_req));
    assert!(after_req["resp_ciphertext"].is_null() && after_req["resp_key_wrap"].is_null());

    let after_both = actor.send(IntroAction::Ack, IntroRole::Responder, resp_seed, None, 200);
    assert_eq!(after_both["exists"], false);
    let remaining: i64 = dir
        .db(&g.deployment_id)
        .query_row(
            "SELECT COUNT(*) FROM v2_intros WHERE epoch=? AND hid=?",
            rusqlite::params![epoch().get(), hid.to_hex()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn intro_deposit_rejects_unclaimed_peer_key() {
    use proxeny_core::v2::intro::{
        IntroDepositBinding, IntroRole, MIN_INTRO_CIPHERTEXT_BYTES, derive_intro_hid,
        hash_intro_ciphertext, intro_deposit_signing_value,
    };
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let claim_seq = enroll_primary(&app, &dir, &g, &TIME);
    let own_pk = pk(0x33);
    let unknown_peer_pk = pk(0x99);
    let (keys, role) = if own_pk.as_bytes() < unknown_peer_pk.as_bytes() {
        ([own_pk, unknown_peer_pk], IntroRole::Requester)
    } else {
        ([unknown_peer_pk, own_pk], IntroRole::Responder)
    };
    let hid = derive_intro_hid(&g.deployment_id, epoch(), keys).unwrap();
    let ct = vec![0xab; MIN_INTRO_CIPHERTEXT_BYTES + 16];
    let binding = IntroDepositBinding {
        deployment_id: &g.deployment_id,
        epoch: epoch(),
        hid,
        role,
        keys,
        package_hash: hash_intro_ciphertext(&ct).unwrap(),
        claim_seq,
        merkle_root: root("commitmentRoot"),
        nullifier: Bn254Scalar::from_decimal("12345").unwrap(),
    };
    assert_eq!(
        app.post(
            &format!("epochs/{}/intros/deposit", epoch().get()),
            &json!({
                "hid": hid,
                "role": role.label(),
                "req_pk": keys[0],
                "resp_pk": keys[1],
                "claim_seq": claim_seq,
                "merkle_root": root("commitmentRoot"),
                "nullifier": binding.nullifier,
                "proof": PROOFS["content"]["post"]["proof"],
                "ciphertext": hex::encode(&ct),
                "persona_sig": sign_value(&key(0x33), &intro_deposit_signing_value(&binding)),
            }),
            &[TOKEN],
            400
        )["error"],
        "Unknown peer claim"
    );
}

#[test]
fn intro_deposit_verifies_member_gate_proof_and_rejects_tampered_proof() {
    use proxeny_core::v2::intro::{
        IntroDepositBinding, IntroRole, hash_intro_ciphertext, intro_deposit_signing_value,
    };
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let claim_seq = enroll_primary(&app, &dir, &g, &TIME);
    let mut comp_blob = VECTORS["blobDigests"]["personaClaimProof"]["value"].clone();
    let other = &PROOFS["competitor"];
    for (idx, field) in [
        "tag_nonce",
        "persona_tag",
        "nullifier",
        "link_tag_l",
        "persona_pk_field",
    ]
    .iter()
    .enumerate()
    {
        comp_blob["claim_gate_inputs"][*field] = other["inputs"][idx].clone();
    }
    comp_blob["proof"] = other["proof"].clone();
    comp_blob["ban_chunks"][0]["proof"] = other["chunk"].clone();
    let _peer_seq = claim_as(&app, &g.deployment_id, &comp_blob, 13);

    let intro = &PROOFS["intro_deposit"];
    let hid: Sha256Digest = from_value(intro["hid"].clone()).unwrap();
    let role: IntroRole = from_value(intro["role"].clone()).unwrap();
    let req_pk: Ed25519PubKeyBytes = from_value(intro["req_pk"].clone()).unwrap();
    let resp_pk: Ed25519PubKeyBytes = from_value(intro["resp_pk"].clone()).unwrap();
    let ct = hex::decode(intro["ciphertext"].as_str().unwrap()).unwrap();
    let nullifier: Bn254Scalar = from_value(intro["nullifier"].clone()).unwrap();
    let binding = IntroDepositBinding {
        deployment_id: &g.deployment_id,
        epoch: epoch(),
        hid,
        role,
        keys: [req_pk, resp_pk],
        package_hash: hash_intro_ciphertext(&ct).unwrap(),
        claim_seq,
        merkle_root: root("commitmentRoot"),
        nullifier,
    };
    let persona_sig = sign_value(&key(0x33), &intro_deposit_signing_value(&binding));
    let base_body = json!({
        "hid": hid,
        "role": role.label(),
        "req_pk": req_pk,
        "resp_pk": resp_pk,
        "claim_seq": claim_seq,
        "merkle_root": root("commitmentRoot"),
        "nullifier": nullifier,
        "proof": intro["proof"],
        "ciphertext": intro["ciphertext"],
        "persona_sig": persona_sig,
    });
    let deposit_path = format!("epochs/{}/intros/deposit", epoch().get());

    // Tampered member_gate proof (wrong proof bytes from content post) MUST fail closed.
    let mut bad_proof = base_body.clone();
    bad_proof["proof"] = PROOFS["content"]["post"]["proof"].clone();
    assert_eq!(
        app.post(&deposit_path, &bad_proof, &[TOKEN], 400)["error"],
        "Invalid membership proof"
    );

    // Tampered persona signature MUST fail closed before proof verification.
    let mut bad_sig = base_body.clone();
    bad_sig["persona_sig"] = json!(sign_value(&key(13), &intro_deposit_signing_value(&binding)));
    assert_eq!(
        app.post(&deposit_path, &bad_sig, &[TOKEN], 400)["error"],
        "Invalid introduction signature"
    );

    // Valid member_gate proof + Ed25519 signature MUST succeed.
    let res = app.post(&deposit_path, &base_body, &[TOKEN], 200);
    assert_eq!(res["hid"], json!(hid));
    assert_eq!(res["exists"], true);
    assert_eq!(res["committed"], false);
}

#[test]
fn intro_ack_and_cancel_succeed_while_frozen() {
    use proxeny_core::v2::intro::{
        INTRO_KEY_WRAP_BYTES, IntroAction, IntroRole, MIN_INTRO_CIPHERTEXT_BYTES, derive_intro_hid,
        hash_intro_ciphertext,
    };
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let _claim = enroll_primary(&app, &dir, &g, &TIME);
    let (req_seed, resp_seed, keys) = ordered_intro_seeds();
    let hid = derive_intro_hid(&g.deployment_id, epoch(), keys).unwrap();
    let ct_req = vec![0xab; MIN_INTRO_CIPHERTEXT_BYTES + 32];
    let ct_resp = vec![0xcd; MIN_INTRO_CIPHERTEXT_BYTES + 32];
    let hash_req = hash_intro_ciphertext(&ct_req).unwrap();
    let hash_resp = hash_intro_ciphertext(&ct_resp).unwrap();
    seed_intro_row(
        &dir,
        &g,
        hid,
        keys,
        Some((hash_req, &ct_req)),
        Some((hash_resp, &ct_resp)),
    );
    let head = app.head();
    let freeze_stmt = operator_control_statement(
        &g.deployment_id,
        head.tree_size,
        head.root_hash,
        &json!(["freeze", "witness_transition", "0"]),
    );
    app.post(
        "state-log/freeze",
        &json!({"reason": "witness_transition"}),
        &[("x-proxeny-operator-sig", &sig(2, &freeze_stmt).to_hex())],
        200,
    );
    let actor = IntroTestActor {
        app: &app,
        g: &g,
        row: intro_record_for_signing(hid, keys, Some(hash_req), Some(hash_resp)),
    };
    assert_eq!(
        actor.send(
            IntroAction::Cancel,
            IntroRole::Requester,
            req_seed,
            None,
            200
        )["exists"],
        false
    );

    seed_intro_row(
        &dir,
        &g,
        hid,
        keys,
        Some((hash_req, &ct_req)),
        Some((hash_resp, &ct_resp)),
    );
    let wrap_req = vec![0x11u8; INTRO_KEY_WRAP_BYTES];
    let wrap_resp = vec![0x22u8; INTRO_KEY_WRAP_BYTES];
    dir.db(&g.deployment_id)
        .execute(
            "UPDATE v2_intros SET req_accepted=1, resp_accepted=1, committed=1, req_key_wrap=?, resp_key_wrap=? WHERE epoch=? AND hid=?",
            rusqlite::params![wrap_req, wrap_resp, epoch().get(), hid.to_hex()],
        )
        .unwrap();
    assert!(
        actor.send(IntroAction::Ack, IntroRole::Requester, req_seed, None, 200)["resp_ciphertext"]
            .is_null()
    );
    assert_eq!(
        actor.send(IntroAction::Ack, IntroRole::Responder, resp_seed, None, 200)["exists"],
        false
    );
}

#[test]
fn anonymous_content_endpoint_enforces_kind_target_privacy_and_proof_guards() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let _seq = enroll_primary(&app, &dir, &g, &TIME);
    let v = &PROOFS["content"]["post"];
    let base_anon = |target_hash: Value, ciphertext: &str, slot: &str| {
        json!({
            "epoch": epoch(),
            "object_id": v["id"],
            "target_hash": target_hash,
            "ciphertext": ciphertext,
            "anon_slot": slot,
            "merkle_root": root("commitmentRoot"),
            "nullifier": v["nullifier"],
            "proof": v["proof"],
        })
    };

    let reject = |route: &str, body: &Value, expected: &str| {
        assert_eq!(app.post(route, body, &[TOKEN], 400)["error"], expected);
    };

    // Unsupported kinds MUST fail closed before accepting anonymous writes.
    for (route, target) in [
        ("content/comments/anonymous", json!(hex::encode([0x11; 32]))),
        ("content/mailbox/anonymous", json!(hex::encode([0x22; 32]))),
        ("content/polls/anonymous", Value::Null),
    ] {
        reject(
            route,
            &base_anon(target, "0707", "0"),
            "Anonymous content not supported for this kind",
        );
    }

    // Slot bounds and canonical decimal slot parsing guards.
    reject(
        "content/board/anonymous",
        &base_anon(Value::Null, "0707", "64"),
        "Anonymous slot out of range",
    );
    reject(
        "content/board/anonymous",
        &base_anon(Value::Null, "0707", "01"),
        "Invalid anonymous slot",
    );

    // Any client accidentally sending claim_seq or persona_sig MUST be rejected fail-closed.
    let mut leaked_claim = base_anon(Value::Null, "0707", "0");
    leaked_claim["claim_seq"] = json!("0");
    reject(
        "content/board/anonymous",
        &leaked_claim,
        "Anonymous content must not include author claim or signature",
    );
    let mut leaked_sig = base_anon(Value::Null, "0707", "0");
    leaked_sig["persona_sig"] = json!(hex::encode([0u8; 64]));
    reject(
        "content/board/anonymous",
        &leaked_sig,
        "Anonymous content must not include author claim or signature",
    );

    // Target hash and empty ciphertext guards.
    reject(
        "content/board/anonymous",
        &base_anon(Value::Null, "", "0"),
        "Empty content ciphertext",
    );
    reject(
        "content/board/anonymous",
        &base_anon(json!(hex::encode([0xaa; 32])), "0707", "0"),
        "Unexpected content target",
    );
    reject(
        "content/responses/anonymous",
        &base_anon(Value::Null, "0707", "0"),
        "Missing content target",
    );

    // Wrong epoch guard.
    let mut wrong_epoch = base_anon(Value::Null, "0707", "0");
    wrong_epoch["epoch"] = json!(Epoch::new(43).unwrap());
    reject(
        "content/board/anonymous",
        &wrong_epoch,
        "Wrong content epoch",
    );

    // Domain-separated membership proof guard: a valid attributed-path proof for the EXACT SAME
    // ciphertext MUST fail closed on `/anonymous` with the exact Groth16 verification error.
    let exact_ct = hex::encode([7u8; 32]);
    reject(
        "content/board/anonymous",
        &base_anon(Value::Null, &exact_ct, "0"),
        "Invalid membership proof",
    );
}

#[test]
fn scheduler_expires_stale_intros_and_retains_fresh_rows() {
    use proxeny_core::v2::intro::{
        MIN_INTRO_CIPHERTEXT_BYTES, derive_intro_hid, hash_intro_ciphertext,
    };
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
    let (_, _, keys) = ordered_intro_seeds();
    let stale_hid = derive_intro_hid(&g.deployment_id, epoch(), keys).unwrap();
    let fresh_hid = Sha256Digest::from_bytes([0xee; 32]);
    let ct = vec![0xab; MIN_INTRO_CIPHERTEXT_BYTES + 16];
    let hash = hash_intro_ciphertext(&ct).unwrap();
    seed_intro_row(&dir, &g, stale_hid, keys, Some((hash, &ct)), None);
    let thirty_one_days = 31 * 86_400;
    TIME.store(120 + thirty_one_days, Ordering::SeqCst);
    dir.db(&g.deployment_id)
        .execute(
            "INSERT INTO v2_intros(epoch,hid,req_pk,resp_pk,req_pkg_hash,req_ciphertext,created_at) VALUES(?,?,?,?,?,?,?)",
            rusqlite::params![
                epoch().get(),
                fresh_hid.to_hex(),
                keys[0].to_hex(),
                keys[1].to_hex(),
                hash.to_hex(),
                ct,
                120 + thirty_one_days - 60,
            ],
        )
        .unwrap();
    node.run_scheduled_tick().unwrap();
    let count = |hid: Sha256Digest| -> i64 {
        dir.db(&g.deployment_id)
            .query_row(
                "SELECT count(*) FROM v2_intros WHERE epoch=? AND hid=?",
                rusqlite::params![epoch().get(), hid.to_hex()],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        count(stale_hid),
        0,
        "Stale intro past 30-day TTL must be erased"
    );
    assert_eq!(
        count(fresh_hid),
        1,
        "Fresh intro within TTL must be retained"
    );
}

#[test]
fn content_records_named_anonymous_and_legacy_null_submission_route() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let seq = enroll_primary(&app, &dir, &g, &TIME);

    // Seed a legacy unlabeled row (submission_route = NULL) before posting a new named row.
    let legacy_id = "11".repeat(32);
    dir.db(&g.deployment_id)
        .execute(
            "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at,submission_route) VALUES(?,?,NULL,X'aa',60,NULL)",
            rusqlite::params![epoch().get(), legacy_id],
        )
        .unwrap();
    let post = content::submission(
        &g,
        seq,
        ContentKind::BoardPost,
        "post",
        root("commitmentRoot"),
    );
    app.post("content/board", &post, &[TOKEN], 200);
    let page = app.get(
        &format!("epochs/{}/content/board", epoch().get()),
        &[TOKEN],
        200,
    );
    assert_eq!(page.json()["items"][0]["object_id"], legacy_id);
    assert_eq!(page.json()["items"][0]["submission_route"], Value::Null);
    assert_eq!(page.json()["items"][1]["submission_route"], "named");

    let mut response = content::submission(
        &g,
        seq,
        ContentKind::Response,
        "response",
        root("commitmentRoot"),
    );
    response["epoch"] = json!(epoch());
    app.post("content/responses", &response, &[TOKEN], 200);
    let resp_page = app.get(
        &format!("epochs/{}/content/responses", epoch().get()),
        &[TOKEN],
        200,
    );
    assert_eq!(resp_page.json()["items"][0]["submission_route"], "named");
}

#[test]
fn upgrade_relaxes_not_null_submission_route_and_drops_claim_writes() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    enroll_primary(&app, &dir, &g, &TIME);
    drop(app);
    {
        let db = dir.db(&g.deployment_id);
        db.execute_batch(
            "CREATE TABLE v2_claim_writes(epoch INTEGER NOT NULL, kind TEXT NOT NULL, claim_seq INTEGER NOT NULL, write_count INTEGER NOT NULL, PRIMARY KEY(epoch, kind, claim_seq)) STRICT;
             DROP TABLE v2_board_posts;
             CREATE TABLE v2_board_posts (
                 epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
                 ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
                 submission_route TEXT NOT NULL DEFAULT 'named' CHECK(submission_route IN ('named', 'anonymous')),
                 PRIMARY KEY(epoch,object_id)
             ) STRICT;",
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at,submission_route) VALUES(?,?,NULL,X'aa',60,'named')",
            rusqlite::params![epoch().get(), "aa".repeat(32)],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at,submission_route) VALUES(?,?,NULL,X'bb',120,'anonymous')",
            rusqlite::params![epoch().get(), "bb".repeat(32)],
        )
        .unwrap();
    }
    let reopened = Arc::new(
        V2Node::open(
            &dir.0,
            &g.deployment_id,
            key(2),
            v2::OpenPolicy::Normal,
            Arc::clone(&KEYS),
            || Ok(TIME.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let reopened_app = Client::new(v2::http::router(reopened, CLIENT.into()).unwrap());
    let upgraded_page = reopened_app.get(
        &format!("epochs/{}/content/board", epoch().get()),
        &[TOKEN],
        200,
    );
    assert_eq!(
        upgraded_page.json()["items"][0]["submission_route"],
        Value::Null
    );
    assert_eq!(
        upgraded_page.json()["items"][1]["submission_route"],
        "anonymous"
    );
    let claim_writes_exists: bool = dir
        .db(&g.deployment_id)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_claim_writes')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !claim_writes_exists,
        "v2_claim_writes must be dropped on upgrade"
    );
}
