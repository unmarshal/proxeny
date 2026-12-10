use super::*;
static NOW: AtomicU64 = AtomicU64::new(120);

pub fn pow(link: &Value, bits: u8, nonce: u32) -> String {
    json!({"deployment_id":fixture().deployment_id,"epoch":"42","scope":"proof-submit",
        "target":{"hour_bucket":"0","link_tag_l":link},"bits":bits.to_string(),"solution_nonce":nonce.to_string()}).to_string()
}

#[test]
fn proof_reservations_precede_verification_and_survive_restart() {
    let dir = Dir::new();
    let g = fixture();
    let clock: Clock = || Ok(NOW.load(Ordering::SeqCst));
    let app = dir.create(&g, clock);
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &NOW);
    let path = "epochs/42/join";
    let params = app.get("epochs/42/pow-params", &[], 200);
    assert_eq!(params.json(), json!({"epoch":"42","pow_bits":18}));
    assert_eq!(params.headers["x-proxeny-pow-bits"], "18");
    let good = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    let work = pow(&good["link_tag_l"], 18, 115379);
    let h = [("x-proxeny-pow", work.as_str())];
    app.post(path, good, &[], 403);
    let wrong = "00".repeat(32);
    app.post(path, good, &[("x-proxeny-read-token", &wrong)], 403);
    app.post(
        "content/board",
        &json!({"epoch":"42","proof":"invalid"}),
        &[("x-proxeny-read-token", &wrong)],
        403,
    );
    app.request(
        "POST",
        path,
        &[("content-type", "application/json"), h[0]],
        vec![0; 32769],
        413,
    );
    let db = dir.db(&g.deployment_id);
    let seen = || {
        db.query_row("SELECT count(*) FROM v2_seen_pow", [], |r| {
            r.get::<_, u64>(0)
        })
        .unwrap()
    };
    assert_eq!(seen(), 0);
    for _ in 0..32 {
        app.post(path, &Value::Null, &[TOKEN], 400);
    }
    let limited = app.request(
        "POST",
        path,
        &[TOKEN, ("content-type", "application/json")],
        b"null".to_vec(),
        429,
    );
    assert_eq!(limited.headers[header::RETRY_AFTER], "1");
    let mismatch = pow(&json!("1"), 18, 138682);
    let reply = app.post(path, good, &[("x-proxeny-pow", &mismatch)], 400);
    assert_eq!(reply["error"], "Work token binds a different link tag");
    let mut bad = good.clone();
    bad["proof"] = PROOFS["extra"][0]["proof"].clone();
    assert_eq!(app.post(path, &bad, &h, 400)["error"], "Invalid join proof");
    assert_eq!(seen(), 2);
    drop(app);
    let app = dir.open(&g.deployment_id, clock);
    let consumed = app.post(path, good, &h, 409);
    assert_eq!(consumed["error"], "Work token already consumed");
    assert_eq!(consumed["code"], "work_token_consumed");
    app.post(path, good, &[TOKEN], 200);
}

#[test]
fn pow_difficulty_tracks_its_lane_and_refused_work_remains_spendable() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &TIME);
    let path = "epochs/42/join";
    // Fixed SHA-256 solutions for hour zero and link tag 1.
    for nonce in [
        138682, 526641, 536052, 893509, 1155611, 1424982, 1456736, 1457554,
    ] {
        let proof = pow(&json!("1"), 18, nonce);
        app.post(path, &Value::Null, &[("x-proxeny-pow", &proof)], 400);
    }
    let params = app.get("epochs/42/pow-params", &[], 200);
    assert_eq!(params.headers["x-proxeny-pow-bits"], "19");
    assert_eq!(params.json()["pow_bits"], 19);
    let proof = pow(&json!("1"), 19, 29099);
    let h = [
        ("x-proxeny-pow", proof.as_str()),
        ("content-type", "application/json"),
    ];
    let denied = app.request("POST", path, &h, b"null".to_vec(), 429);
    assert_eq!(denied.headers[header::RETRY_AFTER], "1");
    app.post(
        path,
        &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0],
        &[TOKEN],
        200,
    );
    TIME.fetch_add(1, Ordering::SeqCst);
    app.request("POST", path, &h, b"null".to_vec(), 400);
    app.request("POST", path, &h, b"null".to_vec(), 409);
}

#[test]
fn write_credentials_are_checked_before_decoding_json() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &TIME);
    let mime = ("content-type", "application/json");
    let wrong = "00".repeat(32);
    for path in [
        "epochs/42/wraps/delete",
        "epochs/42/wraps",
        "content/board",
        "content/comments",
        "content/mailbox",
        "content/responses",
        "content/polls",
        "content/polls/vote",
    ] {
        for (credentials, message) in [
            (vec![mime], "Expected one read token or work token"),
            (
                vec![mime, ("x-proxeny-read-token", &wrong)],
                "Expected one matching read token",
            ),
        ] {
            assert_eq!(
                app.request("POST", path, &credentials, b"{".to_vec(), 403)
                    .json()["error"],
                message
            );
        }
    }
    let work = pow(&json!("1"), 18, 138682);
    for (h, message) in [
        (TOKEN, "Invalid read token header"),
        (("x-proxeny-pow", &work), "Invalid work token header"),
    ] {
        assert_eq!(
            app.get("epochs/42/wraps/0", &[h, h], 403).json()["error"],
            message
        );
    }
}

#[test]
fn policy_sets_the_minimum_work_difficulty() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let mut g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &TIME);
    g.policy.pow_bits_default = 20;
    let r = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(1),
        nonce: [8; 16],
        payload: AuthorityGovPayload::SetPolicy(g.policy.clone()),
    };
    let auth = authority::quorum(&g.deployment_id, &r);
    app.post(
        "governance",
        &json!({"record":r,"authorization":["quorum",auth]}),
        &[],
        200,
    );
    let params = app.get("epochs/42/pow-params", &[], 200);
    assert_eq!(params.json()["pow_bits"], 20);
    assert_eq!(params.headers["x-proxeny-pow-bits"], "20");
    let record = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    let work = pow(&record["link_tag_l"], 18, 115379);
    assert_eq!(
        app.post("epochs/42/join", record, &[("x-proxeny-pow", &work)], 403)["error"],
        "PoW difficulty below required minimum"
    );
}

#[test]
fn wrap_fetch_work_scales_up_without_spending_member_egress() {
    use proxeny_core::v2::pow::RateLimiterConfig;
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let node = V2Node::create(
        &dir.0,
        &V2GenesisDoc::from(&g),
        key(2),
        Arc::clone(&KEYS),
        || Ok(TIME.load(Ordering::SeqCst)),
    )
    .unwrap();
    // Put both the byte budget and load threshold at the boundary with two fixture requests.
    node.configure_rate_limiter(RateLimiterConfig {
        pow_escalation_threshold: std::num::NonZeroU64::new(2).unwrap(),
        pow_egress_capacity_bytes: 524_288,
        ..RateLimiterConfig::default()
    });
    let app = Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap());
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &TIME);
    let work = |nonce: &str, solution: &str| {
        json!({"deployment_id":g.deployment_id,"epoch":"42","scope":"wraps-fetch",
        "target":{"minute_bucket":"2","client_nonce":nonce.repeat(16)},"bits":"18","solution_nonce":solution}).to_string()
    };
    let wrap = "epochs/42/wraps/0";
    app.get(wrap, &[("x-proxeny-pow", &work("00", "154955"))], 200);
    let refused = app.get(
        "epochs/42/wrap-bitmap",
        &[("x-proxeny-pow", &work("01", "306093"))],
        429,
    );
    assert_eq!(refused.json()["error"], "Rate limited");
    assert_eq!(refused.headers[header::RETRY_AFTER], "1");
    assert_eq!(
        app.get("epochs/42/pow-params", &[], 200).json()["pow_bits"],
        19
    );
    assert_eq!(app.get(wrap, &[TOKEN], 200).binary().len(), 524_288);
    assert_eq!(
        app.get("epochs/42/content/board", &[TOKEN], 200)
            .binary()
            .len(),
        524_288
    );
}

#[test]
fn a_stored_blob_accepts_either_read_credential() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(42).unwrap(), &TIME);
    let StateLeaf::AuthorityGov { payload_digest, .. } = app.leaves()[0] else {
        panic!("expected open epoch")
    };
    let path = format!("blobs/{}", payload_digest.to_hex());
    assert_eq!(
        app.get(&path, &[], 403).json()["error"],
        "Expected one read token or work token"
    );
    let work = json!({"deployment_id":g.deployment_id,"epoch":"42","scope":"blob-fetch",
        "target":{"minute_bucket":"2","client_nonce":"00".repeat(16)},"bits":"18","solution_nonce":"238334"}).to_string();
    let member = app.get(&path, &[TOKEN], 200);
    let anonymous = app.get(&path, &[("x-proxeny-pow", &work)], 200);
    assert_eq!(digest(member.binary()), payload_digest);
    assert_eq!(member.binary(), anonymous.binary());
}
