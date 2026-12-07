use super::*;
use proxeny_core::v2::pow::RateLimiterConfig;
use v2::service::content::ContentKind;

static BULK: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../fixtures/v2-content.json")).unwrap());

fn submit_body(id: &DeploymentId, seq: LogSeq, seed: u8, kind: ContentKind, v: &Value) -> Value {
    let ciphertext = vec![7; v["size"].as_u64().unwrap().try_into().unwrap()];
    content::signed_submission(
        id,
        (epoch(), seq),
        seed,
        kind,
        v,
        root("commitmentRoot"),
        &ciphertext,
    )
}

#[test]
fn board_reads_charge_one_padded_page_for_a_board_larger_than_eight_mib() {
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
    node.configure_rate_limiter(RateLimiterConfig {
        read_token_egress_capacity_bytes: 524_288,
        read_token_egress_refill_bytes_per_sec: 524_288,
        ..RateLimiterConfig::default()
    });
    let app = Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap());
    let seq = enroll_primary(&app, &dir, &g, &TIME);
    let posts = BULK["posts"].as_array().unwrap();
    let mut stored_bytes = 0;
    for p in posts {
        let msg = submit_body(&g.deployment_id, seq, 0x33, ContentKind::BoardPost, p);
        let size = p["size"].as_u64().unwrap();
        let wire_size = match size {
            3_500 => 8 * 1024,
            15_500 => 32 * 1024,
            _ => panic!("unexpected fixture ciphertext size"),
        };
        let mut body = canonical_json_bytes(&msg).unwrap();
        assert!(body.len() <= wire_size);
        body.resize(wire_size, b' ');
        app.request(
            "POST",
            "content/board",
            &[TOKEN, ("content-type", "application/json")],
            body,
            200,
        );
        stored_bytes += size;
        TIME.fetch_add(1, Ordering::SeqCst);
    }
    assert!(stored_bytes > 8 * 1024 * 1024);
    let path = "epochs/42/content/board";
    assert_eq!(
        app.get(&format!("{path}?page=999"), &[TOKEN], 404).json()["error"],
        "Missing page"
    );
    let mut rows = posts.iter();
    for index in 0.. {
        let url = format!("{path}?page={index}");
        let reply = app.get(&url, &[TOKEN], 200);
        assert_eq!(reply.binary().len(), 524_288);
        let page = unpack_padded_json_page::<Value>(reply.binary()).unwrap();
        assert_eq!(page.page_index, index);
        for item in page.items {
            let expected = rows.next().unwrap();
            assert_eq!(item["object_id"], expected["id"]);
            assert_eq!(
                item["ciphertext"].as_str().unwrap().len() as u64,
                2 * expected["size"].as_u64().unwrap()
            );
        }
        if index == 0 {
            let limited = app.get(&url, &[TOKEN], 429);
            assert_eq!(limited.json()["error"], "Rate limited");
            assert_eq!(limited.headers[header::RETRY_AFTER], "1");
        }
        if index + 1 == page.total_pages {
            break;
        }
        TIME.fetch_add(1, Ordering::SeqCst);
    }
    assert_eq!(rows.next(), None);
}

fn competitor() -> Value {
    let mut blob = VECTORS["blobDigests"]["personaClaimProof"]["value"].clone();
    let other = &PROOFS["competitor"];
    for (i, key) in [
        "tag_nonce",
        "persona_tag",
        "nullifier",
        "link_tag_l",
        "persona_pk_field",
    ]
    .iter()
    .enumerate()
    {
        blob["claim_gate_inputs"][*key] = other["inputs"][i].clone();
    }
    blob["proof"] = other["proof"].clone();
    blob["ban_chunks"][0]["proof"] = other["chunk"].clone();
    blob
}

#[test]
fn poll_cap_is_per_persona_and_refusals_leave_no_poll() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let first = enroll_primary(&app, &dir, &g, &TIME);
    let second = claim_as(&app, &g.deployment_id, &competitor(), 13);
    assert_eq!(second.get(), 9);
    for (i, poll) in BULK["polls"].as_array().unwrap().iter().enumerate() {
        let (seed, seq) = if i == 9 { (13, second) } else { (0x33, first) };
        let body = submit_body(&g.deployment_id, seq, seed, ContentKind::Poll, poll);
        if i == 8 {
            assert_eq!(
                app.post("content/polls", &body, &[TOKEN], 429)["error"],
                "Poll cap exceeded"
            );
        } else {
            app.post("content/polls", &body, &[TOKEN], 200);
        }
    }
    let page = app.get("epochs/42/content/polls", &[TOKEN], 200);
    let items = unpack_padded_json_page::<Value>(page.binary())
        .unwrap()
        .items;
    let ids = items.iter().map(|r| &r["object_id"]).collect::<Vec<_>>();
    assert_eq!(ids.len(), 9);
    assert!(!ids.contains(&&BULK["polls"][8]["id"]));
    assert!(ids.contains(&&BULK["polls"][9]["id"]));
}
