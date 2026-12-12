use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn multi_tenant_selection_permissions_and_cold_replay() {
    let dir = Dir::new();
    let a = config();
    let b = GenesisConfig {
        deployment_id: "other-tenant".parse().unwrap(),
        ..config()
    };
    let registry = Arc::new(v2::MultiTenantV2Registry::new(
        dir.0.clone(),
        KEYS.as_ref().clone(),
        || Ok(120),
        |_| Ok(key(2)),
    ));
    for g in [&a, &b] {
        registry.create(&V2GenesisDoc::from(g), key(2)).unwrap();
        let mode = fs::metadata(dir.0.join(format!("{}.db", g.deployment_id.as_str())))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let app = Client::new(v2::http::multi_tenant_router(registry, CLIENT.into()).unwrap());
    assert_eq!(app.get("health", &[], 200).json()["ok"], true);
    let tenant = ("x-proxeny-deployment", a.deployment_id.as_str());
    let record = AuthorityGovRecord {
        nonce: [2; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetPolicy(a.policy.clone()),
    };
    let body = json!({"record":record,"authorization":["quorum",authority::quorum(&a.deployment_id,&record)]});
    app.post("t/slice-test/governance", &body, &[], 200);
    assert_eq!(
        app.get("t/other-tenant/health", &[], 200).json()["auth_seq"],
        "0"
    );
    assert_eq!(app.get("health", &[tenant], 200).json()["auth_seq"], "1");
    let pin = app.get("checkpoint/head", &[tenant], 200).bytes;
    app.get("t/other-tenant/checkpoint", &[tenant], 400);
    app.get("health", &[("x-proxeny-deployment", "missing")], 404);
    drop(app);
    let app = dir.open(&a.deployment_id, || Ok(120));
    assert_eq!(app.get("checkpoint/head", &[], 200).bytes, pin);
    assert_eq!(app.head().tree_size, 1);
    assert_eq!(app.get("health", &[], 200).json()["auth_seq"], "1");
}

#[test]
fn schema_contains_no_v1_identity_tables_or_columns() {
    let dir = Dir::new();
    let g = config();
    let _app = dir.create(&g, || Ok(120));
    let db = dir.db(&g.deployment_id);
    let mut stmt = db
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type='table'
         UNION SELECT p.name FROM sqlite_schema AS s
         JOIN pragma_table_info(s.name) AS p WHERE s.type='table'",
        )
        .unwrap();
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(names.iter().any(|s| s == "v2_state_log"));
    for banned in [
        "members",
        "admins",
        "admin_grants",
        "handle_salt",
        "handle_hash",
        "auth_pubkey",
        "escrow_blobs",
    ] {
        assert!(!names.iter().any(|s| s == banned), "{banned}");
    }
}

#[test]
fn cors_caps_and_error_responses() {
    let dir = Dir::new();
    let app = dir.create(&config(), || Ok(120));
    let good = [
        ("origin", CLIENT),
        ("access-control-request-method", "POST"),
        (
            "access-control-request-headers",
            "Content-Type, X-Proxeny-PoW",
        ),
    ];
    let r = app.request("OPTIONS", "governance", &good, vec![], 204);
    assert_eq!(r.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], CLIENT);
    let mut bad = good;
    bad[2].1 = "X-Unknown";
    app.request("OPTIONS", "governance", &bad, vec![], 403);
    app.get("checkpoint", &[("origin", "https://other.example")], 403);
    app.get("absent", &[], 404);
    app.get("tile/%ff", &[], 400);
    assert_eq!(
        app.get("tile/%30/000.p/1", &[], 400).json()["error"],
        "Noncanonical tile path"
    );
    app.request("POST", "governance", &[], b"{}".to_vec(), 415);
    let headers = [("content-type", "application/json")];
    app.request("POST", "epochs/1/join", &headers, vec![0; 32769], 413);
    for path in [
        "governance",
        "state-log/reseed",
        "epochs/1/wraps",
        "epochs/1/migration-wraps",
    ] {
        app.request("POST", path, &headers, vec![0; 1024 * 1024 + 1], 413);
        let expected = if path.ends_with("/wraps") || path == "state-log/reseed" {
            403
        } else {
            400
        };
        app.request("POST", path, &headers, vec![0; 32769], expected);
    }
}

#[test]
fn complete_tiles_are_immutable_and_out_of_range_indices_return_not_found() {
    let dir = Dir::new();
    let node = V2Node::create(
        &dir.0,
        &V2GenesisDoc::from(&config()),
        key(2),
        Arc::clone(&KEYS),
        || Ok(120),
    )
    .unwrap();
    for seq in 0..256 {
        let g = config();
        let record = AuthorityGovRecord {
            expected_auth_seq: AuthSeq::new(seq),
            nonce: [u8::try_from(seq).unwrap(); 16],
            payload: AuthorityGovPayload::SetPolicy(g.policy),
        };
        node.submit_governance(
            &record,
            proxeny_core::v2::state::GovAuthorization::Quorum(&authority::quorum(
                &g.deployment_id,
                &record,
            )),
        )
        .unwrap();
    }
    let app = Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap());
    let partial = app.get("tile/0/000.p/2", &[], StatusCode::OK.as_u16());
    let hashes = app.get("tile/0/000", &[], StatusCode::OK.as_u16());
    assert_eq!(hashes.binary().len(), 256 * 32);
    assert_eq!(app.get("tile/0/000", &[], 200).binary(), hashes.binary());
    assert_eq!(partial.binary(), &hashes.binary()[..64]);
    app.get("tile/data/000", &[], 200);
    assert_eq!(
        app.get("tile/0/001", &[], 404).json()["error"],
        "Tile outside snapshot"
    );
    let large = tlog::tile_path(0, 1 << 55, None).unwrap();
    for path in [large.clone(), large.replace("tile/0/", "tile/data/")] {
        assert_eq!(
            app.get(&path, &[], 404).json()["error"],
            "Tile outside snapshot"
        );
    }
}

#[test]
fn single_tenant_router_rejects_a_different_deployment_header() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(120));
    assert_eq!(
        app.get("health", &[("x-proxeny-deployment", "other-tenant")], 404)
            .json()["error"],
        "Unknown deployment"
    );
    assert_eq!(
        app.get(
            "health",
            &[("x-proxeny-deployment", g.deployment_id.as_str())],
            200
        )
        .json()["deployment"],
        json!(g.deployment_id)
    );
}
