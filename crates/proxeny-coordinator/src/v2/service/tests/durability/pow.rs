use super::*;

#[test]
fn invalid_proof_consumes_work_only_after_cap_and_budget() {
    let dir = Dir::new();
    let g = config();
    let n = dir.node(&g);
    let epoch = Epoch::new(1).unwrap();
    let pow = PowSubmission {
        deployment_id: g.deployment_id.clone(),
        epoch,
        scope: PowScope::ProofSubmit,
        target: PowTarget::ProofGate {
            hour_bucket: 0,
            link_tag_l: Bn254Scalar::from_decimal("1").unwrap(),
        },
        bits: 18,
        solution_nonce: 75692,
    };
    let auth = CallerCredential::Pow(&pow);
    assert_eq!(
        n.submit_join(epoch, &vec![0; 32769], auth)
            .unwrap_err()
            .status(),
        413
    );
    n.lock().limiter = TenantRateLimiter::new(proxeny_core::v2::pow::RateLimiterConfig {
        pow_capacity: 0,
        ..Default::default()
    });
    assert!(matches!(
        n.submit_join(epoch, b"{}", auth),
        Err(ServiceError::RateLimited { .. })
    ));
    n.lock().limiter = TenantRateLimiter::default();
    let valid =
        canonical_json_bytes(&VECTORS["blobDigests"]["enrollmentSeal"]["value"][0]).unwrap();
    assert_eq!(
        n.submit_join(epoch, &valid, auth).unwrap_err().to_string(),
        invalid("Work token binds a different link tag").to_string()
    );
    drop(n);
    let n = dir.reopen(&g.deployment_id).unwrap();
    assert_eq!(n.submit_join(epoch, b"{}", auth).unwrap_err().status(), 409);
}

#[test]
fn missing_bulk_pages_commit_read_work_without_charging_member_page_bytes() {
    use proxeny_core::v2::pow::RateLimiterConfig;
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let epoch = Epoch::new(1).unwrap();
    open_epoch(&node, epoch, Bn254Scalar::ZERO);
    node.configure_rate_limiter(RateLimiterConfig {
        read_token_egress_capacity_bytes: WRAP_PAGE_BYTES as u64,
        read_token_egress_refill_bytes_per_sec: 0,
        ..Default::default()
    });
    for (scope, nonce, collection) in [
        (
            PowScope::ReadFetch,
            138_368,
            pages::Collection::Content(content::ContentKind::BoardPost),
        ),
        (
            PowScope::MigrationWrapsFetch,
            149_081,
            pages::Collection::MigrationWraps,
        ),
    ] {
        let work = PowSubmission {
            deployment_id: g.deployment_id.clone(),
            epoch,
            scope,
            bits: 18,
            solution_nonce: nonce,
            target: PowTarget::WrapsFetch {
                minute_bucket: 2,
                client_nonce: [0; 16],
            },
        };
        let auth = CallerCredential::Pow(&work);
        rejected(
            node.bulk_page(epoch, collection, 1, auth),
            404,
            "Missing page",
        );
        rejected(
            node.bulk_page(epoch, collection, 0, auth),
            409,
            "Work token already consumed",
        );
        rejected(
            node.bulk_page(epoch, collection, 1, CallerCredential::ReadToken(&[4; 32])),
            404,
            "Missing page",
        );
    }
    assert_eq!(
        node.get_migration_wraps(epoch, 0, CallerCredential::ReadToken(&[4; 32]))
            .unwrap()
            .len(),
        WRAP_PAGE_BYTES
    );
}

#[test]
fn bulk_page_cache_bounds_memory_and_packs_single_pages_across_epochs() {
    use proxeny_core::v2::pow::RateLimiterConfig;
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let epoch1 = Epoch::new(1).unwrap();
    open_epoch(&node, epoch1, Bn254Scalar::ZERO);
    node.configure_rate_limiter(RateLimiterConfig {
        read_token_egress_capacity_bytes: WRAP_PAGE_BYTES as u64 * 32,
        read_token_egress_refill_bytes_per_sec: 0,
        ..Default::default()
    });
    let large_cipher = vec![0x5a_u8; 70_000];
    let mut epoch1_ids = Vec::new();
    {
        let rt = node.lock();
        for idx in 0_u8..5 {
            let id = digest(&[idx]).unwrap().to_hex();
            rt.db
                .execute(
                    "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at) VALUES(1,?,NULL,?,120)",
                    params![id, large_cipher],
                )
                .unwrap();
            epoch1_ids.push(id);
        }
        for ep in 2_u64..=20 {
            let id = digest(&ep.to_be_bytes()).unwrap().to_hex();
            rt.db
                .execute(
                    "INSERT INTO v2_board_posts(epoch,object_id,target_hash,ciphertext,created_at) VALUES(?,?,NULL,?,120)",
                    params![ep, id, b"post".as_slice()],
                )
                .unwrap();
        }
    }
    epoch1_ids.sort();
    let auth = CallerCredential::ReadToken(&[4; 32]);
    let kind = pages::Collection::Content(content::ContentKind::BoardPost);
    let page0 = node.bulk_page(epoch1, kind, 0, auth).unwrap();
    let page1 = node.bulk_page(epoch1, kind, 1, auth).unwrap();
    let parsed0 = unpack_padded_json_page::<Value>(&page0).unwrap();
    let parsed1 = unpack_padded_json_page::<Value>(&page1).unwrap();
    assert_eq!((parsed0.total_pages, parsed1.total_pages), (2, 2));
    let mut seen_ids: Vec<String> = parsed0
        .items
        .into_iter()
        .chain(parsed1.items)
        .map(|item| item["object_id"].as_str().unwrap().to_owned())
        .collect();
    seen_ids.sort();
    assert_eq!(seen_ids, epoch1_ids);
    rejected(node.bulk_page(epoch1, kind, 2, auth), 404, "Missing page");
    for ep in 2_u64..=20 {
        let ep_page = node
            .bulk_page(Epoch::new(ep).unwrap(), kind, 0, auth)
            .unwrap();
        let parsed = unpack_padded_json_page::<Value>(&ep_page).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(
            parsed.items[0]["object_id"].as_str().unwrap(),
            digest(&ep.to_be_bytes()).unwrap().to_hex()
        );
    }
    let (layout_count, page_count) = node.lock().bulk_pages.borrow().cached_counts();
    assert!(
        layout_count <= 64,
        "unexpected layout cache count: {layout_count}"
    );
    assert!(
        page_count <= 16,
        "unexpected page cache count: {page_count}"
    );
    assert_eq!(node.bulk_page(epoch1, kind, 0, auth).unwrap(), page0);
}
