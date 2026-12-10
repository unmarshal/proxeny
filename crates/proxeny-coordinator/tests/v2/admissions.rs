use super::*;
use v2::service::admissions::{Handoff, Invite, migration_signing_value};
static NOW: AtomicU64 = AtomicU64::new(120);
pub fn cert(g: &GenesisConfig, code: AdmissionCode, num: &str) -> AdmissionCertPayload {
    let kind = match code {
        AdmissionCode::DirectQr => AdmitKind::DirectQr,
        AdmissionCode::Invite(_) => AdmitKind::InviteClaim,
    };
    let id = Bn254Scalar::from_decimal(num).unwrap();
    let epoch = Epoch::new(1).unwrap();
    let msg = c::admission_cert_preimage(&g.deployment_id, kind, code.digest(), id, epoch, 2);
    AdmissionCertPayload {
        admit_kind: kind,
        code_hash_or_zero: code,
        directory_id_hash: id,
        e_mint: epoch,
        valid_epochs: 2,
        admin_pk: pk(1),
        admin_sig: sig(1, &msg),
        bearer_pk: None,
        bearer_sig: None,
    }
}

#[test]
fn signed_admissions_retry_ack_and_tenant_handoffs() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(NOW.load(Ordering::SeqCst)));
    let e = Epoch::new(1).unwrap();
    authority::open_epoch(&app, &g, e, &NOW);
    let secret = b"one-time-code";
    let hash = NonZeroSha256::new(digest(secret)).unwrap();
    let invite = Invite {
        code_hash: hash,
        e_mint: e,
        valid_epochs: 2,
        wrapped_board_key: b"opaque",
    };
    let iv = json!({"code_hash":hash.to_hex(),"e_mint":e,"valid_epochs":2,"wrapped_board_key":hex::encode(b"opaque"),
        "signature":indexed(&invite.signing_value(&g.deployment_id).unwrap())});
    app.post("invites", &iv, &[], 200);
    let certificate = cert(&g, AdmissionCode::Invite(hash), "5");
    let body = json!({"code_hash":hash.to_hex(),"cert":certificate});
    let wrap = app.post("epochs/1/claim", &body, &[], 200);
    NOW.fetch_add(15, Ordering::SeqCst);
    let pin = app.head();
    NOW.fetch_add(880, Ordering::SeqCst);
    assert_eq!(app.post("epochs/1/claim", &body, &[], 200), wrap);
    assert_eq!(app.head(), pin);
    let wrong = json!({"code_hash":hash.to_hex(),"cert":cert(&g,AdmissionCode::Invite(hash),"6")});
    assert_eq!(
        app.post("epochs/1/claim", &wrong, &[], StatusCode::CONFLICT.as_u16())["error"],
        "Invite already claimed"
    );
    let ack = json!({
        "code_hash":hash.to_hex(),
        "directory_id_hash": certificate.directory_id_hash,
        "cert_digest": canonical_json_digest(&certificate).unwrap()
    });
    assert_eq!(
        app.post(
            "epochs/2/claim/ack",
            &ack,
            &[],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Wrong admission epoch"
    );
    app.post("epochs/1/claim/ack", &ack, &[], 200);
    assert_eq!(
        app.post("epochs/1/claim", &body, &[], StatusCode::GONE.as_u16())["error"],
        "Invite wrap expired or acknowledged"
    );
    let bytes: u64 = dir
        .db(&g.deployment_id)
        .query_row("SELECT count(wrapped_board_key) FROM v2_invites", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(bytes, 0);
    handoffs(&app, &g, e);
}

fn handoffs(app: &Client, g: &GenesisConfig, e: Epoch) {
    let cert = cert(g, AdmissionCode::DirectQr, "7");
    let handoff = Handoff {
        key_hash: digest(b"key"),
        wrapped_board_key: b"wrapped",
    };
    let w = json!({"handoff_key_hash":handoff.key_hash,"wrapped_board_key":hex::encode(handoff.wrapped_board_key)});
    let mut direct = w.clone();
    direct["cert"] = json!(cert);
    direct["signature"] = json!(indexed(
        &handoff
            .direct_signing_value(&g.deployment_id, &cert)
            .unwrap()
    ));
    let mut wrong_kind = direct.clone();
    wrong_kind["cert"]["admit_kind"] = json!(AdmitKind::InviteClaim);
    assert_eq!(
        app.post("epochs/1/direct-admit", &wrong_kind, &[], 400)["error"],
        "Admission kind and code disagree"
    );
    app.post("epochs/1/direct-admit", &direct, &[], 200);
    let hash = handoff.key_hash.to_hex();
    assert_eq!(
        app.get(&format!("epochs/1/direct-admit/{hash}"), &[], 200)
            .binary(),
        b"wrapped"
    );
    assert_eq!(
        app.get(
            &format!("epochs/2/direct-admit/{hash}"),
            &[],
            StatusCode::NOT_FOUND.as_u16()
        )
        .json()["error"],
        "Record not found"
    );
    let now = NOW.load(Ordering::SeqCst);
    let sig = indexed(&migration_signing_value(&g.deployment_id, e, &[handoff], now).unwrap());
    app.post(
        "epochs/1/migration-wraps",
        &json!({"wraps":[w],"issued_at":now,"signature":sig}),
        &[],
        200,
    );
    let path = "epochs/1/migration-wraps/0";
    assert_eq!(
        app.get(path, &[], StatusCode::FORBIDDEN.as_u16()).json()["error"],
        "Expected one read token or work token"
    );
    let page = app.get(path, &[TOKEN], 200);
    assert_eq!(page.binary().len(), 524_288);
    assert_eq!(
        unpack_padded_json_page::<Value>(page.binary())
            .unwrap()
            .items,
        vec![w]
    );
    let deadline = now.div_ceil(60) * 60 + 900;
    NOW.store(deadline - 1, Ordering::SeqCst);
    app.get(&format!("epochs/1/direct-admit/{hash}"), &[], 200);
    NOW.store(deadline, Ordering::SeqCst);
    assert_eq!(
        app.get(
            &format!("epochs/1/direct-admit/{hash}"),
            &[],
            StatusCode::NOT_FOUND.as_u16()
        )
        .json()["error"],
        "Record not found"
    );
}

#[test]
fn claim_after_rollover_returns_the_mint_key_and_acknowledges_in_the_live_epoch() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let mint = Epoch::new(1).unwrap();
    authority::open_epoch(&app, &g, mint, &TIME);
    let code = b"rollover";
    let code_hash = NonZeroSha256::new(digest(code)).unwrap();
    let invite = Invite {
        code_hash,
        e_mint: mint,
        valid_epochs: 2,
        wrapped_board_key: b"first",
    };
    app.post(
        "invites",
        &json!({
            "code_hash":code_hash.to_hex(),
            "e_mint":mint,
            "valid_epochs":2,
            "wrapped_board_key":hex::encode(invite.wrapped_board_key),
            "signature":indexed(&invite.signing_value(&g.deployment_id).unwrap())
        }),
        &[],
        200,
    );
    authority::open_epoch(&app, &g, Epoch::new(2).unwrap(), &TIME);
    let cert = cert(&g, AdmissionCode::Invite(code_hash), "5");
    let req = json!({"code_hash":code_hash.to_hex(),"cert":cert});
    assert_eq!(
        app.post(
            "epochs/1/claim",
            &req,
            &[],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Wrong admission epoch"
    );
    let claimed = app.post("epochs/2/claim", &req, &[], 200);
    assert_eq!(
        claimed,
        json!({"e_mint":mint,"wrapped_board_key":hex::encode(b"first")})
    );
    app.post(
        "epochs/2/claim/ack",
        &json!({
            "code_hash":code_hash.to_hex(),
            "directory_id_hash":cert.directory_id_hash,
            "cert_digest":canonical_json_digest(&cert).unwrap()
        }),
        &[],
        200,
    );
    assert_eq!(
        app.post("epochs/2/claim", &req, &[], StatusCode::GONE.as_u16())["error"],
        "Invite wrap expired or acknowledged"
    );
}

#[test]
fn claim_and_ack_accept_only_the_client_derived_identifier() {
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(120));
    let e = Epoch::new(42).unwrap();
    let code = VECTORS["invite"]["code"].as_str().unwrap();
    let hash = c::derive_invite_code_hash(&g.deployment_id, code).unwrap();
    let wire: String = serde_json::from_str(include_str!(
        "../../../proxeny-core/fixtures/v2-invite-wrap.json"
    ))
    .unwrap();
    let bytes = hex::decode(&wire).unwrap();
    let invite = Invite {
        code_hash: hash,
        e_mint: e,
        valid_epochs: 2,
        wrapped_board_key: &bytes,
    };
    let iv = json!({"code_hash":hash.to_hex(),"e_mint":e,"valid_epochs":2,"wrapped_board_key":wire,
        "signature":indexed(&invite.signing_value(&g.deployment_id).unwrap())});
    app.post("invites", &iv, &[], 200);
    let mut cert = cert(&g, AdmissionCode::Invite(hash), "5");
    cert.e_mint = e;
    cert.admin_sig = sig(
        1,
        &c::admission_cert_preimage(
            &g.deployment_id,
            cert.admit_kind,
            cert.code_hash_or_zero.digest(),
            cert.directory_id_hash,
            e,
            2,
        ),
    );
    let body = json!({"code_hash": hash.to_hex(), "cert":cert});
    let ack = json!({"code_hash":hash.to_hex(),"directory_id_hash":cert.directory_id_hash,
        "cert_digest":canonical_json_digest(&cert).unwrap()});
    for (path, valid) in [("epochs/42/claim", &body), ("epochs/42/claim/ack", &ack)] {
        let mut raw = valid.clone();
        raw["code"] = json!(code);
        for only_raw in [false, true] {
            if only_raw {
                raw.as_object_mut().unwrap().remove("code_hash");
            }
            assert_eq!(
                app.post(path, &raw, &[], 400)["error"],
                "Unknown request field"
            );
        }
        let reply = app.post(path, valid, &[], 200);
        if path.ends_with("/claim") {
            assert_eq!(reply, json!({"e_mint":e,"wrapped_board_key":wire}));
        }
    }
    assert_eq!(
        app.post("epochs/42/claim", &body, &[], 410)["error"],
        "Invite wrap expired or acknowledged"
    );
}

#[test]
fn bulk_migration_download_splits_handoffs_across_fixed_size_pages() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    let epoch = Epoch::new(1).unwrap();
    authority::open_epoch(&app, &g, epoch, &TIME);
    let encrypted = vec![7; 12_000];
    let wraps = (0..24)
        .map(|i| Handoff {
            key_hash: Sha256Digest::from_bytes([i; 32]),
            wrapped_board_key: &encrypted,
        })
        .collect::<Vec<_>>();
    let records = wraps
        .iter()
        .map(|w| {
            json!({"handoff_key_hash":w.key_hash,
        "wrapped_board_key":hex::encode(w.wrapped_board_key)})
        })
        .collect::<Vec<_>>();
    let at = TIME.load(Ordering::SeqCst);
    let sig = indexed(&migration_signing_value(&g.deployment_id, epoch, &wraps, at).unwrap());
    app.post(
        "epochs/1/migration-wraps",
        &json!({"wraps":records,"issued_at":at,"signature":sig}),
        &[],
        200,
    );
    let mut retrieved = Vec::new();
    for index in 0..2 {
        let reply = app.get(&format!("epochs/1/migration-wraps/{index}"), &[TOKEN], 200);
        assert_eq!(reply.binary().len(), 524_288);
        let page = unpack_padded_json_page::<Value>(reply.binary()).unwrap();
        assert_eq!((page.page_index, page.total_pages), (index, 2));
        retrieved.extend(page.items);
    }
    assert_eq!(retrieved, records);
}

fn invite_request(g: &GenesisConfig, hash: NonZeroSha256, wrap: &[u8]) -> Value {
    let epoch = Epoch::new(1).unwrap();
    // Construct the signed wire input independently so an empty wrap reaches the receiver.
    let statement = json!([
        "proxeny-invite-v2",
        g.deployment_id,
        epoch,
        hash.to_hex(),
        "2",
        digest(wrap)
    ]);
    json!({"code_hash":hash.to_hex(),"e_mint":epoch,"valid_epochs":2,
           "wrapped_board_key":hex::encode(wrap),"signature":indexed(&statement)})
}

#[test]
fn invite_rejects_an_empty_signed_wrap() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(120));
    let hash = NonZeroSha256::new(digest(b"invite")).unwrap();
    assert_eq!(
        app.post(
            "invites",
            &invite_request(&g, hash, &[]),
            &[],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Empty wrapped board key"
    );
    app.post(
        "invites",
        &invite_request(&g, hash, b"wrap"),
        &[],
        StatusCode::OK.as_u16(),
    );
}

#[test]
fn invite_claim_requires_the_certificate_to_bind_the_requested_code_hash() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(120));
    let hash = NonZeroSha256::new(digest(b"invite")).unwrap();
    app.post(
        "invites",
        &invite_request(&g, hash, b"wrap"),
        &[],
        StatusCode::OK.as_u16(),
    );
    let claim = |bound| json!({"code_hash":hash.to_hex(),"cert":cert(&g, AdmissionCode::Invite(bound),"5")});
    let other = NonZeroSha256::new(digest(b"other")).unwrap();
    assert_eq!(
        app.post(
            "epochs/1/claim",
            &claim(other),
            &[],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Invite code mismatch"
    );
    assert_eq!(
        app.post("epochs/1/claim", &claim(hash), &[], StatusCode::OK.as_u16())["wrapped_board_key"],
        hex::encode(b"wrap")
    );
}

#[test]
fn bulk_page_decoder_rejects_a_page_missing_one_padding_byte() {
    let mut pages = pack_padded_json_pages(&[7]).unwrap();
    let page = pages.first_mut().unwrap();
    assert_eq!(unpack_padded_json_page::<u8>(page).unwrap().items, [7]);
    assert_eq!(page.pop(), Some(b' '));
    assert_eq!(
        unpack_padded_json_page::<u8>(page).unwrap_err(),
        proxeny_core::Rejection::new(StatusCode::BAD_REQUEST.as_u16(), "Incorrect padded size")
    );
}
