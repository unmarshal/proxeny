use super::*;
use v2::AppendFreeze;

fn governance_body(g: &GenesisConfig, payload: AuthorityGovPayload) -> Value {
    let r = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(1),
        nonce: [3; 16],
        payload,
    };
    json!({"record":r,"authorization":["quorum",authority::quorum(&g.deployment_id,&r)]})
}

fn invite_hash(g: &GenesisConfig) -> NonZeroSha256 {
    c::derive_invite_code_hash(&g.deployment_id, "000102030405060708090a0b0c0d0e0f").unwrap()
}

fn create_unclaimed_invite(app: &Client, g: &GenesisConfig) {
    let invite = v2::service::admissions::Invite {
        code_hash: invite_hash(g),
        e_mint: Epoch::new(1).unwrap(),
        valid_epochs: 2,
        wrapped_board_key: b"mint wrap",
    };
    let signature = indexed(&invite.signing_value(&g.deployment_id).unwrap());
    app.post("invites",&json!({"code_hash":invite.code_hash.to_hex(),"e_mint":invite.e_mint,
        "valid_epochs":invite.valid_epochs,"wrapped_board_key":hex::encode(invite.wrapped_board_key),
        "signature":signature}),&[],200);
}

fn frozen_writes(app: &Client, g: &GenesisConfig, reason: &str) {
    let e = Epoch::new(1).unwrap();
    let code = invite_hash(g);
    let cert = admissions::cert(g, AdmissionCode::Invite(code), "5");
    let direct = admissions::cert(g, AdmissionCode::DirectQr, "6");
    let hash = digest(b"handoff");
    let signature = indexed(&json!("unused"));
    let moderation = ModerationPayload::HideObject {
        epoch: e,
        object_kind: ModeratedObjectKind::Post,
        object_id: hash,
        reason: "test".to_owned().try_into().unwrap(),
    };
    let cases = [
        (
            "epochs/1/claim",
            json!({"code_hash":code.to_hex(),"cert":cert}),
        ),
        (
            "epochs/1/direct-admit",
            json!({"cert":direct,"handoff_key_hash":hash,"wrapped_board_key":"aa","signature":signature}),
        ),
        (
            "invites",
            json!({"code_hash":code.to_hex(),"e_mint":e,"valid_epochs":1,"wrapped_board_key":"aa","signature":signature}),
        ),
        (
            "epochs/1/migration-wraps",
            json!({"wraps":[{"handoff_key_hash":hash,"wrapped_board_key":"aa"}],"issued_at":122,"signature":signature}),
        ),
        (
            "epochs/1/persona-names",
            json!({"claim_seq":"0","persona_pk":pk(9),"ciphertext":"aa","persona_sig":sig(9,&json!(0))}),
        ),
        (
            "mod-accept",
            json!({"persona_pk":pk(9),"keys":[],"signatures":[],"persona_sig":sig(9,&json!(0))}),
        ),
        (
            "moderation",
            json!({"action":moderation,"nonce":hex::encode([1;16]),"authorization":["admin",signature]}),
        ),
        (
            "governance",
            governance_body(g, AuthorityGovPayload::SetPolicy(g.policy.clone())),
        ),
    ];
    for (path, body) in cases {
        assert_eq!(app.post(path, &body, &[], 503)["error"], reason, "{path}");
    }
    let key = pk(9).to_hex();
    let sig = sig(9, &Value::Null).to_hex();
    let claim_headers = [
        TOKEN,
        ("x-proxeny-persona-key", &key),
        ("x-proxeny-persona-sig", &sig),
        ("x-proxeny-persona-slot", "0"),
    ];
    for path in [
        "epochs/1/persona-claims",
        "epochs/1/join",
        "epochs/1/wraps",
        "epochs/1/wraps/delete",
        "content/board",
        "content/comments",
        "content/mailbox",
        "content/responses",
        "content/polls",
        "content/polls/vote",
    ] {
        assert_eq!(
            app.post(path, &Value::Null, &claim_headers, 503)["error"],
            reason,
            "{path}"
        );
    }
    for path in ["epochs/1/activate", "epochs/1/seal"] {
        assert_eq!(
            app.post(path, &json!({}), &[("x-proxeny-operator-sig", &sig)], 503)["error"],
            reason
        );
    }
}

#[test]
fn both_freezes_guard_every_write_and_checkpoint_signature() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    for (freeze, reason) in [
        (AppendFreeze::BackupRestore, "backup_restore"),
        (AppendFreeze::WitnessTransition, "witness_transition"),
    ] {
        let dir = Dir::new();
        let g = config();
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
        authority::open_epoch(&app, &g, Epoch::new(1).unwrap(), &TIME);
        create_unclaimed_invite(&app, &g);
        let head = app.head();
        node.set_freeze(freeze).unwrap();
        frozen_writes(&app, &g, reason);
        let wrong = "00".repeat(32);
        match freeze {
            AppendFreeze::WitnessTransition => {
                assert_eq!(
                    app.get(
                        "epochs/1/wraps/0",
                        &[("x-proxeny-read-token", &wrong)],
                        StatusCode::FORBIDDEN.as_u16()
                    )
                    .json()["error"],
                    "Expected one matching read token"
                );
                for path in [
                    "epochs/1/wraps/0",
                    "epochs/1/wrap-bitmap",
                    "epochs/1/content/board",
                    "epochs/1/migration-wraps/0",
                ] {
                    app.get(path, &[TOKEN], 200);
                }
            }
            AppendFreeze::BackupRestore => {
                assert_eq!(
                    app.get(
                        "epochs/1/wraps/0",
                        &[TOKEN],
                        StatusCode::SERVICE_UNAVAILABLE.as_u16()
                    )
                    .json()["error"],
                    reason
                );
            }
            AppendFreeze::Active => unreachable!(),
        }
        let claim_state: String = dir
            .db(&g.deployment_id)
            .query_row("SELECT claim_state FROM v2_invites", [], |row| row.get(0))
            .unwrap();
        assert_eq!(claim_state, "unclaimed");
        assert!(
            matches!(node.flush_checkpoint(),Err(v2::service::ServiceError::Frozen(f)) if f == freeze)
        );
        assert_eq!(node.head_checkpoint().unwrap().body, head.format_body());
        let witnesses = governance_body(
            &g,
            AuthorityGovPayload::SetWitnesses {
                new_witnesses: g.witnesses.clone(),
                freeze_tree_size: head.tree_size,
                prev_checkpoint_root: head.root_hash,
            },
        );
        match freeze {
            AppendFreeze::WitnessTransition => {
                app.post("governance", &witnesses, &[], 200);
                assert_eq!(node.freeze(), AppendFreeze::Active);
            }
            AppendFreeze::BackupRestore => assert_eq!(
                app.post("governance", &witnesses, &[], 503)["error"],
                reason
            ),
            AppendFreeze::Active => unreachable!(),
        }
    }
}

#[test]
fn ohttp_transport_governance_requires_an_enabled_gateway() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(120));
    let r = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(0),
        nonce: [2; 16],
        payload: AuthorityGovPayload::SetTransport {
            mode: TransportMode::Ohttp,
            ohttp_relay_url: Some("https://relay.example".into()),
            ohttp_gateway_key_digest: Some(digest(b"gateway")),
        },
    };
    let body =
        json!({"record":r,"authorization":["quorum",authority::quorum(&g.deployment_id,&r)]});
    assert_eq!(
        app.post("governance", &body, &[], 501)["error"],
        "OHTTP gateway not enabled"
    );
    assert_eq!(app.head().tree_size, 0);
}

#[test]
fn direct_admit_fetch_works_during_witness_transition_only() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    for freeze in [AppendFreeze::WitnessTransition, AppendFreeze::BackupRestore] {
        let dir = Dir::new();
        let g = config();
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
        authority::open_epoch(&app, &g, Epoch::new(1).unwrap(), &TIME);
        let cert = admissions::cert(&g, AdmissionCode::DirectQr, "8");
        let handoff = v2::service::admissions::Handoff {
            key_hash: digest(b"freeze-direct-handoff"),
            wrapped_board_key: b"direct wrap bytes",
        };
        let signature = indexed(
            &handoff
                .direct_signing_value(&g.deployment_id, &cert)
                .unwrap(),
        );
        let body = json!({
            "cert": cert,
            "handoff_key_hash": handoff.key_hash,
            "wrapped_board_key": hex::encode(handoff.wrapped_board_key),
            "signature": signature,
        });
        app.post("epochs/1/direct-admit", &body, &[], 200);
        let path = format!("epochs/1/direct-admit/{}", handoff.key_hash.to_hex());
        node.set_freeze(freeze).unwrap();
        match freeze {
            AppendFreeze::WitnessTransition => assert_eq!(
                app.get(&path, &[], StatusCode::OK.as_u16()).binary(),
                b"direct wrap bytes"
            ),
            AppendFreeze::BackupRestore => assert_eq!(
                app.get(&path, &[], StatusCode::SERVICE_UNAVAILABLE.as_u16())
                    .json()["error"],
                "backup_restore"
            ),
            AppendFreeze::Active => unreachable!(),
        }
    }
}
