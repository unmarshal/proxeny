use super::*;
use proxeny_core::v2::{
    audit::{self, ClientSyncPin, SyncUpdate},
    state::{LeafEvidence, TimeCheck, V2ProtocolState, migration_origin_preimage},
};

#[test]
fn verified_tiles_and_blobs_reseed_a_rolled_back_database() {
    let dir = Dir::new();
    let g = config();
    static TIME: AtomicU64 = AtomicU64::new(120);
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    app.get("checkpoint", &[], 404);
    app.get("checkpoints/0", &[], 200);
    let cfg = json!(gateway(0));
    app.post("gateway-config", &cfg, &[], 403);
    let disabled = app.control(
        &g.deployment_id,
        "gateway-config",
        &json!(["gateway-config", cfg]),
        &cfg,
        501,
    );
    assert_eq!(disabled["error"], "OHTTP gateway not enabled");
    let update = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(0),
        nonce: [1; 16],
        payload: AuthorityGovPayload::SetRecoveryRoot {
            recovery_root_pk: None,
        },
    };
    let quorum = authority::quorum(&g.deployment_id, &update);
    app.post(
        "governance",
        &json!({"record":update,"authorization":["quorum",quorum]}),
        &[],
        200,
    );
    TIME.store(135, Ordering::SeqCst);
    authority::witness(&app, "unknown", 400);
    let witness = authority::witness(&app, "witness", 200);
    app.post("state-log/cosign", &witness, &[], 400);
    let pin = app.note();
    assert_eq!(
        app.get("checkpoints/1", &[], 200).bytes,
        tlog::format_signed_note(&pin).as_bytes()
    );
    app.get("checkpoints/2", &[], 404);
    let bundle = app.get("bootstrap", &[], 200).json();
    assert_eq!(bundle["signed_checkpoint"], tlog::format_signed_note(&pin));
    let digest = canonical_json_digest(&update).unwrap();
    // Fixed blob-fetch work for the founding epoch before its first activation.
    let work = json!({"deployment_id":g.deployment_id,"epoch":"1","scope":"blob-fetch",
        "target":{"minute_bucket":"2","client_nonce":"00".repeat(16)},"bits":"18","solution_nonce":"351135"}).to_string();
    assert_eq!(
        app.get(&format!("blobs/{}", digest.to_hex()), &[], 403)
            .json()["error"],
        "Expected one read token or work token"
    );
    let raw = app.get(
        &format!("blobs/{}", digest.to_hex()),
        &[("x-proxeny-pow", &work)],
        200,
    );
    assert_eq!(raw.binary(), canonical_json_bytes(&update).unwrap());
    let hash = app.get("tile/0/000.p/1", &[], 200);
    let leaves = app.leaves();
    assert_eq!(
        hash.binary(),
        state_log::state_leaf_hash(&leaves[0]).as_bytes()
    );
    verify_sync(&bundle, &pin, &leaves, raw.binary(), &quorum);
    let record = &bundle["governance"][0];
    assert_eq!(
        record["leaf"]["raw_leaf"],
        hex::encode(state_log::encode_state_leaf(&leaves[0]))
    );
    assert_eq!(record["payload"], hex::encode(raw.binary()));
    drop(app);
    dir.db(&g.deployment_id)
        .execute_batch(
            "DELETE FROM v2_state_log;
         DELETE FROM v2_blobs;
         DELETE FROM v2_checkpoints WHERE tree_size=1;",
        )
        .unwrap();
    let app = dir.open(&g.deployment_id, || Ok(120));
    app.get("health", &[], 503);
    app.get("checkpoint", &[], 503);
    let recovery = json!({
        "leaves": [record["leaf"]],
        "blobs": [{"digest": digest, "payload": record["payload"]}],
        "signed_checkpoint": bundle["signed_checkpoint"]
    });
    assert_reseed_auth_and_apply(&app, &g, &bundle, &recovery);
    drop(app);
    assert_eq!(dir.open(&g.deployment_id, || Ok(120)).note(), pin);
}

fn assert_reseed_auth_and_apply(app: &Client, g: &GenesisConfig, bundle: &Value, recovery: &Value) {
    let mut bad = recovery.clone();
    bad["blobs"][0]["payload"] = json!("ff");
    let ckpt = bundle["signed_checkpoint"].as_str().unwrap();
    let op_sig = reseed_sig(&g.deployment_id, ckpt, 2);
    let wrong_sig = reseed_sig(&g.deployment_id, ckpt, 9);
    assert_eq!(
        app.post("state-log/reseed", recovery, &[], 403)["error"],
        "Operator signature required"
    );
    assert_eq!(
        app.post(
            "state-log/reseed",
            recovery,
            &[("x-proxeny-operator-sig", wrong_sig.as_str())],
            403
        )["error"],
        "Invalid operator authorization"
    );
    app.post(
        "state-log/reseed",
        &bad,
        &[("x-proxeny-operator-sig", op_sig.as_str())],
        400,
    );
    app.get("health", &[], 503);
    app.post(
        "state-log/reseed",
        recovery,
        &[("x-proxeny-operator-sig", op_sig.as_str())],
        200,
    );
}

fn verify_sync(
    bundle: &Value,
    note: &tlog::SignedNote,
    leaves: &[StateLeaf],
    blob: &[u8],
    quorum: &AdminQuorumCert,
) {
    let genesis = V2GenesisDoc::from_json(bundle["genesis"].clone()).unwrap();
    assert_eq!(
        genesis.config().unwrap().deployment_id,
        config().deployment_id
    );
    let mut state = V2ProtocolState::new(config()).unwrap();
    let pin = ClientSyncPin {
        origin: state.origin().into(),
        coord_pk: state.coord_checkpoint_pk(),
        tree_size: 0,
        root_hash: tlog::EMPTY_TREE_ROOT,
        latest_audit_tree_size: 0,
        latest_audit_root: tlog::EMPTY_TREE_ROOT,
        latest_audit_type_heads: TypeHead::genesis_array(),
        witnesses: state.witnesses().clone(),
    };
    state
        .apply(
            &leaves[0],
            LeafEvidence::Governance(
                blob,
                proxeny_core::v2::state::GovAuthorization::Quorum(quorum),
            ),
            TimeCheck::HistoricalReplay,
            &KEYS.as_v2_keys(),
        )
        .unwrap();
    let next = audit::verify_client_sync(
        &pin,
        &SyncUpdate {
            state: &state,
            note,
            migration: None,
            pinned_consistency: &[],
            audit_consistency: &[],
            tail: leaves,
            now_secs: 120,
        },
    )
    .unwrap();
    assert_eq!(next.tree_size, 1);
    assert_eq!(next.root_hash, state_log::state_leaf_hash(&leaves[0]));
}

#[test]
fn authorized_witness_transition_and_checkpoint_key_migration() {
    let dir = Dir::new();
    let g = config();
    let node = V2Node::create(
        &dir.0,
        &V2GenesisDoc::from(&g),
        key(2),
        Arc::clone(&KEYS),
        || Ok(120),
    )
    .unwrap();
    node.stage_checkpoint_key(key(8));
    let app = Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap());
    let body = json!({"reason":"witness_transition"});
    app.post("state-log/freeze", &body, &[], 403);
    let head = app.head();
    app.control(
        &g.deployment_id,
        "state-log/freeze",
        &json!(["freeze", "witness_transition"]),
        &body,
        200,
    );
    app.get("health", &[], 503);
    app.post("epochs/1/activate", &json!({}), &[], 403);
    let record = AuthorityGovRecord {
        nonce: [1; 16],
        expected_auth_seq: AuthSeq::new(0),
        payload: AuthorityGovPayload::SetWitnesses {
            new_witnesses: g.witnesses.clone(),
            freeze_tree_size: head.tree_size,
            prev_checkpoint_root: head.root_hash,
        },
    };
    let transition = json!({
        "record": record,
        "authorization": ["quorum",authority::quorum(&g.deployment_id,&record)]
    });
    app.post("governance", &transition, &[], 200);
    let head = app.head();
    let record = AuthorityGovRecord {
        nonce: [2; 16],
        expected_auth_seq: AuthSeq::new(1),
        payload: AuthorityGovPayload::SetCheckpointKey {
            new_coord_checkpoint_pk: pk(8),
            audited_prefix_size: head.tree_size,
            audited_prefix_root: head.root_hash,
            migration_reason: "relocation".to_owned().try_into().unwrap(),
        },
    };
    let msg = authority_gov_sig_preimage(
        &g.deployment_id,
        record.payload.kind(),
        AuthSeq::new(2),
        record.expected_auth_seq,
        canonical_json_digest(&record).unwrap(),
    );
    let origin_cert = AdminQuorumCert {
        signatures: vec![indexed(&migration_origin_preimage(&msg, "new-log"))],
    };
    let auth = json!([
        "migration",
        authority::quorum(&g.deployment_id, &record),
        "new-log",
        origin_cert
    ]);
    app.post(
        "governance",
        &json!({"record":record,"authorization":auth}),
        &[],
        200,
    );
    drop(app);
    let app = dir.open_with_signer(&g.deployment_id, key(8), || Ok(120));
    assert_eq!(app.head().origin, "new-log");
    assert_eq!(
        {
            authority::witness(&app, "witness", 200);
            app.note().signatures[0].key_id
        },
        tlog::ed25519_note_key_id("new-log", *pk(8).as_bytes())
    );
}

#[test]
fn only_an_operator_signature_for_the_frozen_head_can_unfreeze() {
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(120));
    let reason = json!({"reason":"witness_transition"});
    app.control(
        &g.deployment_id,
        "state-log/freeze",
        &json!(["freeze", "witness_transition"]),
        &reason,
        200,
    );
    let genesis = app.head();
    let stale = json!([
        "proxeny-operator-control-v2",
        g.deployment_id,
        "1",
        genesis.root_hash,
        ["unfreeze", "witness_transition", "1"]
    ]);
    assert_eq!(
        app.post(
            "state-log/unfreeze",
            &json!({}),
            &[("x-proxeny-operator-sig", &sig(2, &stale).to_hex())],
            StatusCode::FORBIDDEN.as_u16(),
        )["error"],
        "Invalid operator authorization"
    );
    authority::witness(&app, "witness", 200);
    drop(app);
    let app = dir.open(&g.deployment_id, || Ok(120));
    assert_eq!(
        app.get("checkpoint/head", &[], 200).headers["x-proxeny-control-seq"],
        "1"
    );
    app.control(
        &g.deployment_id,
        "state-log/unfreeze",
        &json!(["unfreeze", "witness_transition"]),
        &json!({}),
        200,
    );
    assert_eq!(app.head(), genesis);
    let replay = json!([
        "proxeny-operator-control-v2",
        g.deployment_id,
        genesis.tree_size.to_string(),
        genesis.root_hash,
        ["freeze", "witness_transition", "0"]
    ]);
    assert_eq!(
        app.post(
            "state-log/freeze",
            &reason,
            &[("x-proxeny-operator-sig", &sig(2, &replay).to_hex())],
            StatusCode::FORBIDDEN.as_u16(),
        )["error"],
        "Invalid operator authorization"
    );
    app.get("health", &[], 200);
    assert_eq!(
        app.control(
            &g.deployment_id,
            "state-log/unfreeze",
            &json!(["unfreeze", "witness_transition"]),
            &json!({}),
            StatusCode::BAD_REQUEST.as_u16(),
        )["error"],
        "Expected unchanged witness transition head"
    );
}

#[test]
fn cosign_rejects_a_damaged_signature_from_a_known_witness() {
    let dir = Dir::new();
    let app = dir.create(&config(), || Ok(120));
    let body = app.head();
    let mut line = tlog::sign_cosignature_v1("witness", &key(3), 120, &body);
    *line.signature.last_mut().unwrap() ^= 1;
    let note = tlog::format_signed_note(&tlog::SignedNote {
        body: body.format_body(),
        signatures: vec![line],
    });
    let request = json!({"tree_size":body.tree_size,"line":note.split_once("\n\n").unwrap().1});
    assert_eq!(
        app.post(
            "state-log/cosign",
            &request,
            &[],
            StatusCode::BAD_REQUEST.as_u16()
        )["error"],
        "Invalid cosignature"
    );
    assert_eq!(
        app.get("checkpoint", &[], StatusCode::NOT_FOUND.as_u16())
            .json()["error"],
        "Record not found"
    );
    authority::witness(&app, "witness", StatusCode::OK.as_u16());
}

#[test]
fn partial_hash_tile_does_not_publish_an_incomplete_full_tile() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(1).unwrap(), &TIME);
    let partial = app.get("tile/0/000.p/1", &[], StatusCode::OK.as_u16());
    assert_eq!(
        partial.binary(),
        state_log::state_leaf_hash(&app.leaves()[0]).as_bytes()
    );
    assert_eq!(
        app.get("tile/0/000", &[], StatusCode::NOT_FOUND.as_u16())
            .json()["error"],
        "Tile outside snapshot"
    );
}

#[test]
fn blob_fetch_checks_the_supplied_read_token() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(1).unwrap(), &TIME);
    let StateLeaf::AuthorityGov { payload_digest, .. } = &app.leaves()[0] else {
        panic!("expected OpenEpoch");
    };
    let path = format!("blobs/{}", payload_digest.to_hex());
    assert_eq!(
        app.get(
            &path,
            &[("x-proxeny-read-token", &"00".repeat(32))],
            StatusCode::FORBIDDEN.as_u16()
        )
        .json()["error"],
        "Expected one matching read token"
    );
    assert_eq!(
        digest(app.get(&path, &[TOKEN], StatusCode::OK.as_u16()).binary()),
        *payload_digest
    );
}

#[test]
fn migration_import_requires_a_new_origin_and_transition_at_the_witnessed_head() {
    let dir = Dir::new();
    let g = config();
    let node = V2Node::create_for_migration_import(
        &dir.0,
        &V2GenesisDoc::from(&g),
        key(8),
        Arc::clone(&KEYS),
        || Ok(120),
    )
    .unwrap();
    let app = Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap());
    let mut late = migration_request("new-log");
    let bytes = hex::decode(late["leaves"][0]["raw_leaf"].as_str().unwrap()).unwrap();
    let mut leaf = state_log::decode_state_leaf(&bytes).unwrap();
    let next_heads = state_log::step_type_heads(&leaf.header().type_heads_pre, &leaf).unwrap();
    let StateLeaf::AuthorityGov { header, .. } = &mut leaf else {
        panic!("expected key transition")
    };
    header.log_seq = LogSeq::new(1);
    header.type_heads_pre = next_heads;
    late["leaves"][0]["raw_leaf"] = json!(hex::encode(state_log::encode_state_leaf(&leaf)));
    for (request, message) in [
        (
            migration_request(&g.origin),
            "Migration requires a new origin",
        ),
        (late, "Expected checkpoint key transition at witnessed head"),
    ] {
        let op_sig = reseed_sig(
            &g.deployment_id,
            request["signed_checkpoint"].as_str().unwrap(),
            8,
        );
        assert_eq!(
            app.post(
                "state-log/reseed",
                &request,
                &[("x-proxeny-operator-sig", op_sig.as_str())],
                StatusCode::BAD_REQUEST.as_u16()
            )["error"],
            message
        );
        assert_eq!(
            app.get(
                "checkpoint/head",
                &[],
                StatusCode::SERVICE_UNAVAILABLE.as_u16()
            )
            .json()["error"],
            "backup_restore"
        );
    }
    let request = migration_request("new-log");
    let op_sig = reseed_sig(
        &g.deployment_id,
        request["signed_checkpoint"].as_str().unwrap(),
        8,
    );
    assert_eq!(
        app.post(
            "state-log/reseed",
            &request,
            &[],
            StatusCode::FORBIDDEN.as_u16()
        )["error"],
        "Operator signature required"
    );
    app.post(
        "state-log/reseed",
        &request,
        &[("x-proxeny-operator-sig", op_sig.as_str())],
        StatusCode::OK.as_u16(),
    );
    assert_eq!(app.head().origin, "new-log");
}

#[test]
fn evidence_serves_only_public_detached_authorizations() {
    use proxeny_core::v2::types::StateLeafClass as Class;

    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = config();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, Epoch::new(1).unwrap(), &TIME);
    let db = dir.db(&g.deployment_id);
    let open: String = db
        .query_row(
            "SELECT aux_json FROM v2_state_log WHERE log_seq=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        app.get("state-log/evidence/0", &[], 200).json(),
        serde_json::from_str::<Value>(&open).unwrap()
    );

    // Populate retained rows directly so even a non-null private journal exercises the filter.
    for (i, (class, status)) in [
        (Class::AuthorityGov, 200),
        (Class::Moderation, 200),
        (Class::ModAccept, 200),
        (Class::Admission, 404),
        (Class::EnrollmentSeal, 404),
        (Class::PollSeal, 404),
    ]
    .into_iter()
    .enumerate()
    {
        let seq = i + 2;
        let aux = json!(["retained", seq]);
        db.execute(
            "INSERT INTO v2_state_log VALUES(?,?, '', x'', ?)",
            rusqlite::params![seq, class.as_u8(), aux.to_string()],
        )
        .unwrap();
        let response = app
            .get(&format!("state-log/evidence/{seq}"), &[], status)
            .json();
        if status == 200 {
            assert_eq!(response, aux);
        } else {
            assert_eq!(response["error"], "Missing leaf evidence");
        }
    }
    app.get("state-log/evidence/18446744073709551615", &[], 404);
}
