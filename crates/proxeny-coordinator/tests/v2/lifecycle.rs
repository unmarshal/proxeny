use super::*;
#[path = "content.rs"]
mod content;
#[path = "wraps.rs"]
mod wraps;
static NOW: AtomicU64 = AtomicU64::new(120);
const E: u64 = 42;
fn epoch() -> Epoch {
    Epoch::new(E).unwrap()
}

#[test]
fn enrollment_personas_wraps_and_encrypted_community_survive_cold_replay() {
    let dir = Dir::new();
    let g = fixture();
    let clock: Clock = || Ok(NOW.load(Ordering::SeqCst));
    let app = dir.create(&g, clock);
    let seq = enroll_primary(&app, &dir, &g, &NOW);
    NOW.fetch_add(15, Ordering::SeqCst);
    authority::witness(&app, "witness", 200);
    wraps::exercise(&app, &dir, &g.deployment_id, seq, clock);
    persona(&app, &g.deployment_id, seq);
    content::exercise(&app, &g, seq);
    let note = app.note();
    let auth = app.get("health", &[], 200).json()["auth_seq"].clone();
    drop(app);
    let app = dir.open(&g.deployment_id, clock);
    assert_eq!(app.note(), note);
    assert_eq!(app.get("health", &[], 200).json()["auth_seq"], auth);
}

fn enroll_primary(app: &Client, dir: &Dir, g: &GenesisConfig, time: &AtomicU64) -> LogSeq {
    authority::open_epoch(app, g, epoch(), time);
    enroll(app, dir, &g.deployment_id);
    hide_fixture_post(app, &g.deployment_id, 7);
    let seq = claim(app, &g.deployment_id);
    assert_eq!(seq.get(), 8);
    seq
}

fn extra_join(index: usize) -> Value {
    let r = &PROOFS["extra"][index];
    let mut extra = VECTORS["blobDigests"]["enrollmentSeal"]["value"][0].clone();
    for (key, source) in [
        ("commitment_c", "c"),
        ("r_root", "r"),
        ("link_tag_l", "l"),
        ("proof", "proof"),
    ] {
        extra[key] = r[source].clone();
    }
    extra["ban_chunks"][0]["proof"] = r["chunk"].clone();
    extra
}

fn enroll(app: &Client, dir: &Dir, id: &DeploymentId) {
    let standard = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    let db = dir.db(id);
    let pending = || {
        db.query_row("SELECT count(*) FROM v2_pending_joins", [], |r| {
            r.get::<_, u64>(0)
        })
        .unwrap()
    };
    for i in [Some(0), Some(1), Some(2), None, Some(3)] {
        let record = i.map_or_else(|| standard.clone(), extra_join);
        app.post("epochs/42/join", &record, &[TOKEN], 200);
        assert_eq!(pending(), 1);
        app.control(
            id,
            "epochs/42/seal",
            &json!(["seal", epoch()]),
            &json!({}),
            200,
        );
        assert_eq!(pending(), 0);
    }
}

fn claim(app: &Client, id: &DeploymentId) -> LogSeq {
    claim_as(
        app,
        id,
        &VECTORS["blobDigests"]["personaClaimProof"]["value"],
        0x33,
    )
}

fn claim_as(app: &Client, id: &DeploymentId, blob: &Value, seed: u8) -> LogSeq {
    let fields = persona_headers(id, blob, seed);
    let mut headers = fields
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect::<Vec<_>>();
    headers.push(TOKEN);
    from_value(app.post("epochs/42/persona-claims", blob, &headers, 200)["log_seq"].clone())
        .unwrap()
}

fn persona_headers(id: &DeploymentId, blob: &Value, seed: u8) -> [(&'static str, String); 3] {
    let raw = canonical_json_bytes(blob).unwrap();
    let p: PersonaClaimProofBlob = decode_verified_json_payload(&raw, &digest(&raw)).unwrap();
    let i = p.claim_gate_inputs;
    let slot = match i.slot.to_decimal().as_str() {
        "0" => PersonaSlot::Primary,
        "1" => PersonaSlot::Secondary,
        _ => panic!("invalid fixture slot"),
    };
    let msg = c::persona_claim_sig_preimage(
        id,
        epoch(),
        slot,
        i.link_tag_l,
        i.nullifier,
        i.persona_tag,
        i.tag_nonce,
        i.persona_pk_field,
        i.kem_pub_field,
        i.merkle_root_e,
    );
    [
        ("x-proxeny-persona-slot", i.slot.to_decimal()),
        ("x-proxeny-persona-key", pk(seed).to_hex()),
        ("x-proxeny-persona-sig", sig(seed, &msg).to_hex()),
    ]
}

#[test]
fn persona_claim_work_must_bind_the_claim_link() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, epoch(), &TIME);
    let blob = &VECTORS["blobDigests"]["personaClaimProof"]["value"];
    let fields = persona_headers(&g.deployment_id, blob, 0x33);
    let mut headers = fields
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect::<Vec<_>>();
    let path = "epochs/42/persona-claims";
    assert_eq!(
        app.post(path, blob, &headers, 403)["error"],
        "Expected one read token or work token"
    );
    let work = gates::pow(&json!("1"), 18, 138682);
    headers.push(("x-proxeny-pow", &work));
    assert_eq!(
        app.post(path, blob, &headers, 400)["error"],
        "Work token binds a different link tag"
    );
}

fn persona(app: &Client, id: &DeploymentId, seq: LogSeq) {
    let persona = pk(0x33);
    let ciphertext = [1; 64];
    let msg = c::persona_name_sig_preimage(
        id,
        digest(persona.as_bytes()),
        seq,
        epoch(),
        digest(&ciphertext),
    );
    let name = json!({
        "claim_seq": seq,
        "persona_pk": persona,
        "ciphertext": hex::encode(ciphertext),
        "persona_sig": sig(0x33,&msg)
    });
    app.post("epochs/42/persona-names", &name, &[], 200);
    let pq = Mldsa65SigningKey::from_seed(&[12; 32]);
    let keys = HybridPubKey::new(pk(12), pq.public_key()).unwrap();
    let msg = c::mod_accept_sig_preimage(
        id,
        digest(persona.as_bytes()),
        canonical_json_digest(&keys).unwrap(),
    );
    let hybrid =
        HybridSignature::new(sig(12, &msg), pq.sign_value(&msg, &[0; 32]).unwrap()).unwrap();
    app.post(
        "mod-accept",
        &json!({"keys":keys,"persona_pk":persona,"signatures":hybrid,"persona_sig":sig(0x33,&msg)}),
        &[],
        200,
    );
}

fn hide_fixture_post(app: &Client, id: &DeploymentId, nonce_byte: u8) {
    let action = ModerationPayload::HideObject {
        epoch: epoch(),
        object_kind: ModeratedObjectKind::Post,
        object_id: Sha256Digest::from_bytes([99; 32]),
        reason: "fixture".to_owned().try_into().unwrap(),
    };
    let nonce = [nonce_byte; 16];
    let msg = moderation_sig_preimage(
        id,
        epoch(),
        action.kind(),
        ModerationActorRole::Admin,
        canonical_json_digest(&action).unwrap(),
        &nonce,
    );
    app.post(
        "moderation",
        &json!({"action": action, "nonce":hex::encode(nonce),
        "authorization":["admin",indexed(&msg)]}),
        &[],
        200,
    );
}

#[test]
fn join_rejects_invalid_commitments_and_seals_in_numeric_order() {
    static TIME: AtomicU64 = AtomicU64::new(120);
    let dir = Dir::new();
    let g = fixture();
    let app = dir.create(&g, || Ok(TIME.load(Ordering::SeqCst)));
    authority::open_epoch(&app, &g, epoch(), &TIME);
    let standard = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    let mut zero = standard.clone();
    zero["commitment_c"] = json!("0");
    let path = "epochs/42/join";
    assert_eq!(
        app.post(path, &zero, &[TOKEN], 400)["error"],
        "Zero tree leaf"
    );
    let extra = extra_join(0);
    let mut records = [standard, &extra];
    records.sort_by_key(|r| {
        *from_value::<Bn254Scalar>(r["commitment_c"].clone())
            .unwrap()
            .as_bytes()
    });
    for record in records.iter().rev() {
        app.post(path, record, &[TOKEN], 200);
    }
    app.control(
        &g.deployment_id,
        "epochs/42/seal",
        &json!(["seal", epoch()]),
        &json!({}),
        200,
    );
    let leaves = app.leaves();
    let Some(StateLeaf::EnrollmentSeal { batch_digest, .. }) = leaves.last() else {
        panic!("missing seal")
    };
    let batch = app.get(&format!("blobs/{}", batch_digest.to_hex()), &[TOKEN], 200);
    assert_eq!(batch.json(), json!(records));
    assert_eq!(
        app.post(path, standard, &[TOKEN], 400)["error"],
        "Duplicate tree leaf"
    );
    let hashes = app.get("tile/0/000.p/2", &[], 200);
    let prefix = leaves[..2]
        .iter()
        .flat_map(|leaf| *state_log::state_leaf_hash(leaf).as_bytes())
        .collect::<Vec<_>>();
    assert_eq!(hashes.binary(), prefix);
    assert_eq!(app.head().tree_size, 3);
}

#[path = "bulk.rs"]
mod bulk;

#[path = "content_guards.rs"]
mod content_guards;
