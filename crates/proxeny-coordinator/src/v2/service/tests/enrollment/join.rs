use super::*;

pub(super) fn enroll(node: &V2Node, epoch: Epoch) {
    let standard = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    let extra = |i: usize| {
        let mut record = standard.clone();
        let r = &PROOFS["extra"][i];
        for (name, src) in [
            ("commitment_c", "c"),
            ("r_root", "r"),
            ("link_tag_l", "l"),
            ("proof", "proof"),
        ] {
            record[name] = r[src].clone();
        }
        record["ban_chunks"][0]["proof"] = r["chunk"].clone();
        record
    };
    for record in [extra(0), extra(1), extra(2), standard.clone(), extra(3)] {
        let raw = canonical_json_bytes(&record).unwrap();
        node.submit_join(epoch, &raw, TOKEN).unwrap();
        rejected(
            node.submit_join(epoch, &raw, TOKEN),
            409,
            "Database constraint conflict",
        );
        let head = node.lock().image.state.tree_size();
        let last_seal: u64 = node
            .lock()
            .db
            .query_row("SELECT last_seal_at FROM v2_meta", [], |row| row.get(0))
            .unwrap();
        NOW.set(last_seal + 299);
        node.run_scheduled_tick().unwrap();
        assert_eq!(node.lock().image.state.tree_size(), head);
        NOW.set(last_seal + 300);
        node.run_scheduled_tick().unwrap();
        assert_eq!(node.lock().image.state.tree_size(), head + 1);
    }
    rejected(
        node.seal_pending_enrollments(epoch),
        400,
        "No pending enrollments",
    );
}

pub(super) fn claim(node: &V2Node, epoch: Epoch) -> LogSeq {
    let blob = &VECTORS["blobDigests"]["personaClaimProof"]["value"];
    let raw = canonical_json_bytes(blob).unwrap();
    let proof: PersonaClaimProofBlob =
        decode_verified_json_payload(&raw, &digest(&raw).unwrap()).unwrap();
    let i = proof.claim_gate_inputs;
    let msg = c::persona_claim_sig_preimage(
        &fixture_config().deployment_id,
        epoch,
        PersonaSlot::Primary,
        i.link_tag_l,
        i.nullifier,
        i.persona_tag,
        i.tag_nonce,
        i.persona_pk_field,
        i.kem_pub_field,
        i.merkle_root_e,
    );
    node.submit_persona_claim(
        epoch,
        PersonaSlot::Primary,
        pk(0x33),
        sig(0x33, &msg),
        &raw,
        TOKEN,
    )
    .unwrap()
}

fn next_join(tag: &str) -> Vec<u8> {
    let data = &PROOFS["next_joins"][tag];
    let mut record = VECTORS["blobDigests"]["enrollmentSeal"]["value"][0].clone();
    record["commitment_c"] = data["commitment_c"].clone();
    record["proof"] = data["proof"].clone();
    if tag == "claim" {
        let claim = &VECTORS["blobDigests"]["personaClaimProof"]["value"];
        record["link_tag_l"] = claim["claim_gate_inputs"]["link_tag_l"].clone();
        record["ban_chunks"] = claim["ban_chunks"].clone();
    }
    if tag == "fresh" {
        record["link_tag_l"] = data["link_tag_l"].clone();
        record["ban_chunks"][0]["proof"] = data["chunk"].clone();
    }
    canonical_json_bytes(&record).unwrap()
}

#[test]
fn sealing_a_shared_link_removes_the_pending_join_in_the_opened_successor() {
    let dir = Dir::new();
    let node = dir.node(&fixture_config());
    let first = Epoch::new(42).unwrap();
    let next = Epoch::new(43).unwrap();
    open_epoch(&node, first, root("directoryRoot"));
    epoch::open_lead(&node, next, root("directoryRoot"));
    let current =
        canonical_json_bytes(&VECTORS["blobDigests"]["enrollmentSeal"]["value"][0]).unwrap();
    node.submit_join(first, &current, TOKEN).unwrap();
    node.submit_join(next, &next_join("join"), TOKEN).unwrap();
    node.seal_pending_enrollments(first).unwrap();
    node.submit_join(next, &next_join("fresh"), TOKEN).unwrap();
    node.seal_pending_enrollments(next).unwrap();
}

#[test]
fn claiming_a_queued_link_releases_the_commitment_for_the_next_seal() {
    let dir = Dir::new();
    let node = dir.node(&fixture_config());
    let first = Epoch::new(42).unwrap();
    let next = Epoch::new(43).unwrap();
    open_epoch(&node, first, root("directoryRoot"));
    enroll(&node, first);
    epoch::open_lead(&node, next, root("directoryRoot"));
    node.submit_join(next, &next_join("claim"), TOKEN).unwrap();
    claim(&node, first);
    node.submit_join(next, &next_join("fresh"), TOKEN).unwrap();
    node.seal_pending_enrollments(next).unwrap();
}

#[test]
fn seal_rejects_a_pending_row_with_only_its_link_index_changed() {
    let dir = Dir::new();
    let n = dir.node(&fixture_config());
    let epoch = Epoch::new(42).unwrap();
    open_epoch(&n, epoch, root("directoryRoot"));
    let record = &VECTORS["blobDigests"]["enrollmentSeal"]["value"][0];
    n.submit_join(epoch, &canonical_json_bytes(record).unwrap(), TOKEN)
        .unwrap();
    let db = Connection::open(n.db_path()).unwrap();
    assert_eq!(
        db.execute("UPDATE v2_pending_joins SET link_tag_l='0'", [])
            .unwrap(),
        1
    );
    let error = n.seal_pending_enrollments(epoch).unwrap_err();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR.as_u16());
    assert!(matches!(
        error,
        ServiceError::Inconsistent("Pending enrollment index mismatch")
    ));
    db.execute(
        "UPDATE v2_pending_joins SET link_tag_l=?",
        [record["link_tag_l"].as_str().unwrap()],
    )
    .unwrap();
    n.seal_pending_enrollments(epoch).unwrap();
}
