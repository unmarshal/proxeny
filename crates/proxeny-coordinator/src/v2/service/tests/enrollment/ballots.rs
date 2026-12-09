use super::*;

pub(super) fn ballot(node: &V2Node, epoch: Epoch) {
    let poll = Sha256Digest::from_bytes([0x16; 32]);
    let votes = VECTORS["blobDigests"]["pollSeal"]["value"]
        .as_array()
        .unwrap();
    let mut empty = votes[0].clone();
    empty["encrypted_choice"] = serde_json::json!("");
    let mut oversized = votes[0].clone();
    oversized["encrypted_choice"] = serde_json::json!(tlog::encode_base64(&vec![
        0xaa;
        MAX_VOTE_ENCRYPTED_CHOICE_BYTES
            + 1
    ]));
    let mut wrong_epoch = votes[0].clone();
    wrong_epoch["epoch"] = serde_json::json!("43");
    for invalid in [empty, oversized, wrong_epoch] {
        rejected(
            node.cast_poll_vote(epoch, &canonical_json_bytes(&invalid).unwrap(), TOKEN),
            400,
            "Invalid vote epoch or ciphertext",
        );
    }
    let received = clock().unwrap() / 60 * 60 + 59;
    NOW.set(received);
    for vote in votes.iter().rev() {
        let raw = canonical_json_bytes(vote).unwrap();
        node.cast_poll_vote(epoch, &raw, TOKEN).unwrap();
        rejected(
            node.cast_poll_vote(epoch, &raw, TOKEN),
            409,
            "Database constraint conflict",
        );
    }
    let journal = crate::v2::service::ballots::snapshot(&node.lock().db, epoch, &poll).unwrap();
    assert_eq!(journal.len(), votes.len());
    for (time, _) in journal {
        assert_eq!(time, received - 59);
    }
    open_epoch(node, Epoch::new(43).unwrap(), root("directoryRoot"));
    let authors: usize = node
        .lock()
        .db
        .query_row(
            "SELECT count(persona_pk_hash) FROM v2_polls WHERE epoch=?",
            [epoch.get()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(authors, 0);
    assert_eq!(
        node.lock()
            .image
            .state
            .sealed_poll(&poll)
            .unwrap()
            .sorted_votes
            .len(),
        votes.len()
    );
}

#[test]
fn imported_ballot_times_must_fall_on_a_minute_boundary() {
    let dir = Dir::new();
    let node = dir.node(&fixture_config());
    let vote = &VECTORS["blobDigests"]["pollSeal"]["value"][0];
    let poll = serde_json::from_value(vote["poll_id"].clone()).unwrap();
    let epoch = Epoch::new(42).unwrap();
    let history = |at| {
        crate::v2::service::ballots::checked_history(
            &node.lock().db,
            epoch,
            &poll,
            &serde_json::json!([[at, vote]]),
        )
    };
    rejected(history(121), 400, "Unquantized ballot timestamp");
    assert_eq!(
        serde_json::to_value(history(120).unwrap()).unwrap(),
        serde_json::json!([vote])
    );
}
