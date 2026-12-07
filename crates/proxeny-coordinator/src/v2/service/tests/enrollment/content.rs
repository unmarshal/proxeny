use super::*;

pub(super) fn content(node: &V2Node, epoch: Epoch, claim_seq: LogSeq) {
    use ContentKind as K;
    for (kind, tag) in [
        (K::BoardPost, "post"),
        (K::BoardComment, "comment"),
        (K::Response, "response"),
        (K::Mailbox, "mailbox"),
        (K::Poll, "poll"),
    ] {
        let v = &PROOFS["content"][tag];
        let proof = serde_json::from_value(v["proof"].clone()).unwrap();
        let mut submission = ContentSubmission {
            epoch,
            object_id: serde_json::from_value(v["id"].clone()).unwrap(),
            target_hash: serde_json::from_value(v["target"].clone()).unwrap(),
            ciphertext: &[7; 32],
            claim_seq,
            persona_sig: Ed25519SigBytes::from_bytes([0; 64]),
            merkle_root: root("commitmentRoot"),
            nullifier: serde_json::from_value(v["nullifier"].clone()).unwrap(),
            proof: &proof,
        };
        let create = match kind {
            K::BoardPost => V2Node::create_board_post,
            K::BoardComment => V2Node::create_board_comment,
            K::Response => V2Node::create_response,
            K::Mailbox => V2Node::create_mailbox_message,
            K::Poll => V2Node::create_poll,
        };
        assert!(create(node, &submission, TOKEN).is_err());
        submission.persona_sig = sig(
            0x33,
            &submission
                .signing_value(&fixture_config().deployment_id, kind)
                .unwrap(),
        );
        create(node, &submission, TOKEN).unwrap();
        assert!(create(node, &submission, TOKEN).is_err());
        let page = node.read_content(epoch, kind, 0, TOKEN).unwrap();
        let items = unpack_padded_json_page::<Value>(&page).unwrap().items;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["ciphertext"], hex::encode(submission.ciphertext));
        assert_eq!(
            items[0]["created_at"],
            quantize_timestamp_60s(clock().unwrap())
        );
    }
}
