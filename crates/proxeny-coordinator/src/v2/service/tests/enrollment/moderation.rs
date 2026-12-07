use super::*;

pub(super) fn moderation(node: &V2Node, epoch: Epoch) {
    let id = fixture_config().deployment_id;
    let object_id = Sha256Digest::from_bytes([11; 32]);
    let reason = Reason::try_from("review".to_owned()).unwrap();
    let object_kind = ModeratedObjectKind::Post;
    let hide = ModerationPayload::HideObject {
        epoch,
        object_kind,
        object_id,
        reason: reason.clone(),
    };
    let unhide = ModerationPayload::UnhideObject {
        epoch,
        object_kind,
        object_id,
        reason,
    };
    for (action, nonce, visibility) in [(hide, [1; 16], "hidden"), (unhide, [2; 16], "visible")] {
        let msg = moderation_sig_preimage(
            &id,
            epoch,
            action.kind(),
            ModerationActorRole::Admin,
            canonical_json_digest(&action).unwrap(),
            &nonce,
        );
        node.submit_moderation(
            &action,
            nonce,
            ModerationAuthorization::Admin(&indexed(&msg)),
        )
        .unwrap();
        assert_eq!(
            unpack_padded_json_page::<Value>(
                &node
                    .read_content(epoch, ContentKind::BoardPost, 0, TOKEN)
                    .unwrap()
            )
            .unwrap()
            .items[0]["visibility"],
            visibility
        );
    }
}

pub(super) fn persona_name_and_accept(node: &V2Node, epoch: Epoch, seq: LogSeq) {
    let id = fixture_config().deployment_id;
    let persona = pk(0x33);
    let ciphertext = [1; 64];
    let msg = c::persona_name_sig_preimage(
        &id,
        digest(persona.as_bytes()).unwrap(),
        seq,
        epoch,
        digest(&ciphertext).unwrap(),
    );
    node.submit_persona_name(seq, epoch, persona, &ciphertext, sig(0x33, &msg))
        .unwrap();
    let pq = Mldsa65SigningKey::from_seed(&[12; 32]);
    let keys = HybridPubKey::new(pk(12), pq.public_key()).unwrap();
    let msg = c::mod_accept_sig_preimage(
        &id,
        digest(persona.as_bytes()).unwrap(),
        canonical_json_digest(&keys).unwrap(),
    );
    let hybrid =
        HybridSignature::new(sig(12, &msg), pq.sign_value(&msg, &[0; 32]).unwrap()).unwrap();
    node.submit_mod_accept(
        persona,
        &canonical_json_bytes(&keys).unwrap(),
        &canonical_json_bytes(&hybrid).unwrap(),
        sig(0x33, &msg),
    )
    .unwrap();
}
