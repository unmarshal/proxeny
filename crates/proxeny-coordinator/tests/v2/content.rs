use super::*;
use v2::service::content::{ContentKind, ContentSubmission};

pub(super) fn submission(
    g: &GenesisConfig,
    seq: LogSeq,
    kind: ContentKind,
    tag: &str,
    root: Bn254Scalar,
) -> Value {
    signed_submission(
        &g.deployment_id,
        (epoch(), seq),
        0x33,
        kind,
        &PROOFS["content"][tag],
        root,
        &[7; 32],
    )
}

pub(super) fn signed_submission(
    id: &DeploymentId,
    (epoch, seq): (Epoch, LogSeq),
    seed: u8,
    kind: ContentKind,
    v: &Value,
    root: Bn254Scalar,
    ciphertext: &[u8],
) -> Value {
    let mut s = ContentSubmission {
        epoch,
        object_id: from_value(v["id"].clone()).unwrap(),
        target_hash: from_value(v["target"].clone()).unwrap(),
        ciphertext,
        claim_seq: seq,
        persona_sig: Ed25519SigBytes::from_bytes([0; 64]),
        merkle_root: root,
        nullifier: from_value(v["nullifier"].clone()).unwrap(),
        proof: &from_value(v["proof"].clone()).unwrap(),
    };
    s.persona_sig = sig(seed, &s.signing_value(id, kind).unwrap());
    json!({"epoch":s.epoch,"object_id":s.object_id,"target_hash":s.target_hash,"ciphertext":hex::encode(s.ciphertext),
        "claim_seq":seq,"persona_sig":s.persona_sig,"merkle_root":root,"nullifier":s.nullifier,"proof":s.proof})
}

pub(super) fn exercise(app: &Client, g: &GenesisConfig, seq: LogSeq) {
    let seal_roots = app
        .leaves()
        .into_iter()
        .filter_map(|l| {
            if let StateLeaf::EnrollmentSeal { merkle_root_e, .. } = l {
                Some(merkle_root_e)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(seal_roots.len(), 5);
    let old = submission(g, seq, ContentKind::BoardPost, "post", seal_roots[1]);
    assert_eq!(
        app.post("content/board", &old, &[TOKEN], 400)["error"],
        "Proof outside live enrollment seal window"
    );
    // A root immediately inside W_seal passes the window check and reaches proof verification.
    let newer = submission(g, seq, ContentKind::BoardPost, "post", seal_roots[2]);
    assert_eq!(
        app.post("content/board", &newer, &[TOKEN], 400)["error"],
        "Invalid Semaphore membership proof"
    );
    for (path, tag, kind) in [
        ("board", "post", ContentKind::BoardPost),
        ("comments", "comment", ContentKind::BoardComment),
        ("responses", "response", ContentKind::Response),
        ("mailbox", "mailbox", ContentKind::Mailbox),
        ("polls", "poll", ContentKind::Poll),
    ] {
        let msg = submission(g, seq, kind, tag, root("commitmentRoot"));
        app.post(&format!("content/{path}"), &msg, &[TOKEN], 200);
        app.post(&format!("content/{path}"), &msg, &[TOKEN], 409);
        let path = format!("epochs/42/content/{path}");
        app.get(&path, &[], 403);
        let entries = app.get(&path, &[TOKEN, ("if-none-match", "*")], 200);
        assert!(!entries.headers.contains_key(header::ETAG));
        let items = unpack_padded_json_page::<Value>(entries.binary())
            .unwrap()
            .items;
        assert_eq!(items[0]["ciphertext"], msg["ciphertext"]);
        assert_eq!(items[0]["created_at"], 120);
    }
    let hide = ModerationPayload::HideObject {
        epoch: epoch(),
        object_kind: ModeratedObjectKind::Post,
        object_id: Sha256Digest::from_bytes([11; 32]),
        reason: "review".to_owned().try_into().unwrap(),
    };
    let nonce = [1; 16];
    let msg = moderation_sig_preimage(
        &g.deployment_id,
        epoch(),
        hide.kind(),
        ModerationActorRole::Admin,
        canonical_json_digest(&hide).unwrap(),
        &nonce,
    );
    app.post(
        "moderation",
        &json!({"action":hide,"nonce":hex::encode(nonce),"authorization":["admin",indexed(&msg)]}),
        &[],
        200,
    );
    assert_eq!(
        unpack_padded_json_page::<Value>(
            app.get("epochs/42/content/board", &[TOKEN], 200).binary()
        )
        .unwrap()
        .items[0]["visibility"],
        "hidden"
    );
    ballots(app, g);
}

fn ballots(app: &Client, g: &GenesisConfig) {
    let votes = VECTORS["blobDigests"]["pollSeal"]["value"]
        .as_array()
        .unwrap();
    for vote in votes.iter().rev() {
        app.post("content/polls/vote", vote, &[TOKEN], 200);
        app.post("content/polls/vote", vote, &[TOKEN], 409);
    }
    NOW.fetch_add(15, Ordering::SeqCst);
    authority::open_epoch(app, g, Epoch::new(43).unwrap(), &NOW);
    NOW.fetch_add(15, Ordering::SeqCst);
    let leaves = app.leaves();
    let [
        StateLeaf::EpochActivate { .. },
        StateLeaf::PollSeal {
            vote_count,
            sorted_votes_digest,
            ..
        },
    ] = &leaves[leaves.len() - 2..]
    else {
        panic!("missing poll seal after activation")
    };
    assert_eq!(usize::try_from(*vote_count).unwrap(), votes.len());
    let token = hex::encode(authority::epoch_token(g, Epoch::new(43).unwrap()));
    let raw = app.get(
        &format!("blobs/{}", sorted_votes_digest.to_hex()),
        &[("x-proxeny-read-token", &token)],
        200,
    );
    assert_eq!(raw.binary(), canonical_json_bytes(votes).unwrap());
}
