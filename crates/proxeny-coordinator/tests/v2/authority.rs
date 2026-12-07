use super::*;

pub fn quorum(id: &DeploymentId, r: &AuthorityGovRecord) -> AdminQuorumCert {
    let msg = authority_gov_sig_preimage(
        id,
        r.payload.kind(),
        r.expected_auth_seq.next().unwrap(),
        r.expected_auth_seq,
        canonical_json_digest(r).unwrap(),
    );
    AdminQuorumCert {
        signatures: vec![indexed(&msg)],
    }
}

pub fn epoch_token(g: &GenesisConfig, epoch: Epoch) -> [u8; 32] {
    let first = g.initial_epoch.map_or(1, Epoch::get);
    [u8::try_from(4 + epoch.get() - first).unwrap(); 32]
}

pub fn open_epoch(client: &Client, g: &GenesisConfig, epoch: Epoch, clock: &AtomicU64) {
    let head = client.head();
    let heads = client
        .leaves()
        .last()
        .map_or_else(TypeHead::genesis_array, |l| {
            state_log::step_type_heads(&l.header().type_heads_pre, l).unwrap()
        });
    let now = clock.load(Ordering::SeqCst);
    let base = if g.directory.is_empty() {
        Bn254Scalar::ZERO
    } else {
        root("directoryRoot")
    };
    let note = EpochAuditNote {
        type_heads: heads,
        r_base_root: base,
        next_open_deadline_secs: now + 200,
        mode: EmergencyMode::Normal,
    };
    let auth = from_value(client.get("health", &[], 200).json()["auth_seq"].clone()).unwrap();
    let r = AuthorityGovRecord {
        expected_auth_seq: auth,
        nonce: [u8::try_from(epoch.get()).unwrap(); 16],
        payload: AuthorityGovPayload::OpenEpoch {
            epoch,
            opens_at_secs: now + 2,
            audit_checkpoint_size: head.tree_size,
            audit_checkpoint_root: head.root_hash,
            audit_note_digest: note.digest().unwrap(),
            ban_list_digest: c::ban_list_digest(&g.bans),
            ban_entries: g.bans.clone(),
            read_token_hash: c::read_token_hash(&epoch_token(g, epoch)),
            epoch_key_commit: epoch_key_commit_e(&g.deployment_id, epoch, &[4; 32]),
            prev_key_wrap: (auth.get() > 0).then_some([1; 60]),
            admission_cutoff_seq: LogSeq::new(head.tree_size),
            admin_key_wraps: vec![AdminKeyWrap {
                member_index: 0,
                xwing_ct: XWingCiphertext(Box::new([0; 1120])),
                aead_nonce: [0; 12],
                wrapped_board_key: [0; 48],
            }],
        },
    };
    let a = json!([
        "open",
        quorum(&g.deployment_id, &r),
        heads.map(|h| (h.count.to_string(), h.last_seq.to_string(), h.chain_hash)),
        base,
        note.next_open_deadline_secs.to_string(),
        "normal"
    ]);
    client.post(
        "governance",
        &json!({"record":r,"authorization":a}),
        &[],
        200,
    );
    assert_eq!(
        client.control(
            &g.deployment_id,
            &format!("epochs/{}/activate", epoch.get()),
            &json!(["activate", epoch]),
            &json!({}),
            425
        )["error"],
        "Premature activation"
    );
    clock.store(now + 2, Ordering::SeqCst);
    client.control(
        &g.deployment_id,
        &format!("epochs/{}/activate", epoch.get()),
        &json!(["activate", epoch]),
        &json!({}),
        200,
    );
}

pub fn witness(client: &Client, name: &str, status: u16) -> Value {
    let head = client.head();
    let line = tlog::sign_cosignature_v1(name, &key(3), 120, &head);
    let note = tlog::SignedNote {
        body: head.format_body(),
        signatures: vec![line],
    };
    let text = tlog::format_signed_note(&note);
    let v = json!({"tree_size":head.tree_size,"line":text.split_once("\n\n").unwrap().1});
    client.post("state-log/cosign", &v, &[], status);
    v
}
