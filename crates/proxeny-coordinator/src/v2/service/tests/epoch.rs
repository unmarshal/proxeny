use super::*;

pub(super) fn quorum(node: &V2Node, record: &AuthorityGovRecord) -> AdminQuorumCert {
    let rt = node.lock();
    let msg = authority_gov_sig_preimage(
        rt.image.state.deployment_id(),
        record.payload.kind(),
        record.expected_auth_seq.next().unwrap(),
        record.expected_auth_seq,
        canonical_json_digest(record).unwrap(),
    );
    AdminQuorumCert {
        signatures: vec![indexed(&msg)],
    }
}

pub(super) fn open_epoch(node: &V2Node, e: Epoch, base: Bn254Scalar) {
    let previous = node.lock().image.state.live_epoch();
    let opens_at = open_lead(node, e, base);
    NOW.set(opens_at - 1);
    node.run_scheduled_tick().unwrap();
    assert_eq!(node.lock().image.state.live_epoch(), previous);
    NOW.set(opens_at);
    node.run_scheduled_tick().unwrap();
    assert_eq!(node.lock().image.state.live_epoch(), Some(e));
}

pub(super) fn open_lead(node: &V2Node, e: Epoch, base: Bn254Scalar) -> u64 {
    let rt = node.lock();
    let state = &rt.image.state;
    let header = state.next_header();
    let now = clock().unwrap();
    let note = EpochAuditNote {
        type_heads: header.type_heads_pre,
        r_base_root: base,
        next_open_deadline_secs: now + 200,
        mode: EmergencyMode::Normal,
    };
    let record = AuthorityGovRecord {
        nonce: [u8::try_from(e.get()).unwrap(); 16],
        expected_auth_seq: state.auth_seq(),
        payload: AuthorityGovPayload::OpenEpoch {
            epoch: e,
            opens_at_secs: now + 2,
            audit_checkpoint_size: state.tree_size(),
            audit_checkpoint_root: state.root_hash(),
            audit_note_digest: note.digest().unwrap(),
            ban_list_digest: c::ban_list_digest(state.global_bans()),
            ban_entries: state.global_bans().to_vec(),
            read_token_hash: c::read_token_hash(&[4; 32]),
            epoch_key_commit: epoch_key_commit_e(state.deployment_id(), e, &[4; 32]),
            prev_key_wrap: state.live_epoch().map(|_| [1; 60]),
            admission_cutoff_seq: header.log_seq,
            admin_key_wraps: vec![AdminKeyWrap {
                member_index: 0,
                xwing_ct: XWingCiphertext(Box::new([0; 1120])),
                aead_nonce: [0; 12],
                wrapped_board_key: [0; 48],
            }],
        },
    };
    drop(rt);
    node.submit_governance(
        &record,
        GovAuthorization::OpenEpoch(&quorum(node, &record), &note),
    )
    .unwrap();
    now + 2
}
