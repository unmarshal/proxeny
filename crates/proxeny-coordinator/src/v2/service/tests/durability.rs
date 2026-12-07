use super::*;
use proxeny_core::v2::{
    pow::{CallerCredential, PowScope, PowSubmission, PowTarget},
    state::migration_origin_preimage,
};
use std::os::unix::fs::PermissionsExt;

mod floors;
mod migration;
mod pow;
mod reseed;
mod rollback;
mod sidecar;
mod storage;
mod witness;

fn certificate(index: u64) -> AdmissionCertPayload {
    admissions::cert(AdmissionCode::DirectQr, &(index + 10).to_string())
}

fn append_admission(node: &V2Node, index: u64) -> Result<LogSeq> {
    let cert = certificate(index);
    let wrap = crate::v2::service::admissions::Handoff {
        key_hash: canonical_json_digest(&cert)?,
        wrapped_board_key: b"opaque",
    };
    let signature = indexed(&wrap.direct_signing_value(&config().deployment_id, &cert)?);
    node.direct_admit(&cert, &wrap, &signature)
}

#[test]
fn live_recovery_execute_checks_the_clock_before_accepting_the_signed_time() {
    let mut g = config();
    g.recovery_root_pk = Some(g.admin_set.members()[0].signing.clone());
    g.witnesses = WitnessSetPayload::new(vec![], 0).unwrap();
    let dir = Dir::new();
    let n = dir.node(&g);
    let next = AdminSetConfig::new(
        vec![AdminMember {
            signing: HybridPubKey::new(pk(7), Mldsa65SigningKey::from_seed(&[7; 32]).public_key())
                .unwrap(),
            admin_kem_pub: XWingPublicKey(Box::new([7; 1216])),
        }],
        1,
        2,
        digest(b"rotated notes").unwrap(),
    )
    .unwrap();
    let proposed_at = clock().unwrap();
    let nonce = [8; 16];
    let msg = recovery_propose_sig_preimage(
        &g.deployment_id,
        AuthSeq::new(0),
        &nonce,
        &next,
        proposed_at,
    )
    .unwrap();
    let proposal = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(0),
        nonce,
        payload: AuthorityGovPayload::RecoveryPropose {
            proposed_admin_set: next,
            proposed_at_secs: proposed_at,
            recovery_sig: indexed(&msg).signature,
        },
    };
    n.submit_governance(&proposal, GovAuthorization::RecoveryRoot)
        .unwrap();
    let deadline = proposed_at + g.policy.recovery_lock_secs;
    NOW.set(deadline - 1);
    let execute = |at| AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(0),
        nonce: [9; 16],
        payload: AuthorityGovPayload::RecoveryExecute {
            proposal_digest: canonical_json_digest(&proposal).unwrap(),
            executed_at_secs: at,
            checkpoints: None,
        },
    };
    rejected(
        n.submit_governance(&execute(deadline - 1), GovAuthorization::Execute),
        400,
        "Recovery time lock has not elapsed",
    );
    rejected(
        n.submit_governance(&execute(deadline), GovAuthorization::Execute),
        400,
        "Future recovery execution",
    );
    NOW.set(deadline);
    n.submit_governance(&execute(deadline), GovAuthorization::Execute)
        .unwrap();
}
