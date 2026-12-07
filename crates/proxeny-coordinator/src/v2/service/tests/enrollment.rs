use super::*;
use crate::v2::service::content::{ContentKind, ContentSubmission};
use proxeny_core::v2::state::ModerationAuthorization;
use proxeny_core::v2::{audit::WrapSlotOutcome, pow::CallerCredential};

const TOKEN: CallerCredential<'_> = CallerCredential::ReadToken(&[4; 32]);
// Additional verified ballots and overflow proofs from the core's v2_protocol fixture.
static PROOFS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("proofs.json")).unwrap());
fn fixture_config() -> GenesisConfig {
    GenesisConfig {
        deployment_id: serde_json::from_value(VECTORS["inputs"]["deployment"].clone()).unwrap(),
        initial_epoch: Some(Epoch::new(42).unwrap()),
        directory: serde_json::from_value(VECTORS["keys"]["directoryMembers"].clone()).unwrap(),
        bans: serde_json::from_value(VECTORS["bans"][2]["entries"].clone()).unwrap(),
        ..config()
    }
}

fn root(key: &str) -> Bn254Scalar {
    serde_json::from_value(VECTORS["keys"][key].clone()).unwrap()
}

mod ballots;
mod content;
mod join;
mod moderation;
mod wraps;

use ballots::ballot;
use content::content;
use join::{claim, enroll};
use moderation::{moderation, persona_name_and_accept};
use wraps::{override_and_delete, upload_member};

#[test]
fn enrollment_wraps_and_poll_closure_survive_restart() {
    let g = fixture_config();
    let dir = Dir::new();
    let node = dir.node(&g);
    let epoch = Epoch::new(42).unwrap();
    open_epoch(&node, epoch, root("directoryRoot"));
    enroll(&node, epoch);
    let policy = AuthorityGovRecord {
        expected_auth_seq: node.lock().image.state.auth_seq(),
        nonce: [7; 16],
        payload: AuthorityGovPayload::SetPolicy(g.policy.clone()),
    };
    node.submit_governance(&policy, GovAuthorization::Quorum(&quorum(&node, &policy)))
        .unwrap();
    let seq = claim(&node, epoch);
    assert_eq!(seq.get(), 8);
    NOW.set(clock().unwrap() + 15);
    cosign(&node);
    let batch = upload_member(&node, epoch, seq);
    drop(node);
    let node = dir.reopen(&g.deployment_id).unwrap();
    override_and_delete(&node, batch);
    content(&node, epoch, seq);
    moderation(&node, epoch);
    persona_name_and_accept(&node, epoch, seq);
    ballot(&node, epoch);
    let pin = node.head_checkpoint().unwrap();
    drop(node);
    assert_eq!(
        dir.reopen(&g.deployment_id)
            .unwrap()
            .head_checkpoint()
            .unwrap(),
        pin
    );
}
