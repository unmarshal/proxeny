use super::*;
use proxeny_core::v2::{
    crypto::verify_ed25519_strict_value, payloads::GatewayConfigPayload, tlog::CheckpointBody,
    types::AuthSeq,
};
use serde_json::json;

pub(in crate::v2) enum OperatorAction {
    FreezeWitnessTransition,
    UnfreezeWitnessTransition,
    RotateGateway(GatewayConfigPayload),
    Seal(Epoch),
    Activate(Epoch),
}

impl OperatorAction {
    fn statement(&self, id: &DeploymentId, head: &CheckpointBody, control_seq: u64) -> Value {
        let operation = match self {
            Self::UnfreezeWitnessTransition => {
                json!(["unfreeze", "witness_transition", control_seq.to_string()])
            }
            Self::FreezeWitnessTransition => {
                json!(["freeze", "witness_transition", control_seq.to_string()])
            }
            Self::RotateGateway(config) => json!(["gateway-config", config]),
            Self::Activate(epoch) => json!(["activate", epoch]),
            Self::Seal(epoch) => json!(["seal", epoch]),
        };
        json!([
            "proxeny-operator-control-v2",
            id,
            head.tree_size.to_string(),
            head.root_hash,
            operation
        ])
    }
}

impl V2Node {
    pub(in crate::v2) fn status(&self) -> (DeploymentId, AuthSeq, AppendFreeze) {
        let rt = self.lock();
        (
            rt.image.state.deployment_id().clone(),
            rt.image.state.auth_seq(),
            rt.image.freeze,
        )
    }

    pub(in crate::v2) fn operator_control(
        &self,
        action: &OperatorAction,
        sig: Ed25519SigBytes,
    ) -> Result<Option<LogSeq>> {
        // Hold the tenant lock across authorization and append, so migration cannot replace
        // the signer or advance the signed head between the check and the transaction.
        let mut rt = self.lock();
        let policy = match action {
            OperatorAction::UnfreezeWitnessTransition => WritePolicy::AllowWitnessSetOnly,
            _ => WritePolicy::ActiveOnly,
        };
        rt.permit(policy)?;
        let (published, seq) = rt.published_head()?;
        let head = CheckpointBody::parse_body(&published.body)?;
        let state = &rt.image.state;
        if !verify_ed25519_strict_value(
            *state.coord_checkpoint_pk().as_bytes(),
            &action.statement(state.deployment_id(), &head, seq),
            *sig.as_bytes(),
        ) {
            return Err(Rejection::new(403, "Invalid operator authorization").into());
        }
        match action {
            OperatorAction::Activate(epoch) => rt.activate_epoch(*epoch, &self.keys).map(Some),
            OperatorAction::RotateGateway(_) => Err(mutations::gateway_disabled()),
            OperatorAction::Seal(epoch) => rt
                .write(policy, &self.keys, |w| w.seal_pending_enrollments(*epoch))
                .map(Some),
            OperatorAction::UnfreezeWitnessTransition => rt.write(policy, &self.keys, |w| {
                w.require_frozen_head()?;
                w.freeze(AppendFreeze::Active)?;
                Ok(None)
            }),
            OperatorAction::FreezeWitnessTransition => rt.write(policy, &self.keys, |w| {
                if w.image.dirty_since.is_some() {
                    w.sign_checkpoint()?;
                }
                w.freeze(AppendFreeze::WitnessTransition)?;
                Ok(None)
            }),
        }
    }
}
