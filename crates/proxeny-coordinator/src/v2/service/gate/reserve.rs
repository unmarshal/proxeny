use super::*;

impl Gate<'_> {
    pub(in crate::v2::service) fn reserve_verification(
        &self,
        rt: &mut NodeRuntime,
    ) -> Result<PreGateDecision> {
        self.reserve_verification_with_policy(rt, WritePolicy::ActiveOnly)
    }

    pub(in crate::v2::service) fn reserve_verification_with_policy(
        &self,
        rt: &mut NodeRuntime,
        policy: WritePolicy,
    ) -> Result<PreGateDecision> {
        self.reserve_with(rt, policy, |_, _, _| Ok((Cost::Verification, ())))
            .map(|(decision, ())| decision)
    }

    pub(super) fn reserve_with<T>(
        &self,
        rt: &mut NodeRuntime,
        policy: WritePolicy,
        prepare: impl FnOnce(&Connection, &NodeRuntime, u64) -> Result<(Cost, T)>,
    ) -> Result<(PreGateDecision, T)> {
        cap(self.class, self.body.len())?;
        rt.permit(policy)?;
        let now = (rt.clock)()?;
        let state = &rt.image.state;
        let window = match self.credential {
            CallerCredential::ReadToken(_) => Some(
                state
                    .live_read_token_window()
                    .map_err(|e| Rejection::new(403, e.message))?,
            ),
            CallerCredential::Pow(_) => None,
        };
        let ctx = PreGateContext {
            deployment_id: state.deployment_id(),
            route_epoch: self.epoch,
            scope: self.scope,
            body_class: self.class,
            read_token_window: window.as_ref(),
            required_pow_bits: difficulty(rt, now),
        };
        let decision = pow::evaluate_pre_gate(&ctx, self.credential, self.body, now)
            .map_err(|e| Rejection::new(403, e.message))?;
        let mut limiter = rt.limiter.clone();
        let (admission, output) = rt.sql(policy, |tx, _, _| {
            tx.execute("DELETE FROM v2_seen_pow WHERE expires_at<=?", [now])?;
            let lane = match &decision {
                PreGateDecision::AuthorizedByReadToken { .. } => BudgetLane::ReadToken,
                PreGateDecision::AuthorizedByPow(p) => {
                    let seen: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM v2_seen_pow WHERE pow_id=?)",
                        [p.pow_id.to_hex()],
                        |r| r.get(0),
                    )?;
                    if seen {
                        return Err(Rejection::new(409, "Work token already consumed")
                            .with_code("work_token_consumed")
                            .into());
                    }
                    BudgetLane::Pow
                }
            };
            let (cost, output) = prepare(tx, rt, now)?;
            let admission = match cost {
                Cost::Verification => limiter.admit_groth16(lane, now),
                Cost::Egress(bytes) => limiter.admit_egress(lane, bytes, now),
            };
            if let BudgetDecision::Allowed { .. } = admission
                && let PreGateDecision::AuthorizedByPow(p) = &decision
            {
                tx.execute(
                    "INSERT INTO v2_seen_pow VALUES(?,?)",
                    params![p.pow_id.to_hex(), p.expires_at_secs],
                )?;
            }
            // Persist the reservation even when the subsequent expensive verification fails.
            Ok((admission, output))
        })?;
        rt.limiter = limiter;
        budget(admission)?;
        Ok((decision, output))
    }
}
