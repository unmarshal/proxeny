use super::*;
use proxeny_core::v2::{
    pow::{
        self, BudgetDecision, BudgetLane, CallerCredential, PowBinding, PowScope, PreGateContext,
        PreGateDecision, RouteBodyClass,
    },
    types::Bn254Scalar,
};

pub struct PowParams {
    pub epoch: Epoch,
    pub pow_bits: u8,
}

pub(super) enum Cost {
    Verification,
    Egress(u64),
}

pub(super) struct Gate<'a> {
    pub epoch: Epoch,
    pub scope: PowScope,
    pub class: RouteBodyClass,
    pub body: &'a [u8],
    pub credential: CallerCredential<'a>,
}

pub(super) fn cap(class: RouteBodyClass, bytes: usize) -> Result<()> {
    if bytes > class.max_body_bytes() {
        return Err(Rejection::new(413, "Request exceeds body cap").into());
    }
    Ok(())
}

pub(super) const fn budget(decision: BudgetDecision) -> Result<()> {
    match decision {
        BudgetDecision::Allowed { .. } => Ok(()),
        BudgetDecision::RateLimited {
            retry_after_secs, ..
        } => Err(ServiceError::RateLimited { retry_after_secs }),
    }
}

mod reserve;

pub(super) fn bind(decision: &PreGateDecision, link: Bn254Scalar) -> Result<()> {
    if let PreGateDecision::AuthorizedByPow(p) = decision
        && p.binding != PowBinding::LinkTag(link)
    {
        return Err(invalid("Work token binds a different link tag"));
    }
    Ok(())
}

fn difficulty(rt: &NodeRuntime, now: u64) -> u8 {
    rt.limiter
        .current_pow_bits(now)
        .max(rt.image.state.policy().pow_bits_default)
}

impl V2Node {
    pub fn configure_rate_limiter(&self, config: pow::RateLimiterConfig) {
        self.lock().limiter = TenantRateLimiter::new(config);
    }

    pub fn pow_params(&self, epoch: Epoch) -> Result<PowParams> {
        let rt = self.lock();
        Ok(PowParams {
            epoch,
            pow_bits: difficulty(&rt, (rt.clock)()?),
        })
    }
}

impl NodeRuntime {
    pub(super) fn live_epoch(&self) -> Result<Epoch> {
        self.image
            .state
            .live_epoch()
            .ok_or_else(|| Rejection::new(403, "No live epoch").into())
    }

    pub(super) fn pre_gate_read<T>(
        &mut self,
        epoch: Epoch,
        scope: PowScope,
        credential: CallerCredential<'_>,
        prepare: impl FnOnce(&Connection, &Self, u64) -> Result<(u64, T)>,
    ) -> Result<T> {
        let gate = Gate {
            epoch,
            scope,
            class: RouteBodyClass::Standard,
            body: &[],
            credential,
        };
        let (_, output) =
            gate.reserve_with(self, WritePolicy::AllowReadsAndCosign, |db, rt, now| {
                match prepare(db, rt, now) {
                    Ok((bytes, output)) => Ok((Cost::Egress(bytes), Ok(output))),
                    // Commit the spent work ID and record its PoW load even on a miss.
                    // No page bytes leave the node, so the egress cost is zero.
                    Err(err) if err.status() == 404 => Ok((Cost::Egress(0), Err(err))),
                    Err(err) => Err(err),
                }
            })?;
        output
    }
}
