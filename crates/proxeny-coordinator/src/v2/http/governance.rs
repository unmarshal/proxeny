use super::*;
use proxeny_core::{
    crypto::unhex,
    v2::{payloads::canonical_json_bytes, types::Ed25519SigBytes},
};
use service::OperatorAction;

pub(super) fn submit(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    wire::fields(&v, &["record", "authorization"])?;
    let record = wire::payload(&v["record"])?;
    let seq = service::governance(&v["authorization"], |auth| {
        n.submit_governance(&record, auth)
    })?;
    Ok(sequence(seq))
}

pub(super) fn moderate(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    let action = wire::payload(&v["action"])?;
    let nonce =
        unhex(wire::string(&v["nonce"])?).ok_or_else(|| fail(400, "Invalid moderation nonce"))?;
    let seq = service::moderation(&v["authorization"], |auth| {
        n.submit_moderation(&action, nonce, auth)
    })?;
    Ok(sequence(seq))
}

pub(super) fn accept(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    Ok(sequence(n.submit_mod_accept(
        from_value(v["persona_pk"].clone())?,
        &canonical_json_bytes(&v["keys"])?,
        &canonical_json_bytes(&v["signatures"])?,
        from_value(v["persona_sig"].clone())?,
    )?))
}

fn control(n: &V2Node, c: &Call, action: &OperatorAction) -> Result<Response> {
    let raw = c
        .header("x-proxeny-operator-sig")?
        .ok_or_else(|| fail(403, "Operator signature required"))?;
    let sig =
        Ed25519SigBytes::from_hex(raw).map_err(|_| fail(403, "Invalid operator signature"))?;
    Ok(n.operator_control(action, sig)?.map_or_else(ok, sequence))
}

pub(super) fn freeze(n: &V2Node, c: &Call) -> Result<Response> {
    if c.json()?["reason"] != "witness_transition" {
        return Err(fail(400, "Expected witness transition"));
    }
    control(n, c, &OperatorAction::FreezeWitnessTransition)
}

pub(super) fn unfreeze(n: &V2Node, c: &Call) -> Result<Response> {
    control(n, c, &OperatorAction::UnfreezeWitnessTransition)
}

pub(super) fn seal(n: &V2Node, c: &Call) -> Result<Response> {
    control(n, c, &OperatorAction::Seal(c.epoch()?))
}

pub(super) fn gateway(n: &V2Node, c: &Call) -> Result<Response> {
    control(
        n,
        c,
        &OperatorAction::RotateGateway(wire::payload(&c.json()?)?),
    )
}

pub(super) fn activate(n: &V2Node, c: &Call) -> Result<Response> {
    control(n, c, &OperatorAction::Activate(c.epoch()?))
}
