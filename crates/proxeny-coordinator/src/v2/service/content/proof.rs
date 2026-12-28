use super::*;

pub(super) fn membership(
    state: &V2ProtocolState,
    vkeys: &V2VerifyingKeys<'_>,
    epoch: Epoch,
    root: Bn254Scalar,
    nullifier: Bn254Scalar,
    statement: (Bn254Scalar, Bn254Scalar),
    proof: &ProofBytes,
) -> Result<()> {
    if state.live_epoch() != Some(epoch) {
        return Err(invalid("Epoch is not live"));
    }
    if !state.epoch(epoch).is_some_and(|e| e.recent_root(root)) {
        return Err(invalid("Proof outside live enrollment seal window"));
    }
    Ok(verify_member_proof(
        state.proof_system(),
        vkeys.member_gate,
        root,
        nullifier,
        statement.0,
        statement.1,
        proof,
    )?)
}

pub(super) fn verify_content(
    state: &V2ProtocolState,
    vkeys: &V2VerifyingKeys<'_>,
    kind: ContentKind,
    s: &ContentSubmission<'_>,
) -> Result<()> {
    let claim = state
        .claim_at(s.claim_seq)
        .ok_or_else(|| invalid("Unknown author claim"))?;
    if claim.slot != PersonaSlot::Primary {
        return Err(invalid("Content requires primary persona claim"));
    }
    if claim.epoch != s.epoch || state.is_suspended_persona(&claim.persona_pk) {
        return Err(invalid("Inactive author claim"));
    }
    if state.is_muted_persona(&claim.persona_pk) {
        return Err(invalid("Persona muted by moderation"));
    }
    if s.ciphertext.is_empty() {
        return Err(invalid("Empty content ciphertext"));
    }
    match (kind, s.target_hash) {
        (ContentKind::BoardComment | ContentKind::Mailbox | ContentKind::Response, None) => {
            return Err(invalid("Missing content target"));
        }
        (ContentKind::BoardPost | ContentKind::Poll, Some(_)) => {
            return Err(invalid("Unexpected content target"));
        }
        _ => {}
    }
    if !verify_ed25519_strict_value(
        *claim.persona_pk.as_bytes(),
        &s.signing_value(state.deployment_id(), kind)?,
        *s.persona_sig.as_bytes(),
    ) {
        return Err(invalid("Invalid content signature"));
    }
    membership(
        state,
        vkeys,
        s.epoch,
        s.merkle_root,
        s.nullifier,
        s.proof_statement(state.deployment_id(), kind)?,
        s.proof,
    )
}

pub(super) fn verify_anonymous_content(
    state: &V2ProtocolState,
    vkeys: &V2VerifyingKeys<'_>,
    kind: ContentKind,
    s: &AnonymousContentSubmission<'_>,
) -> Result<()> {
    if !kind.allows_anonymous() {
        return Err(invalid("Anonymous content not supported for this kind"));
    }
    if s.anon_slot >= MAX_ANON_CONTENT_SLOTS {
        return Err(invalid("Anonymous slot out of range"));
    }
    if s.ciphertext.is_empty() {
        return Err(invalid("Empty content ciphertext"));
    }
    match (kind, s.target_hash) {
        (ContentKind::Response, None) => {
            return Err(invalid("Missing content target"));
        }
        (ContentKind::BoardPost, Some(_)) => {
            return Err(invalid("Unexpected content target"));
        }
        _ => {}
    }
    membership(
        state,
        vkeys,
        s.epoch,
        s.merkle_root,
        s.nullifier,
        s.proof_statement(state.deployment_id(), kind)?,
        s.proof,
    )
}
