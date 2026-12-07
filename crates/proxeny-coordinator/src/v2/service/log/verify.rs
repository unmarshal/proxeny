use super::*;

pub(in crate::v2::service) fn verify(
    state: &V2ProtocolState,
    note: &SignedNote,
    threshold: usize,
) -> Result<VerifiedCheckpoint> {
    let witnesses = state
        .witnesses()
        .witnesses()
        .iter()
        .map(|w| WitnessKey {
            name: &w.name,
            pub_key: w.pub_key,
        })
        .collect::<Vec<_>>();
    let verified = tlog::verify_witnessed_checkpoint(
        note,
        state.origin(),
        &state.coord_checkpoint_pk(),
        &witnesses,
        threshold,
    )?;
    if verified.body.tree_size != state.tree_size() || verified.body.root_hash != state.root_hash()
    {
        return Err(ServiceError::Inconsistent("Checkpoint differs from replay"));
    }
    if note.signatures.len() != 1 + verified.cosignatures.len() {
        return Err(invalid("Unexpected checkpoint signature"));
    }
    Ok(verified)
}

pub(in crate::v2::service) fn verify_stored_checkpoint(
    db: &Connection,
    state: &V2ProtocolState,
) -> Result<()> {
    let (root, raw, count, witnesses) = db.query_row(
        "SELECT root_hash, signed_note, cosign_count, witnesses_json FROM v2_checkpoints WHERE
                 tree_size=?",
        [state.tree_size()],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, usize>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    )?;
    if serde_json::from_str::<proxeny_core::v2::payloads::WitnessSetPayload>(&witnesses)?
        != *state.witnesses()
    {
        return Err(ServiceError::Inconsistent(
            "Checkpoint witness set differs from replay",
        ));
    }
    let verified = verify(state, &tlog::parse_signed_note(&raw)?, 0)?;
    if root != verified.body.root_hash.to_hex() || count != verified.cosignatures.len() {
        return Err(ServiceError::Inconsistent(
            "Checkpoint metadata discrepancy",
        ));
    }
    Ok(())
}

pub(in crate::v2::service) fn verify_retained_checkpoint(
    db: &Connection,
    state: &V2ProtocolState,
) -> Result<()> {
    // A historical import can have only the terminal witnessed note, especially across migrations.
    let present: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM v2_checkpoints WHERE tree_size=?)",
        [state.tree_size()],
        |r| r.get(0),
    )?;
    if present {
        verify_stored_checkpoint(db, state)?;
    }
    Ok(())
}
