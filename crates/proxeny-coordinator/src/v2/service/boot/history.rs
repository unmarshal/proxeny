use super::*;

pub(in crate::v2::service) fn replay(
    db: &Connection,
    state: &mut V2ProtocolState,
    keys: &PreparedV2VerifyingKeys,
    upgrade: storage::SchemaUpgrade,
) -> Result<()> {
    let mut checkpoints = db.prepare("SELECT tree_size FROM v2_checkpoints ORDER BY tree_size")?;
    let mut sizes = checkpoints.query_map([], |r| r.get::<_, u64>(0))?;
    let mut next = sizes.next().transpose()?;
    let mut verify = |state: &V2ProtocolState| -> Result<()> {
        if next == Some(state.tree_size()) {
            if upgrade == storage::SchemaUpgrade::RebuildCheckpointWitnesses {
                db.execute(
                    "UPDATE v2_checkpoints SET witnesses_json=? WHERE tree_size=?",
                    params![serde_json::to_string(state.witnesses())?, state.tree_size()],
                )?;
            }
            log::verify_stored_checkpoint(db, state)?;
            next = sizes.next().transpose()?;
        }
        Ok(())
    };
    verify(state)?;
    let mut stmt = db.prepare(
        "SELECT log_seq, leaf_class, leaf_hash, raw_leaf, aux_json FROM v2_state_log
                 ORDER BY log_seq",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let raw = row.get::<_, Vec<u8>>(3)?;
        let leaf = state_log::decode_state_leaf(&raw)?;
        if leaf.header().log_seq.get() != row.get::<_, u64>(0)?
            || leaf.class().as_u8() != row.get::<_, u8>(1)?
            || state_log::state_leaf_hash(&leaf).to_hex() != row.get::<_, String>(2)?
        {
            return Err(ServiceError::Inconsistent(
                "Stored leaf index or hash mismatch",
            ));
        }
        let aux = row
            .get::<_, Option<String>>(4)?
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or(Value::Null);
        evidence::apply(db, state, &leaf, &aux, TimeCheck::HistoricalReplay, keys)?;
        verify(state)?;
    }
    Ok(())
}
