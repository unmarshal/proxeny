use super::*;

pub(super) fn restore_leaf(
    w: &mut Write<'_>,
    leaf: &StateLeaf,
    entry: &RetainedLeaf,
) -> Result<()> {
    let seq = leaf.header().log_seq.get();
    let aux = entry.aux_json.as_ref().unwrap_or(&Value::Null);
    if seq < w.image.state.tree_size() {
        let (raw, saved) = w.db.query_row(
            "SELECT raw_leaf,aux_json FROM v2_state_log WHERE log_seq=?",
            [seq],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<String>>(1)?)),
        )?;
        let saved = saved
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or(Value::Null);
        if raw != entry.raw_leaf || &saved != aux {
            return Err(invalid("Reseed prefix mismatch"));
        }
    } else {
        if let StateLeaf::PollSeal { poll_id, epoch, .. } = leaf {
            ballots::restore(w.db, *epoch, &Sha256Digest::from_bytes(*poll_id), aux)?;
        }
        evidence::apply(
            w.db,
            &mut w.image.state,
            leaf,
            aux,
            TimeCheck::HistoricalReplay,
            w.keys,
        )?;
        reconcile::consumed_records(w.db, leaf)?;
        log::insert_leaf(w.db, leaf, aux)?;
        log::verify_retained_checkpoint(w.db, &w.image.state)?;
    }
    Ok(())
}
