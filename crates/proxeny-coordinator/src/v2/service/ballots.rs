use super::*;
use proxeny_core::v2::payloads::{VoteRecord, quantize_timestamp_60s};

// Capture the accepted ballot journal independently of the proposed PollSeal companion.
// Include the quantized receipt times so a backup with a partial journal can recover its suffix.
type Journal = Vec<(u64, VoteRecord)>;
pub(super) fn snapshot(db: &Connection, epoch: Epoch, id: &Sha256Digest) -> Result<Journal> {
    let mut stmt = db.prepare(
        "SELECT created_at,nullifier,record_json FROM v2_poll_votes
        WHERE epoch=? AND poll_id=? ORDER BY nullifier",
    )?;
    let mut rows = stmt.query(params![epoch.get(), id.to_hex()])?;
    let mut journal = Vec::new();
    while let Some(row) = rows.next()? {
        let vote: VoteRecord = serde_json::from_str(&row.get::<_, String>(2)?)?;
        if hex::encode(vote.nullifier.as_bytes()) != row.get::<_, String>(1)? {
            return Err(ServiceError::Inconsistent("Ballot nullifier mismatch"));
        }
        if vote.epoch != epoch || vote.poll_id != *id {
            return Err(ServiceError::Inconsistent("Ballot poll mismatch"));
        }
        journal.push((row.get(0)?, vote));
    }
    Ok(journal)
}

fn local_poll(db: &Connection, epoch: Epoch, id: &Sha256Digest) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM v2_polls WHERE epoch=? AND object_id=?)",
        params![epoch.get(), id.to_hex()],
        |r| r.get(0),
    )?)
}

pub(super) fn checked_history(
    db: &Connection,
    epoch: Epoch,
    id: &Sha256Digest,
    aux: &Value,
) -> Result<Vec<VoteRecord>> {
    let journal: Journal = serde_json::from_value(aux.clone())?;
    if local_poll(db, epoch, id)? && serde_json::to_value(snapshot(db, epoch, id)?)? != *aux {
        return Err(ServiceError::Inconsistent(
            "Poll seal differs from accepted ballot journal",
        ));
    }
    let mut votes = Vec::with_capacity(journal.len());
    for (time, vote) in journal {
        if time != quantize_timestamp_60s(time) {
            return Err(invalid("Unquantized ballot timestamp"));
        }
        votes.push(vote);
    }
    Ok(votes)
}

pub(super) fn restore(db: &Connection, epoch: Epoch, id: &Sha256Digest, aux: &Value) -> Result<()> {
    if !local_poll(db, epoch, id)? {
        return Ok(());
    }
    let journal: Journal = serde_json::from_value(aux.clone())?;
    for (time, vote) in journal {
        db.execute("INSERT INTO v2_poll_votes VALUES(?,?,?,?,?) ON CONFLICT(epoch,poll_id,nullifier) DO NOTHING",
            params![epoch.get(),id.to_hex(),hex::encode(vote.nullifier.as_bytes()),serde_json::to_string(&vote)?,time])?;
    }
    Ok(())
}
