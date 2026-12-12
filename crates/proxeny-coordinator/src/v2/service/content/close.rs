use super::*;

impl V2Node {
    pub fn activate_epoch(&self, epoch: Epoch) -> Result<LogSeq> {
        self.lock().activate_epoch(epoch, &self.keys)
    }
}

impl NodeRuntime {
    pub(in crate::v2::service) fn activate_epoch(
        &mut self,
        epoch: Epoch,
        keys: &PreparedV2VerifyingKeys,
    ) -> Result<LogSeq> {
        let (seq, erased, now) = self.write(WritePolicy::ActiveOnly, keys, |w| {
            check_activation(&w.image.state, epoch, w.now)?;
            let old = w.image.state.live_epoch();
            let header = w.image.state.next_header();
            let coord_sig = w.image.sign(&crypto::epoch_activate_sig_preimage(
                w.image.state.deployment_id(),
                header.log_seq,
                epoch,
            ))?;
            let seq = w.append(
                &StateLeaf::EpochActivate {
                    header,
                    epoch,
                    coord_sig,
                },
                &Value::Null,
            )?;
            let mut erased = admissions::expire(w.db, &w.image.state, w.now)?;
            if let Some(closed) = old {
                let mut stmt = w
                    .db
                    .prepare("SELECT object_id FROM v2_polls WHERE epoch=? ORDER BY object_id")?;
                let ids = stmt
                    .query_map([closed.get()], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for id in ids {
                    let poll = Sha256Digest::from_hex(&id)?;
                    if w.image.state.sealed_poll(&poll).is_none() {
                        seal_poll(w, closed, poll)?;
                    }
                }
                erased += erase_past_poll_authors(w.db, Some(epoch))?;
            }
            Ok((seq, erased, w.now))
        })?;
        if erased > 0 {
            self.discard_expired_pages(now);
            self.scrub_wal()?;
        }
        Ok(seq)
    }
}

pub(in crate::v2::service) fn erase_past_poll_authors(
    db: &Connection,
    live: Option<Epoch>,
) -> Result<usize> {
    let polls = db.execute(
        "UPDATE v2_polls SET persona_pk_hash=NULL WHERE epoch<? AND persona_pk_hash IS NOT NULL",
        [live.map(Epoch::get)],
    )?;
    let counts = db.execute(
        "DELETE FROM v2_claim_writes WHERE epoch<?",
        [live.map(Epoch::get)],
    )?;
    Ok(polls + counts)
}

fn check_activation(state: &V2ProtocolState, epoch: Epoch, now: u64) -> Result<()> {
    use proxeny_core::v2::state::EpochLifecycle;
    let record = state
        .epoch(epoch)
        .ok_or(Rejection::new(404, "Epoch never opened"))?;
    match record.lifecycle {
        EpochLifecycle::Opened if now >= record.opens_at_secs => Ok(()),
        EpochLifecycle::Opened => Err(Rejection::new(425, "Premature activation").into()),
        EpochLifecycle::Activated | EpochLifecycle::Superseded => {
            Err(Rejection::new(409, "Epoch unavailable for activation").into())
        }
    }
}

fn seal_poll(w: &mut Write<'_>, epoch: Epoch, id: Sha256Digest) -> Result<()> {
    let journal = ballots::snapshot(w.db, epoch, &id)?;
    let aux = serde_json::to_value(&journal)?;
    let sorted_votes = journal
        .into_iter()
        .map(|(_, vote)| vote)
        .collect::<Vec<_>>();
    let vote_count =
        u32::try_from(sorted_votes.len()).map_err(|_| invalid("Poll vote count overflow"))?;
    let raw = canonical_json_bytes(&PollSealBlob { sorted_votes })?;
    let sorted_votes_digest = digest(&raw)?;
    storage::put_blob(w.db, &sorted_votes_digest, &raw)?;
    let header = w.image.state.next_header();
    let poll_id = *id.as_bytes();
    let coord_sig = w.image.sign(&crypto::poll_seal_sig_preimage(
        w.image.state.deployment_id(),
        header.log_seq,
        poll_id,
        epoch,
        vote_count,
        sorted_votes_digest,
    ))?;
    w.append(
        &StateLeaf::PollSeal {
            header,
            poll_id,
            epoch,
            vote_count,
            sorted_votes_digest,
            coord_sig,
        },
        &aux,
    )?;
    Ok(())
}
