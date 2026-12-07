use super::*;

pub(super) fn persist_batch(
    db: &Connection,
    batch: &WrapBatchBlob,
    outcomes: &[WrapSlotOutcome],
) -> Result<()> {
    let e = batch.epoch.get();
    match &batch.auth {
        WrapBatchAuth::Admin { batch_nonce, .. } => db.execute(
            "INSERT INTO v2_wrap_admin_nonces VALUES(?,?)",
            params![e, hex::encode(batch_nonce)],
        )?,
        WrapBatchAuth::Member { nullifier, .. } => db.execute(
            "INSERT INTO v2_wrap_nullifiers VALUES(?,?)",
            params![e, nullifier.to_decimal()],
        )?,
    };
    for (r, outcome) in batch.records.iter().zip(outcomes) {
        if *outcome == WrapSlotOutcome::SkippedExistingForMember {
            continue;
        }
        db.execute(
            "INSERT INTO v2_wraps VALUES(?,?,?,?,?) ON CONFLICT(epoch, claim_seq) DO
                 UPDATE SET wrapper_role=excluded.wrapper_role,
                 record_json=excluded.record_json, record_digest=excluded.record_digest",
            params![
                e,
                r.claim_seq.get(),
                role_name(r.wrapper_role),
                serde_json::to_string(r)?,
                payloads::wrap_record_digest(r)?.to_hex(),
            ],
        )?;
    }
    Ok(())
}

impl V2Node {
    pub fn delete_wrap(
        &self,
        delete: &WrapDeletePayload,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.delete_wrap_with(
            delete.epoch,
            &canonical_json_bytes(delete)?,
            credential,
            || Ok(delete.clone()),
        )
    }

    pub(in crate::v2) fn delete_wrap_with(
        &self,
        epoch: Epoch,
        raw: &[u8],
        credential: CallerCredential<'_>,
        decode: impl FnOnce() -> Result<WrapDeletePayload>,
    ) -> Result<()> {
        let mut rt = self.lock();
        Gate {
            epoch,
            scope: PowScope::BlobUpload,
            class: RouteBodyClass::Standard,
            body: raw,
            credential,
        }
        .reserve_verification(&mut rt)?;
        let delete = decode()?;
        if delete.epoch != epoch {
            return Err(invalid("Wrong wrap epoch"));
        }
        rt.sql(WritePolicy::ActiveOnly, |db, state, _| {
            let args = params![delete.epoch.get(), delete.claim_seq.get()];
            let mut stmt = db.prepare(&format!("{RECORDS} WHERE epoch=? AND claim_seq=?"))?;
            let mut rows = stmt.query(args)?;
            let record = checked_record(rows.next()?.ok_or(Rejection::new(404, "Missing wrap"))?)?;
            audit::verify_wrap_delete(state, &delete, &record)?;
            db.execute("DELETE FROM v2_wraps WHERE epoch=? AND claim_seq=?", args)?;
            Ok(())
        })?;
        rt.wrap_pages.get_mut().remove(&delete.epoch);
        rt.scrub_wal()
    }
}
