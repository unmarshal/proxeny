use super::*;

impl V2Node {
    pub fn submit_join(
        &self,
        epoch: Epoch,
        raw_record: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        let mut rt = self.lock();
        let decision = Gate {
            epoch,
            scope: PowScope::ProofSubmit,
            class: RouteBodyClass::Standard,
            body: raw_record,
            credential,
        }
        .reserve_verification(&mut rt)?;
        rt.image.active()?;
        let record: JoinProofRecord = serde_json::from_slice(raw_record)?;
        gate::bind(&decision, record.link_tag_l)?;
        rt.sql(WritePolicy::ActiveOnly, |db, state, _| {
            db.execute(
                "INSERT INTO v2_pending_joins VALUES(?,?,?,?)",
                params![
                    epoch.get(),
                    record.link_tag_l.to_decimal(),
                    record.commitment_c.to_decimal(),
                    serde_json::to_string(&record)?,
                ],
            )?;
            state.compute_next_enrollment_root(epoch, &[record.commitment_c])?;
            Ok(state.validate_pending_join(epoch, &record, &self.keys.as_v2_keys())?)
        })
    }
}
