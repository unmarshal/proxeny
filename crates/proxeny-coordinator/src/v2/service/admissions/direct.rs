use super::*;

impl Handoff<'_> {
    pub fn direct_signing_value(
        &self,
        id: &DeploymentId,
        cert: &AdmissionCertPayload,
    ) -> Result<Value> {
        Ok(json!([
            "proxeny-direct-handoff-v2",
            id,
            proxeny_core::v2::payloads::canonical_json_digest(cert)?,
            self.key_hash,
            wrap_hash(self.wrapped_board_key)?
        ]))
    }
}

impl V2Node {
    pub fn direct_admit(
        &self,
        cert: &AdmissionCertPayload,
        wrap: &Handoff<'_>,
        sig: &IndexedHybridSig,
    ) -> Result<LogSeq> {
        if cert.code_hash_or_zero != AdmissionCode::DirectQr {
            return Err(invalid("Expected a direct admission"));
        }
        let mut rt = self.lock();
        rt.expire_handoffs()?;
        rt.write(WritePolicy::ActiveOnly, &self.keys, |w| {
            active_signature(
                &w.image.state,
                sig,
                &wrap.direct_signing_value(w.image.state.deployment_id(), cert)?,
            )?;
            let seq = admission(w, cert)?;
            w.db.execute(
                "INSERT INTO v2_direct_admits VALUES(?,?,?,?)",
                params![
                    wrap.key_hash.to_hex(),
                    cert.e_mint.get(),
                    wrap.wrapped_board_key,
                    handoff_expiry(w.now)?
                ],
            )?;
            Ok(seq)
        })
    }

    pub fn direct_admit_at(&self, epoch: Epoch, handoff_key_hash: Sha256Digest) -> Result<Vec<u8>> {
        let rt = self.lock();
        rt.permit(WritePolicy::AllowReadsAndCosign)?;
        rt.expire_handoffs()?;
        Ok(rt.db.query_row(
            "SELECT wrapped_board_key FROM v2_direct_admits WHERE handoff_key_hash=? AND
                 expires_at>? AND epoch=?",
            params![handoff_key_hash.to_hex(), (rt.clock)()?, epoch.get()],
            |r| r.get(0),
        )?)
    }
}
