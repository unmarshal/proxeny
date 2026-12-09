use super::*;
use gate::Gate;
use proxeny_core::v2::types::Bn254Scalar;
use proxeny_core::v2::{
    crypto,
    payloads::{
        JoinProofRecord, MAX_ENROLLMENT_SEAL_BLOB_BYTES, MAX_ENROLLMENT_SEAL_RECORDS,
        partition_enrollment_seal_batches_with_limits,
    },
    pow::{CallerCredential, PowScope, RouteBodyClass},
};
use proxeny_core::v2::{
    payloads::{PersonaClaimProofBlob, decode_verified_json_payload},
    types::{Ed25519PubKeyBytes, PersonaSlot},
};

mod claim;
mod queue;

impl V2Node {
    pub fn seal_pending_enrollments(&self, epoch: Epoch) -> Result<LogSeq> {
        self.write(|w| w.seal_pending_enrollments(epoch))
    }

    #[cfg(test)]
    pub(crate) fn seal_pending_enrollments_with_limits(
        &self,
        epoch: Epoch,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Vec<LogSeq>> {
        self.write(|w| w.seal_pending_enrollments_with_limits(epoch, max_records, max_bytes))
    }
}

impl Write<'_> {
    pub(super) fn seal_pending_enrollments(&mut self, epoch: Epoch) -> Result<LogSeq> {
        let seqs = self.seal_pending_enrollments_with_limits(
            epoch,
            MAX_ENROLLMENT_SEAL_RECORDS,
            MAX_ENROLLMENT_SEAL_BLOB_BYTES,
        )?;
        seqs.last()
            .copied()
            .ok_or_else(|| invalid("No pending enrollments"))
    }

    fn seal_pending_enrollments_with_limits(
        &mut self,
        epoch: Epoch,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Vec<LogSeq>> {
        let mut stmt = self.db.prepare(
            "SELECT link_tag_l, commitment_c, record_json FROM v2_pending_joins WHERE
                 epoch=?",
        )?;
        let mut rows = stmt.query([epoch.get()])?;
        let mut pending = Vec::new();
        while let Some(row) = rows.next()? {
            let record: JoinProofRecord = serde_json::from_str(&row.get::<_, String>(2)?)?;
            if row.get::<_, String>(0)? != record.link_tag_l.to_decimal()
                || row.get::<_, String>(1)? != record.commitment_c.to_decimal()
            {
                return Err(ServiceError::Inconsistent(
                    "Pending enrollment index mismatch",
                ));
            }
            pending.push(record);
        }
        if pending.is_empty() {
            return Err(invalid("No pending enrollments"));
        }
        let batches =
            partition_enrollment_seal_batches_with_limits(pending, max_records, max_bytes)?;
        let mut sealed_seqs = Vec::with_capacity(batches.len());
        for batch in batches {
            let commitments = batch
                .records()
                .iter()
                .map(|r| r.commitment_c)
                .collect::<Vec<_>>();
            let merkle_root_e = self
                .image
                .state
                .compute_next_enrollment_root(epoch, &commitments)?;
            let batch_count = u32::try_from(batch.records().len())
                .map_err(|_| invalid("Too many pending enrollments"))?;
            let raw = canonical_json_bytes(&batch)?;
            let batch_digest = digest(&raw)?;
            let header = self.image.state.next_header();
            let coord_sig = self.image.sign(&crypto::enrollment_seal_sig_preimage(
                self.image.state.deployment_id(),
                header.log_seq,
                epoch,
                batch_count,
                batch_digest,
                merkle_root_e,
            ))?;
            storage::put_blob(self.db, &batch_digest, &raw)?;
            let seq = self.append(
                &StateLeaf::EnrollmentSeal {
                    header,
                    epoch,
                    batch_count,
                    batch_digest,
                    merkle_root_e,
                    coord_sig,
                },
                &Value::Null,
            )?;
            for r in batch.records() {
                remove_pending(self.db, epoch, r.link_tag_l, Some(r.commitment_c))?;
            }
            sealed_seqs.push(seq);
        }
        self.db
            .execute("UPDATE v2_meta SET last_seal_at=? WHERE id=1", [self.now])?;
        Ok(sealed_seqs)
    }
}

// Persona claims reveal only the link tag. A seal additionally consumes the epoch commitment.
pub(super) fn remove_pending(
    db: &Connection,
    epoch: Epoch,
    link: Bn254Scalar,
    commitment: Option<Bn254Scalar>,
) -> Result<()> {
    db.execute(
        "DELETE FROM v2_pending_joins WHERE link_tag_l=? OR (epoch=? AND commitment_c=?)",
        params![
            link.to_decimal(),
            epoch.get(),
            commitment.map(|c| c.to_decimal())
        ],
    )?;
    Ok(())
}
