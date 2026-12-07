use super::*;
use gate::Gate;
use proxeny_core::v2::types::Bn254Scalar;
use proxeny_core::v2::{
    crypto,
    payloads::{EnrollmentSealBlob, JoinProofRecord},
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
}

impl Write<'_> {
    pub(super) fn seal_pending_enrollments(&mut self, epoch: Epoch) -> Result<LogSeq> {
        let mut stmt = self.db.prepare(
            "SELECT link_tag_l, commitment_c, record_json FROM v2_pending_joins WHERE
                 epoch=?",
        )?;
        let mut rows = stmt.query([epoch.get()])?;
        let mut batch = Vec::new();
        while let Some(row) = rows.next()? {
            let record: JoinProofRecord = serde_json::from_str(&row.get::<_, String>(2)?)?;
            if row.get::<_, String>(0)? != record.link_tag_l.to_decimal()
                || row.get::<_, String>(1)? != record.commitment_c.to_decimal()
            {
                return Err(ServiceError::Inconsistent(
                    "Pending enrollment index mismatch",
                ));
            }
            batch.push(record);
        }
        if batch.is_empty() {
            return Err(invalid("No pending enrollments"));
        }
        batch.sort_unstable_by_key(|r| *r.commitment_c.as_bytes());
        let state = &self.image.state;
        let commitments = batch.iter().map(|r| r.commitment_c).collect::<Vec<_>>();
        let merkle_root_e = state.compute_next_enrollment_root(epoch, &commitments)?;
        let batch_count =
            u32::try_from(batch.len()).map_err(|_| invalid("Too many pending enrollments"))?;
        let batch = EnrollmentSealBlob(batch);
        let raw = canonical_json_bytes(&batch)?;
        let batch_digest = digest(&raw)?;
        let header = state.next_header();
        let coord_sig = self.image.sign(&crypto::enrollment_seal_sig_preimage(
            state.deployment_id(),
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
        self.db
            .execute("UPDATE v2_meta SET last_seal_at=? WHERE id=1", [self.now])?;
        Ok(seq)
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
