use super::*;
use proxeny_core::v2::payloads::{
    AdmissionCertPayload, AdmissionCode, EnrollmentSealBlob, decode_verified_json_payload,
};
use rusqlite::OptionalExtension;

// A restored suffix may have consumed an invite or queued enrollment after the backup.
pub(super) fn consumed_records(db: &Connection, leaf: &StateLeaf) -> Result<()> {
    match leaf {
        StateLeaf::PersonaClaim {
            epoch, link_tag_l, ..
        } => {
            enrollment::remove_pending(db, *epoch, *link_tag_l, None)?;
        }
        StateLeaf::EnrollmentSeal {
            epoch,
            batch_digest,
            ..
        } => {
            let batch: EnrollmentSealBlob =
                decode_verified_json_payload(&storage::blob(db, batch_digest)?, batch_digest)?;
            for r in batch.records() {
                enrollment::remove_pending(db, *epoch, r.link_tag_l, Some(r.commitment_c))?;
            }
        }
        StateLeaf::Admission { cert_digest, .. } => restore_claim(db, cert_digest)?,
        _ => {}
    }
    Ok(())
}

fn restore_claim(db: &Connection, digest: &Sha256Digest) -> Result<()> {
    let cert: AdmissionCertPayload =
        decode_verified_json_payload(&storage::blob(db, digest)?, digest)?;
    let AdmissionCode::Invite(code) = cert.code_hash_or_zero else {
        return Ok(());
    };
    let prior: Option<Option<String>> = db
        .query_row(
            "SELECT claimed_cert_digest FROM v2_invites WHERE code_hash=?",
            [code.to_hex()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(Some(previous)) = prior {
        if previous != digest.to_hex() {
            return Err(invalid("Restored log reuses a spent invite"));
        }
        return Ok(());
    }
    // Historical leaves contain no authenticated receipt time. Burn the code without
    // recreating a delivery window for the wrapped key.
    db.execute("INSERT INTO v2_invites(code_hash,e_mint,valid_epochs,wrapped_board_key,
        claimed_directory_id,claimed_cert_digest,claim_state) VALUES(?,?,?,NULL,?,?,'erased')
        ON CONFLICT(code_hash) DO UPDATE SET wrapped_board_key=NULL,expires_at=NULL,claim_state='erased',
        claimed_directory_id=excluded.claimed_directory_id,claimed_cert_digest=excluded.claimed_cert_digest",
        params![code.to_hex(),cert.e_mint.get(),cert.valid_epochs,cert.directory_id_hash.to_decimal(),digest.to_hex()])?;
    Ok(())
}
