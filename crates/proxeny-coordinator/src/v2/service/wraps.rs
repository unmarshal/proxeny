use super::*;
use gate::Gate;
use proxeny_core::v2::{
    audit::{self, WrapSlotOutcome, WrapUploader},
    payloads::{self, WrapBatchAuth, WrapBatchBlob, WrapDeletePayload, WrapRecord, WrapperRole},
    pow::{CallerCredential, PowScope, RouteBodyClass},
    tlog::SignedNote,
    types::{Bn254Scalar, PersonaSlot},
};
use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, BTreeSet};

pub(super) type PackedPages = Vec<Arc<[u8]>>;

const fn role_name(role: WrapperRole) -> &'static str {
    match role {
        WrapperRole::Admin => "admin",
        WrapperRole::Member => "member",
    }
}

fn checked_record(row: &rusqlite::Row<'_>) -> Result<WrapRecord> {
    let record: WrapRecord = serde_json::from_str(&row.get::<_, String>(3)?)?;
    if row.get::<_, u64>(0)? != record.epoch.get()
        || row.get::<_, u64>(1)? != record.claim_seq.get()
        || row.get::<_, String>(2)? != role_name(record.wrapper_role)
        || row.get::<_, String>(4)? != payloads::wrap_record_digest(&record)?.to_hex()
    {
        return Err(ServiceError::Inconsistent(
            "Stored wrap index or digest mismatch",
        ));
    }
    Ok(record)
}
const RECORDS: &str = "SELECT epoch, claim_seq, wrapper_role, record_json, record_digest FROM
                 v2_wraps";
pub(super) fn restore(db: &Connection, state: &V2ProtocolState) -> Result<()> {
    let mut stmt = db.prepare(RECORDS)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let record = checked_record(row)?;
        let claim = state
            .claim_at(record.claim_seq)
            .ok_or_else(|| invalid("Missing stored wrap recipient"))?;
        if claim.slot != PersonaSlot::Primary
            || claim.epoch != record.epoch
            || claim.kem_pub_field != record.kem_pub_field
        {
            return Err(invalid("Invalid stored wrap recipient"));
        }
    }
    // Replay sets stay in SQLite. Validate their typed keys here and load matching rows on upload.
    for (table, column) in [
        ("v2_wrap_admin_nonces", "nonce_hex"),
        ("v2_wrap_nullifiers", "nullifier"),
    ] {
        let mut stmt = db.prepare(&format!("SELECT epoch,{column} FROM {table}"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let epoch = Epoch::new(row.get(0)?)?;
            state
                .epoch(epoch)
                .ok_or_else(|| invalid("Invalid stored wrap epoch"))?;
            let value: String = row.get(1)?;
            if column == "nonce_hex" {
                proxeny_core::crypto::unhex::<16>(&value)
                    .ok_or_else(|| invalid("Invalid stored admin nonce"))?;
            } else {
                Bn254Scalar::from_decimal(&value)?;
            }
        }
    }
    Ok(())
}

mod read;
mod slots;
mod upload;

use slots::persist_batch;
