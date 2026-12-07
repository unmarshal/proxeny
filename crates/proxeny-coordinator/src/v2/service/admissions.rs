use super::*;
use proxeny_core::v2::{
    payloads::{AdmissionCertPayload, AdmissionCode, IndexedHybridSig},
    pow::{CallerCredential, RouteBodyClass},
    types::{Bn254Scalar, NonZeroSha256},
};
use serde_json::json;

const HANDOFF_TTL: u64 = 15 * 60;
const MIGRATION_TTL: u64 = 30 * 24 * 60 * 60;
pub struct Invite<'a> {
    pub code_hash: NonZeroSha256,
    pub e_mint: Epoch,
    pub valid_epochs: u64,
    pub wrapped_board_key: &'a [u8],
}

pub struct Handoff<'a> {
    pub key_hash: Sha256Digest,
    pub wrapped_board_key: &'a [u8],
}

pub struct InviteClaim {
    pub wrapped_board_key: Vec<u8>,
    pub e_mint: Epoch,
}

fn expires(now: u64, ttl: u64) -> Result<u64> {
    now.checked_add(ttl)
        .ok_or_else(|| invalid("Expiration overflow"))
}

fn handoff_expiry(now: u64) -> Result<u64> {
    expires(quantize_timestamp_60s(now.saturating_add(59)), HANDOFF_TTL)
}

fn wrap_hash(wrap: &[u8]) -> Result<Sha256Digest> {
    gate::cap(RouteBodyClass::Standard, wrap.len())?;
    if wrap.is_empty() {
        return Err(invalid("Empty wrapped board key"));
    }
    digest(wrap)
}

fn active_signature(state: &V2ProtocolState, sig: &IndexedHybridSig, value: &Value) -> Result<()> {
    let admin = state
        .admin_set()
        .members()
        .get(usize::from(sig.signer_index))
        .ok_or_else(|| invalid("Unknown admin signer"))?;
    Ok(sig.signature.verify(&admin.signing, value)?)
}

mod claim;
mod direct;
mod invite;
mod migration;

pub use migration::migration_signing_value;
pub(super) use migration::{migration_entries_range, migration_lengths};

fn admission(w: &mut Write<'_>, cert: &AdmissionCertPayload) -> Result<LogSeq> {
    let raw = canonical_json_bytes(cert)?;
    let cert_digest = digest(&raw)?;
    let leaf = StateLeaf::Admission {
        header: w.image.state.next_header(),
        admit_kind: cert.admit_kind,
        directory_id: cert.directory_id_hash,
        cert_digest,
    };
    storage::put_blob(w.db, &cert_digest, &raw)?;
    w.append(&leaf, &Value::Null)
}

impl NodeRuntime {
    pub(super) fn expire_handoffs(&self) -> Result<()> {
        let (changed, now) = self.sql(WritePolicy::LocalErasure, |db, state, now| {
            Ok((expire(db, state, now)?, now))
        })?;
        if changed > 0 {
            self.discard_expired_pages(now);
            self.scrub_wal()?;
        }
        Ok(())
    }
}

pub(super) fn expire(db: &Connection, state: &V2ProtocolState, now: u64) -> Result<usize> {
    let live = state.live_epoch().map(Epoch::get);
    let mut erased = db.execute(
        "UPDATE v2_invites SET claim_state='erased',wrapped_board_key=NULL,expires_at=NULL
        WHERE (claim_state='claimed' AND expires_at<=?) OR
        (claim_state='unclaimed' AND valid_epochs <= ? - e_mint)",
        params![now, live],
    )?;
    erased += db.execute("DELETE FROM v2_direct_admits WHERE expires_at<=?", [now])?;
    erased += db.execute("DELETE FROM v2_migration_wraps WHERE expires_at<=?", [now])?;
    let mut stmt = db.prepare("SELECT DISTINCT epoch FROM v2_pending_joins")?;
    let epochs = stmt
        .query_map([], |r| r.get::<_, u64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for n in epochs {
        let epoch = Epoch::new(n)?;
        if live.is_some_and(|e| n < e)
            || state
                .epoch(epoch)
                .is_none_or(|e| e.lifecycle == proxeny_core::v2::state::EpochLifecycle::Superseded)
        {
            erased += db.execute("DELETE FROM v2_pending_joins WHERE epoch=?", [n])?;
        }
    }
    Ok(erased)
}
