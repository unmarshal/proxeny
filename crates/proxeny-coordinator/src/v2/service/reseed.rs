use super::*;
use proxeny_core::v2::{
    crypto::verify_ed25519_strict_value,
    payloads::operator_control_statement,
    tlog::{self, CheckpointBody, SignedNote},
    types::{AuthorityGovKind, Ed25519SigBytes},
};
use serde_json::json;

mod history;
use history::restore_leaf;

#[derive(Clone, Copy)]
pub(super) enum RestoreMode {
    Reseed,
    MigrationImport,
}

impl RestoreMode {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Reseed => "reseed",
            Self::MigrationImport => "migration_import",
        }
    }

    fn load(db: &Connection) -> Result<Self> {
        let mode: String =
            db.query_row("SELECT restore_mode FROM v2_meta WHERE id=1", [], |r| {
                r.get(0)
            })?;
        match mode.as_str() {
            "reseed" => Ok(Self::Reseed),
            "migration_import" => Ok(Self::MigrationImport),
            _ => Err(ServiceError::Inconsistent("Unknown restore mode")),
        }
    }
}

impl V2Node {
    /// Verifies `X-Proxeny-Operator-Sig` over the target checkpoint before running `reseed`.
    pub fn reseed_authorized(
        &self,
        leaves: &[RetainedLeaf],
        blobs: &[(Sha256Digest, Vec<u8>)],
        checkpoint: &SignedNote,
        operator_sig: Ed25519SigBytes,
    ) -> Result<()> {
        let body = CheckpointBody::parse_body(&checkpoint.body)?;
        let (deployment_id, operator_pk) = {
            let rt = self.lock();
            (
                rt.image.state.deployment_id().clone(),
                rt.image.signer.verifying_key().to_bytes(),
            )
        };
        let statement = operator_control_statement(
            &deployment_id,
            body.tree_size,
            body.root_hash,
            &json!(["reseed"]),
        );
        if !verify_ed25519_strict_value(operator_pk, &statement, *operator_sig.as_bytes()) {
            return Err(Rejection::new(403, "Invalid operator authorization").into());
        }
        self.reseed(leaves, blobs, checkpoint)
    }

    pub fn reseed(
        &self,
        leaves: &[RetainedLeaf],
        blobs: &[(Sha256Digest, Vec<u8>)],
        checkpoint: &SignedNote,
    ) -> Result<()> {
        let mut rt = self.lock();
        let now = rt.write(WritePolicy::AllowReseedOnly, &self.keys, |w| {
            for (digest, raw) in blobs {
                storage::put_blob(w.db, digest, raw)?;
            }
            match RestoreMode::load(w.db)? {
                RestoreMode::MigrationImport => import_migration(w, leaves, checkpoint)?,
                RestoreMode::Reseed => restore_checkpoint(w, leaves, checkpoint)?,
            }
            if w.image.state.transport_mode() == proxeny_core::v2::payloads::TransportMode::Ohttp {
                return Err(mutations::gateway_disabled());
            }
            check_floors(w)?;
            wraps::restore(w.db, &w.image.state)?;
            admissions::expire(w.db, &w.image.state, w.now)?;
            content::erase_past_poll_authors(w.db, w.image.state.live_epoch())?;
            w.db.execute(
                "UPDATE v2_meta SET origin=?1, highest_signed_tree_size=?2,
                 last_seal_at=?3, last_signed_at=?4, restore_mode='reseed' WHERE id=1",
                params![
                    w.image.state.origin(),
                    w.image.state.tree_size(),
                    w.now,
                    quantize_timestamp_60s(w.now)
                ],
            )?;
            w.freeze(AppendFreeze::Active)?;
            Ok(w.now)
        })?;
        rt.discard_expired_pages(now);
        rt.bulk_pages.get_mut().retain_migration_wraps();
        rt.wrap_pages.get_mut().clear();
        rt.scrub_wal()
    }
}

fn restore_checkpoint(
    w: &mut Write<'_>,
    leaves: &[RetainedLeaf],
    checkpoint: &SignedNote,
) -> Result<()> {
    restore_prefix(w, leaves)?;
    store_witnessed(w, checkpoint)?;
    w.image.check_signer()?;
    w.signed = Some(hwm::HighWater::from_note(checkpoint)?);
    w.image.dirty_since = None;
    w.image.last_signed_at = w.now;
    Ok(())
}

fn restore_prefix(w: &mut Write<'_>, leaves: &[RetainedLeaf]) -> Result<()> {
    let mut next = None;
    for entry in leaves {
        let leaf = state_log::decode_state_leaf(&entry.raw_leaf)?;
        let seq = leaf.header().log_seq.get();
        if next.is_some_and(|n| n != seq) {
            return Err(invalid("Noncontiguous reseed"));
        }
        next = seq.checked_add(1);
        restore_leaf(w, &leaf, entry)?;
    }
    Ok(())
}

fn import_migration(
    w: &mut Write<'_>,
    leaves: &[RetainedLeaf],
    previous: &SignedNote,
) -> Result<()> {
    let (last, prefix) = leaves
        .split_last()
        .ok_or_else(|| invalid("Missing migration leaf"))?;
    restore_prefix(w, prefix)?;
    store_witnessed(w, previous)?;
    let body = CheckpointBody::parse_body(&previous.body)?;
    let leaf = state_log::decode_state_leaf(&last.raw_leaf)?;
    if !matches!(
        leaf,
        StateLeaf::AuthorityGov {
            kind: AuthorityGovKind::SetCheckpointKey,
            ..
        }
    ) || leaf.header().log_seq.get() != body.tree_size
    {
        return Err(invalid(
            "Expected checkpoint key transition at witnessed head",
        ));
    }
    restore_leaf(w, &leaf, last)?;
    w.image.check_signer()?;
    if w.image.state.origin() == body.origin {
        return Err(invalid("Migration requires a new origin"));
    }
    w.freeze(AppendFreeze::Active)?;
    w.sign_checkpoint()
}

fn check_floors(w: &Write<'_>) -> Result<()> {
    let floor: u64 = w.db.query_row(
        "SELECT highest_signed_tree_size FROM v2_meta WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    if w.image.state.tree_size() < floor || !boot::covers_witness_floors(w.db, &w.image.state)? {
        return Err(invalid("Reseed below required checkpoint"));
    }
    if let Some(mark) = hwm::HighWater::read(w.hwm_path)?
        && !mark.covered_by(&w.image.state)?
    {
        return Err(invalid("Reseed conflicts with high-water mark"));
    }
    Ok(())
}

fn store_witnessed(w: &Write<'_>, checkpoint: &SignedNote) -> Result<()> {
    let state = &w.image.state;
    let raw = tlog::format_signed_note(checkpoint);
    let verified = log::verify(
        state,
        &tlog::parse_signed_note(&raw)?,
        usize::from(state.witnesses().threshold_k()),
    )?;
    w.db.execute(
        "INSERT INTO v2_checkpoints VALUES(?,?,?,?,?)
         ON CONFLICT(tree_size) DO UPDATE SET root_hash=excluded.root_hash, signed_note=excluded.signed_note,
             witnesses_json=excluded.witnesses_json, cosign_count=excluded.cosign_count",
        params![
            state.tree_size(),
            state.root_hash().to_hex(),
            raw,
            verified.cosignatures.len(),
            serde_json::to_string(state.witnesses())?,
        ],
    )?;
    Ok(())
}
