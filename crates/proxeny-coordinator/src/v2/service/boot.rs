use super::*;
use storage::OpenMode;

mod create;
mod history;

impl V2Node {
    pub fn open(
        dir: &Path,
        id: &DeploymentId,
        signer: SigningKey,
        policy: OpenPolicy,
        keys: Arc<PreparedV2VerifyingKeys>,
        clock: Clock,
    ) -> Result<Self> {
        let path = storage::db_path(dir, id)?;
        let (file, mut db) = storage::database(&path, OpenMode::Existing)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let upgrade = storage::upgrade(&tx)?;
        let (tenant, origin, genesis, reason, floor) = tx.query_row(
            "SELECT deployment_id, origin, genesis_json, append_freeze_reason, highest_signed_tree_size
             FROM v2_meta WHERE id=1",
            [],
            |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, u64>(4)?))
            },
        )?;
        let genesis: Value = serde_json::from_str(&genesis)?;
        if genesis["proof_system"] != serde_json::json!(keys.proof_system()) {
            return Err(ServiceError::Inconsistent("Proof system pin mismatch"));
        }
        if genesis["verifying_key_digests"] != serde_json::json!(keys.digests()) {
            return Err(ServiceError::Inconsistent("Circuit key pin mismatch"));
        }
        let mut state = V2ProtocolState::new(V2GenesisDoc::from_json(genesis)?.config()?)?;
        state.bind_verifying_keys(&keys)?;
        if tenant != id.as_str() || state.deployment_id() != id {
            return Err(ServiceError::Inconsistent("Wrong deployment"));
        }
        history::replay(&tx, &mut state, &keys, upgrade)?;
        content::erase_past_poll_authors(&tx, state.live_epoch())?;
        if state.transport_mode() == proxeny_core::v2::payloads::TransportMode::Ohttp {
            return Err(mutations::gateway_disabled());
        }
        let largest: Option<u64> =
            tx.query_row("SELECT max(tree_size) FROM v2_checkpoints", [], |r| {
                r.get(0)
            })?;
        if largest.unwrap_or(0) > floor {
            return Err(ServiceError::Inconsistent(
                "Invalid stored checkpoint floor",
            ));
        }
        let mark = hwm::HighWater::read(&path.with_extension("hwm"))?;
        let mut freeze = AppendFreeze::parse(&reason)?;
        if restore_required(&tx, &state, mark.as_ref(), policy)? || floor > state.tree_size() {
            freeze = AppendFreeze::BackupRestore;
            tx.execute(
                "UPDATE v2_meta SET append_freeze_reason='backup_restore', control_seq=control_seq+1 WHERE id=1 AND append_freeze_reason!='backup_restore'",
                [],
            )?;
        }
        if freeze != AppendFreeze::BackupRestore
            && (largest != Some(floor) || origin != state.origin())
        {
            return Err(ServiceError::Inconsistent(
                "Stored head differs from replay",
            ));
        }
        // Older snapshots have no scheduling baseline. Establish it once across reopens.
        let now = clock()?;
        let last_signed_at = tx.query_row(
            "UPDATE v2_meta SET last_signed_at=coalesce(last_signed_at,?2),
             last_seal_at=coalesce(last_seal_at,?1) WHERE id=1 RETURNING last_signed_at",
            params![now, quantize_timestamp_60s(now)],
            |row| row.get(0),
        )?;
        let dirty_since = (state.tree_size() > floor).then_some(last_signed_at);
        let image = NodeState {
            state,
            signer,
            freeze,
            staged_signer: None,
            dirty_since,
            last_signed_at,
        };
        if upgrade == storage::SchemaUpgrade::RebuildCheckpointWitnesses {
            image.check_signer()?;
            tx.execute("DROP TABLE prior_meta", [])?;
        }
        if freeze != AppendFreeze::BackupRestore {
            image.check_signer()?;
            if mark.is_none() {
                let note = log::stored(&tx, floor)?;
                hwm::HighWater::from_note(&note)?.persist(&path.with_extension("hwm"))?;
            }
            wraps::restore(&tx, &image.state)?;
        }
        tx.commit()?;
        // A previous process can have stopped between an erasure commit and its WAL truncation.
        let node = Self::new(path, file, db, image, keys, clock);
        node.lock().scrub_wal()?;
        Ok(node)
    }

    pub fn origin(&self) -> String {
        self.lock().image.state.origin().to_owned()
    }

    pub fn stage_checkpoint_key(&self, signer: SigningKey) {
        self.lock().image.staged_signer = Some(signer);
    }
}

fn restore_required(
    db: &Connection,
    state: &V2ProtocolState,
    mark: Option<&hwm::HighWater>,
    policy: OpenPolicy,
) -> Result<bool> {
    if let OpenPolicy::WitnessFloor {
        tree_size,
        root_hash,
    } = policy
    {
        if tree_size <= state.tree_size() {
            if !hwm::covers(state, tree_size, root_hash)? {
                return Err(ServiceError::Inconsistent(
                    "Witness floor conflicts with local log root",
                ));
            }
        } else {
            // Keep the operator's externally supplied floor across retries and process restarts.
            db.execute(
                "INSERT OR IGNORE INTO v2_restore_floors VALUES(?,?)",
                params![tree_size.to_string(), root_hash.to_hex()],
            )?;
        }
    }
    if policy == OpenPolicy::RestoredFromBackup {
        return Ok(true);
    }
    if let Some(mark) = mark
        && !mark.covered_by(state)?
    {
        return Ok(true);
    }
    Ok(!covers_witness_floors(db, state)?)
}

pub(super) fn covers_witness_floors(db: &Connection, state: &V2ProtocolState) -> Result<bool> {
    let mut stmt = db.prepare("SELECT tree_size,root_hash FROM v2_restore_floors")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if !hwm::covers(
            state,
            row.get::<_, String>(0)?
                .parse()
                .map_err(|_| ServiceError::Inconsistent("Invalid witness floor size"))?,
            Sha256Digest::from_hex(&row.get::<_, String>(1)?)?,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}
