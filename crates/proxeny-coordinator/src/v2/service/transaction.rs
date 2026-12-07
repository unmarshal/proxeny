use super::*;

impl Write<'_> {
    pub(super) fn append(&mut self, leaf: &StateLeaf, aux: &Value) -> Result<LogSeq> {
        evidence::apply(
            self.db,
            &mut self.image.state,
            leaf,
            aux,
            TimeCheck::Enforce(self.now),
            self.keys,
        )?;
        log::insert_leaf(self.db, leaf, aux)?;
        self.image
            .dirty_since
            .get_or_insert(self.image.last_signed_at);
        if matches!(self.image.freeze, AppendFreeze::Active) {
            match leaf {
                StateLeaf::AuthorityGov { .. }
                | StateLeaf::EnrollmentSeal { .. }
                | StateLeaf::EpochActivate { .. } => self.sign_checkpoint()?,
                _ => flush_due(self)?,
            }
        }
        Ok(leaf.header().log_seq)
    }

    pub(super) fn sign_checkpoint(&mut self) -> Result<()> {
        self.image.active()?;
        let note = log::sign_checkpoint(self.db, self.image, self.now)?;
        self.signed = Some(hwm::HighWater::from_note(&note)?);
        self.image.last_signed_at = self.now;
        self.image.dirty_since = None;
        Ok(())
    }
}

pub(super) fn flush_due(w: &mut Write<'_>) -> Result<()> {
    if w.image.signing_due(w.now) {
        w.sign_checkpoint()?;
    }
    Ok(())
}

impl NodeState {
    pub(super) const fn signing_due(&self, now: u64) -> bool {
        self.dirty_since.is_some()
            && now.saturating_sub(self.last_signed_at) >= scheduler::CHECKPOINT_INTERVAL_SECS
    }
}

impl NodeRuntime {
    pub(super) fn permit(&self, policy: WritePolicy) -> Result<()> {
        let freeze = self.image.freeze;
        match policy {
            WritePolicy::ActiveOnly => self.image.active(),
            WritePolicy::LocalErasure => Ok(()),
            WritePolicy::AllowReadsAndCosign | WritePolicy::AllowWitnessSetOnly => match freeze {
                AppendFreeze::Active | AppendFreeze::WitnessTransition => Ok(()),
                AppendFreeze::BackupRestore => Err(ServiceError::Frozen(freeze)),
            },
            WritePolicy::AllowReseedOnly => match freeze {
                AppendFreeze::BackupRestore => Ok(()),
                AppendFreeze::Active => Err(invalid("Reseed requires backup restore")),
                AppendFreeze::WitnessTransition => Err(ServiceError::Frozen(freeze)),
            },
        }
    }

    pub(super) fn write<T>(
        &mut self,
        policy: WritePolicy,
        keys: &PreparedV2VerifyingKeys,
        op: impl FnOnce(&mut Write<'_>) -> Result<T>,
    ) -> Result<T> {
        self.permit(policy)?;
        let now = (self.clock)()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut candidate = self.image.clone();
        let mut write = Write {
            db: &tx,
            image: &mut candidate,
            keys,
            now,
            signed: None,
            hwm_path: &self.hwm_path,
        };
        let out = op(&mut write)?;
        if let Some(mark) = write.signed {
            // A crash after rename but before commit must freeze the older database on reopen.
            // Fail closed in this process too if the durability outcome is ambiguous.
            self.image.freeze = AppendFreeze::BackupRestore;
            mark.persist(&self.hwm_path)?;
        }
        tx.commit()?;
        self.image = candidate;
        Ok(out)
    }

    pub(super) fn sql<T>(
        &self,
        policy: WritePolicy,
        op: impl FnOnce(&Connection, &V2ProtocolState, u64) -> Result<T>,
    ) -> Result<T> {
        self.permit(policy)?;
        let now = (self.clock)()?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let out = op(&tx, &self.image.state, now)?;
        tx.commit()?;
        Ok(out)
    }

    pub(super) fn scrub_wal(&self) -> Result<()> {
        self.wal_cleanup.set(WalCleanup::Pending);
        self.db.pragma_update(None, "busy_timeout", 0)?;
        let checkpoint = self
            .db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            });
        // Restore the normal write timeout even when the checkpoint query failed.
        self.db.pragma_update(None, "busy_timeout", 5000)?;
        let (busy, frames, copied) = checkpoint?;
        if busy != 0 || frames != copied {
            eprintln!(
                "Warning: WAL scrub pending (busy={busy}, frames={frames}, checkpointed={copied})"
            );
        } else {
            self.wal_cleanup.set(WalCleanup::Complete);
        }
        Ok(())
    }
}

impl V2Node {
    pub fn wal_scrub_pending(&self) -> bool {
        matches!(self.lock().wal_cleanup.get(), WalCleanup::Pending)
    }
}
