use super::*;

impl NodeState {
    pub(super) const fn active(&self) -> Result<()> {
        match self.freeze {
            AppendFreeze::Active => Ok(()),
            reason => Err(ServiceError::Frozen(reason)),
        }
    }

    pub(super) fn check_signer(&self) -> Result<()> {
        if self.signer.verifying_key().as_bytes() != self.state.coord_checkpoint_pk().as_bytes() {
            return Err(ServiceError::Inconsistent(
                "Checkpoint seed differs from replayed key",
            ));
        }
        Ok(())
    }

    pub(super) fn sign(&self, value: &Value) -> Result<Ed25519SigBytes> {
        self.check_signer()?;
        Ok(Ed25519SigBytes::from_bytes(
            self.signer.sign(&canonical_json_bytes(value)?).to_bytes(),
        ))
    }
}

impl V2Node {
    pub fn freeze(&self) -> AppendFreeze {
        self.lock().image.freeze
    }

    pub fn set_freeze(&self, reason: AppendFreeze) -> Result<()> {
        let mut rt = self.lock();
        rt.write(WritePolicy::ActiveOnly, &self.keys, |w| w.freeze(reason))
    }
}

impl Write<'_> {
    pub(super) fn require_frozen_head(&self) -> Result<()> {
        let size: Option<u64> =
            self.db
                .query_row("SELECT frozen_tree_size FROM v2_meta WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        if self.image.freeze != AppendFreeze::WitnessTransition
            || size != Some(self.image.state.tree_size())
        {
            return Err(invalid("Expected unchanged witness transition head"));
        }
        Ok(())
    }

    pub(super) fn freeze(&mut self, reason: AppendFreeze) -> Result<()> {
        self.db.execute(
            "UPDATE v2_meta SET control_seq=control_seq+1, append_freeze_reason=?, frozen_tree_size=? WHERE id=1",
            params![
                reason.as_str(),
                (reason == AppendFreeze::WitnessTransition).then(|| self.image.state.tree_size())
            ],
        )?;
        self.image.freeze = reason;
        Ok(())
    }
}
