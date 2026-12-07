use super::*;

impl Invite<'_> {
    pub fn signing_value(&self, id: &DeploymentId) -> Result<Value> {
        Ok(json!([
            "proxeny-invite-v2",
            id,
            self.e_mint,
            self.code_hash.to_hex(),
            self.valid_epochs.to_string(),
            wrap_hash(self.wrapped_board_key)?
        ]))
    }
}

impl V2Node {
    pub fn create_invite(&self, invite: &Invite<'_>, sig: &IndexedHybridSig) -> Result<()> {
        let rt = self.lock();
        rt.expire_handoffs()?;
        rt.sql(WritePolicy::ActiveOnly, |db, state, _| {
            active_signature(state, sig, &invite.signing_value(state.deployment_id())?)?;
            if invite.valid_epochs == 0 {
                return Err(invalid("Empty invite validity window"));
            }
            if state.live_epoch().is_some_and(|e| e != invite.e_mint) {
                return Err(invalid("Invite mint epoch differs from live epoch"));
            }
            db.execute(
                "INSERT INTO v2_invites(code_hash, e_mint, valid_epochs, wrapped_board_key)
                 VALUES(?,?,?,?)",
                params![
                    invite.code_hash.to_hex(),
                    invite.e_mint.get(),
                    invite.valid_epochs,
                    invite.wrapped_board_key
                ],
            )?;
            Ok(())
        })
    }
}
