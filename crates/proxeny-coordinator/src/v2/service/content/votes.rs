use super::*;

impl V2Node {
    pub fn cast_poll_vote(
        &self,
        epoch: Epoch,
        raw: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.reserve_content(epoch, raw, credential)?.vote(raw)
    }
}

impl write::ContentPermit<'_> {
    pub(in crate::v2) fn vote(self, raw: &[u8]) -> Result<()> {
        let epoch = self.epoch;
        let vote: VoteRecord = serde_json::from_slice(raw)?;
        if vote.epoch != epoch
            || vote.encrypted_choice.is_empty()
            || vote.encrypted_choice.len()
                > proxeny_core::v2::payloads::MAX_VOTE_ENCRYPTED_CHOICE_BYTES
        {
            return Err(invalid("Invalid vote epoch or ciphertext"));
        }
        let keys = Arc::clone(&self.keys);
        self.rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            db.execute(
                "INSERT INTO v2_poll_votes VALUES(?,?,?,?,?)",
                params![
                    epoch.get(),
                    vote.poll_id.to_hex(),
                    hex::encode(vote.nullifier.as_bytes()),
                    serde_json::to_string(&vote)?,
                    quantize_timestamp_60s(now)
                ],
            )?;
            membership(
                state,
                &keys.as_v2_keys(),
                epoch,
                vote.merkle_root_e_p,
                vote.nullifier,
                poll_vote_statement(state.deployment_id(), &vote),
                &vote.member_proof,
            )
        })
    }
}
