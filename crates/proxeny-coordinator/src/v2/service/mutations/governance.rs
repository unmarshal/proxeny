use super::*;

impl V2Node {
    pub fn submit_governance(
        &self,
        record: &AuthorityGovRecord,
        auth: GovAuthorization<'_>,
    ) -> Result<LogSeq> {
        use proxeny_core::v2::payloads::{AuthorityGovPayload, TransportMode};
        if matches!(
            record.payload,
            AuthorityGovPayload::SetTransport {
                mode: TransportMode::Ohttp,
                ..
            }
        ) {
            return Err(gateway_disabled());
        }
        let mut rt = self.lock();
        let kind = record.payload.kind();
        let policy = if kind == AuthorityGovKind::SetWitnesses {
            WritePolicy::AllowWitnessSetOnly
        } else {
            WritePolicy::ActiveOnly
        };
        rt.write(policy, &self.keys, |w| {
            if w.image.freeze == AppendFreeze::WitnessTransition {
                w.require_frozen_head()?;
                w.freeze(AppendFreeze::Active)?;
            }
            let state = &w.image.state;
            let auth_seq = match kind {
                AuthorityGovKind::RecoveryCancel | AuthorityGovKind::RecoveryPropose => {
                    state.auth_seq()
                }
                _ => state
                    .auth_seq()
                    .next()
                    .ok_or_else(|| invalid("Authority sequence overflow"))?,
            };
            let raw = canonical_json_bytes(record)?;
            let payload_digest = digest(&raw)?;
            let leaf = StateLeaf::AuthorityGov {
                header: state.next_header(),
                auth_seq,
                kind,
                payload_digest,
                nonce: record.nonce,
            };
            storage::put_blob(w.db, &payload_digest, &raw)?;
            if kind == AuthorityGovKind::SetCheckpointKey {
                if let Some(key) = w.image.staged_signer.take() {
                    w.image.signer = key;
                } else {
                    // Retain the authorized migration leaf for transfer. Only the new host can sign it.
                    w.freeze(AppendFreeze::BackupRestore)?;
                }
            }
            let seq = w.append(&leaf, &evidence::governance_aux(auth))?;
            w.db.execute(
                "UPDATE v2_meta SET origin=? WHERE id=1",
                [w.image.state.origin()],
            )?;
            Ok(seq)
        })
    }
}
