use super::*;

impl V2Node {
    pub fn ingest_witness_cosignature(
        &self,
        tree_size: u64,
        line: NoteSignatureLine,
    ) -> Result<()> {
        let rt = self.lock();
        rt.sql(WritePolicy::AllowReadsAndCosign, |db, _, _| {
            let (raw, witnesses): (String, String) = db.query_row(
                "SELECT signed_note, witnesses_json FROM v2_checkpoints WHERE tree_size=?",
                [tree_size],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut note = tlog::parse_signed_note(&raw)?;
            let body = CheckpointBody::parse_body(&note.body)?;
            if body.tree_size != tree_size {
                return Err(ServiceError::Inconsistent("Checkpoint size mismatch"));
            }
            let set: proxeny_core::v2::payloads::WitnessSetPayload =
                serde_json::from_str(&witnesses)?;
            let witness = set
                .witnesses()
                .iter()
                .find(|w| w.name == line.name)
                .ok_or_else(|| invalid("Unknown witness"))?;
            tlog::verify_cosignature_v1(&witness.name, &witness.pub_key, &body, &line)
                .ok_or_else(|| invalid("Invalid cosignature"))?;
            if note
                .signatures
                .iter()
                .any(|sig| sig.name == line.name && sig.key_id == line.key_id)
            {
                return Err(invalid("Duplicate witness"));
            }
            note.signatures.push(line);
            let raw = tlog::format_signed_note(&note);
            tlog::parse_signed_note(&raw)?;
            db.execute(
                "UPDATE v2_checkpoints SET signed_note=?,cosign_count=? WHERE tree_size=?",
                params![raw, note.signatures.len() - 1, tree_size],
            )?;
            Ok(())
        })
    }
}
