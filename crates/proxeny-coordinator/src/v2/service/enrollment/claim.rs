use super::*;

impl V2Node {
    pub fn submit_persona_claim(
        &self,
        epoch: Epoch,
        slot: PersonaSlot,
        persona_pk: Ed25519PubKeyBytes,
        persona_sig: Ed25519SigBytes,
        raw: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<LogSeq> {
        gate::cap(
            RouteBodyClass::Standard,
            raw.len().saturating_add(32 + 64 + 1 + 8),
        )?;
        let mut rt = self.lock();
        let decision = Gate {
            epoch,
            scope: PowScope::ProofSubmit,
            class: RouteBodyClass::Standard,
            body: raw,
            credential,
        }
        .reserve_verification(&mut rt)?;
        rt.image.active()?;
        let claim_proof_digest = digest(raw)?;
        let blob: PersonaClaimProofBlob = decode_verified_json_payload(raw, &claim_proof_digest)?;
        let inputs = blob.claim_gate_inputs;
        gate::bind(&decision, inputs.link_tag_l)?;
        rt.write(WritePolicy::ActiveOnly, &self.keys, |w| {
            let leaf = StateLeaf::PersonaClaim {
                header: w.image.state.next_header(),
                epoch,
                slot,
                persona_pk,
                persona_sig,
                claim_proof_digest,
                tag_nonce: inputs.tag_nonce,
                persona_tag: inputs.persona_tag,
                kem_pub_field: inputs.kem_pub_field,
                nullifier: inputs.nullifier,
                link_tag_l: inputs.link_tag_l,
                merkle_root_e: inputs.merkle_root_e,
            };
            storage::put_blob(w.db, &claim_proof_digest, raw)?;
            let seq = w.append(&leaf, &Value::Null)?;
            remove_pending(w.db, epoch, inputs.link_tag_l, None)?;
            Ok(seq)
        })
    }
}
