use super::*;
use proxeny_core::v2::{
    payloads::{AuthorityGovRecord, GatewayConfigPayload, ModerationPayload},
    state::{GovAuthorization, ModerationAuthorization},
    types::{AuthorityGovKind, Ed25519PubKeyBytes},
};
use serde_json::json;

mod governance;

impl V2Node {
    pub fn submit_moderation(
        &self,
        action: &ModerationPayload,
        nonce: [u8; 16],
        auth: ModerationAuthorization<'_>,
    ) -> Result<LogSeq> {
        let mut rt = self.lock();
        let seq = rt.write(WritePolicy::ActiveOnly, &self.keys, |w| {
            let raw = canonical_json_bytes(action)?;
            let payload_digest = digest(&raw)?;
            let leaf = StateLeaf::Moderation {
                header: w.image.state.next_header(),
                epoch: action.epoch(),
                kind: action.kind(),
                payload_digest,
                nonce,
            };
            storage::put_blob(w.db, &payload_digest, &raw)?;
            w.append(&leaf, &evidence::moderation_aux(auth))
        })?;
        if let ModerationPayload::HideObject {
            epoch, object_kind, ..
        }
        | ModerationPayload::UnhideObject {
            epoch, object_kind, ..
        } = action
        {
            use proxeny_core::v2::payloads::ModeratedObjectKind;
            let kind = match object_kind {
                ModeratedObjectKind::Post => content::ContentKind::BoardPost,
                ModeratedObjectKind::Comment => content::ContentKind::BoardComment,
                ModeratedObjectKind::Poll => content::ContentKind::Poll,
            };
            rt.bulk_pages
                .get_mut()
                .invalidate(*epoch, pages::Collection::Content(kind));
        }
        Ok(seq)
    }

    pub fn submit_mod_accept(
        &self,
        persona: Ed25519PubKeyBytes,
        keys: &[u8],
        signatures: &[u8],
        persona_sig: Ed25519SigBytes,
    ) -> Result<LogSeq> {
        self.write(|w| {
            let mod_signing_pks_digest = digest(keys)?;
            let mod_sigs_digest = digest(signatures)?;
            storage::put_blob(w.db, &mod_signing_pks_digest, keys)?;
            storage::put_blob(w.db, &mod_sigs_digest, signatures)?;
            let leaf = StateLeaf::ModAccept {
                header: w.image.state.next_header(),
                persona_pk_hash: digest(persona.as_bytes())?,
                mod_signing_pks_digest,
                mod_sigs_digest,
                persona_sig,
            };
            w.append(&leaf, &json!(persona))
        })
    }

    pub fn submit_persona_name(
        &self,
        claim_seq: LogSeq,
        claim_epoch: Epoch,
        persona_pk: Ed25519PubKeyBytes,
        ciphertext: &[u8],
        persona_sig: Ed25519SigBytes,
    ) -> Result<LogSeq> {
        self.write(|w| {
            let ciphertext_digest = digest(ciphertext)?;
            storage::put_blob(w.db, &ciphertext_digest, ciphertext)?;
            let leaf = StateLeaf::PersonaName {
                header: w.image.state.next_header(),
                persona_pk,
                claim_seq,
                claim_epoch,
                ciphertext_digest,
                persona_sig,
            };
            w.append(&leaf, &Value::Null)
        })
    }
}

mod gateway;
pub(super) use gateway::disabled as gateway_disabled;
