use super::*;
use proxeny_core::v2::{
    state::{
        EmergencyMode, EpochAuditNote, GovAuthorization as Gov, LeafEvidence as E,
        ModerationAuthorization as Mod, PollHistory,
    },
    state_log::TypeHead,
};
use serde_json::json;

mod governance;
mod moderation;

pub(in crate::v2) use governance::governance;
pub(super) use governance::governance_aux;
pub(in crate::v2) use moderation::moderation;
pub(super) use moderation::moderation_aux;

pub(super) fn apply(
    db: &Connection,
    state: &mut V2ProtocolState,
    leaf: &StateLeaf,
    aux: &Value,
    time: TimeCheck,
    keys: &PreparedV2VerifyingKeys,
) -> Result<()> {
    use StateLeaf as L;
    let load = |digest| storage::blob(db, digest);
    let mut apply = |e| Ok(state.apply(leaf, e, time, &keys.as_v2_keys())?);
    // The log only holds commitments. Resolve and authenticate companions inside the same snapshot.
    match leaf {
        L::AuthorityGov { payload_digest, .. } => {
            let raw = load(payload_digest)?;
            governance(aux, |auth| {
                Ok(state.apply(leaf, E::Governance(&raw, auth), time, &keys.as_v2_keys())?)
            })
        }
        L::Moderation { payload_digest, .. } => {
            let raw = load(payload_digest)?;
            moderation(aux, |auth| {
                Ok(state.apply(leaf, E::Moderation(&raw, auth), time, &keys.as_v2_keys())?)
            })
        }
        L::ModAccept {
            mod_signing_pks_digest,
            mod_sigs_digest,
            ..
        } => apply(E::ModAccept {
            persona: serde_json::from_value(aux.clone())?,
            keys: &load(mod_signing_pks_digest)?,
            signatures: &load(mod_sigs_digest)?,
        }),
        L::PollSeal {
            sorted_votes_digest,
            poll_id,
            epoch,
            ..
        } => {
            let journal =
                ballots::checked_history(db, *epoch, &Sha256Digest::from_bytes(*poll_id), aux)?;
            apply(E::Poll {
                raw: &load(sorted_votes_digest)?,
                history: PollHistory { votes: &journal },
            })
        }
        _ if !aux.is_null() => Err(invalid("Unexpected detached evidence")),
        L::Admission { cert_digest, .. } => apply(E::Admission(&load(cert_digest)?)),
        L::EnrollmentSeal { batch_digest, .. } => apply(E::Enrollment(&load(batch_digest)?)),
        L::PersonaClaim {
            claim_proof_digest, ..
        } => apply(E::Claim(&load(claim_proof_digest)?)),
        L::PersonaName {
            ciphertext_digest, ..
        } => apply(E::PersonaName(&load(ciphertext_digest)?)),
        L::GatewayConfig {
            hpke_config_digest, ..
        } => apply(E::Gateway(&load(hpke_config_digest)?)),
        L::EpochActivate { .. } => apply(E::Inline),
    }
}
