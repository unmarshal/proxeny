use super::*;
use proxeny_core::v2::types::{AuthorityGovKind, StateLeafClass};

pub struct BootstrapRecord {
    pub leaf: RetainedLeaf,
    pub payload: Vec<u8>,
}
pub struct BootstrapBundle {
    pub genesis: V2GenesisDoc,
    pub signed_checkpoint: SignedNote,
    pub active_gateway: Option<BootstrapRecord>,
    pub governance: Vec<BootstrapRecord>,
}

impl V2Node {
    pub fn bootstrap_bundle(&self) -> Result<BootstrapBundle> {
        let mut rt = self.lock();
        rt.flush_if_due(&self.keys)?;
        let signed_checkpoint = latest_witnessed(&rt.db)?;
        let size = CheckpointBody::parse_body(&signed_checkpoint.body)?.tree_size;
        let raw: String =
            rt.db
                .query_row("SELECT genesis_json FROM v2_meta WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        let mut stmt = rt.db.prepare(
            "SELECT raw_leaf,aux_json FROM v2_state_log
            WHERE leaf_class IN (?,?) AND log_seq < ? ORDER BY log_seq",
        )?;
        let mut rows = stmt.query(params![
            StateLeafClass::AuthorityGov.as_u8(),
            StateLeafClass::GatewayConfig.as_u8(),
            size,
        ])?;
        let mut governance = Vec::new();
        let mut active_gateway = None;
        while let Some(r) = rows.next()? {
            let leaf = RetainedLeaf {
                raw_leaf: r.get(0)?,
                aux_json: r
                    .get::<_, Option<String>>(1)?
                    .map(|s| serde_json::from_str(&s))
                    .transpose()?,
            };
            match state_log::decode_state_leaf(&leaf.raw_leaf)? {
                StateLeaf::AuthorityGov {
                    kind,
                    payload_digest,
                    ..
                } => {
                    if !matches!(
                        kind,
                        AuthorityGovKind::SetAdminSet
                            | AuthorityGovKind::SetWitnesses
                            | AuthorityGovKind::SetCheckpointKey
                            | AuthorityGovKind::SetRecoveryRoot
                            | AuthorityGovKind::RecoveryPropose
                            | AuthorityGovKind::RecoveryCancel
                            | AuthorityGovKind::RecoveryExecute
                    ) {
                        continue;
                    }
                    governance.push(BootstrapRecord {
                        leaf,
                        payload: storage::blob(&rt.db, &payload_digest)?,
                    });
                }
                StateLeaf::GatewayConfig {
                    valid_from_seq,
                    hpke_config_digest,
                    ..
                } => {
                    if valid_from_seq.get() < size {
                        active_gateway = Some(BootstrapRecord {
                            leaf,
                            payload: storage::blob(&rt.db, &hpke_config_digest)?,
                        });
                    }
                }
                _ => return Err(ServiceError::Inconsistent("Bootstrap leaf index mismatch")),
            }
        }
        Ok(BootstrapBundle {
            genesis: raw.parse()?,
            signed_checkpoint,
            active_gateway,
            governance,
        })
    }
}
