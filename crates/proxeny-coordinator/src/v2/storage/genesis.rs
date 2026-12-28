use super::*;

// Store the public document independently of the current (possibly rotated) private seed.
#[derive(Clone, Debug)]
pub struct V2GenesisDoc(Value);
impl V2GenesisDoc {
    pub fn from_json(v: Value) -> Result<Self> {
        let doc = Self(v);
        let config = doc.config()?;
        let mut public = Self::from(&config);
        if let Some(pins) = doc.0.get("verifying_key_digests") {
            let pins: [Sha256Digest; 4] = serde_json::from_value(pins.clone())?;
            public.0["verifying_key_digests"] = json!(pins);
        }
        if public.0 != doc.0 {
            return Err(
                proxeny_core::Rejection::bad("Unexpected or missing genesis fields").into(),
            );
        }
        Ok(public)
    }

    pub const fn json(&self) -> &Value {
        &self.0
    }

    pub fn config(&self) -> Result<GenesisConfig> {
        let v = &self.0;
        Ok(GenesisConfig {
            deployment_id: serde_json::from_value(v["deployment_id"].clone())?,
            origin: serde_json::from_value(v["origin"].clone())?,
            coord_checkpoint_pk: serde_json::from_value(v["coord_checkpoint_pk"].clone())?,
            admin_set: serde_json::from_value(v["admin_set"].clone())?,
            policy: serde_json::from_value(v["policy"].clone())?,
            witnesses: serde_json::from_value(v["witnesses"].clone())?,
            transport_mode: serde_json::from_value(v["transport_mode"].clone())?,
            recovery_root_pk: serde_json::from_value(v["recovery_root_pk"].clone())?,
            initial_epoch: serde_json::from_value(v["initial_epoch"].clone())?,
            directory: serde_json::from_value(v["directory"].clone())?,
            bans: serde_json::from_value(v["bans"].clone())?,
            proof_system: serde_json::from_value(v["proof_system"].clone())?,
            verifying_key_digests: match v.get("verifying_key_digests") {
                None | Some(Value::Null) => None,
                Some(pins) => Some(serde_json::from_value(pins.clone())?),
            },
        })
    }
}

impl std::fmt::Display for V2GenesisDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for V2GenesisDoc {
    type Err = ServiceError;
    fn from_str(raw: &str) -> Result<Self> {
        Self::from_json(serde_json::from_str(raw)?)
    }
}

impl TryFrom<&V2GenesisDoc> for GenesisConfig {
    type Error = ServiceError;
    fn try_from(doc: &V2GenesisDoc) -> Result<Self> {
        doc.config()
    }
}

impl From<&GenesisConfig> for V2GenesisDoc {
    fn from(g: &GenesisConfig) -> Self {
        let mut doc = json!({
            "deployment_id":g.deployment_id,"origin":g.origin,"coord_checkpoint_pk":g.coord_checkpoint_pk,
            "admin_set":g.admin_set,"policy":g.policy,"witnesses":g.witnesses,"transport_mode":g.transport_mode,
            "recovery_root_pk":g.recovery_root_pk,"initial_epoch":g.initial_epoch,"directory":g.directory,"bans":g.bans,
            "proof_system":g.proof_system
        });
        if let Some(pins) = g.verifying_key_digests {
            doc["verifying_key_digests"] = json!(pins);
        }
        Self(doc)
    }
}
