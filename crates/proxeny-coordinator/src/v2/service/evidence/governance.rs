use super::*;

pub(in crate::v2::service) fn governance_aux(auth: Gov<'_>) -> Value {
    match auth {
        Gov::Quorum(cert) => json!(["quorum", cert]),
        Gov::OpenEpoch(cert, note) => json!([
            "open",
            cert,
            note.type_heads
                .map(|h| (h.count.to_string(), h.last_seq.to_string(), h.chain_hash)),
            note.r_base_root,
            note.next_open_deadline_secs.to_string(),
            match note.mode {
                EmergencyMode::Normal => "normal",
                EmergencyMode::Emergency => "emergency",
            }
        ]),
        Gov::Migration {
            cert,
            origin,
            origin_cert,
        } => json!(["migration", cert, origin, origin_cert]),
        Gov::RecoveryRoot => json!(["root"]),
        Gov::Cancel(sig) => json!(["cancel", sig]),
        Gov::Execute => json!(["execute"]),
    }
}

pub(in crate::v2) fn governance<T>(
    v: &Value,
    apply: impl FnOnce(Gov<'_>) -> Result<T>,
) -> Result<T> {
    let fields = v
        .as_array()
        .ok_or_else(|| invalid("Invalid governance authorization"))?;
    match fields.as_slice() {
        [tag, cert] if tag == "quorum" => {
            apply(Gov::Quorum(&serde_json::from_value(cert.clone())?))
        }
        [tag, cert, heads, root, deadline, mode] if tag == "open" => {
            let wire: [(String, String, Sha256Digest); 10] = serde_json::from_value(heads.clone())?;
            let mut type_heads = TypeHead::genesis_array();
            for (head, (count, last_seq, chain_hash)) in type_heads.iter_mut().zip(wire) {
                *head = TypeHead {
                    count: decimal(&count)?,
                    last_seq: decimal(&last_seq)?,
                    chain_hash,
                };
            }
            let note = EpochAuditNote {
                type_heads,
                r_base_root: serde_json::from_value(root.clone())?,
                next_open_deadline_secs: decimal(
                    deadline
                        .as_str()
                        .ok_or_else(|| invalid("Missing deadline"))?,
                )?,
                mode: match mode.as_str() {
                    Some("normal") => EmergencyMode::Normal,
                    Some("emergency") => EmergencyMode::Emergency,
                    _ => return Err(invalid("Invalid emergency mode")),
                },
            };
            apply(Gov::OpenEpoch(
                &serde_json::from_value(cert.clone())?,
                &note,
            ))
        }
        [tag, cert, origin, origin_cert] if tag == "migration" => apply(Gov::Migration {
            cert: &serde_json::from_value(cert.clone())?,
            origin: origin.as_str().ok_or_else(|| invalid("Invalid origin"))?,
            origin_cert: &serde_json::from_value(origin_cert.clone())?,
        }),
        [tag] if tag == "root" => apply(Gov::RecoveryRoot),
        [tag, sig] if tag == "cancel" => apply(Gov::Cancel(&serde_json::from_value(sig.clone())?)),
        [tag] if tag == "execute" => apply(Gov::Execute),
        _ => Err(invalid("Invalid governance authorization")),
    }
}

fn decimal(s: &str) -> Result<u64> {
    if !proxeny_core::crypto::canonical_decimal(s) {
        return Err(invalid("Noncanonical audit counter"));
    }
    s.parse().map_err(|_| invalid("Invalid audit counter"))
}
