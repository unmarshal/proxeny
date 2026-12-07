use super::*;

pub(in crate::v2::service) fn moderation_aux(auth: Mod<'_>) -> Value {
    match auth {
        Mod::Admin(sig) => json!(["admin", sig]),
        Mod::Moderator(pk, sig) => json!(["moderator", pk, sig]),
        Mod::Quorum { actor_index, cert } => json!(["quorum", actor_index, cert]),
    }
}

pub(in crate::v2) fn moderation<T>(
    v: &Value,
    apply: impl FnOnce(Mod<'_>) -> Result<T>,
) -> Result<T> {
    let fields = v
        .as_array()
        .ok_or_else(|| invalid("Invalid moderation authorization"))?;
    match fields.as_slice() {
        [tag, sig] if tag == "admin" => apply(Mod::Admin(&serde_json::from_value(sig.clone())?)),
        [tag, pk, sig] if tag == "moderator" => apply(Mod::Moderator(
            serde_json::from_value(pk.clone())?,
            &serde_json::from_value(sig.clone())?,
        )),
        [tag, index, cert] if tag == "quorum" => apply(Mod::Quorum {
            actor_index: serde_json::from_value(index.clone())?,
            cert: &serde_json::from_value(cert.clone())?,
        }),
        _ => Err(invalid("Invalid moderation authorization")),
    }
}
