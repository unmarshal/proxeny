use super::*;
use proxeny_core::v2::payloads::AdmissionCertPayload;
use proxeny_core::v2::types::NonZeroSha256;
use service::admissions::{Handoff, Invite};

pub(super) fn invite(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    let invite = Invite {
        code_hash: NonZeroSha256::from_hex(wire::string(&v["code_hash"])?)?,
        e_mint: from_value(v["e_mint"].clone())?,
        valid_epochs: from_value(v["valid_epochs"].clone())?,
        wrapped_board_key: &wire::bytes(&v["wrapped_board_key"])?,
    };
    n.create_invite(&invite, &from_value(v["signature"].clone())?)?;
    Ok(ok())
}

fn certificate(c: &Call, v: &Value) -> Result<AdmissionCertPayload> {
    let cert: AdmissionCertPayload = wire::payload(&v["cert"])?;
    if cert.e_mint != c.epoch()? {
        return Err(fail(400, "Wrong admission epoch"));
    }
    Ok(cert)
}

pub(super) fn claim(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    wire::fields(&v, &["code_hash", "cert"])?;
    let cert = wire::payload(&v["cert"])?;
    let r = n.claim_invite_at(
        c.epoch()?,
        NonZeroSha256::from_hex(wire::string(&v["code_hash"])?)?,
        &cert,
    )?;
    Ok(json_reply(
        &json!({"wrapped_board_key":hex::encode(r.wrapped_board_key),"e_mint":r.e_mint}),
    ))
}

pub(super) fn ack(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    wire::fields(&v, &["code_hash", "directory_id_hash", "cert_digest"])?;
    n.ack_invite_at(
        c.epoch()?,
        NonZeroSha256::from_hex(wire::string(&v["code_hash"])?)?,
        from_value(v["directory_id_hash"].clone())?,
        from_value(v["cert_digest"].clone())?,
    )?;
    Ok(ok())
}

pub(super) fn direct(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    let wrap = Handoff {
        key_hash: from_value(v["handoff_key_hash"].clone())?,
        wrapped_board_key: &wire::bytes(&v["wrapped_board_key"])?,
    };
    Ok(sequence(n.direct_admit(
        &certificate(c, &v)?,
        &wrap,
        &from_value(v["signature"].clone())?,
    )?))
}

pub(super) fn get_direct(n: &V2Node, c: &Call) -> Result<Response> {
    Ok(octets(n.direct_admit_at(
        c.epoch()?,
        Sha256Digest::from_hex(c.param("hash"))?,
    )?))
}

pub(super) fn migration(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    let mut records = Vec::new();
    for r in wire::array(&v["wraps"])? {
        records.push((
            from_value(r["handoff_key_hash"].clone())?,
            wire::bytes(&r["wrapped_board_key"])?,
        ));
    }
    let wraps = records
        .iter()
        .map(|(k, w)| Handoff {
            key_hash: *k,
            wrapped_board_key: w,
        })
        .collect::<Vec<_>>();
    n.upload_migration_wraps(
        c.epoch()?,
        &wraps,
        from_value(v["issued_at"].clone())?,
        &from_value(v["signature"].clone())?,
    )?;
    Ok(ok())
}

pub(super) fn get_migration(n: &V2Node, c: &Call) -> Result<Response> {
    Ok(Bytes::from_owner(n.migration_page(
        c.epoch()?,
        wire::page_index(c.param("page"))?,
        c.credential()?.borrow(),
    )?)
    .into_response())
}
