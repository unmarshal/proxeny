use super::super::AppendFreeze;
use super::*;
use proxeny_core::v2::tlog;
use proxeny_core::v2::types::Ed25519SigBytes;
use service::{BootstrapRecord, RetainedLeaf};

pub(super) fn health(n: &V2Node, _: &Call) -> Result<Response> {
    let (deployment, auth_seq, reason) = n.status();
    if reason != AppendFreeze::Active {
        return Err(ServiceError::Frozen(reason));
    }
    Ok(json_reply(
        &json!({"ok":true,"service":"coordinator","deployment":deployment,"auth_seq":auth_seq}),
    ))
}

fn readable(n: &V2Node) -> Result<()> {
    if n.freeze() == AppendFreeze::BackupRestore {
        return Err(ServiceError::Frozen(AppendFreeze::BackupRestore));
    }
    Ok(())
}

pub(super) fn checkpoint(n: &V2Node, _: &Call) -> Result<Response> {
    readable(n)?;
    Ok(tlog::format_signed_note(&n.latest_witnessed_checkpoint()?).into_response())
}

pub(super) fn head(n: &V2Node, _: &Call) -> Result<Response> {
    readable(n)?;
    let (note, seq) = n.head_with_control_seq()?;
    let mut response = tlog::format_signed_note(&note).into_response();
    response
        .headers_mut()
        .insert("x-proxeny-control-seq", seq.into());
    Ok(response)
}

pub(super) fn checkpoint_at(n: &V2Node, c: &Call) -> Result<Response> {
    readable(n)?;
    let size = wire::decimal(c.param("tree_size"))?;
    Ok(tlog::format_signed_note(&n.checkpoint_at(size)?).into_response())
}

fn record(r: BootstrapRecord) -> Value {
    json!({
        "leaf": {"raw_leaf": hex::encode(r.leaf.raw_leaf), "aux_json": r.leaf.aux_json},
        "payload": hex::encode(r.payload)
    })
}

pub(super) fn bootstrap(n: &V2Node, _: &Call) -> Result<Response> {
    readable(n)?;
    let b = n.bootstrap_bundle()?;
    Ok(json_reply(&json!({
        "genesis": b.genesis.json(),
        "signed_checkpoint": tlog::format_signed_note(&b.signed_checkpoint),
        "active_gateway": b.active_gateway.map(record),
        "governance": b.governance.into_iter().map(record).collect::<Vec<_>>()
    })))
}

pub(super) fn evidence(n: &V2Node, c: &Call) -> Result<Response> {
    readable(n)?;
    let seq = LogSeq::new(wire::decimal(c.param("seq"))?);
    Ok(json_reply(&n.leaf_evidence(seq)?))
}

pub(super) fn tile(n: &V2Node, c: &Call) -> Result<Response> {
    readable(n)?;
    let req = tlog::parse_tile_path(&format!("tile/{}", c.param("tile_path")))?;
    let width = req.partial_width;
    let mut response = Bytes::from_owner(n.tile(req)?).into_response();
    if width.is_none() {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    Ok(response)
}

pub(super) fn blob(n: &V2Node, c: &Call) -> Result<Response> {
    Ok(octets(n.fetch_blob(
        &Sha256Digest::from_hex(c.param("digest"))?,
        c.credential()?.borrow(),
    )?))
}

pub(super) fn cosign(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    let line = wire::string(&v["line"])?;
    let line = line.strip_suffix('\n').unwrap_or(line);
    n.ingest_witness_cosignature(
        from_value(v["tree_size"].clone())?,
        tlog::parse_note_signature_line(line)?,
    )?;
    Ok(ok())
}

pub(super) fn reseed(n: &V2Node, c: &Call) -> Result<Response> {
    let raw_sig = c
        .header("x-proxeny-operator-sig")?
        .ok_or_else(|| fail(403, "Operator signature required"))?;
    let sig =
        Ed25519SigBytes::from_hex(raw_sig).map_err(|_| fail(403, "Invalid operator signature"))?;
    let v = c.json()?;
    wire::fields(&v, &["leaves", "blobs", "signed_checkpoint"])?;
    let entries = wire::array(&v["leaves"])?;
    let mut leaves = Vec::with_capacity(entries.len());
    for l in entries {
        leaves.push(RetainedLeaf {
            raw_leaf: wire::bytes(&l["raw_leaf"])?,
            aux_json: from_value(l["aux_json"].clone())?,
        });
    }
    let mut blobs = Vec::new();
    for b in wire::array(&v["blobs"])? {
        blobs.push((
            from_value(b["digest"].clone())?,
            wire::bytes(&b["payload"])?,
        ));
    }
    let note = tlog::parse_signed_note(wire::string(&v["signed_checkpoint"])?)?;
    n.reseed_authorized(&leaves, &blobs, &note, sig)?;
    Ok(ok())
}
