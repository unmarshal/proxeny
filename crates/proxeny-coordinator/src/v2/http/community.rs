use super::*;
use proxeny_core::v2::{
    audit::WrapSlotOutcome,
    intro::IntroAction,
    payloads::WrapDeletePayload,
    tlog,
    types::{Ed25519PubKeyBytes, Ed25519SigBytes, PersonaSlot},
};
use service::content::{AnonymousContentSubmission, ContentKind, ContentSubmission};
use service::intros::{IntroActionSubmission, IntroDepositSubmission, IntroListRequest};

pub(super) fn pow(n: &V2Node, c: &Call) -> Result<Response> {
    let p = n.pow_params(c.epoch()?)?;
    let mut r = json_reply(&json!({"epoch":p.epoch,"pow_bits":p.pow_bits}));
    r.headers_mut()
        .insert("x-proxeny-pow-bits", u16::from(p.pow_bits).into());
    Ok(r)
}

pub(super) fn join(n: &V2Node, c: &Call) -> Result<Response> {
    n.submit_join(c.epoch()?, &c.body, c.credential()?.borrow())?;
    Ok(ok())
}

pub(super) fn claim(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    let required = |key| {
        c.header(key)?
            .ok_or_else(|| fail(400, "Missing persona claim header"))
    };
    let slot = match required("x-proxeny-persona-slot")? {
        "0" => PersonaSlot::Primary,
        "1" => PersonaSlot::Secondary,
        _ => return Err(fail(400, "Invalid persona slot")),
    };
    let key = Ed25519PubKeyBytes::from_hex(required("x-proxeny-persona-key")?)?;
    let sig = Ed25519SigBytes::from_hex(required("x-proxeny-persona-sig")?)?;
    Ok(sequence(n.submit_persona_claim(
        c.epoch()?,
        slot,
        key,
        sig,
        &c.body,
        credential.borrow(),
    )?))
}

pub(super) fn name(n: &V2Node, c: &Call) -> Result<Response> {
    let v = c.json()?;
    Ok(sequence(n.submit_persona_name(
        from_value(v["claim_seq"].clone())?,
        c.epoch()?,
        from_value(v["persona_pk"].clone())?,
        &wire::bytes(&v["ciphertext"])?,
        from_value(v["persona_sig"].clone())?,
    )?))
}

pub(super) fn upload(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    let outcomes =
        n.upload_wrap_batch_with(c.epoch()?, &c.body, credential.borrow(), || {
            match c.header("x-proxeny-checkpoint")? {
                Some(encoded) => {
                    let bytes = tlog::decode_base64(encoded)?;
                    let note = std::str::from_utf8(&bytes)
                        .map_err(|_| fail(400, "Invalid checkpoint text"))?;
                    Ok(Some(tlog::parse_signed_note(note)?))
                }
                None => Ok(None),
            }
        })?;
    let labels = outcomes
        .iter()
        .map(|o| match o {
            WrapSlotOutcome::Inserted => "inserted",
            WrapSlotOutcome::AdminOverwroteMember => "admin_overwrote_member",
            WrapSlotOutcome::AdminUpdated => "admin_updated",
            WrapSlotOutcome::SkippedExistingForMember => "skipped_existing_for_member",
        })
        .collect::<Vec<_>>();
    Ok(json_reply(&json!({"outcomes":labels})))
}

pub(super) fn delete(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    n.delete_wrap_with(c.epoch()?, &c.body, credential.borrow(), || {
        wire::payload::<WrapDeletePayload>(&c.json()?)
    })?;
    Ok(ok())
}

pub(super) fn page(n: &V2Node, c: &Call) -> Result<Response> {
    let page = wire::page_index(c.param("page"))?;
    let bytes = n.wrap_page(c.epoch()?, page, c.credential()?.borrow())?;
    Ok(Bytes::from_owner(bytes).into_response())
}

pub(super) fn bitmap(n: &V2Node, c: &Call) -> Result<Response> {
    let (bytes, total_pages) =
        n.wrap_bitmap_with_page_count(c.epoch()?, c.credential()?.borrow())?;
    let mut response = octets(bytes);
    response
        .headers_mut()
        .insert("x-proxeny-total-pages", total_pages.into());
    Ok(response)
}

fn kind(c: &Call) -> Result<ContentKind> {
    match c.param("kind") {
        "board" => Ok(ContentKind::BoardPost),
        "comments" => Ok(ContentKind::BoardComment),
        "responses" => Ok(ContentKind::Response),
        "mailbox" => Ok(ContentKind::Mailbox),
        "polls" => Ok(ContentKind::Poll),
        _ => Err(fail(404, "Unknown content kind")),
    }
}

pub(super) fn read(n: &V2Node, c: &Call) -> Result<Response> {
    Ok(Bytes::from_owner(n.content_page(
        c.epoch()?,
        kind(c)?,
        c.query_page()?,
        c.credential()?.borrow(),
    )?)
    .into_response())
}

pub(super) fn create(n: &V2Node, c: &Call) -> Result<Response> {
    let kind = kind(c)?;
    let credential = c.credential()?;
    let permit = n.reserve_live_content(&c.body, credential.borrow())?;
    let v = c.json()?;
    let epoch = from_value(v["epoch"].clone())?;
    let submission = ContentSubmission {
        epoch,
        object_id: from_value(v["object_id"].clone())?,
        target_hash: from_value(v["target_hash"].clone())?,
        ciphertext: &wire::bytes(&v["ciphertext"])?,
        claim_seq: from_value(v["claim_seq"].clone())?,
        persona_sig: from_value(v["persona_sig"].clone())?,
        merkle_root: from_value(v["merkle_root"].clone())?,
        nullifier: from_value(v["nullifier"].clone())?,
        proof: &from_value(v["proof"].clone())?,
    };
    permit.store(kind, &submission)?;
    Ok(ok())
}

pub(super) fn create_anonymous(n: &V2Node, c: &Call) -> Result<Response> {
    let kind = kind(c)?;
    let credential = c.credential()?;
    let permit = n.reserve_live_content(&c.body, credential.borrow())?;
    let v = c.json()?;
    if v.get("claim_seq").is_some() || v.get("persona_sig").is_some() {
        return Err(fail(
            400,
            "Anonymous content must not include author claim or signature",
        ));
    }
    let epoch = from_value(v["epoch"].clone())?;
    let anon_slot_str: String = from_value(v["anon_slot"].clone())?;
    let anon_slot = parse_canonical_u16(&anon_slot_str)?;
    let submission = AnonymousContentSubmission {
        epoch,
        object_id: from_value(v["object_id"].clone())?,
        target_hash: from_value(v["target_hash"].clone())?,
        ciphertext: &wire::bytes(&v["ciphertext"])?,
        anon_slot,
        merkle_root: from_value(v["merkle_root"].clone())?,
        nullifier: from_value(v["nullifier"].clone())?,
        proof: &from_value(v["proof"].clone())?,
    };
    permit.store_anonymous(kind, &submission)?;
    Ok(ok())
}

fn parse_canonical_u16(raw: &str) -> Result<u16> {
    let parsed: u16 = raw
        .parse()
        .map_err(|_| fail(400, "Invalid anonymous slot"))?;
    if parsed.to_string() != raw {
        return Err(fail(400, "Invalid anonymous slot"));
    }
    Ok(parsed)
}

pub(super) fn vote(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    n.reserve_live_content(&c.body, credential.borrow())?
        .vote(&c.body)?;
    Ok(ok())
}

pub(super) fn intro_list(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    let epoch = c.epoch()?;
    let v = c.json()?;
    let request = IntroListRequest {
        epoch,
        persona_pk: from_value(v["persona_pk"].clone())?,
        timestamp: from_value(v["timestamp"].clone())?,
        signature: from_value(v["signature"].clone())?,
    };
    let listed = n.list_intros(&c.body, &request, credential.borrow())?;
    Ok(json_reply(&listed))
}

pub(super) fn intro_deposit(n: &V2Node, c: &Call) -> Result<Response> {
    let credential = c.credential()?;
    let epoch = c.epoch()?;
    let v = c.json()?;
    let submission = IntroDepositSubmission {
        epoch,
        hid: from_value(v["hid"].clone())?,
        role: from_value(v["role"].clone())?,
        req_pk: from_value(v["req_pk"].clone())?,
        resp_pk: from_value(v["resp_pk"].clone())?,
        ciphertext: &wire::bytes(&v["ciphertext"])?,
        claim_seq: from_value(v["claim_seq"].clone())?,
        persona_sig: from_value(v["persona_sig"].clone())?,
        merkle_root: from_value(v["merkle_root"].clone())?,
        nullifier: from_value(v["nullifier"].clone())?,
        proof: &from_value(v["proof"].clone())?,
    };
    let status = n.deposit_intro(&c.body, &submission, credential.borrow())?;
    Ok(json_reply(&status))
}

fn run_intro_action(n: &V2Node, c: &Call, action: IntroAction) -> Result<Response> {
    let credential = c.credential()?;
    let epoch = c.epoch()?;
    let v = c.json()?;
    let key_wrap_bytes = if v.get("key_wrap").is_some_and(|w| !w.is_null()) {
        Some(wire::bytes(&v["key_wrap"])?)
    } else {
        None
    };
    let submission = IntroActionSubmission {
        epoch,
        hid: from_value(v["hid"].clone())?,
        role: from_value(v["role"].clone())?,
        key_wrap: key_wrap_bytes.as_deref(),
        signature: from_value(v["signature"].clone())?,
    };
    let status = n.apply_intro_action(action, &c.body, &submission, credential.borrow())?;
    Ok(json_reply(&status))
}

pub(super) fn intro_accept(n: &V2Node, c: &Call) -> Result<Response> {
    run_intro_action(n, c, IntroAction::Accept)
}

pub(super) fn intro_ack(n: &V2Node, c: &Call) -> Result<Response> {
    run_intro_action(n, c, IntroAction::Ack)
}

pub(super) fn intro_cancel(n: &V2Node, c: &Call) -> Result<Response> {
    run_intro_action(n, c, IntroAction::Cancel)
}
