use proxeny_core::v2::{
    payloads::{AdminKeyWrap, WrapRecord, pack_padded_json_page, unpack_padded_wrap_page_envelope},
    pow::PowSubmission,
    state::{BootstrapAuthorityRecord, EpochLifecycle, TransitionWindowEntry, V2ProtocolState},
    state_log::{StateLeaf, decode_state_leaf, step_type_heads, verify_adjacent_step},
    tlog::{
        CheckpointBody, NoteSignatureLine, SignedNote, WitnessKey, format_signed_note,
        parse_note_signature_line, parse_signed_note, verify_checkpoint_ed25519,
        verify_cosignature_v1, verify_witnessed_checkpoint,
    },
    types::{BanEntry, Bn254Scalar, Epoch},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dto::{
    BridgeError, ClientSyncPinOutDto, ClientTrustAnchorOutDto, MAX_CHECKPOINT_BYTES,
    MAX_PAGE_BYTES, MAX_RAW_LEAF_BYTES, TypeHeadDto, check_byte_cap, check_str_cap,
    decode_lowercase_hex, deserialize_json, parse_client_sync_pin, parse_decimal_u64,
    parse_ed25519_pk_hex, parse_epoch_decimal, parse_signed_note_checked, parse_trust_anchor_json,
    parse_type_heads_vec, serialize_json, type_heads_to_dto,
};

#[derive(Serialize)]
struct ReadTokenWindowDto {
    epoch: String,
    token_hash: String,
}

#[derive(Serialize)]
struct StoredAdminWrapOutDto<'a> {
    #[serde(flatten)]
    wrap: &'a AdminKeyWrap,
    public_key: String,
}

#[derive(Serialize)]
struct EpochRecordOutDto<'a> {
    open_seq: String,
    lifecycle: &'static str,
    opens_at_secs: String,
    next_open_deadline_secs: String,
    r_base_root: Bn254Scalar,
    frozen_bans: &'a [BanEntry],
    read_token_hash: String,
    epoch_key_commit: String,
    admin_key_wraps: Vec<StoredAdminWrapOutDto<'a>>,
    prev_key_wrap: Option<String>,
    r_roots: Vec<Bn254Scalar>,
    seal_roots: &'a [Bn254Scalar],
    admission_tree_leaves: &'a [Bn254Scalar],
    enrollment_members: &'a [Bn254Scalar],
}

pub fn pin_from_state_json(state: &V2ProtocolState) -> Result<String, BridgeError> {
    let audit_size = state.audit_floor().unwrap_or(0);
    let latest_audit_root = state.prefix_root(audit_size)?;
    let latest_audit_type_heads = state
        .heads_at(audit_size)
        .ok_or_else(|| BridgeError::bad(String::from("Tree size out of range")))?;
    let pin = proxeny_core::v2::audit::ClientSyncPin {
        origin: state.origin().to_owned(),
        coord_pk: state.coord_checkpoint_pk(),
        tree_size: state.tree_size(),
        root_hash: state.root_hash(),
        latest_audit_tree_size: audit_size,
        latest_audit_root,
        latest_audit_type_heads,
        witnesses: state.witnesses().clone(),
    };
    serialize_json(&ClientSyncPinOutDto::from_core(&pin))
}

pub fn parse_client_sync_pin_to_json(raw_json: &str) -> Result<String, BridgeError> {
    let pin = parse_client_sync_pin(raw_json)?;
    serialize_json(&ClientSyncPinOutDto::from_core(&pin))
}

pub fn epoch_record_to_json(
    state: &V2ProtocolState,
    epoch_str: &str,
) -> Result<String, BridgeError> {
    let epoch = parse_epoch_decimal(epoch_str)?;
    let rec = state
        .epoch(epoch)
        .ok_or_else(|| BridgeError::bad(String::from("Unknown epoch")))?;
    let lifecycle = match rec.lifecycle {
        EpochLifecycle::Opened => "opened",
        EpochLifecycle::Activated => "activated",
        EpochLifecycle::Superseded => "superseded",
    };
    let admin_key_wraps = rec
        .admin_key_wraps()
        .iter()
        .map(|stored| StoredAdminWrapOutDto {
            wrap: &stored.wrap,
            public_key: proxeny_core::v2::tlog::encode_base64(&stored.public_key.0[..]),
        })
        .collect();
    let dto = EpochRecordOutDto {
        open_seq: rec.open_seq.get().to_string(),
        lifecycle,
        opens_at_secs: rec.opens_at_secs.to_string(),
        next_open_deadline_secs: rec.next_open_deadline_secs.to_string(),
        r_base_root: rec.r_base_root,
        frozen_bans: &rec.frozen_bans,
        read_token_hash: rec.read_token_hash.to_hex(),
        epoch_key_commit: rec.epoch_key_commit.to_hex(),
        admin_key_wraps,
        prev_key_wrap: rec.prev_key_wrap.map(hex::encode),
        r_roots: rec.r_roots.iter().copied().collect(),
        seal_roots: &rec.seal_roots,
        admission_tree_leaves: rec.admission_tree_leaves(),
        enrollment_members: rec.enrollment_members(),
    };
    serialize_json(&dto)
}

pub fn read_token_window_to_json(state: &V2ProtocolState) -> Result<String, BridgeError> {
    let window = state.live_read_token_window()?;
    let items: Vec<ReadTokenWindowDto> = window
        .entries()
        .iter()
        .map(|entry| ReadTokenWindowDto {
            epoch: entry.epoch.get().to_string(),
            token_hash: entry.token_hash.to_hex(),
        })
        .collect();
    serialize_json(&items)
}

pub fn admission_roster_to_json(
    state: &V2ProtocolState,
    epoch_str: &str,
) -> Result<String, BridgeError> {
    let epoch = parse_epoch_decimal(epoch_str)?;
    let roster = state.admission_roster(epoch);
    serialize_json(&roster)
}

pub fn root_with_suffix_to_hex(
    state: &V2ProtocolState,
    raw_leaves_hex_json: &str,
) -> Result<String, BridgeError> {
    let raw_hexes: Vec<String> = deserialize_json(raw_leaves_hex_json)?;
    let mut decoded = Vec::with_capacity(raw_hexes.len());
    for item in raw_hexes {
        let bytes = decode_lowercase_hex(&item, "raw_leaf")?;
        check_byte_cap(&bytes, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
        decoded.push(bytes);
    }
    let refs: Vec<&[u8]> = decoded.iter().map(Vec::as_slice).collect();
    let root = state.root_with_suffix(&refs)?;
    Ok(root.to_hex())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapAuthorityInputDto {
    leaf_wire_hex: String,
    payload_hex: String,
    aux_json: Value,
}

pub fn bootstrap_checkpoint_authority_to_json(
    state: &V2ProtocolState,
    records_json: &str,
) -> Result<String, BridgeError> {
    let inputs: Vec<BootstrapAuthorityInputDto> = deserialize_json(records_json)?;
    let mut decoded: Vec<(StateLeaf, Vec<u8>, Value)> = Vec::with_capacity(inputs.len());
    for item in inputs {
        let leaf_bytes = decode_lowercase_hex(&item.leaf_wire_hex, "raw_leaf")?;
        check_byte_cap(&leaf_bytes, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
        let leaf = decode_state_leaf(&leaf_bytes)?;
        let payload = decode_lowercase_hex(&item.payload_hex, "governance payload")?;
        decoded.push((leaf, payload, item.aux_json));
    }
    let borrowed: Vec<BootstrapAuthorityRecord<'_>> = decoded
        .iter()
        .map(|(leaf, raw_payload, aux)| BootstrapAuthorityRecord {
            leaf,
            raw_payload,
            aux,
        })
        .collect();
    state
        .bootstrap_checkpoint_authority(&borrowed)?
        .map_or_else(
            || Ok(String::from("null")),
            |anchor| serialize_json(&ClientTrustAnchorOutDto::from_core(&anchor)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionEntryInputDto {
    raw_leaf_hex: String,
    #[serde(default)]
    payload_hex: Option<String>,
    #[serde(default)]
    aux_json: Option<Value>,
}

struct DecodedTransition {
    raw_leaf: Vec<u8>,
    payload: Option<Vec<u8>>,
    aux: Option<Value>,
}

pub fn verify_checkpoint_transitions_to_json(
    state: &V2ProtocolState,
    entries_json: &str,
) -> Result<String, BridgeError> {
    let inputs: Vec<TransitionEntryInputDto> = deserialize_json(entries_json)?;
    let mut decoded: Vec<DecodedTransition> = Vec::with_capacity(inputs.len());
    for item in inputs {
        let raw_leaf = decode_lowercase_hex(&item.raw_leaf_hex, "raw_leaf")?;
        check_byte_cap(&raw_leaf, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
        let payload = item
            .payload_hex
            .as_deref()
            .map(|h| decode_lowercase_hex(h, "governance payload"))
            .transpose()?;
        let aux = item.aux_json.filter(|v| !v.is_null());
        decoded.push(DecodedTransition {
            raw_leaf,
            payload,
            aux,
        });
    }
    let borrowed: Vec<TransitionWindowEntry<'_>> = decoded
        .iter()
        .map(|entry| TransitionWindowEntry {
            raw_leaf: &entry.raw_leaf,
            raw_payload: entry.payload.as_deref(),
            aux: entry.aux.as_ref(),
        })
        .collect();
    let anchor = state.verify_checkpoint_transitions(&borrowed)?;
    serialize_json(&ClientTrustAnchorOutDto::from_core(&anchor))
}

pub fn pack_padded_json_page_indexed(
    page_index_str: &str,
    total_pages_str: &str,
    items_json: &str,
) -> Result<Vec<u8>, BridgeError> {
    let page_index_u32 = u32::try_from(parse_decimal_u64(page_index_str, "page_index")?)
        .map_err(|_| BridgeError::bad(String::from("page_index out of u32 range")))?;
    let total_pages_u32 = u32::try_from(parse_decimal_u64(total_pages_str, "total_pages")?)
        .map_err(|_| BridgeError::bad(String::from("total_pages out of u32 range")))?;
    let page_index = usize::try_from(page_index_u32)
        .map_err(|_| BridgeError::bad(String::from("page_index out of range")))?;
    let total_pages = usize::try_from(total_pages_u32)
        .map_err(|_| BridgeError::bad(String::from("total_pages out of range")))?;
    let items: Vec<Value> = deserialize_json(items_json)?;
    pack_padded_json_page(page_index, total_pages, &items).map_err(BridgeError::from)
}

pub fn validate_wrap_record_str(record_json: &str, epoch_str: &str) -> Result<(), BridgeError> {
    let expected: Epoch = parse_epoch_decimal(epoch_str)?;
    let record: WrapRecord = deserialize_json(record_json)?;
    if record.epoch != expected {
        return Err(BridgeError::bad(String::from("Wrap epoch mismatch")));
    }
    Ok(())
}

pub fn verify_checkpoint_ed25519_str(
    name: &str,
    pk_hex: &str,
    body_text: &str,
    sig_line: &str,
) -> Result<bool, BridgeError> {
    check_str_cap(body_text, MAX_CHECKPOINT_BYTES, "checkpoint body")?;
    check_str_cap(sig_line, MAX_CHECKPOINT_BYTES, "signature line")?;
    let pk = parse_ed25519_pk_hex(pk_hex)?;
    let Ok(body) = CheckpointBody::parse_body(body_text) else {
        return Ok(false);
    };
    let Ok(line) = parse_note_signature_line(sig_line) else {
        return Ok(false);
    };
    Ok(verify_checkpoint_ed25519(name, &pk, &body, &line))
}

pub fn verify_cosignature_v1_str(
    name: &str,
    pk_hex: &str,
    body_text: &str,
    sig_line: &str,
) -> Result<Option<String>, BridgeError> {
    check_str_cap(body_text, MAX_CHECKPOINT_BYTES, "checkpoint body")?;
    check_str_cap(sig_line, MAX_CHECKPOINT_BYTES, "signature line")?;
    let pk = parse_ed25519_pk_hex(pk_hex)?;
    let Ok(body) = CheckpointBody::parse_body(body_text) else {
        return Ok(None);
    };
    let Ok(line) = parse_note_signature_line(sig_line) else {
        return Ok(None);
    };
    Ok(verify_cosignature_v1(name, &pk, &body, &line).map(|ts| ts.to_string()))
}

pub fn step_type_heads_bytes(heads_json: &str, raw_leaf: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(raw_leaf, MAX_RAW_LEAF_BYTES, "raw_leaf")?;
    let items: Vec<TypeHeadDto> = deserialize_json(heads_json)?;
    let heads = parse_type_heads_vec(items)?;
    let leaf = decode_state_leaf(raw_leaf)?;
    let next = step_type_heads(&heads, &leaf)?;
    serialize_json(&type_heads_to_dto(&next))
}

pub fn verify_adjacent_step_bytes(prev_raw: &[u8], next_raw: &[u8]) -> Result<(), BridgeError> {
    check_byte_cap(prev_raw, MAX_RAW_LEAF_BYTES, "prev raw_leaf")?;
    check_byte_cap(next_raw, MAX_RAW_LEAF_BYTES, "next raw_leaf")?;
    let prev = decode_state_leaf(prev_raw)?;
    let next = decode_state_leaf(next_raw)?;
    verify_adjacent_step(&prev, &next).map_err(BridgeError::from)
}

#[derive(Serialize)]
struct SignedNoteSigOutDto {
    name: String,
    key_id_hex: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct SignedNoteOutDto {
    body: String,
    signatures: Vec<SignedNoteSigOutDto>,
}

pub fn parse_signed_note_to_json(raw_note: &str) -> Result<String, BridgeError> {
    let note = parse_signed_note_checked(raw_note)?;
    let signatures = note
        .signatures
        .into_iter()
        .map(|s| SignedNoteSigOutDto {
            name: s.name,
            key_id_hex: hex::encode(s.key_id),
            signature_hex: hex::encode(s.signature),
        })
        .collect();
    serialize_json(&SignedNoteOutDto {
        body: note.body,
        signatures,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedNoteSigInDto {
    name: String,
    key_id_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedNoteInDto {
    body: String,
    signatures: Vec<SignedNoteSigInDto>,
}

pub fn format_signed_note_from_json(note_json: &str) -> Result<String, BridgeError> {
    let dto: SignedNoteInDto = deserialize_json(note_json)?;
    check_str_cap(&dto.body, MAX_CHECKPOINT_BYTES, "signed note body")?;
    if dto.body.is_empty() || !dto.body.ends_with('\n') {
        return Err(BridgeError::bad(String::from(
            "Signed note body must end with newline",
        )));
    }
    let mut signatures = Vec::with_capacity(dto.signatures.len());
    for sig in dto.signatures {
        let key_id_vec = decode_lowercase_hex(&sig.key_id_hex, "note key_id")?;
        let key_id: [u8; 4] = key_id_vec
            .try_into()
            .map_err(|_| BridgeError::bad(String::from("Invalid note key_id length")))?;
        let signature = decode_lowercase_hex(&sig.signature_hex, "note signature")?;
        if signature.is_empty() {
            return Err(BridgeError::bad(String::from("Missing signature bytes")));
        }
        signatures.push(NoteSignatureLine {
            name: sig.name,
            key_id,
            signature,
        });
    }
    let formatted = format_signed_note(&SignedNote {
        body: dto.body,
        signatures,
    });
    check_str_cap(&formatted, MAX_CHECKPOINT_BYTES, "signed note")?;
    parse_signed_note(&formatted)?;
    Ok(formatted)
}

#[derive(Serialize)]
struct CheckpointBodyOutDto {
    origin: String,
    tree_size: String,
    root_hash: String,
}

pub fn parse_checkpoint_body_to_json(body_text: &str) -> Result<String, BridgeError> {
    check_str_cap(body_text, MAX_CHECKPOINT_BYTES, "checkpoint body")?;
    let body = CheckpointBody::parse_body(body_text)?;
    serialize_json(&CheckpointBodyOutDto {
        origin: body.origin,
        tree_size: body.tree_size.to_string(),
        root_hash: body.root_hash.to_hex(),
    })
}

#[derive(Serialize)]
struct WrapPageEnvelopeOutDto {
    epoch: String,
    page_index: String,
    total_pages: String,
    records: Vec<Value>,
}

pub fn unpack_padded_wrap_page_envelope_to_json(page: &[u8]) -> Result<String, BridgeError> {
    check_byte_cap(page, MAX_PAGE_BYTES, "padded wrap page")?;
    let env = unpack_padded_wrap_page_envelope(page)?;
    serialize_json(&WrapPageEnvelopeOutDto {
        epoch: env.epoch.get().to_string(),
        page_index: env.page_index.to_string(),
        total_pages: env.total_pages.to_string(),
        records: env.records,
    })
}

#[derive(Serialize)]
struct AuthenticatedCheckpointHeadDto {
    checkpoint: CheckpointBodyOutDto,
    rotation: bool,
}

pub fn authenticate_checkpoint_head_to_json(
    raw_note: &str,
    current_json: &str,
    trusted_json: &str,
) -> Result<String, BridgeError> {
    let note = parse_signed_note_checked(raw_note)?;
    let current = parse_trust_anchor_json(current_json)?;
    let trusted = parse_trust_anchor_json(trusted_json)?;
    let same_trust = current == trusted;
    let verify_for = |anchor: &proxeny_core::v2::audit::ClientTrustAnchor| {
        let keys: Vec<WitnessKey<'_>> = anchor
            .witnesses
            .witnesses()
            .iter()
            .map(|w| WitnessKey {
                name: &w.name,
                pub_key: w.pub_key,
            })
            .collect();
        verify_witnessed_checkpoint(
            &note,
            &anchor.origin,
            &anchor.coord_pk,
            &keys,
            usize::from(anchor.witnesses.threshold_k()),
        )
    };
    let (body, rotation) = match verify_for(&current) {
        Ok(verified) => {
            if same_trust {
                (verified.body, false)
            } else {
                (verify_for(&trusted)?.body, false)
            }
        }
        Err(err) => {
            if same_trust
                || !matches!(
                    err.message,
                    "Checkpoint origin mismatch"
                        | "Missing valid Coordinator checkpoint signature"
                        | "Insufficient witness cosignatures"
                )
            {
                return Err(err.into());
            }
            (verify_for(&trusted)?.body, true)
        }
    };
    serialize_json(&AuthenticatedCheckpointHeadDto {
        checkpoint: CheckpointBodyOutDto {
            origin: body.origin,
            tree_size: body.tree_size.to_string(),
            root_hash: body.root_hash.to_hex(),
        },
        rotation,
    })
}

pub fn solve_pow_to_json(template_json: &str) -> Result<String, BridgeError> {
    let template: PowSubmission = deserialize_json(template_json)?;
    let solved = proxeny_core::v2::pow::solve_pow_submission(&template)?;
    serialize_json(&solved)
}
