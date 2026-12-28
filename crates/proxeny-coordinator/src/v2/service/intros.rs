use super::{
    V2Node, WritePolicy,
    error::invalid,
    gate::{self, Gate},
};
use proxeny_core::{
    Rejection,
    v2::{
        crypto::verify_ed25519_strict_value,
        intro::{
            IntroAction, IntroActionOutcome, IntroDepositBinding, IntroDepositDecision, IntroParty,
            IntroRecord, IntroRole, decide_intro_action, decide_intro_deposit, derive_intro_hid,
            format_intro_status, hash_intro_ciphertext, intro_action_signing_value,
            intro_deposit_proof_statement, intro_deposit_signing_value, intro_list_signing_value,
            validate_intro_keys, validate_intro_list_timestamp,
        },
        payloads::{canonical_json_bytes, quantize_timestamp_60s},
        pow::{CallerCredential, PowScope, RouteBodyClass},
        state::{V2VerifyingKeys, verify_member_proof},
        types::{
            Bn254Scalar, Ed25519PubKeyBytes, Ed25519SigBytes, Epoch, LogSeq, PersonaSlot,
            ProofBytes, Sha256Digest,
        },
    },
};
use rusqlite::{Connection, Row, params};
use serde_json::{Value, json};
use std::sync::Arc;

pub struct IntroDepositSubmission<'a> {
    pub epoch: Epoch,
    pub hid: Sha256Digest,
    pub role: IntroRole,
    pub req_pk: Ed25519PubKeyBytes,
    pub resp_pk: Ed25519PubKeyBytes,
    pub ciphertext: &'a [u8],
    pub claim_seq: LogSeq,
    pub persona_sig: Ed25519SigBytes,
    pub merkle_root: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    pub proof: &'a ProofBytes,
}

pub struct IntroActionSubmission<'a> {
    pub epoch: Epoch,
    pub hid: Sha256Digest,
    pub role: IntroRole,
    pub key_wrap: Option<&'a [u8]>,
    pub signature: Ed25519SigBytes,
}

pub struct IntroListRequest {
    pub epoch: Epoch,
    pub persona_pk: Ed25519PubKeyBytes,
    pub timestamp: u64,
    pub signature: Ed25519SigBytes,
}

const INTRO_SELECT_COLS: &str = "hid, req_pk, resp_pk, req_pkg_hash, resp_pkg_hash,
    req_ciphertext, resp_ciphertext, req_key_wrap, resp_key_wrap,
    req_accepted, resp_accepted, committed, req_acked, resp_acked";

fn decode_intro_row(epoch: Epoch, r: &Row<'_>) -> super::Result<IntroRecord> {
    let hid = Sha256Digest::from_hex(&r.get::<_, String>(0)?)?;
    let req_pk = Ed25519PubKeyBytes::from_hex(&r.get::<_, String>(1)?)?;
    let resp_pk = Ed25519PubKeyBytes::from_hex(&r.get::<_, String>(2)?)?;
    let req_hash = r
        .get::<_, Option<String>>(3)?
        .as_deref()
        .map(Sha256Digest::from_hex)
        .transpose()?;
    let resp_hash = r
        .get::<_, Option<String>>(4)?
        .as_deref()
        .map(Sha256Digest::from_hex)
        .transpose()?;
    Ok(IntroRecord {
        epoch,
        hid,
        parties: [
            IntroParty {
                public_key: req_pk,
                package_hash: req_hash,
                ciphertext: r.get(5)?,
                key_wrap: r.get(7)?,
                accepted: r.get::<_, i64>(9)? != 0,
                acked: r.get::<_, i64>(12)? != 0,
            },
            IntroParty {
                public_key: resp_pk,
                package_hash: resp_hash,
                ciphertext: r.get(6)?,
                key_wrap: r.get(8)?,
                accepted: r.get::<_, i64>(10)? != 0,
                acked: r.get::<_, i64>(13)? != 0,
            },
        ],
        committed: r.get::<_, i64>(11)? != 0,
    })
}

fn load_intro(
    db: &Connection,
    epoch: Epoch,
    hid: Sha256Digest,
) -> super::Result<Option<IntroRecord>> {
    let sql = format!("SELECT {INTRO_SELECT_COLS} FROM v2_intros WHERE epoch=? AND hid=?");
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query(params![epoch.get(), hid.to_hex()])?;
    match rows.next()? {
        Some(row) => Ok(Some(decode_intro_row(epoch, row)?)),
        None => Ok(None),
    }
}

fn load_intros_for_persona(
    db: &Connection,
    epoch: Epoch,
    persona_pk: Ed25519PubKeyBytes,
) -> super::Result<Vec<IntroRecord>> {
    let sql = format!(
        "SELECT {INTRO_SELECT_COLS} FROM v2_intros
         WHERE epoch=? AND (req_pk=? OR resp_pk=?)
         ORDER BY created_at DESC, hid ASC"
    );
    let pk_hex = persona_pk.to_hex();
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query(params![epoch.get(), pk_hex, pk_hex])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_intro_row(epoch, row)?);
    }
    Ok(out)
}

fn verify_intro_deposit(
    state: &proxeny_core::v2::state::V2ProtocolState,
    vkeys: &V2VerifyingKeys<'_>,
    s: &IntroDepositSubmission<'_>,
) -> super::Result<(Sha256Digest, String)> {
    if state.live_epoch() != Some(s.epoch) {
        return Err(invalid("Epoch is not live"));
    }
    let keys = [s.req_pk, s.resp_pk];
    validate_intro_keys(keys)?;
    let expected_hid = derive_intro_hid(state.deployment_id(), s.epoch, keys)?;
    if expected_hid != s.hid {
        return Err(invalid("Introduction handshake ID mismatch"));
    }
    let pkg_hash = hash_intro_ciphertext(s.ciphertext)?;
    let claim = state
        .claim_at(s.claim_seq)
        .ok_or_else(|| invalid("Unknown author claim"))?;
    if claim.slot != PersonaSlot::Primary {
        return Err(invalid("Introduction requires primary persona claim"));
    }
    if claim.epoch != s.epoch || state.is_suspended_persona(&claim.persona_pk) {
        return Err(invalid("Inactive author claim"));
    }
    if state.is_muted_persona(&claim.persona_pk) {
        return Err(invalid("Persona muted by moderation"));
    }
    if claim.persona_pk != keys[s.role.index()] {
        return Err(invalid("Introduction role key does not match author claim"));
    }
    let peer_pk = keys[s.role.peer().index()];
    let peer_claimed = state
        .claims()
        .values()
        .any(|c| c.epoch == s.epoch && c.slot == PersonaSlot::Primary && c.persona_pk == peer_pk);
    if !peer_claimed {
        return Err(invalid("Unknown peer claim"));
    }

    let binding = IntroDepositBinding {
        deployment_id: state.deployment_id(),
        epoch: s.epoch,
        hid: s.hid,
        role: s.role,
        keys,
        package_hash: pkg_hash,
        claim_seq: s.claim_seq,
        merkle_root: s.merkle_root,
        nullifier: s.nullifier,
    };
    if !verify_ed25519_strict_value(
        *claim.persona_pk.as_bytes(),
        &intro_deposit_signing_value(&binding),
        *s.persona_sig.as_bytes(),
    ) {
        return Err(invalid("Invalid introduction signature"));
    }
    if !state
        .epoch(s.epoch)
        .is_some_and(|e| e.recent_root(s.merkle_root))
    {
        return Err(invalid("Proof outside live enrollment seal window"));
    }
    let (message, scope) = intro_deposit_proof_statement(&binding);
    verify_member_proof(
        state.proof_system(),
        vkeys.member_gate,
        s.merkle_root,
        s.nullifier,
        message,
        scope,
        s.proof,
    )?;
    Ok((pkg_hash, scope.to_decimal()))
}

fn store_intro_deposit(
    db: &Connection,
    s: &IntroDepositSubmission<'_>,
    decision: IntroDepositDecision,
    pkg_hash: Sha256Digest,
    scope: &str,
    time: u64,
) -> super::Result<()> {
    match decision {
        IntroDepositDecision::Noop => Ok(()),
        IntroDepositDecision::Insert => {
            db.execute(
                "INSERT INTO v2_content_nullifiers VALUES(?,?,?,?)",
                params![s.epoch.get(), scope, s.nullifier.to_decimal(), time],
            )?;
            let (req_hash, resp_hash, req_ct, resp_ct) = match s.role {
                IntroRole::Requester => (Some(pkg_hash.to_hex()), None, Some(s.ciphertext), None),
                IntroRole::Responder => (None, Some(pkg_hash.to_hex()), None, Some(s.ciphertext)),
            };
            db.execute(
                "INSERT INTO v2_intros(
                    epoch, hid, req_pk, resp_pk, req_pkg_hash, resp_pkg_hash,
                    req_ciphertext, resp_ciphertext, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?)",
                params![
                    s.epoch.get(),
                    s.hid.to_hex(),
                    s.req_pk.to_hex(),
                    s.resp_pk.to_hex(),
                    req_hash,
                    resp_hash,
                    req_ct,
                    resp_ct,
                    time,
                ],
            )?;
            Ok(())
        }
        IntroDepositDecision::Update => {
            db.execute(
                "INSERT INTO v2_content_nullifiers VALUES(?,?,?,?)",
                params![s.epoch.get(), scope, s.nullifier.to_decimal(), time],
            )?;
            let sql = match s.role {
                IntroRole::Requester => {
                    "UPDATE v2_intros SET req_pkg_hash=?, req_ciphertext=? WHERE epoch=? AND hid=?"
                }
                IntroRole::Responder => {
                    "UPDATE v2_intros SET resp_pkg_hash=?, resp_ciphertext=? WHERE epoch=? AND hid=?"
                }
            };
            db.execute(
                sql,
                params![
                    pkg_hash.to_hex(),
                    s.ciphertext,
                    s.epoch.get(),
                    s.hid.to_hex()
                ],
            )?;
            Ok(())
        }
    }
}

fn persist_intro_outcome(
    db: &Connection,
    epoch: Epoch,
    hid: Sha256Digest,
    outcome: IntroActionOutcome,
) -> super::Result<Value> {
    match outcome {
        IntroActionOutcome::Cancelled | IntroActionOutcome::Erased => {
            db.execute(
                "DELETE FROM v2_intros WHERE epoch=? AND hid=?",
                params![epoch.get(), hid.to_hex()],
            )?;
            Ok(format_intro_status(epoch, hid, None))
        }
        IntroActionOutcome::Updated(row) => {
            let [req, resp] = &row.parties;
            db.execute(
                "UPDATE v2_intros
                 SET req_accepted=?, resp_accepted=?, committed=?,
                     req_acked=?, resp_acked=?,
                     req_ciphertext=?, resp_ciphertext=?,
                     req_key_wrap=?, resp_key_wrap=?
                 WHERE epoch=? AND hid=?",
                params![
                    i64::from(req.accepted),
                    i64::from(resp.accepted),
                    i64::from(row.committed),
                    i64::from(req.acked),
                    i64::from(resp.acked),
                    req.ciphertext.as_deref(),
                    resp.ciphertext.as_deref(),
                    req.key_wrap.as_deref(),
                    resp.key_wrap.as_deref(),
                    epoch.get(),
                    hid.to_hex(),
                ],
            )?;
            Ok(format_intro_status(epoch, hid, Some(&row)))
        }
    }
}

impl V2Node {
    pub fn list_intros(
        &self,
        body: &[u8],
        s: &IntroListRequest,
        credential: CallerCredential<'_>,
    ) -> super::Result<Value> {
        gate::cap(RouteBodyClass::Standard, body.len())?;
        let mut rt = self.lock();
        rt.pre_gate_read(s.epoch, PowScope::ReadFetch, credential, |db, rt, now| {
            validate_intro_list_timestamp(now, s.timestamp)?;
            let signing_val = intro_list_signing_value(
                rt.image.state.deployment_id(),
                s.epoch,
                s.persona_pk,
                s.timestamp,
            );
            if !verify_ed25519_strict_value(
                *s.persona_pk.as_bytes(),
                &signing_val,
                *s.signature.as_bytes(),
            ) {
                return Err(Rejection::new(403, "Invalid introduction list signature").into());
            }
            let rows = load_intros_for_persona(db, s.epoch, s.persona_pk)?;
            let items: Vec<Value> = rows
                .iter()
                .map(|row| format_intro_status(s.epoch, row.hid, Some(row)))
                .collect();
            let value = json!({ "epoch": s.epoch, "intros": items });
            let bytes = u64::try_from(canonical_json_bytes(&value)?.len()).unwrap_or(u64::MAX);
            Ok((bytes, value))
        })
    }

    pub fn deposit_intro(
        &self,
        body: &[u8],
        s: &IntroDepositSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> super::Result<Value> {
        gate::cap(RouteBodyClass::Standard, body.len())?;
        let mut rt = self.lock();
        Gate {
            epoch: s.epoch,
            scope: PowScope::BlobUpload,
            class: RouteBodyClass::Standard,
            body,
            credential,
        }
        .reserve_verification(&mut rt)?;

        let keys = Arc::clone(&self.keys);
        rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            let (pkg_hash, scope) = verify_intro_deposit(state, &keys.as_v2_keys(), s)?;
            let existing = load_intro(db, s.epoch, s.hid)?;
            let decision =
                decide_intro_deposit(existing.as_ref(), s.role, [s.req_pk, s.resp_pk], pkg_hash)?;
            if decision == IntroDepositDecision::Noop {
                return Ok(format_intro_status(s.epoch, s.hid, existing.as_ref()));
            }
            let time = quantize_timestamp_60s(now);
            store_intro_deposit(db, s, decision, pkg_hash, &scope, time)?;
            let updated = load_intro(db, s.epoch, s.hid)?;
            Ok(format_intro_status(s.epoch, s.hid, updated.as_ref()))
        })
    }

    pub fn apply_intro_action(
        &self,
        action: IntroAction,
        body: &[u8],
        s: &IntroActionSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> super::Result<Value> {
        gate::cap(RouteBodyClass::Standard, body.len())?;
        let mut rt = self.lock();
        // Both Ack and Cancel perform local erasure and remain permitted after epoch rollover
        // and while the state log is frozen.
        let write_policy = match action {
            IntroAction::Ack | IntroAction::Cancel => WritePolicy::LocalErasure,
            IntroAction::Accept => WritePolicy::ActiveOnly,
        };
        Gate {
            epoch: s.epoch,
            scope: PowScope::BlobUpload,
            class: RouteBodyClass::Standard,
            body,
            credential,
        }
        .reserve_verification_with_policy(&mut rt, write_policy)?;

        let status = rt.sql(write_policy, |db, state, _| {
            if action == IntroAction::Accept && state.live_epoch() != Some(s.epoch) {
                return Err(invalid("Epoch is not live"));
            }
            let existing = load_intro(db, s.epoch, s.hid)?;
            if action == IntroAction::Accept
                && let Some(row) = existing.as_ref()
            {
                let actor_pk = &row.parties[s.role.index()].public_key;
                if state.is_suspended_persona(actor_pk) {
                    return Err(invalid("Inactive author claim"));
                }
                if state.is_muted_persona(actor_pk) {
                    return Err(invalid("Persona muted by moderation"));
                }
            }
            let outcome = decide_intro_action(
                existing,
                s.role,
                action,
                s.key_wrap.map(<[u8]>::to_vec),
                |row, wrap_hash| {
                    let Ok(value) = intro_action_signing_value(
                        state.deployment_id(),
                        s.role,
                        action,
                        row,
                        wrap_hash,
                    ) else {
                        return false;
                    };
                    verify_ed25519_strict_value(
                        *row.parties[s.role.index()].public_key.as_bytes(),
                        &value,
                        *s.signature.as_bytes(),
                    )
                },
            )?;
            persist_intro_outcome(db, s.epoch, s.hid, outcome)
        })?;
        if matches!(action, IntroAction::Ack | IntroAction::Cancel) {
            rt.scrub_wal()?;
        }
        Ok(status)
    }
}

const INTRO_TTL_SECS: u64 = 30 * 86_400;

/// Deletes abandoned or expired `v2_intros` rows older than the 4-epoch read window or `INTRO_TTL_SECS`.
pub(super) fn expire_stale_intros(
    db: &Connection,
    state: &proxeny_core::v2::state::V2ProtocolState,
    now_secs: u64,
) -> super::Result<bool> {
    let min_epoch = state.live_epoch().map_or(0, |e| e.get().saturating_sub(3));
    let cutoff = now_secs.saturating_sub(INTRO_TTL_SECS);
    let deleted = db.execute(
        "DELETE FROM v2_intros WHERE epoch < ?1 OR created_at <= ?2",
        params![min_epoch, cutoff],
    )?;
    Ok(deleted > 0)
}
