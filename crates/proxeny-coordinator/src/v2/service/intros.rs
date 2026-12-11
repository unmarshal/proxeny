use super::{
    V2Node, WritePolicy,
    error::invalid,
    gate::{self, Gate},
};
use proxeny_core::{
    Rejection,
    v2::{
        crypto::verify_ed25519_strict_value,
        groth16::V2Groth16Proof,
        intro::{
            IntroAction, IntroActionOutcome, IntroDepositBinding, IntroDepositDecision, IntroParty,
            IntroRecord, IntroRole, decide_intro_action, decide_intro_deposit, derive_intro_hid,
            format_intro_status, hash_intro_ciphertext, intro_action_signing_value,
            intro_deposit_proof_statement, intro_deposit_signing_value, validate_intro_keys,
        },
        payloads::{canonical_json_bytes, quantize_timestamp_60s},
        pow::{CallerCredential, PowScope, RouteBodyClass},
        state::verify_semaphore_proof,
        types::{
            Bn254Scalar, Ed25519PubKeyBytes, Ed25519SigBytes, Epoch, LogSeq, PersonaSlot,
            Sha256Digest,
        },
    },
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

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
    pub proof: &'a V2Groth16Proof,
}

pub struct IntroActionSubmission {
    pub epoch: Epoch,
    pub hid: Sha256Digest,
    pub role: IntroRole,
    pub signature: Ed25519SigBytes,
}

fn load_intro(
    db: &Connection,
    epoch: Epoch,
    hid: Sha256Digest,
) -> super::Result<Option<IntroRecord>> {
    let row = db
        .query_row(
            "SELECT req_pk, resp_pk, req_pkg_hash, resp_pkg_hash, req_ciphertext, resp_ciphertext,
                    req_accepted, resp_accepted, committed, req_acked, resp_acked
             FROM v2_intros WHERE epoch=? AND hid=?",
            params![epoch.get(), hid.to_hex()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, i64>(6)? != 0,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)? != 0,
                    r.get::<_, i64>(10)? != 0,
                ))
            },
        )
        .optional()?;
    let Some((
        req_pk,
        resp_pk,
        req_hash,
        resp_hash,
        req_ct,
        resp_ct,
        req_accepted,
        resp_accepted,
        committed,
        req_acked,
        resp_acked,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(IntroRecord {
        epoch,
        hid,
        parties: [
            IntroParty {
                public_key: Ed25519PubKeyBytes::from_hex(&req_pk)?,
                package_hash: req_hash
                    .as_deref()
                    .map(Sha256Digest::from_hex)
                    .transpose()?,
                ciphertext: req_ct,
                accepted: req_accepted,
                acked: req_acked,
            },
            IntroParty {
                public_key: Ed25519PubKeyBytes::from_hex(&resp_pk)?,
                package_hash: resp_hash
                    .as_deref()
                    .map(Sha256Digest::from_hex)
                    .transpose()?,
                ciphertext: resp_ct,
                accepted: resp_accepted,
                acked: resp_acked,
            },
        ],
        committed,
    }))
}

fn verify_intro_deposit(
    state: &proxeny_core::v2::state::V2ProtocolState,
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
    verify_semaphore_proof(s.merkle_root, s.nullifier, &message, &scope, s.proof)?;
    Ok((pkg_hash, scope))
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

impl V2Node {
    pub fn intro_status(
        &self,
        epoch: Epoch,
        hid: Sha256Digest,
        credential: CallerCredential<'_>,
    ) -> super::Result<Value> {
        let mut rt = self.lock();
        rt.pre_gate_read(epoch, PowScope::ReadFetch, credential, |db, _, _| {
            let record = load_intro(db, epoch, hid)?;
            let value = format_intro_status(epoch, hid, record.as_ref());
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

        rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            let (pkg_hash, scope) = verify_intro_deposit(state, s)?;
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
        s: &IntroActionSubmission,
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

        let write_policy = match action {
            IntroAction::Ack => WritePolicy::LocalErasure,
            IntroAction::Accept | IntroAction::Cancel => WritePolicy::ActiveOnly,
        };
        rt.sql(write_policy, |db, state, _| {
            if matches!(action, IntroAction::Accept | IntroAction::Cancel)
                && state.live_epoch() != Some(s.epoch)
            {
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
            let outcome = decide_intro_action(existing, s.role, action, |row| {
                let Ok(value) =
                    intro_action_signing_value(state.deployment_id(), s.role, action, row)
                else {
                    return false;
                };
                verify_ed25519_strict_value(
                    *row.parties[s.role.index()].public_key.as_bytes(),
                    &value,
                    *s.signature.as_bytes(),
                )
            })?;
            match outcome {
                IntroActionOutcome::Cancelled => {
                    db.execute(
                        "DELETE FROM v2_intros WHERE epoch=? AND hid=?",
                        params![s.epoch.get(), s.hid.to_hex()],
                    )?;
                    Ok(format_intro_status(s.epoch, s.hid, None))
                }
                IntroActionOutcome::Updated(row) => {
                    let [req, resp] = &row.parties;
                    db.execute(
                        "UPDATE v2_intros
                         SET req_accepted=?, resp_accepted=?, committed=?,
                             req_acked=?, resp_acked=?,
                             req_ciphertext=?, resp_ciphertext=?
                         WHERE epoch=? AND hid=?",
                        params![
                            i64::from(req.accepted),
                            i64::from(resp.accepted),
                            i64::from(row.committed),
                            i64::from(req.acked),
                            i64::from(resp.acked),
                            req.ciphertext.as_deref(),
                            resp.ciphertext.as_deref(),
                            s.epoch.get(),
                            s.hid.to_hex(),
                        ],
                    )?;
                    Ok(format_intro_status(s.epoch, s.hid, Some(&row)))
                }
            }
        })
    }
}

pub fn parse_intro_hid(raw: &str) -> super::Result<Sha256Digest> {
    Sha256Digest::from_hex(raw)
        .map_err(|_| Rejection::bad("Invalid introduction handshake ID").into())
}
