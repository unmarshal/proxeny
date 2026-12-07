use super::*;

enum InviteState {
    Unclaimed(Vec<u8>),
    Claimed {
        wrapped_key: Vec<u8>,
        directory: String,
        cert: String,
        expires_at: u64,
    },
    Erased,
}

enum ClaimDecision {
    Admit(Vec<u8>),
    Retry(Vec<u8>),
}

fn evaluate_invite_claim(
    state: InviteState,
    directory: &str,
    digest: &str,
    now: u64,
) -> Result<ClaimDecision> {
    match state {
        InviteState::Unclaimed(key) => Ok(ClaimDecision::Admit(key)),
        InviteState::Claimed {
            wrapped_key,
            directory: prior,
            cert,
            expires_at,
        } if now < expires_at => {
            if prior == directory && cert == digest {
                Ok(ClaimDecision::Retry(wrapped_key))
            } else {
                Err(Rejection::new(409, "Invite already claimed").into())
            }
        }
        InviteState::Claimed { .. } | InviteState::Erased => {
            Err(Rejection::new(410, "Invite wrap expired or acknowledged").into())
        }
    }
}

impl V2Node {
    pub fn claim_invite_at(
        &self,
        epoch: Epoch,
        code_hash: NonZeroSha256,
        cert: &AdmissionCertPayload,
    ) -> Result<InviteClaim> {
        if cert.code_hash_or_zero != AdmissionCode::Invite(code_hash) {
            return Err(invalid("Invite code mismatch"));
        }
        let cert_digest = proxeny_core::v2::payloads::canonical_json_digest(cert)?.to_hex();
        let dir = cert.directory_id_hash.to_decimal();
        let mut rt = self.lock();
        rt.expire_handoffs()?;
        rt.write(WritePolicy::ActiveOnly, &self.keys, |w| {
            // Rollover claims retrieve the mint key while appending to the current epoch.
            check_claim_epoch(epoch, w.image.state.live_epoch(), cert.e_mint)?;
            let (mint, valid, state) = w.db.query_row(
                "SELECT e_mint,valid_epochs,wrapped_board_key,claim_state,claimed_directory_id,
                claimed_cert_digest,expires_at FROM v2_invites WHERE code_hash=?",
                [code_hash.to_hex()],
                |r| {
                    let state = match r.get::<_, String>(3)?.as_str() {
                        "unclaimed" => InviteState::Unclaimed(r.get(2)?),
                        "claimed" => InviteState::Claimed {
                            wrapped_key: r.get(2)?,
                            directory: r.get(4)?,
                            cert: r.get(5)?,
                            expires_at: r.get(6)?,
                        },
                        "erased" => InviteState::Erased,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    };
                    Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?, state))
                },
            )?;
            if cert.e_mint.get() != mint || cert.valid_epochs != valid {
                return Err(invalid("Admission validity differs from invite"));
            }
            let wrapped_board_key = match evaluate_invite_claim(state, &dir, &cert_digest, w.now)? {
                ClaimDecision::Retry(key) => key,
                ClaimDecision::Admit(key) => {
                    admission(w, cert)?;
                    w.db.execute(
                        "UPDATE v2_invites SET claim_state='claimed', claimed_directory_id=?,
                 claimed_cert_digest=?, expires_at=? WHERE code_hash=?",
                        params![dir, cert_digest, handoff_expiry(w.now)?, code_hash.to_hex()],
                    )?;
                    key
                }
            };
            Ok(InviteClaim {
                wrapped_board_key,
                e_mint: cert.e_mint,
            })
        })
    }

    pub fn ack_invite_at(
        &self,
        epoch: Epoch,
        code_hash: NonZeroSha256,
        directory: Bn254Scalar,
        cert_digest: Sha256Digest,
    ) -> Result<()> {
        use rusqlite::OptionalExtension;
        let rt = self.lock();
        rt.sql(WritePolicy::LocalErasure, |db, state, _| {
            let mint: u64 = db
                .query_row(
                    "UPDATE v2_invites SET claim_state='erased', wrapped_board_key=NULL,expires_at=NULL WHERE code_hash=? AND
                 claimed_directory_id=? AND claimed_cert_digest=? RETURNING e_mint",
                    params![
                        code_hash.to_hex(),
                        directory.to_decimal(),
                        cert_digest.to_hex()
                    ],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| invalid("Invite acknowledgment mismatch"))?;
            check_claim_epoch(epoch, state.live_epoch(), Epoch::new(mint)?)
        })?;
        rt.scrub_wal()
    }
}

fn check_claim_epoch(route: Epoch, live: Option<Epoch>, mint: Epoch) -> Result<()> {
    if route != live.unwrap_or(mint) {
        return Err(invalid("Wrong admission epoch"));
    }
    Ok(())
}
