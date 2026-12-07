use super::*;

impl V2Node {
    pub fn upload_wrap_batch(
        &self,
        epoch: Epoch,
        raw: &[u8],
        checkpoint: &SignedNote,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<WrapSlotOutcome>> {
        self.upload_wrap_batch_with(epoch, raw, credential, || Ok(Some(checkpoint.clone())))
    }

    pub(in crate::v2) fn upload_wrap_batch_with(
        &self,
        epoch: Epoch,
        raw: &[u8],
        credential: CallerCredential<'_>,
        supplied_checkpoint: impl FnOnce() -> Result<Option<SignedNote>>,
    ) -> Result<Vec<WrapSlotOutcome>> {
        let mut rt = self.lock();
        Gate {
            epoch,
            scope: PowScope::BlobUpload,
            class: RouteBodyClass::Wraps,
            body: raw,
            credential,
        }
        .reserve_verification(&mut rt)?;
        let checkpoint = match supplied_checkpoint()? {
            Some(note) => note,
            None => {
                rt.flush_if_due(&self.keys)?;
                log::latest_witnessed(&rt.db)?
            }
        };
        let outcomes = rt.sql(WritePolicy::ActiveOnly, |db, state, _| {
            let batch = WrapBatchBlob::from_canonical_bytes(raw)?;
            if batch.epoch != epoch {
                return Err(invalid("Wrong wrap epoch"));
            }
            let mut slots = stored_roles(db, &batch)?;
            let mut nonces = BTreeSet::new();
            let mut nullifiers = BTreeSet::new();
            let uploader = match &batch.auth {
                WrapBatchAuth::Admin { batch_nonce, .. } => {
                    let used: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM v2_wrap_admin_nonces WHERE epoch=? AND
                 nonce_hex=?)",
                        params![epoch.get(), hex::encode(batch_nonce)],
                        |r| r.get(0),
                    )?;
                    if used {
                        nonces.insert((epoch, *batch_nonce));
                    }
                    WrapUploader::Admin {
                        checkpoint: &checkpoint,
                    }
                }
                WrapBatchAuth::Member { nullifier, .. } => {
                    let used: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM v2_wrap_nullifiers WHERE epoch=? AND
                 nullifier=?)",
                        params![epoch.get(), nullifier.to_decimal()],
                        |r| r.get(0),
                    )?;
                    if used {
                        nullifiers.insert((epoch, *nullifier));
                    }
                    WrapUploader::Member {
                        checkpoint: &checkpoint,
                    }
                }
            };
            let outcomes = audit::evaluate_wrap_batch(
                state,
                raw,
                uploader,
                &mut nullifiers,
                &mut nonces,
                &mut slots,
                &self.keys.as_v2_keys(),
            )?;
            persist_batch(db, &batch, &outcomes)?;
            Ok(outcomes)
        })?;
        rt.wrap_pages.get_mut().remove(&epoch);
        if outcomes.iter().any(|outcome| {
            matches!(
                outcome,
                WrapSlotOutcome::AdminUpdated | WrapSlotOutcome::AdminOverwroteMember
            )
        }) {
            rt.scrub_wal()?;
        }
        Ok(outcomes)
    }
}

fn stored_roles(
    db: &Connection,
    batch: &WrapBatchBlob,
) -> Result<BTreeMap<(Epoch, LogSeq), WrapperRole>> {
    let mut slots = BTreeMap::new();
    for r in &batch.records {
        let stored: Option<String> = db
            .query_row(
                "SELECT wrapper_role FROM v2_wraps WHERE epoch=? AND claim_seq=?",
                params![batch.epoch.get(), r.claim_seq.get()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(role) = stored {
            slots.insert(
                (batch.epoch, r.claim_seq),
                match role.as_str() {
                    "member" => WrapperRole::Member,
                    "admin" => WrapperRole::Admin,
                    _ => return Err(invalid("Invalid stored role")),
                },
            );
        }
    }
    Ok(slots)
}
