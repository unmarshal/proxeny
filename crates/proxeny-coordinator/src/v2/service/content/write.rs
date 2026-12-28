use super::*;

impl V2Node {
    pub fn create_board_post(
        &self,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.store_content(ContentKind::BoardPost, s, credential)
    }

    pub fn create_board_comment(
        &self,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.store_content(ContentKind::BoardComment, s, credential)
    }

    pub fn create_response(
        &self,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.store_content(ContentKind::Response, s, credential)
    }

    pub fn create_mailbox_message(
        &self,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.store_content(ContentKind::Mailbox, s, credential)
    }

    pub fn create_poll(
        &self,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        self.store_content(ContentKind::Poll, s, credential)
    }

    pub fn create_anonymous_content(
        &self,
        kind: ContentKind,
        s: &AnonymousContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        gate::cap(
            RouteBodyClass::Standard,
            s.ciphertext
                .len()
                .saturating_add(s.proof.len())
                .saturating_add(32 * 4 + 16),
        )?;
        self.reserve_content(s.epoch, s.ciphertext, credential)?
            .store_anonymous(kind, s)
    }

    fn store_content(
        &self,
        kind: ContentKind,
        s: &ContentSubmission<'_>,
        credential: CallerCredential<'_>,
    ) -> Result<()> {
        gate::cap(
            RouteBodyClass::Standard,
            s.ciphertext
                .len()
                .saturating_add(s.proof.len())
                .saturating_add(64 + 32 * 4 + 16),
        )?;
        self.reserve_content(s.epoch, s.ciphertext, credential)?
            .store(kind, s)
    }

    pub(in crate::v2) fn reserve_live_content(
        &self,
        body: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<ContentPermit<'_>> {
        let rt = self.lock();
        let epoch = rt.live_epoch()?;
        ContentPermit::reserve(rt, Arc::clone(&self.keys), epoch, body, credential)
    }

    pub(super) fn reserve_content(
        &self,
        epoch: Epoch,
        body: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<ContentPermit<'_>> {
        ContentPermit::reserve(self.lock(), Arc::clone(&self.keys), epoch, body, credential)
    }
}

impl<'a> ContentPermit<'a> {
    fn reserve(
        mut rt: MutexGuard<'a, NodeRuntime>,
        keys: Arc<PreparedV2VerifyingKeys>,
        epoch: Epoch,
        body: &[u8],
        credential: CallerCredential<'_>,
    ) -> Result<Self> {
        Gate {
            epoch,
            scope: PowScope::BlobUpload,
            class: RouteBodyClass::Standard,
            body,
            credential,
        }
        .reserve_verification(&mut rt)?;
        Ok(ContentPermit { rt, keys, epoch })
    }
}

// Keep admission and the corresponding write in one tenant snapshot.
pub(in crate::v2) struct ContentPermit<'a> {
    pub(super) rt: MutexGuard<'a, NodeRuntime>,
    pub(super) keys: Arc<PreparedV2VerifyingKeys>,
    pub(super) epoch: Epoch,
}

impl ContentPermit<'_> {
    pub(in crate::v2) fn store(self, kind: ContentKind, s: &ContentSubmission<'_>) -> Result<()> {
        if self.epoch != s.epoch {
            return Err(invalid("Wrong content epoch"));
        }
        let keys = Arc::clone(&self.keys);
        self.rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            let time = quantize_timestamp_60s(now);
            let (_, scope) = s.proof_statement(state.deployment_id(), kind)?;
            db.execute(
                "INSERT INTO v2_content_nullifiers VALUES(?,?,?,?)",
                params![
                    s.epoch.get(),
                    scope.to_decimal(),
                    s.nullifier.to_decimal(),
                    time
                ],
            )?;
            if kind == ContentKind::BoardComment {
                let parent = s
                    .target_hash
                    .ok_or_else(|| invalid("Missing parent post"))?;
                db.query_row(
                    "SELECT 1 FROM v2_board_posts WHERE epoch=? AND object_id=?",
                    params![s.epoch.get(), parent.to_hex()],
                    |_| Ok(()),
                )?;
            }
            if kind == ContentKind::Poll && state.sealed_poll(&s.object_id).is_some() {
                return Err(invalid("Poll ID already sealed"));
            }
            verify_content(state, &keys.as_v2_keys(), kind, s)?;
            if kind == ContentKind::Poll {
                return submission::insert_poll(db, state, s, time);
            }
            if kind.allows_anonymous() {
                db.execute(
                    &format!(
                        "INSERT INTO {}(epoch, object_id, target_hash, ciphertext, created_at, submission_route) VALUES(?,?,?,?,?,?)",
                        kind.table()
                    ),
                    params![
                        s.epoch.get(),
                        s.object_id.to_hex(),
                        s.target_hash.map(|h| h.to_hex()),
                        s.ciphertext,
                        time,
                        SubmissionRoute::Named.as_str()
                    ],
                )?;
            } else {
                db.execute(
                    &format!(
                        "INSERT INTO {}(epoch, object_id, target_hash, ciphertext, created_at) VALUES(?,?,?,?,?)",
                        kind.table()
                    ),
                    params![
                        s.epoch.get(),
                        s.object_id.to_hex(),
                        s.target_hash.map(|h| h.to_hex()),
                        s.ciphertext,
                        time
                    ],
                )?;
            }
            Ok(())
        })?;
        self.rt
            .bulk_pages
            .borrow_mut()
            .invalidate(s.epoch, pages::Collection::Content(kind));
        Ok(())
    }

    pub(in crate::v2) fn store_anonymous(
        self,
        kind: ContentKind,
        s: &AnonymousContentSubmission<'_>,
    ) -> Result<()> {
        if self.epoch != s.epoch {
            return Err(invalid("Wrong content epoch"));
        }
        let keys = Arc::clone(&self.keys);
        self.rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            let time = quantize_timestamp_60s(now);
            verify_anonymous_content(state, &keys.as_v2_keys(), kind, s)?;
            let (_, scope) = s.proof_statement(state.deployment_id(), kind)?;
            db.execute(
                "INSERT INTO v2_content_nullifiers VALUES(?,?,?,?)",
                params![
                    s.epoch.get(),
                    scope.to_decimal(),
                    s.nullifier.to_decimal(),
                    time
                ],
            )?;
            db.execute(
                &format!(
                    "INSERT INTO {}(epoch, object_id, target_hash, ciphertext, created_at, submission_route) VALUES(?,?,?,?,?,?)",
                    kind.table()
                ),
                params![
                    s.epoch.get(),
                    s.object_id.to_hex(),
                    s.target_hash.map(|h| h.to_hex()),
                    s.ciphertext,
                    time,
                    SubmissionRoute::Anonymous.as_str()
                ],
            )?;
            Ok(())
        })?;
        self.rt
            .bulk_pages
            .borrow_mut()
            .invalidate(s.epoch, pages::Collection::Content(kind));
        Ok(())
    }
}
