use super::*;

pub struct ContentSubmission<'a> {
    pub epoch: Epoch,
    pub object_id: Sha256Digest,
    pub target_hash: Option<Sha256Digest>,
    pub ciphertext: &'a [u8],
    pub claim_seq: LogSeq,
    pub persona_sig: Ed25519SigBytes,
    pub merkle_root: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    pub proof: &'a V2Groth16Proof,
}

impl ContentSubmission<'_> {
    pub fn signing_value(&self, id: &DeploymentId, kind: ContentKind) -> Result<Value> {
        Ok(json!([
            "proxeny-content-v2",
            id,
            self.epoch,
            kind.tag(),
            self.object_id,
            self.target_hash,
            digest(self.ciphertext)?,
            self.claim_seq,
            self.merkle_root,
            self.nullifier
        ]))
    }

    pub fn proof_statement(
        &self,
        id: &DeploymentId,
        kind: ContentKind,
    ) -> Result<(String, String)> {
        Ok((
            signal(&self.signing_value(id, kind)?),
            signal(&json!([
                "proxeny-content-scope-v2",
                id,
                self.epoch,
                kind.tag(),
                self.object_id
            ])),
        ))
    }
}

/// Route through which a content item was admitted by the Coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionRoute {
    Named,
    Anonymous,
}

impl SubmissionRoute {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Named => "named",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Hard per-member, per-epoch, per-kind anonymous-route budget enforced via bounded
/// Semaphore nullifier slots (`anon_slot ∈ [0, MAX_ANON_CONTENT_SLOTS)`). Bounds writes on
/// `/v2/content/{kind}/anonymous` (posts/listings + edits/deletes share `post`; replies +
/// anonymous reports share `response`) without requiring `claim_seq` or `persona_sig`.
pub const MAX_ANON_CONTENT_SLOTS: u16 = 64;

/// Per-persona, per-epoch, per-kind write cap on the named route for non-poll content kinds,
/// keeping any single member well below the 64-page (32 MiB) bulk read cap while allowing
/// active named participation (polls still use the tighter `MAX_POLLS_PER_PERSONA_PER_EPOCH`).
pub const MAX_NAMED_CONTENT_WRITES_PER_CLAIM: u64 = 600;

pub struct AnonymousContentSubmission<'a> {
    pub epoch: Epoch,
    pub object_id: Sha256Digest,
    pub target_hash: Option<Sha256Digest>,
    pub ciphertext: &'a [u8],
    pub anon_slot: u16,
    pub merkle_root: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    pub proof: &'a V2Groth16Proof,
}

impl AnonymousContentSubmission<'_> {
    pub fn signing_value(&self, id: &DeploymentId, kind: ContentKind) -> Result<Value> {
        Ok(json!([
            "proxeny-anon-content-v2",
            id,
            self.epoch,
            kind.tag(),
            self.object_id,
            self.target_hash,
            digest(self.ciphertext)?,
            self.anon_slot.to_string(),
            self.merkle_root,
            self.nullifier
        ]))
    }

    pub fn proof_statement(
        &self,
        id: &DeploymentId,
        kind: ContentKind,
    ) -> Result<(String, String)> {
        Ok((
            signal(&self.signing_value(id, kind)?),
            signal(&json!([
                "proxeny-anon-content-slot-v2",
                id,
                self.epoch,
                kind.tag(),
                self.anon_slot.to_string()
            ])),
        ))
    }
}

pub const MAX_POLLS_PER_PERSONA_PER_EPOCH: usize = 8;

pub(super) fn insert_poll(
    db: &Connection,
    state: &V2ProtocolState,
    s: &ContentSubmission<'_>,
    created_at: u64,
) -> Result<()> {
    let claim = state
        .claim_at(s.claim_seq)
        .ok_or_else(|| invalid("Unknown poll author"))?;
    let author = digest(claim.persona_pk.as_bytes())?.to_hex();
    // Legacy polls retained no author. Count each against the limit until its epoch closes.
    let count: usize = db.query_row(
        "SELECT count(*) FROM v2_polls WHERE epoch=? AND
        (persona_pk_hash=? OR persona_pk_hash IS NULL)",
        params![s.epoch.get(), author],
        |row| row.get(0),
    )?;
    if count >= MAX_POLLS_PER_PERSONA_PER_EPOCH {
        return Err(Rejection::new(429, "Poll cap exceeded").into());
    }
    db.execute("INSERT INTO v2_polls(epoch,object_id,ciphertext,created_at,persona_pk_hash) VALUES(?,?,?,?,?)",
        params![s.epoch.get(), s.object_id.to_hex(), s.ciphertext, created_at, author])?;
    Ok(())
}
