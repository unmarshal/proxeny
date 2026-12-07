use super::*;
use proxeny_core::v2::tlog::{
    self, CheckpointBody, NoteSignatureLine, SignedNote, TileKind, VerifiedCheckpoint, WitnessKey,
};

pub struct RetainedLeaf {
    pub raw_leaf: Vec<u8>,
    pub aux_json: Option<Value>,
}

mod bootstrap;
pub use bootstrap::{BootstrapBundle, BootstrapRecord};

pub(super) fn insert_leaf(db: &Connection, leaf: &StateLeaf, aux: &Value) -> Result<()> {
    db.execute(
        "INSERT INTO v2_state_log VALUES(?,?,?,?,?)",
        params![
            leaf.header().log_seq.get(),
            leaf.class().as_u8(),
            state_log::state_leaf_hash(leaf).to_hex(),
            state_log::encode_state_leaf(leaf),
            (!aux.is_null()).then(|| aux.to_string())
        ],
    )?;
    Ok(())
}

pub(super) fn stored(db: &Connection, size: u64) -> Result<SignedNote> {
    let raw: String = db.query_row(
        "SELECT signed_note FROM v2_checkpoints WHERE tree_size=?",
        [size],
        |r| r.get(0),
    )?;
    Ok(tlog::parse_signed_note(&raw)?)
}

mod read;
mod verify;
mod witness;

pub(super) use verify::{verify, verify_retained_checkpoint, verify_stored_checkpoint};

pub(super) fn sign_checkpoint(db: &Connection, image: &NodeState, now: u64) -> Result<SignedNote> {
    image.check_signer()?;
    let state = &image.state;
    let body = CheckpointBody {
        origin: state.origin().into(),
        tree_size: state.tree_size(),
        root_hash: state.root_hash(),
    };
    let sig = tlog::sign_checkpoint_ed25519(state.origin(), &image.signer, &body);
    let note = SignedNote {
        body: body.format_body(),
        signatures: vec![sig],
    };
    db.execute(
        "INSERT INTO v2_checkpoints VALUES(?,?,?,0,?) ON CONFLICT(tree_size) DO
                 NOTHING",
        params![
            body.tree_size,
            body.root_hash.to_hex(),
            tlog::format_signed_note(&note),
            serde_json::to_string(state.witnesses())?
        ],
    )?;
    verify_stored_checkpoint(db, state)?;
    db.execute(
        "UPDATE v2_meta SET highest_signed_tree_size=max(highest_signed_tree_size,?), last_signed_at=?
                 WHERE id=1",
        params![body.tree_size, quantize_timestamp_60s(now)],
    )?;
    stored(db, body.tree_size)
}

const WITNESSED: &str = "SELECT tree_size FROM v2_checkpoints WHERE cosign_count >=
    CAST(json_extract(witnesses_json,'$.threshold_k') AS INTEGER) ORDER BY tree_size DESC LIMIT 1";

pub(super) fn latest_witnessed(db: &Connection) -> Result<SignedNote> {
    stored(db, db.query_row(WITNESSED, [], |r| r.get(0))?)
}

impl NodeRuntime {
    pub(super) fn published_head(&self) -> Result<(SignedNote, u64)> {
        let (raw, seq): (String, u64) = self.db.query_row(
            "SELECT signed_note, control_seq FROM v2_checkpoints CROSS JOIN v2_meta
             WHERE id=1 ORDER BY tree_size DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((tlog::parse_signed_note(&raw)?, seq))
    }

    pub(super) fn flush_if_due(&mut self, keys: &PreparedV2VerifyingKeys) -> Result<()> {
        if self.image.freeze == AppendFreeze::Active && self.image.signing_due((self.clock)()?) {
            self.write(WritePolicy::ActiveOnly, keys, transaction::flush_due)?;
        }
        Ok(())
    }
}

impl V2Node {
    pub fn head_checkpoint(&self) -> Result<SignedNote> {
        Ok(self.head_with_control_seq()?.0)
    }

    pub(in crate::v2) fn head_with_control_seq(&self) -> Result<(SignedNote, u64)> {
        let mut rt = self.lock();
        rt.flush_if_due(&self.keys)?;
        rt.published_head()
    }

    pub fn latest_witnessed_checkpoint(&self) -> Result<SignedNote> {
        let mut rt = self.lock();
        rt.flush_if_due(&self.keys)?;
        latest_witnessed(&rt.db)
    }

    pub fn checkpoint_at(&self, size: u64) -> Result<SignedNote> {
        if i64::try_from(size).is_err() {
            return Err(Rejection::new(404, "Checkpoint not found").into());
        }
        stored(&self.lock().db, size)
    }

    pub fn checkpoint(&self) -> Result<SignedNote> {
        self.latest_witnessed_checkpoint()
    }

    pub fn flush_checkpoint(&self) -> Result<SignedNote> {
        let mut rt = self.lock();
        rt.image.active()?;
        rt.flush_if_due(&self.keys)?;
        stored(
            &rt.db,
            rt.db
                .query_row("SELECT max(tree_size) FROM v2_checkpoints", [], |r| {
                    r.get(0)
                })?,
        )
    }
}
