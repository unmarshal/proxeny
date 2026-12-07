use super::*;
use proxeny_core::v2::tlog::{self, CheckpointBody, SignedNote};
use std::{
    fs,
    io::{ErrorKind, Write as _},
    os::unix::fs::OpenOptionsExt,
};

pub(super) struct HighWater {
    origin: String,
    tree_size: u64,
    root_hash: Sha256Digest,
    signed_note: String,
}

impl HighWater {
    pub(super) fn from_note(note: &SignedNote) -> Result<Self> {
        let body = CheckpointBody::parse_body(&note.body)?;
        Ok(Self {
            origin: body.origin,
            tree_size: body.tree_size,
            root_hash: body.root_hash,
            signed_note: tlog::format_signed_note(note),
        })
    }

    pub(super) fn read(path: &Path) -> Result<Option<Self>> {
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let json: Value = serde_json::from_slice(&raw)?;
        let note = tlog::parse_signed_note(
            json["signed_note"]
                .as_str()
                .ok_or(ServiceError::Inconsistent("Missing high-water note"))?,
        )?;
        let mark = Self::from_note(&note)?;
        if json != mark.json() {
            return Err(ServiceError::Inconsistent("Invalid high-water mark"));
        }
        Ok(Some(mark))
    }

    pub(super) fn covered_by(&self, state: &V2ProtocolState) -> Result<bool> {
        covers(state, self.tree_size, self.root_hash)
    }

    fn json(&self) -> Value {
        serde_json::json!({"origin": self.origin, "tree_size":self.tree_size, "root_hash":self.root_hash, "signed_note":self.signed_note})
    }

    pub(super) fn persist(&self, path: &Path) -> Result<()> {
        self.persist_with_sync(path, File::sync_all)
    }

    pub(super) fn persist_with_sync(
        &self,
        path: &Path,
        sync: impl Fn(&File) -> std::io::Result<()>,
    ) -> Result<()> {
        if let Some(saved) = Self::read(path)? {
            if saved.tree_size > self.tree_size {
                return Err(ServiceError::Inconsistent("High-water mark would decrease"));
            }
            if saved.tree_size == self.tree_size && saved.root_hash != self.root_hash {
                return Err(ServiceError::Inconsistent("Conflicting high-water mark"));
            }
        }
        let bytes = canonical_json_bytes(&self.json())?;
        let temp = path.with_extension(format!("hwm.{:032x}.tmp", rand::random::<u128>()));
        // Create a fresh inode so an interrupted write cannot redirect the next one.
        let mut file = File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        sync(&file)?;
        fs::rename(temp, path)?;
        let directory = File::open(
            path.parent()
                .ok_or(ServiceError::Inconsistent("Missing sidecar directory"))?,
        )?;
        sync(&directory)?;
        Ok(())
    }
}

pub(super) fn covers(state: &V2ProtocolState, size: u64, root: Sha256Digest) -> Result<bool> {
    Ok(size <= state.tree_size() && state.prefix_root(size)? == root)
}
