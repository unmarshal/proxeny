use super::*;
use proxeny_core::v2::{
    pow::{CallerCredential, PowScope},
    types::StateLeafClass,
};
use rusqlite::OptionalExtension;

impl V2Node {
    pub fn leaf_evidence(&self, seq: LogSeq) -> Result<Value> {
        let missing = || Rejection::new(404, "Missing leaf evidence");
        let index = i64::try_from(seq.get()).map_err(|_| missing())?;
        let (class, aux): (u8, Option<String>) = self
            .lock()
            .db
            .query_row(
                "SELECT leaf_class, aux_json FROM v2_state_log WHERE log_seq=?",
                [index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(missing)?;
        match StateLeafClass::try_from(class)? {
            StateLeafClass::AuthorityGov
            | StateLeafClass::Moderation
            | StateLeafClass::ModAccept => Ok(serde_json::from_str(&aux.ok_or_else(missing)?)?),
            _ => Err(missing().into()),
        }
    }

    pub fn get_tile(&self, path: &str) -> Result<Vec<u8>> {
        Ok(self.tile(tlog::parse_tile_path(path)?)?.to_vec())
    }

    pub(in crate::v2) fn tile(&self, req: tlog::TileRequest) -> Result<Arc<[u8]>> {
        match req.kind {
            TileKind::Hash(level) => {
                let snapshot = {
                    let rt = self.lock();
                    if req.partial_width.is_none()
                        && let Some(bytes) = rt.tiles.get(&(level, req.index))
                    {
                        return Ok(Arc::clone(bytes));
                    }
                    rt.image.state.leaf_hashes_arc()
                };
                let bytes: Arc<[u8]> =
                    tlog::build_hash_tile(&snapshot, level, req.index, req.partial_width)?.into();
                if req.partial_width.is_none() {
                    self.lock()
                        .tiles
                        .insert((level, req.index), Arc::clone(&bytes));
                }
                Ok(bytes)
            }
            TileKind::Data => {
                let start = req
                    .index
                    .checked_mul(256)
                    .and_then(|n| i64::try_from(n).ok())
                    .ok_or(Rejection::new(404, "Tile outside snapshot"))?;
                let rows = {
                    let rt = self.lock();
                    let mut stmt = rt.db.prepare(
                        "SELECT raw_leaf FROM v2_state_log WHERE log_seq>=? ORDER BY log_seq LIMIT ?",
                    )?;
                    let width = req.partial_width.unwrap_or(256);
                    stmt.query_map(params![start, width], |r| r.get::<_, Vec<u8>>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                };
                Ok(state_log::build_data_tile(
                    &rows.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                    0,
                    req.partial_width,
                )?
                .into())
            }
        }
    }

    pub(in crate::v2) fn fetch_blob(
        &self,
        digest: &Sha256Digest,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<u8>> {
        let mut rt = self.lock();
        let state = &rt.image.state;
        let epoch = match state
            .live_epoch()
            .or_else(|| state.epochs().last_key_value().map(|(&epoch, _)| epoch))
        {
            Some(epoch) => epoch,
            None => {
                // Bootstrap clients can pay with work before the first epoch activates.
                let first: u64 = rt.db.query_row(
                    "SELECT coalesce(CAST(json_extract(genesis_json, '$.initial_epoch') AS INTEGER), 1)
                     FROM v2_meta WHERE id=1",
                    [], |row| row.get(0),
                )?;
                Epoch::new(first)?
            }
        };
        rt.pre_gate_read(epoch, PowScope::BlobFetch, credential, |db, _, _| {
            let size = db.query_row(
                "SELECT length(body) FROM v2_blobs WHERE digest=?",
                [digest.to_hex()],
                |row| row.get(0),
            )?;
            Ok((size, ()))
        })?;
        storage::blob(&rt.db, digest)
    }

    pub fn get_blob(&self, digest: &Sha256Digest) -> Result<Vec<u8>> {
        storage::blob(&self.lock().db, digest)
    }
}
