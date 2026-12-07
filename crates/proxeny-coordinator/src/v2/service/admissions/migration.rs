use super::*;

pub fn migration_signing_value(
    id: &DeploymentId,
    epoch: Epoch,
    wraps: &[Handoff<'_>],
    issued_at: u64,
) -> Result<Value> {
    let total = wraps.iter().fold(0usize, |n, w| {
        n.saturating_add(32)
            .saturating_add(w.wrapped_board_key.len())
    });
    gate::cap(RouteBodyClass::Wraps, total)?;
    if wraps.is_empty() {
        return Err(invalid("Empty migration wrap batch"));
    }
    let mut records = Vec::with_capacity(wraps.len());
    for wrap in wraps {
        records.push((wrap.key_hash, wrap_hash(wrap.wrapped_board_key)?));
    }
    Ok(json!([
        "proxeny-migration-wraps-v2",
        id,
        epoch,
        issued_at.to_string(),
        records
    ]))
}

impl V2Node {
    pub fn upload_migration_wraps(
        &self,
        epoch: Epoch,
        wraps: &[Handoff<'_>],
        issued_at: u64,
        sig: &IndexedHybridSig,
    ) -> Result<()> {
        let rt = self.lock();
        rt.expire_handoffs()?;
        rt.sql(WritePolicy::ActiveOnly, |db, state, now| {
            let expiry = expires(issued_at, MIGRATION_TTL)?;
            if issued_at > now || expiry <= now {
                return Err(invalid("Invalid migration issue time"));
            }
            active_signature(
                state,
                sig,
                &migration_signing_value(state.deployment_id(), epoch, wraps, issued_at)?,
            )?;
            for wrap in wraps {
                db.execute(
                    "INSERT INTO v2_migration_wraps VALUES(?,?,?,?)",
                    params![
                        epoch.get(),
                        wrap.key_hash.to_hex(),
                        wrap.wrapped_board_key,
                        expiry
                    ],
                )?;
            }
            Ok(())
        })?;
        rt.bulk_pages
            .borrow_mut()
            .invalidate(epoch, pages::Collection::MigrationWraps);
        Ok(())
    }

    pub fn get_migration_wraps(
        &self,
        epoch: Epoch,
        page: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<u8>> {
        Ok(self.migration_page(epoch, page, credential)?.to_vec())
    }

    pub(in crate::v2) fn migration_page(
        &self,
        epoch: Epoch,
        page: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Arc<[u8]>> {
        self.bulk_page(epoch, pages::Collection::MigrationWraps, page, credential)
    }
}

fn migration_entry(key_hash: &str, wrapped_key: &str) -> Value {
    json!({"handoff_key_hash":key_hash, "wrapped_board_key":wrapped_key})
}

pub(in crate::v2::service) fn migration_lengths(
    db: &Connection,
    epoch: Epoch,
    now: u64,
) -> Result<(Vec<usize>, Option<u64>)> {
    let mut stmt = db.prepare(
        "SELECT handoff_key_hash, length(wrapped_board_key), expires_at FROM v2_migration_wraps
         WHERE epoch=? AND expires_at>? ORDER BY handoff_key_hash",
    )?;
    let mut rows = stmt.query(params![epoch.get(), now])?;
    let mut lengths = Vec::new();
    let mut earliest = None;
    while let Some(row) = rows.next()? {
        let fields = migration_entry(&row.get::<_, String>(0)?, "");
        lengths.push(canonical_json_bytes(&fields)?.len() + 2 * row.get::<_, usize>(1)?);
        let expires: u64 = row.get(2)?;
        earliest = Some(earliest.unwrap_or(expires).min(expires));
    }
    Ok((lengths, earliest))
}

pub(in crate::v2::service) fn migration_entries_range(
    db: &Connection,
    epoch: Epoch,
    now: u64,
    range: std::ops::Range<usize>,
) -> Result<Vec<Value>> {
    let mut stmt = db.prepare(
        "SELECT handoff_key_hash, wrapped_board_key FROM v2_migration_wraps
         WHERE epoch=? AND expires_at>? ORDER BY handoff_key_hash LIMIT ? OFFSET ?",
    )?;
    let limit = i64::try_from(range.len()).map_err(|_| invalid("Invalid page slice"))?;
    let offset = i64::try_from(range.start).map_err(|_| invalid("Invalid page offset"))?;
    Ok(stmt
        .query_map(params![epoch.get(), now, limit, offset], |row| {
            Ok(migration_entry(
                &row.get::<_, String>(0)?,
                &hex::encode(row.get::<_, Vec<u8>>(1)?),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}
