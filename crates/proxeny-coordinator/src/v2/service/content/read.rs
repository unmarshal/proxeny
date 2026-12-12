use super::*;

impl V2Node {
    pub fn read_content(
        &self,
        epoch: Epoch,
        kind: ContentKind,
        page: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<u8>> {
        Ok(self.content_page(epoch, kind, page, credential)?.to_vec())
    }

    pub(in crate::v2) fn content_page(
        &self,
        epoch: Epoch,
        kind: ContentKind,
        page: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Arc<[u8]>> {
        self.bulk_page(epoch, pages::Collection::Content(kind), page, credential)
    }
}

fn hidden_objects(
    state: &V2ProtocolState,
    epoch: Epoch,
    kind: ContentKind,
) -> HashSet<Sha256Digest> {
    let mut hidden = HashSet::new();
    for action in state.moderation_log().values() {
        match action {
            ModerationPayload::HideObject {
                epoch: e,
                object_kind,
                object_id,
                ..
            } if *e == epoch && Some(*object_kind) == kind.moderated_kind() => {
                hidden.insert(*object_id);
            }
            ModerationPayload::UnhideObject {
                epoch: e,
                object_kind,
                object_id,
                ..
            } if *e == epoch && Some(*object_kind) == kind.moderated_kind() => {
                hidden.remove(object_id);
            }
            _ => {}
        }
    }
    hidden
}

fn entry(
    row: &rusqlite::Row<'_>,
    hidden: &HashSet<Sha256Digest>,
    ciphertext: &str,
    submission_route: Option<&str>,
) -> Result<Value> {
    let id = Sha256Digest::from_hex(&row.get::<_, String>(0)?)?;
    Ok(json!({
        "object_id": id,
        "target_hash": row.get::<_, Option<String>>(1)?,
        "created_at": row.get::<_, u64>(2)?,
        "visibility": if hidden.contains(&id) { "hidden" } else { "visible" },
        "submission_route": submission_route,
        "ciphertext": ciphertext,
    }))
}

fn read_rows<T>(
    db: &Connection,
    epoch: Epoch,
    kind: ContentKind,
    projection: &str,
    range: Option<std::ops::Range<usize>>,
    mut decode: impl FnMut(&rusqlite::Row<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let route_col = if kind.allows_anonymous() {
        "submission_route"
    } else {
        "'named'"
    };
    let sql = match range {
        Some(_) => format!(
            "SELECT object_id, target_hash, created_at, {projection}, {route_col} FROM {}
             WHERE epoch=? ORDER BY created_at, object_id LIMIT ? OFFSET ?",
            kind.table()
        ),
        None => format!(
            "SELECT object_id, target_hash, created_at, {projection}, {route_col} FROM {}
             WHERE epoch=? ORDER BY created_at, object_id",
            kind.table()
        ),
    };
    let mut stmt = db.prepare(&sql)?;
    let mut rows = match range {
        Some(range) => stmt.query(params![
            epoch.get(),
            i64::try_from(range.len()).map_err(|_| invalid("Invalid page slice"))?,
            i64::try_from(range.start).map_err(|_| invalid("Invalid page offset"))?
        ])?,
        None => stmt.query([epoch.get()])?,
    };
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(decode(row)?);
    }
    Ok(result)
}

pub(in crate::v2::service) fn item_lengths(
    db: &Connection,
    state: &V2ProtocolState,
    epoch: Epoch,
    kind: ContentKind,
) -> Result<Vec<usize>> {
    let hidden = std::cell::LazyCell::new(|| hidden_objects(state, epoch, kind));
    read_rows(db, epoch, kind, "length(ciphertext)", None, |row| {
        let route = row.get::<_, Option<String>>(4)?;
        let fields = entry(row, &hidden, "", route.as_deref())?;
        Ok(canonical_json_bytes(&fields)?.len() + 2 * row.get::<_, usize>(3)?)
    })
}

pub(in crate::v2::service) fn entries_range(
    db: &Connection,
    state: &V2ProtocolState,
    epoch: Epoch,
    kind: ContentKind,
    range: std::ops::Range<usize>,
) -> Result<Vec<Value>> {
    let hidden = std::cell::LazyCell::new(|| hidden_objects(state, epoch, kind));
    read_rows(db, epoch, kind, "ciphertext", Some(range), |row| {
        let route = row.get::<_, Option<String>>(4)?;
        entry(
            row,
            &hidden,
            &hex::encode(row.get::<_, Vec<u8>>(3)?),
            route.as_deref(),
        )
    })
}
