use super::*;

impl V2Node {
    pub fn get_wrap_page(
        &self,
        epoch: Epoch,
        page_index: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<u8>> {
        Ok(self.wrap_page(epoch, page_index, credential)?.to_vec())
    }

    pub(in crate::v2) fn wrap_page(
        &self,
        epoch: Epoch,
        page_index: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Arc<[u8]>> {
        self.lock()
            .pre_gate_read(epoch, PowScope::WrapsFetch, credential, |db, rt, _| {
                if rt.image.state.epoch(epoch).is_none() {
                    return Err(Rejection::new(404, "Unknown epoch").into());
                }
                let mut cache = rt.wrap_pages.borrow_mut();
                let pages = match cache.entry(epoch) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(load_pages(db, epoch)?)
                    }
                };
                let bytes = pages
                    .get(page_index)
                    .ok_or(Rejection::new(404, "Missing wrap page"))?;
                Ok((bytes.len() as u64, Arc::clone(bytes)))
            })
    }

    pub fn get_wrap_bitmap(
        &self,
        epoch: Epoch,
        credential: CallerCredential<'_>,
    ) -> Result<Vec<u8>> {
        self.lock()
            .pre_gate_read(epoch, PowScope::WrapsFetch, credential, |db, rt, _| {
                let state = &rt.image.state;
                let mut stmt = db.prepare("SELECT claim_seq FROM v2_wraps WHERE epoch=?")?;
                let slots = stmt
                    .query_map([epoch.get()], |r| Ok(LogSeq::new(r.get(0)?)))?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                let bytes = payloads::pack_padded_bitmap_bucket(
                    epoch,
                    &audit::compute_wrap_bitmap(state, epoch, &slots),
                    state.slot0_claims(epoch).len(),
                )
                .map_err(|_| ServiceError::Inconsistent("Bitmap exceeds supported capacity"))?;
                Ok((bytes.len() as u64, bytes))
            })
    }
}

fn load_pages(db: &Connection, epoch: Epoch) -> Result<PackedPages> {
    let mut stmt = db.prepare(&format!("{RECORDS} WHERE epoch=? ORDER BY claim_seq"))?;
    let mut rows = stmt.query([epoch.get()])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(checked_record(row)?);
    }
    Ok(payloads::pack_padded_wrap_pages(epoch, &records)?
        .into_iter()
        .map(Arc::from)
        .collect())
}
