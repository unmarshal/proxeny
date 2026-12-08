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
                let pages = cached_pages(db, rt, epoch)?;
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
        Ok(self.wrap_bitmap_with_page_count(epoch, credential)?.0)
    }

    pub fn wrap_bitmap_with_page_count(
        &self,
        epoch: Epoch,
        credential: CallerCredential<'_>,
    ) -> Result<(Vec<u8>, usize)> {
        self.lock()
            .pre_gate_read(epoch, PowScope::WrapsFetch, credential, |db, rt, _| {
                let page_count = cached_pages(db, rt, epoch)?.len();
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
                Ok((bytes.len() as u64, (bytes, page_count)))
            })
    }
}

fn cached_pages<'a>(
    db: &Connection,
    rt: &'a NodeRuntime,
    epoch: Epoch,
) -> Result<std::cell::Ref<'a, PackedPages>> {
    if rt.image.state.epoch(epoch).is_none() {
        return Err(Rejection::new(404, "Unknown epoch").into());
    }
    let mut cache = rt.wrap_pages.borrow_mut();
    if let std::collections::btree_map::Entry::Vacant(entry) = cache.entry(epoch) {
        entry.insert(load_pages(db, epoch)?);
    }
    drop(cache);
    Ok(std::cell::Ref::map(rt.wrap_pages.borrow(), |cache| {
        &cache[&epoch]
    }))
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
