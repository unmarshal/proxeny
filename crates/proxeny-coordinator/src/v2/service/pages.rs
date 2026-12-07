use super::*;
use content::ContentKind;
use proxeny_core::v2::{
    payloads::{WRAP_PAGE_BYTES, pack_padded_json_page, padded_json_page_ranges},
    pow::{CallerCredential, PowScope},
};
use std::{
    collections::BTreeMap,
    ops::Range,
    sync::{LazyLock, OnceLock},
};

const MAX_CACHED_LAYOUTS: usize = 64;
const MAX_CACHED_PAGES: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Collection {
    Content(ContentKind),
    MigrationWraps,
}

type EncodedPage = Arc<OnceLock<std::result::Result<Arc<[u8]>, Rejection>>>;

// All empty collections share the same immutable wire representation.
static EMPTY_PAGE: LazyLock<std::result::Result<Arc<[u8]>, Rejection>> =
    LazyLock::new(|| pack_padded_json_page::<Value>(0, 1, &[]).map(Arc::from));

struct CachedLayout {
    ranges: Arc<[Range<usize>]>,
    as_of: u64,
    expires_at: Option<u64>,
    last_used: u64,
}

struct CachedPage {
    encoded: EncodedPage,
    as_of: u64,
    expires_at: Option<u64>,
    last_used: u64,
}

#[derive(Default)]
pub(super) struct PageCache {
    tick: u64,
    layouts: BTreeMap<(Epoch, Collection), CachedLayout>,
    pages: BTreeMap<(Epoch, Collection, usize), CachedPage>,
}

struct SelectedPage {
    range: Range<usize>,
    total_pages: usize,
    as_of: u64,
    expires_at: Option<u64>,
    now: u64,
}

fn is_current(as_of: u64, expires_at: Option<u64>, now: u64) -> bool {
    expires_at.is_none_or(|end| as_of <= now && now < end)
}

fn evict_lru<K: Clone + Ord, V>(
    map: &mut BTreeMap<K, V>,
    max: usize,
    last_used: impl Fn(&V) -> u64,
) {
    if map.len() < max {
        return;
    }
    if let Some(oldest) = map
        .iter()
        .min_by_key(|(_, entry)| last_used(entry))
        .map(|(key, _)| key.clone())
    {
        map.remove(&oldest);
    }
}

impl PageCache {
    const fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    pub(super) fn invalidate(&mut self, epoch: Epoch, collection: Collection) {
        self.layouts.remove(&(epoch, collection));
        self.pages
            .retain(|(e, c, _), _| !(*e == epoch && *c == collection));
    }

    pub(super) fn retain_migration_wraps(&mut self) {
        self.layouts
            .retain(|(_, collection), _| matches!(collection, Collection::MigrationWraps));
        self.pages
            .retain(|(_, collection, _), _| matches!(collection, Collection::MigrationWraps));
    }

    pub(super) fn discard_expired(&mut self, now: u64) {
        self.layouts
            .retain(|_, entry| entry.expires_at.is_none_or(|end| now < end));
        self.pages
            .retain(|_, entry| entry.expires_at.is_none_or(|end| now < end));
    }

    fn page_cell(
        &mut self,
        key: (Epoch, Collection, usize),
        as_of: u64,
        expires_at: Option<u64>,
        now: u64,
    ) -> EncodedPage {
        let stamp = self.next_tick();
        if let Some(entry) = self
            .pages
            .get_mut(&key)
            .filter(|entry| is_current(entry.as_of, entry.expires_at, now))
        {
            entry.last_used = stamp;
            return Arc::clone(&entry.encoded);
        }
        self.pages.remove(&key);
        evict_lru(&mut self.pages, MAX_CACHED_PAGES, |entry| entry.last_used);
        let encoded = EncodedPage::default();
        self.pages.insert(
            key,
            CachedPage {
                encoded: Arc::clone(&encoded),
                as_of,
                expires_at,
                last_used: stamp,
            },
        );
        encoded
    }

    #[cfg(test)]
    pub(super) fn cached_counts(&self) -> (usize, usize) {
        (self.layouts.len(), self.pages.len())
    }
}

impl NodeRuntime {
    pub(super) fn discard_expired_pages(&self, now: u64) {
        self.bulk_pages.borrow_mut().discard_expired(now);
    }

    fn select_page(
        &self,
        epoch: Epoch,
        collection: Collection,
        page: usize,
        now: u64,
    ) -> Result<Option<SelectedPage>> {
        let key = (epoch, collection);
        let mut cache = self.bulk_pages.borrow_mut();
        let stamp = cache.next_tick();
        let existing = cache
            .layouts
            .get_mut(&key)
            .filter(|entry| is_current(entry.as_of, entry.expires_at, now))
            .map(|entry| {
                entry.last_used = stamp;
                (Arc::clone(&entry.ranges), entry.as_of, entry.expires_at)
            });
        let (ranges, as_of, expires_at) = match existing {
            Some(hit) => hit,
            None => {
                cache.layouts.remove(&key);
                drop(cache);
                let (lengths, expires_at) = match collection {
                    Collection::Content(kind) => (
                        content::item_lengths(&self.db, &self.image.state, epoch, kind)?,
                        None,
                    ),
                    Collection::MigrationWraps => {
                        admissions::migration_lengths(&self.db, epoch, now)?
                    }
                };
                // Arbitrary epoch selectors must not allocate permanent cache entries.
                if lengths.is_empty() {
                    if page >= 1 {
                        return Err(Rejection::new(404, "Missing page").into());
                    }
                    return Ok(None);
                }
                let ranges: Arc<[Range<usize>]> = padded_json_page_ranges(&lengths)?.into();
                let mut cache = self.bulk_pages.borrow_mut();
                evict_lru(&mut cache.layouts, MAX_CACHED_LAYOUTS, |entry| {
                    entry.last_used
                });
                cache.layouts.insert(
                    key,
                    CachedLayout {
                        ranges: Arc::clone(&ranges),
                        as_of: now,
                        expires_at,
                        last_used: stamp,
                    },
                );
                (ranges, now, expires_at)
            }
        };
        let range = ranges
            .get(page)
            .cloned()
            .ok_or_else(|| Rejection::new(404, "Missing page"))?;
        Ok(Some(SelectedPage {
            range,
            total_pages: ranges.len(),
            as_of,
            expires_at,
            now,
        }))
    }
}

impl V2Node {
    pub(super) fn bulk_page(
        &self,
        epoch: Epoch,
        collection: Collection,
        page: usize,
        credential: CallerCredential<'_>,
    ) -> Result<Arc<[u8]>> {
        let scope = match collection {
            Collection::Content(_) => PowScope::ReadFetch,
            Collection::MigrationWraps => PowScope::MigrationWrapsFetch,
        };
        let mut rt = self.lock();
        let selected = rt.pre_gate_read(epoch, scope, credential, |_, rt, now| {
            let selected = rt.select_page(epoch, collection, page, now)?;
            Ok((WRAP_PAGE_BYTES as u64, selected))
        })?;
        let Some(selected) = selected else {
            drop(rt);
            return selected_page(&EMPTY_PAGE);
        };
        let encoded = rt.bulk_pages.borrow_mut().page_cell(
            (epoch, collection, page),
            selected.as_of,
            selected.expires_at,
            selected.now,
        );
        if let Some(bytes) = encoded.get() {
            drop(rt);
            return selected_page(bytes);
        }
        let items = match collection {
            Collection::Content(kind) => content::entries_range(
                &rt.db,
                &rt.image.state,
                epoch,
                kind,
                selected.range.clone(),
            )?,
            Collection::MigrationWraps => admissions::migration_entries_range(
                &rt.db,
                epoch,
                selected.now,
                selected.range.clone(),
            )?,
        };
        drop(rt);
        // Each invalidation detaches the old cell. An in-flight reader can only
        // publish to its own snapshot, and concurrent readers pack this page just once.
        let result = encoded.get_or_init(|| {
            pack_padded_json_page(page, selected.total_pages, &items).map(Arc::from)
        });
        selected_page(result)
    }
}

fn selected_page(result: &std::result::Result<Arc<[u8]>, Rejection>) -> Result<Arc<[u8]>> {
    result
        .as_ref()
        .map(Arc::clone)
        .map_err(|err| Rejection::new(err.status, err.message).into())
}
