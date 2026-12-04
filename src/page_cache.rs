//! Scanned documents kept for `offset` reads, so paging through a long page
//! skips the re-fetch, re-parse and re-scan of the whole document.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::classify;

const TTL: Duration = Duration::from_secs(600);
const MAX_ENTRIES: usize = 16;
// Every Claude session runs its own server, so idle retention multiplies
const MAX_BYTES: usize = 8 << 20;

/// A fetched document after extraction and a full scan, before windowing.
pub struct ScannedPage {
    pub output: String,
    pub result: classify::result::Result,
    pub final_url: String,
    pub status_code: u16,
    pub content_type: String,
    pub bytes: usize,
    pub truncated: bool,
}

/// What makes two calls render and scan the same document under the same
/// config. Exact header match: a case variant only costs a refetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageKey {
    generation: u64,
    url: String,
    raw: bool,
    headers: Vec<(String, String)>,
}

impl PageKey {
    pub fn new(generation: u64, url: &str, raw: bool, headers: &HashMap<String, String>) -> Self {
        let mut headers: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        headers.sort();
        PageKey {
            generation,
            url: url.to_string(),
            raw,
            headers,
        }
    }
}

struct Entry {
    key: PageKey,
    stored: Instant,
    page: Arc<ScannedPage>,
}

#[derive(Default)]
pub struct PageCache {
    entries: Mutex<VecDeque<Entry>>,
}

impl PageCache {
    pub fn get(&self, key: &PageKey, now: Instant) -> Option<Arc<ScannedPage>> {
        let entries = self.entries.lock().unwrap();
        entries
            .iter()
            .find(|e| e.key == *key && now.duration_since(e.stored) < TTL)
            .map(|e| Arc::clone(&e.page))
    }

    /// Insert, then drop expired entries and the oldest until both caps hold.
    pub fn put(&self, key: PageKey, page: Arc<ScannedPage>, now: Instant) {
        if page.output.len() > MAX_BYTES {
            return;
        }
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|e| e.key != key && now.duration_since(e.stored) < TTL);
        entries.push_back(Entry {
            key,
            stored: now,
            page,
        });
        let mut bytes: usize = entries.iter().map(|e| e.page.output.len()).sum();
        while entries.len() > MAX_ENTRIES || bytes > MAX_BYTES {
            bytes -= entries.pop_front().map_or(0, |e| e.page.output.len());
        }
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(output: &str) -> Arc<ScannedPage> {
        Arc::new(ScannedPage {
            output: output.to_string(),
            result: classify::result::Result::parse_budget_block(),
            final_url: String::new(),
            status_code: 200,
            content_type: "text/html".into(),
            bytes: output.len(),
            truncated: false,
        })
    }

    fn key(url: &str) -> PageKey {
        PageKey::new(0, url, false, &HashMap::new())
    }

    #[test]
    fn test_hit_until_ttl() {
        let cache = PageCache::default();
        let now = Instant::now();
        cache.put(key("https://a/"), page("doc"), now);
        let hit = cache.get(&key("https://a/"), now + Duration::from_secs(599));
        assert_eq!(hit.unwrap().output, "doc");
        assert!(cache.get(&key("https://a/"), now + TTL).is_none());
    }

    #[test]
    fn test_key_covers_generation_raw_and_headers() {
        let cache = PageCache::default();
        let now = Instant::now();
        let h = HashMap::from([("Accept".to_string(), "text/plain".to_string())]);
        cache.put(PageKey::new(0, "https://a/", false, &h), page("doc"), now);
        assert!(
            cache
                .get(&PageKey::new(0, "https://a/", false, &h), now)
                .is_some()
        );
        for other in [
            key("https://a/"),
            PageKey::new(0, "https://a/", true, &h),
            PageKey::new(1, "https://a/", false, &h),
        ] {
            assert!(cache.get(&other, now).is_none(), "{other:?}");
        }
    }

    #[test]
    fn test_entry_cap_evicts_oldest() {
        let cache = PageCache::default();
        let now = Instant::now();
        for i in 0..=MAX_ENTRIES {
            cache.put(key(&format!("https://a/{i}")), page("doc"), now);
        }
        assert!(cache.get(&key("https://a/0"), now).is_none());
        assert!(cache.get(&key("https://a/1"), now).is_some());
        assert!(
            cache
                .get(&key(&format!("https://a/{MAX_ENTRIES}")), now)
                .is_some()
        );
    }

    #[test]
    fn test_byte_cap_evicts_oldest_and_skips_oversize() {
        let cache = PageCache::default();
        let now = Instant::now();
        let half = "x".repeat(MAX_BYTES / 2 + 1);
        cache.put(key("https://a/1"), page(&half), now);
        cache.put(key("https://a/2"), page(&half), now);
        assert!(cache.get(&key("https://a/1"), now).is_none());
        assert!(cache.get(&key("https://a/2"), now).is_some());

        cache.put(key("https://a/3"), page(&"x".repeat(MAX_BYTES + 1)), now);
        assert!(cache.get(&key("https://a/3"), now).is_none());
        assert!(cache.get(&key("https://a/2"), now).is_some());
    }

    #[test]
    fn test_put_replaces_and_clear_empties() {
        let cache = PageCache::default();
        let now = Instant::now();
        cache.put(key("https://a/"), page("old"), now);
        cache.put(key("https://a/"), page("new"), now);
        assert_eq!(cache.get(&key("https://a/"), now).unwrap().output, "new");
        cache.clear();
        assert!(cache.get(&key("https://a/"), now).is_none());
    }
}
