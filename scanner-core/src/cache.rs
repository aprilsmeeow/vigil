//! Small process-wide caches so repeated UI requests don't redo expensive work.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Identity of a file's contents for cache invalidation: (path, size, mtime).
pub type FileStamp = (PathBuf, u64, Option<SystemTime>);

pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((path.to_path_buf(), m.len(), m.modified().ok()))
}

/// Holds one shared value and rebuilds it only when its key changes.
pub struct KeyedCache<K, V> {
    slot: Mutex<Option<(K, Arc<V>)>>,
}

impl<K: PartialEq, V> KeyedCache<K, V> {
    pub const fn new() -> Self {
        Self { slot: Mutex::new(None) }
    }

    pub fn get_or_load(&self, key: K, load: impl FnOnce() -> V) -> Arc<V> {
        // Held while loading so concurrent callers share a single load.
        let mut slot = lock(&self.slot);
        if let Some((k, v)) = slot.as_ref() {
            if *k == key {
                return Arc::clone(v);
            }
        }
        let v = Arc::new(load());
        *slot = Some((key, Arc::clone(&v)));
        v
    }

    pub fn clear(&self) {
        *lock(&self.slot) = None;
    }
}

impl<K: PartialEq, V> Default for KeyedCache<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

struct TtlState<V> {
    value: Option<(Instant, V)>,
    refreshing: bool,
    generation: u64,
}

/// Time-limited cache for one value. Concurrent cold loads are coalesced.
pub struct TtlCache<V> {
    ttl: Duration,
    state: Mutex<TtlState<V>>,
    load_lock: Mutex<()>,
}

impl<V: Clone + Send + 'static> TtlCache<V> {
    pub const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(TtlState { value: None, refreshing: false, generation: 0 }),
            load_lock: Mutex::new(()),
        }
    }

    fn fresh(&self) -> Option<V> {
        let s = lock(&self.state);
        match &s.value {
            Some((at, v)) if at.elapsed() < self.ttl => Some(v.clone()),
            _ => None,
        }
    }

    fn load(&self, load: impl FnOnce() -> V) -> V {
        let generation = lock(&self.state).generation;
        let v = load();
        let mut s = lock(&self.state);
        s.refreshing = false;
        // Drop the result if the cache was invalidated while loading.
        if s.generation == generation {
            s.value = Some((Instant::now(), v.clone()));
        }
        v
    }

    /// Cached value if fresh, otherwise load synchronously.
    pub fn get_or_load(&self, load: impl FnOnce() -> V) -> V {
        if let Some(v) = self.fresh() {
            return v;
        }
        let _g = lock(&self.load_lock);
        if let Some(v) = self.fresh() {
            return v;
        }
        self.load(load)
    }

    /// Always reload and store the result.
    pub fn refresh(&self, load: impl FnOnce() -> V) -> V {
        let _g = lock(&self.load_lock);
        self.load(load)
    }

    /// Store a value that was computed elsewhere.
    pub fn put(&self, v: V) {
        let mut s = lock(&self.state);
        s.generation += 1;
        s.value = Some((Instant::now(), v));
    }

    pub fn invalidate(&self) {
        let mut s = lock(&self.state);
        s.generation += 1;
        s.value = None;
    }

    /// Like get_or_load, but a stale value is returned immediately while a
    /// background thread refreshes it.
    pub fn get_stale_while_revalidate(&'static self, load: fn() -> V) -> V {
        {
            let mut s = lock(&self.state);
            if let Some((at, v)) = s.value.clone() {
                if at.elapsed() >= self.ttl && !s.refreshing {
                    s.refreshing = true;
                    std::thread::spawn(move || {
                        self.refresh(load);
                    });
                }
                return v;
            }
        }
        self.get_or_load(load)
    }
}

/// Bounded time-limited map cache.
pub struct TtlMap<V> {
    ttl: Duration,
    cap: usize,
    map: Mutex<Option<HashMap<String, (Instant, V)>>>,
}

impl<V: Clone> TtlMap<V> {
    pub const fn new(ttl: Duration, cap: usize) -> Self {
        Self { ttl, cap, map: Mutex::new(None) }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let g = lock(&self.map);
        let (at, v) = g.as_ref()?.get(key)?;
        (at.elapsed() < self.ttl).then(|| v.clone())
    }

    pub fn put(&self, key: String, v: V) {
        let mut g = lock(&self.map);
        let map = g.get_or_insert_with(HashMap::new);
        if map.len() >= self.cap {
            let ttl = self.ttl;
            map.retain(|_, (at, _)| at.elapsed() < ttl);
            if map.len() >= self.cap {
                map.clear();
            }
        }
        map.insert(key, (Instant::now(), v));
    }

    pub fn clear(&self) {
        *lock(&self.map) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn keyed_cache_reuses_until_key_changes() {
        let c: KeyedCache<u8, u8> = KeyedCache::new();
        let a = c.get_or_load(1, || 10);
        let b = c.get_or_load(1, || 99);
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(*c.get_or_load(2, || 20), 20);
    }

    #[test]
    fn ttl_cache_coalesces_and_invalidates() {
        let c = TtlCache::new(Duration::from_secs(60));
        assert_eq!(c.get_or_load(|| 1), 1);
        assert_eq!(c.get_or_load(|| 2), 1);
        assert_eq!(c.refresh(|| 3), 3);
        c.invalidate();
        assert_eq!(c.get_or_load(|| 4), 4);
    }

    #[test]
    fn stale_value_is_served_while_refreshing() {
        static N: AtomicUsize = AtomicUsize::new(0);
        static C: TtlCache<usize> = TtlCache::new(Duration::from_millis(0));
        fn load() -> usize {
            N.fetch_add(1, Ordering::SeqCst)
        }
        assert_eq!(C.get_stale_while_revalidate(load), 0);
        assert_eq!(C.get_stale_while_revalidate(load), 0);
        let start = Instant::now();
        while N.load(Ordering::SeqCst) < 2 && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(N.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn shared_databases_are_loaded_once() {
        let dir = tempfile::tempdir().unwrap();
        let a = crate::yara::YaraEngine::shared(&[]);
        let b = crate::yara::YaraEngine::shared(&[]);
        assert!(Arc::ptr_eq(&a, &b));
        let a = crate::hashes::MalwareHashDb::shared(Some(dir.path()));
        let b = crate::hashes::MalwareHashDb::shared(Some(dir.path()));
        assert!(Arc::ptr_eq(&a, &b));
    }
}
