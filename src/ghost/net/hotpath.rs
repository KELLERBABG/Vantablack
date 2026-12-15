//! False-sharing-safe counters for the packet path.
//!
//! Two atomics that different threads update land in one 64-byte cache line by
//! default. Every write then invalidates the other core's copy, so two
//! independent counters cost each other a cache miss per tick. [`CacheLine`]
//! gives one value a line of its own, and [`PaddedCounter`] is the counter built
//! on it.
//!
//! The size is fixed at 64 bytes, which is the line size of x86-64 and of the
//! common ARM cores. It is a lower bound on some server chips (128-byte
//! prefetch pairs), never an under-alignment that would let two values share.

use std::collections::HashMap;
use std::hash::Hash;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};

/// Size of the padding, in bytes.
pub const CACHE_LINE_BYTES: usize = 64;

/// One value, aligned and padded to a full cache line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CacheLine<T>(T);

impl<T> CacheLine<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    pub fn get(&self) -> &T {
        &self.0
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for CacheLine<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for CacheLine<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// A monotonic counter that owns a cache line.
///
/// Used where two counters on one struct are written from different threads, or
/// where the control plane reads a value the packet path keeps updating.
#[derive(Debug, Default)]
pub struct PaddedCounter(CacheLine<AtomicU64>);

impl PaddedCounter {
    pub const fn new(value: u64) -> Self {
        Self(CacheLine::new(AtomicU64::new(value)))
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub fn add(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    /// Adds and returns the previous value, like [`AtomicU64::fetch_add`].
    pub fn fetch_add(&self, value: u64) -> u64 {
        self.0.fetch_add(value, Ordering::Relaxed)
    }
}

/// Bounded per-thread read-through cache for hot-path session lookups (B4).
///
/// Each worker thread keeps its own small cache keyed by peer identifier or
/// session hash, avoiding shared-map contention on every packet. Any change to
/// `epoch` (e.g. session eviction or key rotation) drops stale entries in O(1).
pub struct LocalSessionCache<K, V> {
    epoch: u64,
    cap: usize,
    entries: HashMap<K, V>,
}

impl<K: Eq + Hash + Clone, V: Clone> LocalSessionCache<K, V> {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            epoch: 0,
            cap,
            entries: HashMap::with_capacity(cap),
        }
    }

    /// Returns a cached clone if `epoch` matches, otherwise calls `loader` and
    /// caches `Some(v)`.
    pub fn get_or_load<F>(&mut self, epoch: u64, key: &K, loader: F) -> Option<V>
    where
        F: FnOnce(&K) -> Option<V>,
    {
        self.prepare(epoch);
        if let Some(hit) = self.entries.get(key) {
            return Some(hit.clone());
        }
        let val = loader(key)?;
        self.insert_capped(key.clone(), val.clone());
        Some(val)
    }

    fn prepare(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.entries.clear();
            self.epoch = epoch;
        }
    }

    fn insert_capped(&mut self, key: K, val: V) {
        if self.entries.len() >= self.cap {
            if let Some(evict) = self.entries.keys().next().cloned() {
                self.entries.remove(&evict);
            }
        }
        self.entries.insert(key, val);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<V: Clone> LocalSessionCache<String, V> {
    /// Borrowed-key variant for hot paths: a cache hit does not allocate a
    /// `String` for the key. The key is only owned on a miss, when the value is
    /// inserted.
    pub fn get_or_load_str<F>(&mut self, epoch: u64, key: &str, loader: F) -> Option<V>
    where
        F: FnOnce(&str) -> Option<V>,
    {
        self.prepare(epoch);
        if let Some(hit) = self.entries.get(key) {
            return Some(hit.clone());
        }
        let val = loader(key)?;
        self.insert_capped(key.to_owned(), val.clone());
        Some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cache_line_value_is_exactly_one_line() {
        assert_eq!(std::mem::size_of::<CacheLine<u64>>(), CACHE_LINE_BYTES);
        assert_eq!(std::mem::align_of::<CacheLine<u64>>(), CACHE_LINE_BYTES);
        assert_eq!(std::mem::size_of::<PaddedCounter>(), CACHE_LINE_BYTES);
        assert_eq!(std::mem::align_of::<PaddedCounter>(), CACHE_LINE_BYTES);
    }

    #[test]
    fn two_counters_never_share_a_cache_line() {
        #[derive(Default)]
        struct Two {
            first: PaddedCounter,
            second: PaddedCounter,
            third: PaddedCounter,
        }

        let two = Two::default();
        let first = &two.first as *const PaddedCounter as usize;
        let second = &two.second as *const PaddedCounter as usize;
        let third = &two.third as *const PaddedCounter as usize;

        // Adjacent fields are one line apart, so no line holds two counters.
        assert_eq!(second - first, CACHE_LINE_BYTES);
        assert_eq!(third - second, CACHE_LINE_BYTES);
        assert_ne!(first / CACHE_LINE_BYTES, second / CACHE_LINE_BYTES);
        assert_ne!(second / CACHE_LINE_BYTES, third / CACHE_LINE_BYTES);
    }

    #[test]
    fn concurrent_updates_sum_exactly() {
        const THREADS: u64 = 4;
        const PER_THREAD: u64 = 10_000;

        let counter = PaddedCounter::new(0);
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..PER_THREAD {
                        counter.add(1);
                    }
                });
            }
        });

        assert_eq!(counter.get(), THREADS * PER_THREAD);
    }

    #[test]
    fn set_and_fetch_add_keep_their_order() {
        let counter = PaddedCounter::new(0);
        assert_eq!(counter.fetch_add(5), 0);
        assert_eq!(counter.fetch_add(2), 5);
        counter.set(40);
        assert_eq!(counter.get(), 40);
    }

    #[test]
    fn local_session_cache_hits_and_invalidates_on_epoch_change() {
        let mut cache: LocalSessionCache<u32, String> = LocalSessionCache::new(4);
        let mut loads = 0usize;

        let first = cache.get_or_load(1, &7, |_| {
            loads = loads.saturating_add(1);
            Some("sess-a".to_string())
        });
        assert_eq!(first.as_deref(), Some("sess-a"));
        assert_eq!(loads, 1);

        let second = cache.get_or_load(1, &7, |_| {
            loads = loads.saturating_add(1);
            Some("should-not-run".to_string())
        });
        assert_eq!(second.as_deref(), Some("sess-a"));
        assert_eq!(loads, 1);

        let rotated = cache.get_or_load(2, &7, |_| {
            loads = loads.saturating_add(1);
            Some("sess-b".to_string())
        });
        assert_eq!(rotated.as_deref(), Some("sess-b"));
        assert_eq!(loads, 2);
    }

    #[test]
    fn local_session_cache_respects_capacity_bound() {
        let mut cache: LocalSessionCache<u32, u32> = LocalSessionCache::new(2);
        for k in 0..5u32 {
            assert_eq!(cache.get_or_load(1, &k, |id| Some(*id)), Some(k));
        }
        assert!(cache.len() <= 2);
    }

    #[test]
    fn local_session_cache_str_lookup_hits_and_misses_without_stale_values() {
        let mut cache: LocalSessionCache<String, u32> = LocalSessionCache::new(1);
        let mut loads = 0usize;
        let hit = cache.get_or_load_str(7, "peer-a", |_| {
            loads += 1;
            Some(1)
        });
        assert_eq!(hit, Some(1));
        let again = cache.get_or_load_str(7, "peer-a", |_| {
            loads += 1;
            Some(99)
        });
        assert_eq!(again, Some(1), "a hit returns the cached value");
        assert_eq!(loads, 1, "a hit does not call the loader");

        // Capacity 1: loading a second key evicts the first.
        assert_eq!(
            cache.get_or_load_str(7, "peer-b", |_| {
                loads += 1;
                Some(2)
            }),
            Some(2)
        );
        let reloaded = cache.get_or_load_str(7, "peer-a", |_| {
            loads += 1;
            Some(3)
        });
        assert_eq!(reloaded, Some(3), "an evicted entry is loaded again");
        assert_eq!(loads, 3);
    }

    #[test]
    fn local_session_cache_miss_is_not_cached() {
        let mut cache: LocalSessionCache<String, u32> = LocalSessionCache::new(4);
        let mut loads = 0usize;
        for _ in 0..2 {
            let miss = cache.get_or_load_str(1, "absent", |_| {
                loads += 1;
                None
            });
            assert_eq!(miss, None);
        }
        assert_eq!(loads, 2, "a miss is asked again on the next lookup");
        assert!(cache.is_empty());
    }

    #[test]
    fn local_session_cache_generation_change_drops_evicted_entries() {
        let mut cache: LocalSessionCache<String, u32> = LocalSessionCache::new(4);
        assert_eq!(cache.get_or_load_str(1, "peer", |_| Some(10)), Some(10));
        assert_eq!(cache.get_or_load_str(2, "peer", |_| Some(20)), Some(20));
        assert_eq!(cache.len(), 1, "one live generation at a time");
        assert_eq!(cache.get_or_load_str(2, "peer", |_| Some(30)), Some(20));
        assert_eq!(cache.get_or_load_str(3, "peer", |_| Some(40)), Some(40));
    }
}
