//! B4.1 — the shared session table and its change generation.
//!
//! The packet path reads the session map on every inbound and outbound frame.
//! A per-thread read-through cache ([`crate::ghost::net::hotpath::LocalSessionCache`])
//! removes the shared-map lookup from the hot path; this table makes that cache
//! safe. Every mutation holds `mutation_lock`, bumps `generation` to an odd
//! value before changing the map and bumps it again to the next even value
//! afterwards. A reader that saw an odd generation, or a different generation
//! after its lookup, retries instead of trusting a possibly stale cached handle.
//!
//! Values are `Arc<Session>` so a cache hit is a reference-count bump, not a
//! copy of the session. Epoch rotation and ratchet steps mutate the same
//! `Session`, so a cached handle always sees the current epoch; only a removed
//! or replaced session can be stale, and that is exactly what the generation
//! invalidates.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dashmap::iter::Iter;
use dashmap::DashMap;
use parking_lot::Mutex;

use super::Session;

/// Process-wide unique table id, so two nodes on one thread never share
/// thread-local cache entries even when both start at generation zero.
static NEXT_TABLE_ID: AtomicU64 = AtomicU64::new(1);

/// Map of peer fingerprint to shared session, with a change generation.
pub struct SessionTable {
    map: DashMap<String, Arc<Session>>,
    id: u64,
    generation: AtomicU64,
    mutation_lock: Mutex<()>,
}

impl SessionTable {
    pub fn new() -> Self {
        Self {
            map: DashMap::new(),
            id: NEXT_TABLE_ID.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
            mutation_lock: Mutex::new(()),
        }
    }

    /// Identifies this table across thread-local caches.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Stable (even) when no mutation is in progress, odd while one holds the
    /// mutation lock and edits the map. Advances on every add, replace, remove,
    /// clear or retain-eviction.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Installs a session, replacing any previous one for `key`.
    pub fn insert(&self, key: String, session: Session) -> Option<Arc<Session>> {
        let _guard = self.mutation_lock.lock();
        let _bracket = MutationBracket::begin(&self.generation);
        self.map.insert(key, Arc::new(session))
    }

    /// Looks up a session and returns a shared handle.
    pub fn get(&self, key: &str) -> Option<Arc<Session>> {
        self.map.get(key).map(|entry| Arc::clone(entry.value()))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    /// Removes a session. Returns the removed handle, if there was one.
    pub fn remove(&self, key: &str) -> Option<Arc<Session>> {
        let _guard = self.mutation_lock.lock();
        if !self.map.contains_key(key) {
            return None;
        }
        let _bracket = MutationBracket::begin(&self.generation);
        self.map.remove(key).map(|(_, session)| session)
    }

    pub fn clear(&self) {
        let _guard = self.mutation_lock.lock();
        let _bracket = MutationBracket::begin(&self.generation);
        self.map.clear();
    }

    /// Keeps only the entries for which `f` returns true; brackets the
    /// generation only when at least one entry is evicted.
    pub fn retain<F>(&self, mut f: F)
    where
        F: FnMut(&String, &mut Arc<Session>) -> bool,
    {
        let _guard = self.mutation_lock.lock();
        let generation = &self.generation;
        let mut bracket: Option<MutationBracket<'_>> = None;
        self.map.retain(|key, session| {
            let keep = f(key, session);
            if !keep && bracket.is_none() {
                bracket = Some(MutationBracket::begin(generation));
            }
            keep
        });
        drop(bracket);
    }

    pub fn iter(&self) -> Iter<'_, String, Arc<Session>> {
        self.map.iter()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Bumps the generation to odd on creation and back to even on drop, even if
/// the mutation unwinds, so readers never keep waiting on a leaked odd value.
struct MutationBracket<'a> {
    generation: &'a AtomicU64,
}

impl<'a> MutationBracket<'a> {
    fn begin(generation: &'a AtomicU64) -> Self {
        generation.fetch_add(1, Ordering::SeqCst);
        Self { generation }
    }
}

impl Drop for MutationBracket<'_> {
    fn drop(&mut self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(byte: u8) -> Session {
        Session::new([byte; 32], format!("peer-{byte:02x}"))
    }

    #[test]
    fn a_hit_returns_the_same_shared_session_and_does_not_bump() {
        let table = SessionTable::new();
        table.insert("peer".to_string(), session(1));
        let generation = table.generation();
        let first = table.get("peer").expect("inserted");
        let second = table.get("peer").expect("inserted");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(table.generation(), generation, "reads never invalidate");
        assert_eq!(table.generation() & 1, 0, "idle generation is even");
    }

    #[test]
    fn replacing_a_session_bumps_the_generation_and_changes_the_handle() {
        let table = SessionTable::new();
        table.insert("peer".to_string(), session(1));
        let old = table.get("peer").expect("inserted");
        let before = table.generation();
        table.insert("peer".to_string(), session(2));
        let new = table.get("peer").expect("inserted");
        assert!(table.generation() > before);
        assert!(
            !Arc::ptr_eq(&old, &new),
            "a replaced session is a new handle"
        );
        assert_eq!(new.master_key, [2u8; 32]);
    }

    #[test]
    fn removing_a_session_bumps_the_generation_and_misses_afterwards() {
        let table = SessionTable::new();
        table.insert("peer".to_string(), session(1));
        let before = table.generation();
        assert!(table.remove("peer").is_some());
        assert!(table.generation() > before);
        assert_eq!(table.generation() & 1, 0, "a finished remove is even");
        assert!(table.get("peer").is_none());
        let after_remove = table.generation();
        assert!(table.remove("peer").is_none());
        assert_eq!(
            table.generation(),
            after_remove,
            "a no-op remove is not a change"
        );
    }

    #[test]
    fn retain_eviction_bumps_the_generation_only_when_something_leaves() {
        let table = SessionTable::new();
        table.insert("keep".to_string(), session(1));
        table.insert("drop".to_string(), session(2));
        let before = table.generation();
        table.retain(|key, _| key == "keep");
        assert!(table.generation() > before);
        assert_eq!(table.generation() & 1, 0);
        assert!(table.get("keep").is_some());
        assert!(table.get("drop").is_none());

        let stable = table.generation();
        table.retain(|_, _| true);
        assert_eq!(table.generation(), stable);
    }

    #[test]
    fn clear_bumps_the_generation() {
        let table = SessionTable::new();
        table.insert("peer".to_string(), session(1));
        let before = table.generation();
        table.clear();
        assert!(table.is_empty());
        assert!(table.generation() > before);
        assert_eq!(table.generation() & 1, 0);
    }

    #[test]
    fn every_table_gets_its_own_id() {
        let first = SessionTable::new();
        let second = SessionTable::new();
        assert_ne!(first.id(), second.id());
    }

    #[test]
    fn concurrent_mutations_leave_an_even_generation() {
        let table = Arc::new(SessionTable::new());
        let mut handles = Vec::new();
        for worker in 0..4u8 {
            let table = Arc::clone(&table);
            handles.push(std::thread::spawn(move || {
                for step in 0..100u8 {
                    let key = format!("peer-{worker}-{step}");
                    table.insert(key.clone(), session(worker));
                    let _ = table.remove(&key);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker joins");
        }
        assert_eq!(table.generation() & 1, 0);
        assert!(table.is_empty());
    }
}
