//! B4.1 — per-thread read-through cache for session lookups on the packet path.
//!
//! `handle_pkt` and the ingress path look up the same few sessions for every
//! datagram. Looking them up in the shared `DashMap` means taking a shard read
//! guard for each frame; this cache turns a repeated lookup on the same thread
//! into a thread-local map read plus an `Arc` clone.
//!
//! Safety of the cache rests on three properties:
//!
//! * A cached value is an `Arc<Session>` shared with the table, so epoch
//!   rotation, ratchet steps and replay-window updates are visible through the
//!   cached handle immediately — it is never a stale copy of the session.
//! * A cache entry is only returned when the table generation was even before
//!   the lookup and unchanged afterwards. Mutations hold the table's mutation
//!   lock and bracket their generation update (odd while editing), so a removed
//!   or replaced session cannot be served from the cache.
//! * The thread-local cache also remembers the table id, so two nodes on the
//!   same thread never share entries even when both start at generation zero.
//!
//! The cache is also bounded (`CACHE_CAPACITY`) and evicts an entry when full.

use std::cell::RefCell;
use std::sync::Arc;

use vantablack::ghost::net::hotpath::LocalSessionCache;
use vantablack::ghost::session::{Session, SessionTable};
use vantablack::ghost::GhostNode;

/// Maximum entries kept per data-plane thread.
const CACHE_CAPACITY: usize = 64;

/// Attempts before a continuously mutating table falls back to a direct read.
const MAX_LOOKUP_ATTEMPTS: usize = 8;

struct ThreadCache {
    table_id: u64,
    inner: LocalSessionCache<String, Arc<Session>>,
}

impl ThreadCache {
    fn new() -> Self {
        Self {
            table_id: 0,
            inner: LocalSessionCache::new(CACHE_CAPACITY),
        }
    }
}

thread_local! {
    static SESSIONS: RefCell<ThreadCache> = RefCell::new(ThreadCache::new());
    #[cfg(test)]
    static LOADER_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn cache_lookup(
    table: &SessionTable,
    table_id: u64,
    generation: u64,
    peer_fp: &str,
) -> Option<Arc<Session>> {
    SESSIONS.with(|slot| {
        let mut cache = slot.borrow_mut();
        if cache.table_id != table_id {
            cache.inner.clear();
            cache.table_id = table_id;
        }
        cache.inner.get_or_load_str(generation, peer_fp, |key| {
            #[cfg(test)]
            LOADER_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
            table.get(key)
        })
    })
}

/// Returns the session for `peer_fp`, served from the calling thread's cache
/// when the table generation is stable and from the table on a miss.
pub(crate) fn cached_session(node: &GhostNode, peer_fp: &str) -> Option<Arc<Session>> {
    let table = node.sessions.as_ref();
    let table_id = table.id();
    for _ in 0..MAX_LOOKUP_ATTEMPTS {
        let generation = table.generation();
        if (generation & 1) != 0 {
            std::hint::spin_loop();
            continue;
        }
        let loaded = cache_lookup(table, table_id, generation, peer_fp);
        let after = table.generation();
        if generation == after && (after & 1) == 0 {
            return loaded;
        }
        std::hint::spin_loop();
    }
    // The table kept mutating for the whole retry window: take a direct read
    // instead of risking a stale cached handle.
    table.get(peer_fp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::test_support;

    fn loads() -> u64 {
        LOADER_CALLS.with(|calls| calls.get())
    }

    #[tokio::test]
    async fn a_session_is_loaded_once_and_then_served_from_the_thread_cache() {
        let node = test_support::ghost_node().await;
        node.sessions.insert(
            "peer-cache-hit".to_string(),
            Session::new([0x11; 32], "peer-cache-hit".to_string()),
        );
        let before = loads();

        let first = cached_session(&node, "peer-cache-hit").expect("session after insert");
        let second = cached_session(&node, "peer-cache-hit").expect("session on cache hit");
        assert!(Arc::ptr_eq(&first, &second), "the cached handle is shared");
        assert_eq!(
            loads(),
            before.saturating_add(1),
            "the second lookup is a hit"
        );
    }

    #[tokio::test]
    async fn removing_or_replacing_a_session_invalidates_the_thread_cache() {
        let node = test_support::ghost_node().await;
        node.sessions.insert(
            "peer-cache-evict".to_string(),
            Session::new([0x22; 32], "peer-cache-evict".to_string()),
        );
        let old = cached_session(&node, "peer-cache-evict").expect("first session");

        assert!(node.sessions.remove("peer-cache-evict").is_some());
        assert!(
            cached_session(&node, "peer-cache-evict").is_none(),
            "an evicted session must not be served from the cache"
        );

        node.sessions.insert(
            "peer-cache-evict".to_string(),
            Session::new([0x33; 32], "peer-cache-evict".to_string()),
        );
        let new = cached_session(&node, "peer-cache-evict").expect("replacement session");
        assert!(
            !Arc::ptr_eq(&old, &new),
            "a replaced session must be a new handle, not the stale one"
        );
        assert_eq!(new.master_key, [0x33; 32]);
    }

    #[tokio::test]
    async fn an_unknown_peer_falls_back_to_the_table_and_misses() {
        let node = test_support::ghost_node().await;
        assert!(cached_session(&node, "peer-nobody").is_none());
        node.sessions.insert(
            "peer-nobody".to_string(),
            Session::new([0x44; 32], "peer-nobody".to_string()),
        );
        assert!(cached_session(&node, "peer-nobody").is_some());
    }

    #[tokio::test]
    async fn two_nodes_on_one_thread_do_not_share_cache_entries() {
        let first = test_support::ghost_node().await;
        let second = test_support::ghost_node().await;
        assert_ne!(first.sessions.id(), second.sessions.id());
        first.sessions.insert(
            "peer-same".to_string(),
            Session::new([0x51; 32], "peer-same".to_string()),
        );
        second.sessions.insert(
            "peer-same".to_string(),
            Session::new([0x52; 32], "peer-same".to_string()),
        );

        let from_first = cached_session(&first, "peer-same").expect("first node session");
        let from_second = cached_session(&second, "peer-same").expect("second node session");
        assert_eq!(from_first.master_key, [0x51; 32]);
        assert_eq!(from_second.master_key, [0x52; 32]);
        let again = cached_session(&first, "peer-same").expect("first node again");
        assert_eq!(again.master_key, [0x51; 32]);
    }
}
