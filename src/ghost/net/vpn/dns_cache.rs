//! Bounded in-memory DNS answer cache for the hub's UDP DNS path.
//!
//! The hub is the DNS resolver for the overlay: every lookup a phone makes is
//! a full round trip through the tunnel to the configured resolver. A browser
//! re-resolves the same SPA/CDN hostnames dozens of times per session, so a
//! cache hit is the difference between an instant page element and a
//! 60–200 ms WAN round trip (plus tail latency).
//!
//! Invariants — this cache must never become a way to answer with stale or
//! wrong data, and never unbounded memory:
//!
//! - Only `QR=1`, `rcode=0` responses with at least one answer record are
//!   stored. Errors are never cached.
//! - The entry's lifetime is the **smallest** TTL of its answer records,
//!   clamped to [`MAX_TTL`] seconds. Expired entries are never served by the
//!   fresh path ([`DnsCache::answer`]); they are retained for RFC 8767
//!   serve-stale ([`DnsCache::answer_stale`]), which stamps [`STALE_TTL`] and
//!   gives up [`MAX_STALE_AGE`] after expiry. Retention stays bounded because
//!   the LRU cap is unchanged.
//! - Served TTLs are the stored TTLs minus the entry's age (never 0, never
//!   more than stored) so a downstream cache cannot outlive the authority.
//!   `OPT` (41), `TSIG` (250) and `TKEY` (249) pseudo-records keep their
//!   header bytes untouched — their "TTL" field is flags, not a lifetime.
//! - Hard caps: [`DEFAULT_CAPACITY`] entries (LRU eviction, so no unbounded
//!   growth from a flood of unique names) and [`MAX_RESPONSE_LEN`] bytes per
//!   entry, so the worst case is bounded memory.
//! - Every parse is total: truncated messages, forward pointers, bad label
//!   types and oversized records yield `None` and simply fall through to the
//!   normal forwarding path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;

/// Hard entry cap (LRU). 4,096 answers of at most 1.4 KB is a bounded ~5.7 MB ceiling.
pub const DEFAULT_CAPACITY: usize = 4096;
/// Answers larger than this are never cached: the UDP reply packet would have
/// to carry them back through the tunnel, and DNS over UDP caps at ~1.2 KB.
pub const MAX_RESPONSE_LEN: usize = 1400;
/// Upper bound for an entry's lifetime, whatever the authority says.
pub const MAX_TTL: u32 = 300;
/// TTL stamped on a served-stale answer (RFC 8767 §4): short enough that no
/// downstream cache treats it as fresh data.
pub const STALE_TTL: u32 = 30;
/// How long past expiry an entry may still be served stale (RFC 8767 asks for a
/// configurable, finite maximum; one day is the conservative end).
pub const MAX_STALE_AGE: u32 = 86_400;
/// OPT / TSIG / TKEY: the TTL field is not a lifetime.
const PSEUDO_TYPES: [u16; 3] = [41, 249, 250];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    /// Question name, lower-cased ASCII, labels joined by `.`.
    name: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

struct Entry {
    response: Vec<u8>,
    /// `(byte offset of the 4-byte TTL field, TTL as received)`.
    ttls: Vec<(usize, u32)>,
    lifetime: u32,
    inserted: Instant,
    last_used: Instant,
}

pub struct DnsCache {
    entries: Mutex<HashMap<Key, Entry>>,
    capacity: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    evictions: AtomicU64,
    stale_served: AtomicU64,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            capacity: capacity.max(1),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            stale_served: AtomicU64::new(0),
        }
    }

    /// Returns a ready-to-send reply for `query`, or `None` on a miss (which
    /// the caller forwards to the real resolver exactly as before).
    pub fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.answer_at(query, Instant::now())
    }

    fn answer_at(&self, query: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (key, _) = parse_question(query)?;
        if query.len() < 12 {
            return None;
        }
        let mut entries = self.entries.lock();
        let entry = match entries.get_mut(&key) {
            Some(e) => e,
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let age = now.saturating_duration_since(entry.inserted).as_secs() as u32;
        if age >= entry.lifetime {
            // Retained rather than removed: RFC 8767 serve-stale needs the
            // expired answer, and the LRU cap already bounds memory. The fresh
            // path still never serves it.
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        entry.last_used = now;
        let mut out = entry.response.clone();
        // The transaction ID belongs to the caller's query, not the one the
        // hub happened to forward.
        if let (Some(dst), Some(src)) = (out.get_mut(..2), query.get(..2)) {
            dst.copy_from_slice(src);
        }
        for &(off, ttl) in &entry.ttls {
            let remaining = ttl.saturating_sub(age).max(1);
            if let Some(slot) = out.get_mut(off..off.saturating_add(4)) {
                slot.copy_from_slice(&remaining.to_be_bytes());
            }
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(out)
    }

    /// Serves an **expired** entry for `query` with [`STALE_TTL`], RFC 8767
    /// serve-stale. Returns `None` when the entry is still fresh (the caller's
    /// normal [`DnsCache::answer`] path owns that), was never cacheable, or is
    /// past [`MAX_STALE_AGE`]. Only NOERROR answers are ever in the map, so an
    /// error can never be served stale.
    pub fn answer_stale(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.answer_stale_at(query, Instant::now())
    }

    fn answer_stale_at(&self, query: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (key, _) = parse_question(query)?;
        if query.len() < 12 {
            return None;
        }
        let mut entries = self.entries.lock();
        let entry = entries.get_mut(&key)?;
        let age = now.saturating_duration_since(entry.inserted).as_secs() as u32;
        if age < entry.lifetime {
            return None; // fresh: not this path
        }
        if age.saturating_sub(entry.lifetime) > MAX_STALE_AGE {
            entries.remove(&key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        entry.last_used = now;
        let mut out = entry.response.clone();
        if let (Some(dst), Some(src)) = (out.get_mut(..2), query.get(..2)) {
            dst.copy_from_slice(src);
        }
        for &(off, _) in &entry.ttls {
            if let Some(slot) = off.checked_add(4).and_then(|end| out.get_mut(off..end)) {
                slot.copy_from_slice(&STALE_TTL.to_be_bytes());
            }
        }
        self.stale_served.fetch_add(1, Ordering::Relaxed);
        Some(out)
    }

    /// Number of stale answers served.
    pub fn stale_served(&self) -> u64 {
        self.stale_served.load(Ordering::Relaxed)
    }

    /// Caches a resolver response if (and only if) it is a cacheable answer.
    pub fn store(&self, response: &[u8]) {
        self.store_at(response, Instant::now());
    }

    fn store_at(&self, response: &[u8], now: Instant) {
        if response.len() < 12 || response.len() > MAX_RESPONSE_LEN {
            return;
        }
        let Some((key, min_answer_ttl, ttls)) = parse_response(response) else {
            return;
        };
        let lifetime = min_answer_ttl.min(MAX_TTL);
        if lifetime == 0 {
            return;
        }
        let mut entries = self.entries.lock();
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            let victim = entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            if let Some(victim) = victim {
                entries.remove(&victim);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        entries.insert(
            key,
            Entry {
                response: response.to_vec(),
                ttls,
                lifetime,
                inserted: now,
                last_used: now,
            },
        );
        self.stores.fetch_add(1, Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    pub fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.stores.load(Ordering::Relaxed),
            self.evictions.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(crate) fn age_all(&self, by: std::time::Duration) {
        let mut entries = self.entries.lock();
        for entry in entries.values_mut() {
            entry.inserted = entry.inserted.checked_sub(by).unwrap_or(entry.inserted);
        }
    }
}

fn read_u16(m: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = m.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(b))
}

fn read_u32(m: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = m.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

/// Parses a (possibly compressed) name, returning the lower-cased name and the
/// offset just past it in the *original* position. Forward pointers and
/// pointer loops are rejected.
fn parse_name(m: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::with_capacity(64);
    let mut off = start;
    let mut after: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let b = *m.get(off)?;
        if b == 0 {
            return Some((name, after.unwrap_or(off.checked_add(1)?)));
        }
        if b & 0xC0 == 0xC0 {
            let low = *m.get(off.checked_add(1)?)?;
            let target = (((b & 0x3F) as usize) << 8) | (low as usize);
            if after.is_none() {
                after = Some(off.checked_add(2)?);
            }
            // Compression pointers only point backwards in a well-formed name;
            // anything else is a loop or a hostile message.
            if target >= off {
                return None;
            }
            jumps = jumps.saturating_add(1);
            if jumps > 32 {
                return None;
            }
            off = target;
            continue;
        }
        if b & 0xC0 != 0 {
            return None; // reserved label types (0x40 / 0x80)
        }
        let len = b as usize;
        if len == 0 || len > 63 {
            return None;
        }
        let start = off.checked_add(1)?;
        let end = start.checked_add(len)?;
        let label = m.get(start..end)?;
        if name.len().saturating_add(len).saturating_add(1) > 255 {
            return None;
        }
        name.extend(label.iter().map(|c| c.to_ascii_lowercase()));
        name.push(b'.');
        off = end;
    }
}

/// The cache key of a query or response, exposed so a client-side caller can
/// key its own outstanding-query table without duplicating the parser.
pub(crate) fn question_signature(m: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    let (key, _) = parse_question(m)?;
    Some((key.name, key.qtype, key.qclass))
}

fn parse_question(m: &[u8]) -> Option<(Key, usize)> {
    if m.len() < 12 {
        return None;
    }
    if read_u16(m, 4)? != 1 {
        return None; // exactly one question: offsets after it stay valid
    }
    let (name, off) = parse_name(m, 12)?;
    let qtype = read_u16(m, off)?;
    let qclass = read_u16(m, off.checked_add(2)?)?;
    Some((
        Key {
            name,
            qtype,
            qclass,
        },
        off.checked_add(4)?,
    ))
}

/// Returns the key, the smallest answer TTL and every rewritable TTL offset.
fn parse_response(m: &[u8]) -> Option<(Key, u32, Vec<(usize, u32)>)> {
    if m.len() < 12 {
        return None;
    }
    let flags = read_u16(m, 2)?;
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    if flags & 0x000F != 0 {
        return None; // NOERROR only — errors are never cached
    }
    let an = read_u16(m, 6)?;
    let ns = read_u16(m, 8)?;
    let ar = read_u16(m, 10)?;
    if an == 0 {
        return None;
    }
    let (key, mut off) = parse_question(m)?;
    let total = an as u32 + ns as u32 + ar as u32;
    let mut ttls: Vec<(usize, u32)> = Vec::with_capacity(total as usize);
    let mut min_answer = u32::MAX;
    for i in 0..total {
        let (_, next) = parse_name(m, off)?;
        let rtype = read_u16(m, next)?;
        let ttl_off = next.checked_add(4)?;
        let ttl = read_u32(m, ttl_off)?;
        let rdlen = read_u16(m, next.checked_add(8)?)? as usize;
        let end = next.checked_add(10)?.checked_add(rdlen)?;
        if end > m.len() {
            return None; // truncated record
        }
        off = end;
        if i < an as u32 {
            min_answer = min_answer.min(ttl);
        }
        if !PSEUDO_TYPES.contains(&rtype) {
            ttls.push((ttl_off, ttl));
        }
    }
    if ttls.is_empty() || min_answer == u32::MAX {
        return None;
    }
    Some((key, min_answer, ttls))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds `example.com. A/IN` query with `id`.
    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![
            id.to_be_bytes()[0],
            id.to_be_bytes()[1],
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for label in name.split('.').filter(|l| !l.is_empty()) {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    /// Builds an answer for `name`/`qtype` with `ttl`, `id` and `qid`.
    fn response(id: u16, name: &str, qtype: u16, ttl: u32, addr: [u8; 4]) -> Vec<u8> {
        let mut m = query(id, name, qtype);
        m[2] = 0x81; // QR=1, RD=1
        m[3] = 0x80; // RA=1, rcode=0
        m[6] = 0;
        m[7] = 1; // ancount = 1
                  // answer: compressed name pointer to offset 12
        m.extend_from_slice(&[0xC0, 0x0C]);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        m.extend_from_slice(&addr);
        m
    }

    #[test]
    fn cache_hit_rewrites_id_and_keeps_answer() {
        let c = DnsCache::new();
        let resp = response(4242, "cdn.example.com", 1, 30, [93, 184, 216, 34]);
        c.store(&resp);
        assert_eq!(c.len(), 1);

        let q = query(7, "cdn.example.com", 1);
        let out = c.answer(&q).expect("cache hit");
        assert_eq!(&out[0..2], &7u16.to_be_bytes(), "ID must be the caller's");
        assert_eq!(
            out[12..],
            resp[12..],
            "everything but the ID/TTL is verbatim"
        );
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
        let (hits, misses, stores_, _) = c.stats();
        assert_eq!((hits, misses, stores_), (1, 0, 1));
    }

    /// Offset of the first answer's 4-byte TTL field.
    fn answer_ttl_offset(name: &str) -> usize {
        let mut qlen = 1; // root terminator
        for label in name.split('.').filter(|l| !l.is_empty()) {
            qlen += 1 + label.len();
        }
        // question, then compressed name pointer, type, class
        12 + qlen + 4 + 2 + 2 + 2
    }

    #[test]
    fn served_ttl_never_exceeds_stored_ttl_and_expiry_is_a_miss() {
        let c = DnsCache::new();
        c.store(&response(1, "a.example.com", 1, 30, [1, 2, 3, 4]));
        let ttl_off = answer_ttl_offset("a.example.com");
        let fresh = c.answer(&query(2, "a.example.com", 1)).unwrap();
        assert_eq!(
            u32::from_be_bytes(fresh[ttl_off..ttl_off + 4].try_into().unwrap()),
            30
        );

        c.age_all(std::time::Duration::from_secs(10));
        let aged = c.answer(&query(3, "a.example.com", 1)).unwrap();
        let left = u32::from_be_bytes(aged[ttl_off..ttl_off + 4].try_into().unwrap());
        assert!(
            (1..=20).contains(&left),
            "age must be subtracted, got {left}"
        );

        c.age_all(std::time::Duration::from_secs(60));
        assert!(
            c.answer(&query(4, "a.example.com", 1)).is_none(),
            "expired entry must miss"
        );
        assert!(
            !c.is_empty(),
            "expired entry is retained for RFC 8767 serve-stale (bounded by the LRU cap)"
        );
        assert!(
            c.answer_stale(&query(5, "a.example.com", 1)).is_some(),
            "and only the stale path may serve it"
        );
    }

    #[test]
    fn smallest_answer_ttl_bounds_the_entry_lifetime() {
        let c = DnsCache::new();
        let mut resp = response(1, "b.example.com", 1, 5, [1, 1, 1, 1]);
        resp[7] = 2; // ancount = 2
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes()); // AAAA
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&300u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        c.store(&resp);
        c.age_all(std::time::Duration::from_secs(5));
        assert!(c.answer(&query(2, "b.example.com", 1)).is_none());
    }

    #[test]
    fn only_cacheable_answers_are_stored() {
        let c = DnsCache::new();
        // NXDOMAIN / SERVFAIL are never cached.
        let mut nx = response(1, "gone.example.com", 1, 60, [1, 1, 1, 1]);
        nx[3] = 0x83; // rcode 3
        c.store(&nx);
        assert!(c.is_empty());
        // A response with no answers is not cached.
        let mut empty = query(1, "empty.example.com", 1);
        empty[2] = 0x81;
        c.store(&empty);
        // A TTL of zero is not cached.
        c.store(&response(1, "zero.example.com", 1, 0, [1, 1, 1, 1]));
        // Truncated garbage is not cached (and cannot panic).
        c.store(&[0xFF; 3]);
        c.store(&[0u8; 12]);
        assert!(c.is_empty());
        assert!(c.answer(&[0u8; 5]).is_none());
    }

    #[test]
    fn capacity_is_a_hard_lru_bound() {
        let c = DnsCache::with_capacity(4);
        for i in 0..10u8 {
            let name = format!("h{i}.example.com");
            c.store(&response(1, &name, 1, 60, [10, 0, 0, i]));
            assert!(c.len() <= 4, "cache must stay bounded");
        }
        assert_eq!(c.len(), 4);
        let (_, _, _, evicted) = c.stats();
        assert_eq!(evicted, 6);
        // Exactly the remaining four are served; the evicted six are not.
        let mut hits = 0;
        for i in 0..10u8 {
            let name = format!("h{i}.example.com");
            if c.answer(&query(1, &name, 1)).is_some() {
                hits += 1;
            }
        }
        assert_eq!(hits, 4);
    }

    #[test]
    fn pseudo_records_keep_their_flag_bits() {
        let c = DnsCache::new();
        let mut resp = response(1, "opt.example.com", 1, 60, [1, 1, 1, 1]);
        resp[11] = 1; // arcount = 1
        resp.extend_from_slice(&[0]); // root name
        resp.extend_from_slice(&41u16.to_be_bytes()); // OPT
        resp.extend_from_slice(&0x1000u16.to_be_bytes()); // UDP payload size
        resp.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // flags live where TTL sits
        resp.extend_from_slice(&0u16.to_be_bytes());
        let opt_ttl_off = resp.len() - 6;
        let opt_flags = resp[opt_ttl_off..opt_ttl_off + 4].to_vec();
        c.store(&resp);
        let out = c.answer(&query(2, "opt.example.com", 1)).unwrap();
        assert_eq!(
            &out[opt_ttl_off..opt_ttl_off + 4],
            &opt_flags[..],
            "OPT flags must never be rewritten"
        );
    }

    #[test]
    fn an_expired_answer_is_served_stale_with_a_short_ttl() {
        let c = DnsCache::new();
        c.store(&response(1, "stale.example.com", 1, 5, [9, 9, 9, 9]));
        c.age_all(std::time::Duration::from_secs(60));

        let q = query(77, "stale.example.com", 1);
        assert!(c.answer(&q).is_none(), "the strict path still misses");
        let out = c.answer_stale(&q).expect("serve-stale");
        assert_eq!(&out[0..2], &77u16.to_be_bytes(), "caller's transaction ID");
        let ttl_off = answer_ttl_offset("stale.example.com");
        assert_eq!(
            u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap()),
            STALE_TTL
        );
        assert_eq!(c.stale_served(), 1);
        assert_eq!(c.len(), 1, "serving stale keeps the entry");
    }

    #[test]
    fn the_stale_path_never_touches_a_fresh_entry() {
        let c = DnsCache::new();
        c.store(&response(1, "fresh.example.com", 1, 60, [1, 2, 3, 4]));
        let q = query(9, "fresh.example.com", 1);
        assert!(c.answer_stale(&q).is_none());
        assert!(c.answer(&q).is_some());
        assert_eq!(c.stale_served(), 0);
    }

    #[test]
    fn stale_service_ends_at_the_horizon_and_errors_are_never_stale() {
        let c = DnsCache::new();
        c.store(&response(1, "old.example.com", 1, 5, [1, 1, 1, 1]));
        c.age_all(std::time::Duration::from_secs(MAX_STALE_AGE as u64 + 60));
        assert!(c.answer_stale(&query(2, "old.example.com", 1)).is_none());
        assert!(c.is_empty(), "past the horizon the entry is dropped");

        // NXDOMAIN was never stored, so it cannot be served stale either.
        let c = DnsCache::new();
        let mut nx = response(1, "gone.example.com", 1, 60, [1, 1, 1, 1]);
        nx[3] = 0x83;
        c.store(&nx);
        c.age_all(std::time::Duration::from_secs(600));
        assert!(c.answer_stale(&query(2, "gone.example.com", 1)).is_none());
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn malformed_names_never_panic() {
        // Pointer loop.
        assert!(parse_name(&[0xC0, 0x00], 0).is_none());
        // Forward pointer.
        assert!(parse_name(&[0xC0, 0x0A], 0).is_none());
        // Reserved label type.
        assert!(parse_name(&[0x40, 0x00], 0).is_none());
        // Truncated label.
        assert!(parse_name(&[5, b'a'], 0).is_none());
        // Valid one-label name.
        let (n, off) = parse_name(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0], 0).unwrap();
        assert_eq!(n, b"example.");
        assert_eq!(off, 9);
    }
}
