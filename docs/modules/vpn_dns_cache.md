# Module note: hub DNS answer cache (`vpn::dns_cache`)

**Code:** `src/ghost/net/vpn/dns_cache.rs` (`DnsCache`, `Entry`, `Key`), used by
`src/ghost/net/vpn/hub.rs`.
**Introduced for:** v3.8.16 ("bounded DNS answer cache", `CHANGELOG.md`).
**Track:** A3 lists the *client-side* cache as still open; this note describes the
hub-side cache that exists today.

## What it is

A bounded in-memory cache of DNS answers in the **hub's** UDP path. The hub is
the resolver for the overlay, so without a cache every lookup a phone makes is a
full tunnel round trip to the upstream resolver — a browser re-resolves the same
CDN/SPA hostnames dozens of times per session.

## Where it sits in the packet path

All in `src/ghost/net/vpn/hub.rs`, IPv4/UDP branch (`protocol == 17`):

1. `is_hub_dns` is true when the destination is the hub overlay address
   (`netstack::HUB_ADDR`, `10.66.0.1`) and the port is 53. The forwarded
   destination is then `cfg.dns_server` (`GHOST_VPN_DNS`, default `1.1.1.1` in
   `src/vpn/daemon.rs`).
2. Before the cache, ad-blocking answers locally: `adblock::is_shielded_target`
   → `build_dns_nxdomain_response`; `is_dns_aaaa_query` →
   `build_dns_nodata_response` (the overlay is IPv4-only).
3. `self.dns.answer(&udp_payload)` — a hit is turned into a UDP packet to the
   client with `build_udp_packet` and never opens a flow.
4. A miss opens/reuses a `UdpFlow` and forwards the query to
   `effective_dst:dport`. For hub DNS on `1.1.1.1` the query is additionally
   sent to `9.9.9.9:53` (a second, independent resolver).
5. The flow reader (`spawn_flow_reader`) filters the reply
   (`adblock::filter_dns_response`) for `dst_port == 53`, then calls
   `self.dns.store(reply_payload)` on **exactly the bytes handed to the phone**,
   so the cache cannot disagree with what was delivered.

## Invariants

Enforced by construction in `store` / `answer_at` / `parse_response`:

- **Only real answers.** `QR=1`, `rcode=0` and at least one answer record;
  errors (`NXDOMAIN`, `SERVFAIL`, …) and empty answers are never stored.
- **Lifetime is the authority's.** The entry lives for the *smallest* answer TTL,
  clamped to `MAX_TTL` (300 s). A TTL of 0 is not cached.
- **Served TTLs only go down.** A hit rewrites each stored TTL to
  `ttl - age` (never 0, never above the stored value), so a downstream cache
  cannot outlive the authority.
- **The caller's transaction ID.** Bytes 0–1 of a hit are the query's ID, not the
  ID of the response the hub happened to forward.
- **Pseudo-records are not lifetimes.** `OPT` (41), `TSIG` (250) and `TKEY`
  (249) keep their 4-byte "TTL" field untouched (it carries flags).
- **Bounded.** `DEFAULT_CAPACITY` = 4096 entries, LRU eviction on insert,
  `MAX_RESPONSE_LEN` = 1400 bytes per entry (worst case ≈ 5.7 MB).
- **Total parsing.** Compression-pointer loops, forward pointers, reserved label
  types, truncated records and oversized names all yield `None`; the query then
  falls through to the normal forwarding path. No input can panic the parser
  (the `malformed_names_never_panic` test).

## Wire shape

None of its own: the cache stores and replays DNS messages verbatim (except the
transaction ID and TTL fields above). It never rewrites the question section,
flags, or record data.

## Configuration

There is **no** environment variable for capacity, TTL ceiling or on/off: those
are the constants above. The only relevant setting is `GHOST_VPN_DNS`, the
resolver the hub forwards to. Cache counters exist —
`DnsCache::stats() -> (hits, misses, stores, evictions)` — and `VpnHub::dns` is
public, but no `/api/status` field exposes them yet.

## Tests

Unit tests in `src/ghost/net/vpn/dns_cache.rs`:

- `cache_hit_rewrites_id_and_keeps_answer`
- `served_ttl_never_exceeds_stored_ttl_and_expiry_is_a_miss`
- `smallest_answer_ttl_bounds_the_entry_lifetime`
- `only_cacheable_answers_are_stored`
- `capacity_is_a_hard_lru_bound`
- `pseudo_records_keep_their_flag_bits`
- `malformed_names_never_panic`

Integration, `tests/vpn_dns.rs` (fake hub DNS path):

- `dns_query_reaches_home_server_and_reply_lands_in_tun`
- `dns_second_query_reuses_flow_and_reader`
