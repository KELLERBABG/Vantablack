# Changelog

All notable changes to the Vantablack project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.8.39] - 2026-12-30

### 1-Hop Android Connection Fixes & Honest Telemetry
- **Unblocked TCP/443 REALITY & WSS fallback (`pump.rs`, `tcp_fallback.rs`, `jni_exports.rs`, `GhostCore.kt`, `GhostVpnService.kt`).**
  Allows loopback handshakes explicitly for the active `TcpFrontBridge` endpoint, tracks bridge
  liveness via `isTcpFallbackAlive()`, and resets fallback retry attempts on network handover.
- **1-hop defaults & hot-path fixes (`MainActivity.kt`, `mod.rs`, `pump.rs`).**
  Defaults Android privacy regime to `fast` (1-hop, compact frames) backed by an atomic cache
  instead of per-packet `std::env::var` lookups. Moves Ad-Shield DNS forwarding off `ggn-pump`
  into a bounded worker (`MAX_INFLIGHT_DNS = 8`, `750 ms` timeout) and trims LAN subnet probing
  from 255 `192.168.x.1` prefixes to common home/mobile subnets.
- **Hostname resolution & rendezvous parsing (`mod.rs`, `jni_exports.rs`, `GhostVpnService.kt`).**
  Resolves DNS hostnames in `hub_addr` via `resolve_socket_addr()`, honors `EXTRA_RENDEZVOUS_URL`
  in `fetchBootstrapPeers()`, and replaces naive quote-regex scraping with `org.json` parsing.
- **Honest status & live RTT (`jni_exports.rs`, `pump.rs`, `GhostVpnService.kt`).**
  Reports `"Ad-Shield"` / `"Local DNS · No exit hub"`, `"Direct Peer"` (`LAN/WAN · 1-Hop`), or
  `"Disconnected"` instead of inactive VPS labels, and records keepalive RTT on `GHOST_KP_MAGIC`.

## [3.8.38] - 2026-12-21

### Immediate Cloudflare WSS Fallback Trigger
- **Immediate `WSS` attempt on `tick == 0` (`GhostVpnService.kt`).**
  When a custom Cloudflare-fronted `reality_origin` (other than `www.cloudflare.com`) and
  `reality_token` are configured and no active hub exists yet, attempts `WSS` immediately before
  `fetchBootstrapPeers` and without waiting for the 15 s tick delay, updating the live status card.

## [3.8.37] - 2026-12-21

### Synchronous WSS Handshake Status & Live Fallback Diagnostics
- **Synchronous `TcpFrontBridge` startup (`crates/vantablack-android/src/android_jni/{tcp_fallback.rs,jni_exports.rs}`).**
  Waits for the TLS 1.3 + RFC 6455 WebSocket upgrade before reporting the bridge active, returns
  exact `"ERR:<reason>"` strings on failure, and fixes the `private_interfaces` warning on
  `TcpFrontBridge`.
- **Live status on the Home screen (`GhostVpnService.kt`, `MainActivity.kt`).**
  Sanitizes `reality_origin` hostnames and shows live fallback state/error directly inside the
  **REALITY TCP/443 Fallback** card.

## [3.8.36] - 2026-12-21

### Cloudflare-Fronted WSS Carrier (`edge.kellersystems.dev`)
- **Zero-dependency RFC 6455 WebSocket carrier (`src/ghost/v2/ws.rs`, `src/daemon/reality_front.rs`).**
  Adds `GHOST_WS_FRONT=1` / `GHOST_WS_FRONT_LISTEN` (default `0.0.0.0:8443`) / `GHOST_WS_PATH`
  (default `/ws`) reusing `GHOST_REALITY_TOKEN` and the existing `reality_front` ingress maps so
  Cloudflare-proxied domains (`edge.kellersystems.dev` → origin port `8443`) can carry end-to-end
  encrypted GTF frames over standard `WSS` (`TCP/443`).
- **Android WSS fallback (`crates/vantablack-android/src/android_jni/tcp_fallback.rs`, `GhostVpnService.kt`).**
  When a custom `reality_origin` hostname (other than `www.cloudflare.com`) is set, dials
  `<origin>:443` directly over TLS + WebSocket (`ws:<token>@<origin>`) before falling back to
  raw VPS IPs, bypassing subnet-level IP blocks.

## [3.8.35] - 2026-12-21

### Android REALITY TCP/443 Settings Card
- **In-app REALITY fallback configuration (`android/app/src/main/kotlin/dev/globalghost/net/MainActivity.kt`).**
  Added a **REALITY TCP/443 Fallback** card beside Split Tunnel so users can enter or clear
  `reality_token` and `reality_origin` (default `www.cloudflare.com`) directly on the phone without
  needing ADB.

## [3.8.34] - 2026-12-21

### Android TCP/443 REALITY Fallback Wiring
- **Automatic TCP/443 fallback in `GhostVpnService.kt` (`android/app/src/main/kotlin/dev/globalghost/net/GhostVpnService.kt`).**
  Reads `reality_sni` (or `reality_token` + `reality_origin`) from `vantablack_prefs` and, when UDP
  fails to establish an active hub after ~15 s (e.g., UDP/443-blocked corporate Wi-Fi), opens a
  `VpnService.protect()`-ed TCP/443 socket to the hub and bridges the tunnel through
  `GhostCore.startTcpFallback`. Cleans up with `GhostCore.stopTcpFallback` on shutdown.

## [3.8.33] - 2026-12-20

### REALITY TCP/443 Fallback, Android REKEY Fix & Hot-Path Log Throttle
- **REALITY TCP/443 fallback in releases (`.github/workflows/release.yml`, `src/ghost/v2/front.rs`, `crates/vantablack-android/src/android_jni/tcp_fallback.rs`, `GhostCore.kt`).**
  Enabled `reality-front` in desktop and headless Linux release builds, added `TCP_NODELAY` to
  `front::dial_stream`, and added an Android loopback `TcpFrontBridge` (`startTcpFallback` /
  `stopTcpFallback`) that wraps a `VpnService.protect()`-ed TCP/443 socket in TLS 1.3.
- **Android `REKEY_MAGIC` & log throttle (`crates/vantablack-android/src/android_jni/pump.rs`).**
  Matched `REKEY_MAGIC` and `REKEY_RESPONSE_MAGIC` in `receiver_open` and `handle_downlink` to
  eliminate false `receiver_open decrypt failed (amt=1472)` errors every 30 s, and throttled the
  hot-path `drain_once` `logcat` output from `c % 10 == 1` to `RX_LOG_EVERY` (`4096`).

## [3.8.32] - 2026-12-20

### Android IPv6 Blackhole Fix & Batched TUN Uplink
- **Instant IPv6-to-IPv4 fallback without leaks (`crates/vantablack-android/src/android_jni/pump.rs`).**
  Kept `::/0` routed into `tun0` to prevent IPv6 leaks while replying to external IPv6 packets
  with a valid ICMPv6 Destination Unreachable (Type 1, Code 1) directly into `tun0`, eliminating
  Happy-Eyeballs connection stalls when exit hubs have no public IPv6 route. Overlay `fd00:66::/64`
  packets continue to forward normally.
- **Batched Android TUN uplink (`crates/vantablack-android/src/android_jni/{mod.rs,pump.rs,jni_exports.rs}`).**
  Added non-blocking `AndroidTun::has_pending_read` (`poll(POLLIN, 0)`) and `pump_batch(core, 16)`
  flushed via `sendmmsg` (`batch::send_many`) to cut per-packet JNI crossings and syscall overhead
  on mobile uplinks.

## [3.8.31] - 2026-12-18

### B1/B4 Data-Plane Optimization, VPS Bootstrap & Winget Release Automation
- **B1 & B4.1/B4.2 (`src/daemon/vpn_pumps.rs`, `src/daemon/ingress.rs`, `src/daemon/session_cache.rs`, `crates/vantablack-android`).**
  Wired `SlabPool`/`FrameBuf` and Linux `UDP_SEGMENT` GSO (`GHOST_GSO=1`) into the TUN send path,
  added thread-local `LocalSessionCache` with generation/table-ID invalidation, and split the
  Android JNI `cdylib` into `crates/vantablack-android`.
- **Direct VPS seed bootstrap (`src/main.rs`, `src/daemon/discovery.rs`).**
  Retired the `red-star-512e` Cloudflare KV tracker from default builds and configured `EMBEDDED_SEEDS`
  to bootstrap directly via the production VPS nodes over UDP/443.
- **Verification & release pipeline (`.github/workflows/release.yml`, `docker/Dockerfile.wan`).**
  Eliminated the remaining 22 `keller-verify` source-level `FAIL` findings in `vantablack`, fixed
  `--no-default-features` and Docker `wan_mesh` builds, and added automated `winget-releaser`
  publishing for `KellerSystems.Vantablack`.

## [3.8.30] - 2026-12-15

### Daemon modularization, Linux B1/B4 path & G13/C3 completion
- **Data-/Control-plane isolation & session cache (`src/control.rs`, `src/ghost/net/hotpath.rs`).**
  Isolated `spawn_control_center` onto a dedicated `ggn-control` OS thread and Tokio runtime,
  and added `LocalSessionCache` for bounded per-thread hot-path lookups.
- **Linux VPS B1/B4 additions (`src/ghost/mod.rs`, `src/ghost/net/gso.rs`).**
  Added `GHOST_REUSEPORT=1` (`SO_REUSEPORT` on Unix/Linux) and `GHOST_GSO=1` (`UDP_GRO` +
  `send_udp_gso_batch` / `prepare_gso_aggregate`).
- **Modularization & verification (`src/daemon/`, `android/app/build.gradle.kts`).**
  Split `daemon::node` (`repl.rs`, `vpn_pumps.rs`) and `daemon::research_hooks` (10 submodules),
  hardened `ggn` to `keller-verify` `FAIL: 0`, and allowed Android debug builds without release
  keystore env vars while keeping release builds fail-closed.

## [3.8.29] - 2026-12-14

### Static verification, control-plane refactoring & release hardening
- **Static verification & security hardening (`src/control.rs`, `src/daemon/`, `src/ghost/`).**
  Eliminated all 188 source-level `keller-verify` `FAIL` findings across `ggn` and `vantablack`:
  removed shell string interpolation in `apply_github_update` (static PowerShell script + env vars),
  added `canonicalize` + `starts_with` containment checks in `save_consumer_settings`, `MuleStore`,
  `peers.cache`, and `EXPORTTOPOLOGY`, guarded `EXITS` against remainder-by-zero, and replaced
  unchecked indexing/arithmetic across packet parsers, `pow_solved`, `decode_dib`, `encode_qr_matrix`,
  `stun.rs`, `dns_cache.rs`, and `netstack.rs`.
- **Control Center refactoring (`src/control.rs`).** Split the 1,563-line `spawn_control_center`
  into `ControlCtx` and modular HTTP/API handlers.
- **CI & lint hygiene (`.github/workflows/release.yml`, `src/ghost/net/vpn/mod.rs`).**
  Fixed `clippy::io_other_error` (`cargo clippy --all-targets -- -D warnings` passes cleanly),
  hardened `.gitignore` for `.env`/`*.env`/`*.b64`, and verified end-to-end signed Android APK
  builds on GitHub Actions.

### WHITEPAPER §13 G13 — the truth ledger gets real producers
- **`circuit_asns` now has a producer (`src/ghost/v2/xray.rs`, `src/ghost/v2/boomerang.rs`).**
  `circuit_network_witness()` counts the distinct attested network groups (`/24` v4, `/48` v6)
  of the last recorded SOCKS route. Every hop must have a fresh verified peer witness; one
  unwitnessed hop makes the row `unknown` instead of counting a free network. The route
  expires after 300 s, like the hop witness.
- **`dns_leak` now has a producer (`src/ghost/net/vpn/client.rs`, `src/daemon/node.rs`,
  `src/daemon/peer_loop.rs`, `src/ghost/net/mesh.rs`).** A query that reaches the TUN is
  recorded before the DNS cache decides; host-side lookups (seed names, exit host names, STUN
  pool) record a direct lookup. The row is `false` only with a tunnelled query and no direct
  lookup in the last 900 s, `true` inside that window, `unknown` when nothing was observed.
- **The inferred inputs are gone (`src/ghost/v2/api.rs`, `src/control.rs`, `src/cli.rs`).**
  `pq_hybrid` reads `Session::is_pq_authenticated()` for every live session, `public_relays`
  no longer falls back to the peer count, `transport` comes from per-peer telemetry, and
  `ggn xray` prints the node's own ledger instead of rebuilding one from `/api/status`.
- **Not closed:** `exit_ip` stays unset and `relay_population` still clusters the advertised
  endpoint (WHITEPAPER A.5).
- **Proof:** 8 new producer tests; the lib suite is **832 passed, 0 failed, 1 ignored**.
  Mutation check: removing the direct-lookup branch fails `a_direct_lookup_fails_the_dns_path`,
  and skipping an unwitnessed hop fails `an_unwitnessed_hop_does_not_count_as_diverse`. Both
  exit 101, and both pass after the revert.

### Upgrade tracks B4 / B1 / C3 (started, `DEV/UPGRADE_TRACKS.md`)
- **B4 — false sharing and lock-free reads.** New `src/ghost/net/hotpath.rs` (`CacheLine<T>`
  with `#[repr(align(64))]`, `PaddedCounter`); the four `TransitGovernor` counters are padded.
  The verified-peer registry in `xray.rs` moved from `RwLock` to `arc_swap::ArcSwap` with
  read-copy-update writes. No throughput claim: nothing was measured.
- **B1 — zero-copy foundation.** New `src/ghost/net/slab.rs` (bounded 64 KiB block pool,
  `FrameBuf` window, detached XChaCha20-Poly1305 seal in place) and `src/ghost/net/gso.rs`
  (Linux `UDP_SEGMENT`/`UDP_GRO` wrappers plus a pure batching rule). Neither is wired into
  the live send path; that change needs a measured A/B run.
- **C3 — IPv6 forwarding, partly.** `udp_parts` parses plain IPv6/UDP, the hub forwards IPv6
  UDP with the same DNS filter, `UdpFlowTable` binds the destination family, smoltcp has a
  `fd00:66::/64` interface, and the Android TUN gets an IPv6 address and route. TCP over IPv6,
  ICMPv6 echo, extension headers and the kernel-TUN fastpath stay IPv4-only.
- `Cargo.toml`: `libc` is now declared for all `cfg(unix)` targets (B1), and smoltcp enables
  `proto-ipv6` (C3).

### Upgrade-track open points closed (G13 rest, C3 rest, B1 socket gate)
- **G13 — `exit_ip` now has a producer (`src/ghost/v2/boomerang.rs`, `src/control.rs`).**
  `boomerang::selected_exit_ip()` returns the host part of the endpoint of the exit peer the
  operator bound with `select`, and `None` when nothing is bound or the peer stopped
  advertising `CAP_HOME_EXIT`. `/api/v2/xray` feeds it into the ledger; it is never derived
  from a guess. Tests: `a_bound_exit_supplies_its_address_and_unbinding_clears_it`,
  `a_v6_exit_endpoint_reports_the_bare_address`.
- **G13 — `relay_population` clusters the observed endpoint (`src/ghost/v2/xray.rs`,
  `src/daemon/beacon.rs`).** `note_observed_peer_endpoint` records the address the node
  actually reached when it registers a peer session; `relay_population` groups on that
  subnet (`/24` v4, `/48` v6) and falls back to the advertised one only while nothing was
  observed. An observation never creates a peer. Tests:
  `an_observed_endpoint_replaces_the_advertised_cluster`,
  `an_observation_never_creates_a_peer`.
- **G13 — eviction prunes immediately (`src/ghost/v2/xray.rs`, `src/daemon/beacon.rs`,
  `src/daemon/peer_loop.rs`, `src/daemon/node.rs`).** A `GHOST_BYE`, a stale endpoint mapping
  and the dead-peer watchdog call `boomerang::forget_peer`, which removes the peer and its
  observed endpoint instead of waiting out the 7-day witness TTL. Test:
  `a_pruned_peer_leaves_the_population`.
- **C3 — TCP over IPv6 (`src/ghost/net/vpn/netstack.rs`, `src/ghost/net/vpn/hub.rs`).** The
  hub's smoltcp NAT has a v6 half: `nat_ingress_v6` rewrites a plain IPv6/TCP packet to
  `fd00:66::200:2` → `fd00:66::200:1:L`, listens on the matching v6 socket and reverses the
  reply with the mandatory RFC 8200 pseudo-header checksum; the MSS clamp runs on the v6 SYN
  too. `route_inner_v6_tcp` feeds the packet through the existing proxy path. Tests:
  `an_ipv6_syn_is_natted_onto_the_stack_and_reverses`,
  `a_v6_syn_mss_is_clamped_before_the_stack_sees_it`.
- **C3 — ICMPv6 echo and extension headers (`src/ghost/net/vpn/hub.rs`).** An echo request
  to `fd00:66::1` gets an echo reply with a valid ICMPv6 checksum; `ipv6_l4` walks
  hop-by-hop, routing, destination-option and AH headers (at most 8) and refuses a fragment
  header instead of parsing it as a transport header. Tests:
  `an_icmpv6_echo_is_answered_with_a_valid_checksum`,
  `extension_headers_are_walked_and_fragments_are_refused`.
- **B1 — `GHOST_GSO=1` enables `UDP_GRO` on the mesh socket (`src/ghost/mod.rs`).** Off by
  default, because the gain depends on the NIC's offloads; a refused option logs and leaves
  the socket unchanged. The slab-pool send path and the GSO aggregate send stay open: they
  need the A/B run this change does not claim.
- **Still open, by design:** the slab/GSO send path, the thread-local session cache, strict
  data-/control-plane thread isolation, the `cdylib` split, `SO_REUSEPORT` + eBPF steering,
  `sha2/asm`, `C1` (run-timeout cap), `C4` (≥ 200 live relays) and `C5` (`GTFv3`).
- **Not run:** no live IPv6 path or Android hardware test exists on this host; the v6 TCP,
  ICMPv6 and extension-header paths are unit- and integration-tested only. Lib suite:
  **842 passed, 0 failed, 1 ignored**; `cargo clippy --all-targets -- -D warnings` and
  `vpn_mss` pass.

### Claim fixes — WHITEPAPER §13 Phase 2–5 (G3–G8, G10, G14–G16, G18, G19, G21)
- **Withdrawn: 20.4 GiB/s (G3, `README.md`, `docs/SOTA.md`).** No benchmark produced it.
  The repository's own table (`DEV/VERIFICATION_AND_BENCHMARKS.md` §1.1) has a `v3.8.23`
  measured column of 1,793.73 / 2,311.74 MiB/s for the two RS(2,1) encodes, 1,646.46 MiB/s
  for 2-of-3 recovery and **140.12 MiB/s** end to end single-threaded; the 141–351 MiB/s and
  204.06 MiB/s figures are the `v0.8.0` **baseline** column, not the current one. Both
  documents now quote the measured column, label the baseline, and say the reassembly rows
  (246 TB/s at `0.00 µs` per batch) are below the timer's resolution.
- **Control-centre endpoints that only existed in the docs (G4, `src/control.rs`).**
  `POST /api/peers/rename`, `POST /api/speedtest`, `GET /healthz` and `GET /api/telemetry`
  are now real routes with tests in `tests/control_center_api.rs`. Rename persists through
  the existing `ghost-consumer.json` store and restores the FNV-1a default on an empty name;
  speedtest times the in-process AEAD → RS(2,1) → drop-one-shard → rebuild → decrypt path and
  reports only measured stages, with `/api/telemetry` added to the PIN gate because its
  `active_routes` carries fingerprints.
- **Bind and port descriptions corrected (G5, G6, G7, `README.md`).** The control centre binds
  `127.0.0.1` (`GHOST_CONTROL_BIND`), not `0.0.0.0`; the mesh socket binds
  `0.0.0.0:55225` by default (`GHOST_BIND`), not an ephemeral port; and SOCKS starts only
  with `GHOST_SOCKS5` or a saved regime, binding **one** listener, not four.
- **`docs/config.env.example` stopped teaching two dead variables (G8).**
  `GHOST_LISTEN_PORT` and `GHOST_WEB_BIND` had no reader anywhere in `src/`; they are replaced
  by `GHOST_BIND` and `GHOST_CONTROL_BIND`. The template also gained the missing
  `GHOST_SOCKS5` switch, without which setting the port alone started nothing. All 26 names
  left in the file are verified against a reader in `src/`.
- **Two dead README links removed (G10).** `docs/VERIFICATION_AND_BENCHMARKS.md` →
  `DEV/VERIFICATION_AND_BENCHMARKS.md`, and the `DEV/V2_BUILD_STATUS.md` link is gone (the
  file does not exist); `/api/v2/capabilities` is named instead.
- **One L5 description instead of two (G15, `README.md`).** The scenario section now states
  that the constant 576 B form is the daemon's and labels the 16–64-byte padding as the
  simulation binary's, as `docs/SPECIFICATIONS.md` §2.3 already did.
- **QR parameters and payload corrected (G19, `README.md`, `docs/SPECIFICATIONS.md`).**
  The pairing QR is ISO/IEC 18004 **level L, versions 1–22, byte mode, 1003 bytes**, encoding
  the `vb://` `PeerDescriptorV2` invite URI — not level M, versions 1–10, `ggn://pair`.
  `fleet::qr_symbol_parameters()` exposes the real values and a test pins them; the stale
  "V14" over-capacity message now says V22 and 1003 bytes.
- **Simulation bound stated where the claims are (G14, `README.md`).** The ABOS/QEL section
  now says the SDR drivers are stubs, QEL's default backend is a constant-seed simulator, and
  no antenna or optical hardware was used. `scripts/check_claims.sh` fails a line that names
  SDR, antenna, radio or optical hardware without a simulation bound.
- **Docs portal regenerated (G16, `docs/index.html`).**
  `python scripts/build_docs_portal.py --check` failed before; it now passes.
- **Policy files added (G18).** `SECURITY.md`, `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`
  exist; private reporting goes through GitHub Security Advisories. No email or PGP key is
  published, and `SECURITY.md` says so.
- **Anti-abuse strike system marked as a design (G21, `docs/anti_abuse.md`).** §5 specified a
  BLAC/Nymble system that no module implements. It is now labelled "Entwurf, nicht
  implementiert" with what an implementation would need. No pretend code was added.
- **Version-drift gate (G9, `scripts/check_versions.sh`).** One script compares `Cargo.toml`
  with `CHANGELOG.md`, the packaging manifests, the Android build and the README installer
  name. **Still open:** the packaging manifests carry `0.8.x` while the crate is `3.8.28`;
  the script reports each one and the rewrite is a separate change per package format.

### Performance & data path
- **Hub UDP reactor (`src/ghost/net/vpn/hub.rs`).** One `ggn-udp-reactor` thread
  polls every UDP flow socket non-blocking (bounded 16 reads/pass, 2 → 100 ms
  backoff, condvar wake on a new flow) instead of one sleeping OS thread per
  flow. Idle eviction, DNS filter/cache, reply construction and the Windows
  10054 path are unchanged.
- **Client DNS cache + RFC 8767 serve-stale (`vpn/dns_cache.rs`,
  `vpn/client.rs`, `daemon/node.rs`, `vpn/android_jni.rs`).** A fresh hit or a
  stale answer (resolver silent for 1.8 s, served with a 30 s TTL, never past
  24 h) is written straight back to the TUN instead of paying the tunnel RTT.
- **Per-peer transit shaping (`ghost/net/cc.rs`, `ghost/net/mod.rs`,
  `ghost/net/relay.rs`, `daemon/node.rs`).** Each peer is shaped from its own
  measured path and enforced by `try_consume_transit_for`, so one slow peer no
  longer throttles the node; the ceiling caps the sum.
- **QUIC carrier (`ghost/net/quic.rs`, `--features quic`).** BBR congestion
  control (quinn `BbrConfig`, `GHOST_QUIC_CC=cubic|reno` as the escape hatch),
  4 MiB connection/stream windows, 2 MiB datagram buffers; the fixed 50 ms
  `DATAGRAM_ROOM_TIMEOUT` is gone in favour of `send_datagram_wait`.
- **Adaptive RS(2,1) (`ghost/layers/l4_rs.rs`, `ghost/net/mesh.rs`,
  `daemon/framing.rs`, `daemon/relay_fallback.rs`, `socks.rs`).** On a single
  clean `fast`/`shielded` path the SOCKS data path sends two shards instead of
  three — both the CONNECT send and the stream body, which leaves through
  `send3_adaptive` (hysteresis: bypass
  ≤ 0.2 % loss after 3 clean measurements, parity back at ≥ 0.5 %;
  `ghost`/`vantablack` and multipath keep full RS).

### Security — WHITEPAPER §13 Phase 1 (G1, G2, G11, G17, G20)
- **Post-quantum authentication fails closed (G1, `ghost/session/mod.rs`).**
  `Session::is_pq_authenticated()` returned `true` whenever the peer had no
  pinned PQ commitment, so a session that exchanged no PQ material was
  reported as quantum-safe and `daemon/auth.rs` skipped the binding proof for
  it. The getter now requires a pinned commitment **and** a verified binding
  (`pq_auth_state == PQ_STATE_VERIFIED`). A commitment on its own, an unset
  state, or a failed check all return `false`. The state values are exported as
  `Session::PQ_STATE_UNSET` / `PQ_STATE_VERIFIED` / `PQ_STATE_FAILED`.
- **Legacy handshakes no longer claim PQ authentication (G2,
  `daemon/peer_loop.rs`).** The v1 responder and initiator branches called
  `set_pq_authenticated(true)` with no proof, which made a downgrade silent.
  Both now leave the state unset and log a warning naming the peer. The
  un-negotiated V3 and uniform handshake paths carry no PQ commitment either,
  so they follow the same rule.
  **Behaviour change:** application traffic is refused for a peer that arrives
  over one of those paths, unless the operator sets `GHOST_ALLOW_LEGACY_V1=1`
  (accepts `1` or `true`). A failed PQ check is never covered by the flag.
  Nodes and peers that both speak the negotiated (commitment-carrying)
  handshake are unaffected. This is the interoperability decision §13 G1 and
  G2 asked the maintainer to make; it is off by default.
- **Self-updater verifies an Ed25519 signature (G17, `src/control.rs`,
  `src/update_verify.rs`, `tests/update_signature.rs`).** The
  `apply_github_update` path accepted any file of at least 100 000 bytes and
  launched it with `/VERYSILENT`. It now downloads the detached
  `<installer>.exe.sig` asset, verifies it over the exact bytes, re-verifies the
  staged file before launch, and fails closed. The trusted key is
  `option_env!("VANTABLACK_UPDATE_PUBKEY")` (baked at build time), then
  `GHOST_UPDATE_PUBKEY`. With no key configured, an update is refused with a
  "install manually" error — never a size-only check. `check_github_update`
  gains a `windows_setup_sig_url` field; all existing fields are unchanged.
  **Release workflow still has to publish the `.sig` asset and bake the public
  key**, or in-app updates refuse by design.
- **First contact uses HTTPS (G20, `src/main.rs`, `daemon/discovery.rs`,
  `android/.../GhostVpnService.kt`).** `DEFAULT_BOOTSTRAP_URL` was
  `http://83.136.248.61:8080/peers?port=55225` — a plain-HTTP fetch from an
  address baked into the binary, so an on-path attacker could answer first.
  The default is now the project's HTTPS worker endpoint on both desktop and
  Android. The bootstrap URL must be `https://`; a plain `http://` URL (default
  or user-supplied) is refused with a warning unless
  `GHOST_BOOTSTRAP_ALLOW_HTTP=1` is set for LAN or development use. The log
  line names the scheme and host only, never the `id=` fingerprint or `lan=`
  address. `GHOST_SEEDS`, `GHOST_DNS_SEED` and `GHOST_BOOTSTRAP_URL` still
  override it, and peer descriptors keep their normal signature check.
- **Android signing material removed from the repository (G11,
  `android/app/build.gradle.kts`, `.gitignore`).**
  `android/app/vantablack.keystore` was tracked and the release config fell back
  to the literal password `vantablack_mesh_key`, so anyone could sign an APK
  the platform accepts as an update. The keystore is untracked and
  `*.keystore` / `*.jks` are ignored. The fallback is gone: a release build
  throws unless `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`,
  `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` are set, and debug builds use
  the standard local debug keystore instead of the release key.
  **The committed key must be considered burnt:** generate a new one, store it
  as a CI secret, and expect a package-signature change that requires a
  reinstall on every device that took an APK signed with the old key.
  `scripts/new_android_key.sh` generates the replacement (RSA 4096, 10 000 days)
  outside the repository, writes a `0600` env file and the `ANDROID_KEYSTORE_B64`
  blob, and prints no secret. The steps are in `docs/BUILDING.md` ("Signing a
  release") and `android/README.md`.

### Security
- **Two-stage anti-replay.** `SessionGuard::{peek,commit}` are now wired through
  `VpnIngress::open`/`open_v2`, the peer loop and `wan_mesh`: a replayed or
  out-of-window counter is refused **before** the AEAD, and the window advances
  only after the tag verifies, so a forged packet cannot consume a slot. The
  window is per ratchet epoch, because counters restart at zero on every step,
  and the epoch before the current one keeps its own window: rotation neither
  re-opens counters already delivered in the old epoch nor lets a forged or
  stale epoch value reset the live window.
- **RX crypto (`ghost/net/shardsec.rs`).** After two shards authenticate the
  third is never decrypted, and one `EpochKeyring` derivation serves a whole
  message instead of one per shard.
- **Parser hardening (`ghost/net/upnp.rs`, `v2/discovery.rs`,
  `layers/l4_rs.rs`).** `PeerDescriptorV2::from_bytes`, `upnp::element` and
  `decode_aont_rs21` compute offsets with `checked_add` and read with `get`.

### Changed
- **Release profile: thin LTO (`Cargo.toml`).** `[profile.release]` now uses
  `lto = "thin"` instead of `lto = false`. The comment that had disabled LTO
  claimed the `cdylib` and `bin` targets collide on MSVC; on the MSVC host
  `cargo build --release` links both `ggn.exe` and `vantablack.dll` from this
  package. Measured against `lto = false` (`tests/sota_benchmarks`, 3 runs
  each): pipeline AEAD+RS+GTFv2 182.2 → 189.5 MiB/s, ShardSec 61.7 →
  65.5 MiB/s, binary 7.49 → 8.12 MB, crate rebuild 76 → 94 s. `SessionGuard`,
  RS encode and the hybrid signature stayed inside run-to-run noise.
- **Build scripts no longer hardcode one checkout (`scripts/build-gate.sh`,
  `scripts/run-fuzz-wsl.sh`).** Both `cd` into their own repository root now,
  so the gate runs from any clone instead of only `/mnt/c/Users/INTAL Admin/…`.
- **`android/app/build.gradle.kts` no longer falls back to a literal version.**
  The `?: "3.8.3"` default is gone: the Android `versionCode` / `versionName`
  derive from `Cargo.toml` or the build fails, so a stale literal cannot drift
  from the crate version (part of §13 G9).

---

## [3.8.17] — 2026-12-05

UI-only release: no protocol change, no new routing. The exit gateway is now a
*name* wherever a user can see it, and MODE uses the engine's four regimes.

- **Exit gateway: the address never reaches the end user (`src/ghost/net/directory.rs`, `src/control.rs`):**
  - The one configured exit gateway now lives in exactly one place — name, country,
    city and address (`VB_S_DE_FR` = `VB-S [DE-FR]`, Germany, Frankfurt,
    `94.237.84.133:443`), so it is a fixed operational choice rather than a
    field retyped per install.
  - `display_for_addr()` returns `VB-S [DE-FR] · Germany · Frankfurt`, or
    `Mesh exit` for an exit that is not in the table; it cannot return the
    address, and an unknown exit deliberately says nothing about where it is.
  - `/api/status` gains `exit_gateways` (label + region + `builtin`, no address).
  - Desktop: the exit card, the paired-peer override and the settings row show the
    name and region instead of `ip:port` / fingerprint.
  - Mobile: `getActiveHubLabel()` / `getActiveHubRegion()` drive the EXIT GATEWAY
    card (`VB-S [DE-FR]` over `Germany · Frankfurt`); `getActiveHub()` (health
    checks) and the connection path are unchanged. A gateway outside the table is
    `Mesh exit`. Gates: label format, exactly one configured gateway, lookup
    matches only the stored address, an unknown exit never prints its address.
- **MODE: four regimes instead of three labels (`assets/wan_dashboard.html`,
  `MainActivity.kt`):** `Fast | Shielded | Ghost | VantaBlack` replace
  Fast/Stealth/Multi-Hop, each with its real description (hop count, cover
  traffic, Chronos timing, ASN diversity), with `Ghost` as the default and old
  labels mapped on read. The backend strings (`fast`, `shielded`, `ghost`,
  `vantablack`) are unchanged.

## [3.8.16] — 2026-12-05

Core-only release: no new features, no protocol change. Every invariant above
still holds — the changes are in the hot path, the framing budget and the tests.

- **Hub netstack: event wakeups instead of 1 ms polling (`src/ghost/net/vpn/netstack.rs`):**
  - The driver thread slept in a 1 ms `sleep` loop capped at 2 ms per poll; an idle tunnel burned
    wakeups continuously and small packets paid 1–2 ms of polling jitter. The driver now waits on an
    edge (`Wake`: `Condvar` + sticky flag) that `try_feed()` notifies per fed packet and `shutdown()`
    notifies on teardown, with `poll_delay()` (capped at 50 ms) as the only timer wait.
  - A LAN reader blocked on a full `lan_in_tx` now waits for the driver's drain edge instead of
    retrying `try_send` in a 1 ms sleep loop (50 retries per read).
  - `SOCK_BUF` 512 KiB → 1 MiB: 512 KiB was the ~76 Mbps bandwidth-delay product at the measured
    54 ms Frankfurt RTT, i.e. it throttled below the measured 75 Mbps uplink.
  - `VirtualDevice` advertises `TUN_MTU` instead of a hardcoded 1280.
  - New gates: `wake_is_edge_triggered_and_sticky`, `wake_releases_a_blocked_waiter_fast`.
- **Overlay MTU 1280 → 1360 (`src/ghost/net/vpn/mod.rs`, `client.rs`, `AndroidTun::mtu`,
  `GhostVpnService.kt`):**
  - A sealed tunnel datagram is `IP packet + 36 B`; at 1360 it is ≤ 1396 B, inside both GTF bulk
    payload caps (1418 B v2 / 1446 B v1), so the mesh still never fragments a tunnel packet.
  - `MAX_IP_PACKET` was `TUN_MTU - 20`, which silently dropped every full-size inner segment
    (MSS + 40 B headers = 1280 B > 1260 B) on the client's own send path. It is now `TUN_MTU`.
  - New gate: `sealed_tunnel_datagram_fits_a_bulk_frame` asserts the whole budget.
- **Android data path (`src/ghost/net/vpn/android_jni.rs`):**
  - The per-frame `alog!` in `receiver_open` is gone (at 75 Mbps it emitted ~6 500 logcat lines
    per second); frames are counted and summarised every 4096 instead, failures still log.
  - A hard `send_to` failure on the tunnel socket (WLAN ⇄ 5G switch, restarted exit hub) now triggers
    an immediate, rate-limited re-handshake instead of waiting for the 30 s silence watchdog.
- **Bounded DNS answer cache (`src/ghost/net/vpn/dns_cache.rs`, `hub.rs`):**
  - Answers from the hub's resolver are cached (LRU, hard cap 512 entries × ≤ 1400 B) keyed by the
    response's own question; served with the caller's transaction ID and TTLs decremented by age,
    never above the stored TTL and never past the smallest answer TTL (clamped to 300 s).
  - Only `rcode=0` responses with answers are cached; `OPT`/`TSIG`/`TKEY` pseudo-records keep their
    flag bits; a hit answers without opening a WAN flow.
- **Warnings:** `control.rs` opens the browser through `open_url_in_browser(&str)` so `url` is used on
  every target (the `vpn`-only/Android build warned `unused variable: url`).

---

## [3.8.9] — 2026-11-29

- **Zero-Config WAN Rendezvous & STUN Port Advertisement (`src/daemon/discovery.rs`, `deploy/worker-bootstrap/`):**
  - Added KV-backed Cloudflare bootstrap worker (`deploy/worker-bootstrap/worker.js`, `wrangler.toml`) returning `lan` endpoints for same-NAT peers and `pub` endpoints for cross-NAT / 5G peers with 180s TTL and zero observability logging.
  - Updated `http_bootstrap()` in `src/daemon/discovery.rs` to advertise the STUN-mapped external port (`wan_telemetry_snapshot().public_addr.port()`) in `?port=` while keeping the local `mesh_port` in `&lan=`, so 5G peers target the exact open Cone-NAT pinhole on home routers.

---

## [3.8.8] — 2026-11-29

- **Fixed PC Daemon `DashMap` Deadlock (`src/daemon/node.rs`):**
  - Eliminated a critical self-deadlock in the keepalive loop where `for e in nc.sessions.iter()` re-entered `nc.sessions.iter()` and held a writer-preferring `parking_lot::RwLock` shard read guard across `send3_mixed(...).await`, freezing all 4 Tokio workers and wedging the local control server (`127.0.0.1:2270` — `/api/update/check`, `/api/status`, `/api/topology`).
  - Keepalives now snapshot idle `(peer_fp, SealCtx, SocketAddr)` into a `Vec` and drop all `DashMap` guards before awaiting network sends.

---

## [3.8.7] — 2026-11-29

- **Android QR / Invite Link Pairing Fix (`src/ghost/net/vpn/android_jni.rs`, `android/app/src/main/kotlin/dev/globalghost/net/MainActivity.kt`):**
  - Fixed `GhostCore.importInvite` ignoring `ptr` and never initiating a handshake after parsing a scanned `vb://` or `vb-net://` QR code.
  - `importInvite` now immediately initiates non-blocking handshakes to both the peer's public WAN endpoint and any LAN endpoints, and stores them in `AndroidCore.pinned_peers` so reconnects and 5G handovers automatically retry them.

---

## [3.8.6] — 2026-11-29

- **5G Handover Failover, Android Bootstrap Tracker & Keepalive Ack (`android/app/`, `src/ghost/net/vpn/android_jni.rs`, `src/daemon/peer_loop.rs`):**
  - **Restored Android bootstrap tracker URL:** Set `GhostVpnService.DEFAULT_RENDEZVOUS_URL` to match PC's live Cloudflare bootstrap tracker (`https://red-star-512e.papababg02.workers.dev/peers?port=55225`) so 5G phones discover WAN peers automatically.
  - **Eliminated 5G traffic blackhole on Wi-Fi → 5G handover:** `GhostCore_getActiveHub` now checks `is_tunnel_healthy()`, `GhostVpnService` automatically downgrades `tun` from full-tunnel back to DNS-only Ad-Shield mode whenever the active hub becomes unreachable (e.g., leaving Wi-Fi LAN onto 5G) until a WAN peer connects, and `setLanIp("")` clears stale Wi-Fi subnets on handover.
  - **Eliminated 60s idle re-handshakes:** PC `peer_loop.rs` now echoes `b"KP"` keepalive acks on `b"KA"` frames (zero ping-pong), refreshing Android's `last_inbound_ms` even when idle.

---

## [3.8.5] — 2026-11-29

- **Mesh Convergence, Phone-to-Phone Pairing & 5G Stability Fixes (`src/daemon/`, `src/ghost/net/mesh.rs`, `src/ghost/net/vpn/android_jni.rs`, `android/app/`):**
  - **Eliminated 90s PC session drops:** Added `NatHolePuncher::touch_peer()` on every authenticated packet in `peer_loop.rs`, guarded `evict_stale_peers(90s)` against evicting recently active sessions, and shortened PC keepalive cadence (`15s` tick / `20s` idle threshold) to keep 5G CGNAT UDP pinholes open.
  - **Full transitive mesh convergence:** Moved `send_pex()` outside `if beacon_enabled` on PC, merged live Cloudflare tracker peers with Tier-1 cached peers in `http_bootstrap()` (instead of returning early once 1 peer was cached), shortened periodic LAN sweep to `60s`, and added `GHOST_PEX_MAGIC` handling to Android so phones learn all transitive mesh peers from PCs.
  - **Fixed Android socket-theft drops & empty LAN subnet bug:** Eliminated blocking `sock.recv_from()` from `scanLan`/`connectPeer` (making `drainThread` the single reader of `core.sock` and skipping already-connected peers so active PC sessions are never reset), passed real `wlan0` IPv4 from Kotlin (`GhostCore.setLanIp`) to bypass `tun0` (`10.66.0.x`) subnet masking, implemented responder-side `ctr == 0 -> GHOST_RESPONSE__ (ctr == 1)` handshakes in `android_jni.rs` for native Phone ↔ Phone pairing, and added 15s encrypted `GhostCore.sendKeepalives()` for 5G stability.

---

## [3.8.4] — 2026-11-28

- **Desktop & Android UX Overhaul (`assets/wan_dashboard.html`, `android/app/`):**
  - **Continuum & X-Ray:** Replaced cryptic `"9 checks are unmeasured"` messaging with a structured 9-segment status meter, 3-column `Who sees what right now` observer view, plain-English titles/explanations for all 9 security checks (`[PASS]` / `[WAIT]`), and a `ProVerif 2.05` formal-proof summary on both PC and Android.
  - **Plain-English Settings & Dropdown Fix:** Simplified `Settings -> General` (`Block Ads & Trackers`, `Malware & Scam Protection`, `Low-Latency Mode — Best for calls and gaming`), moved power-user controls into `Experimental & Advanced`, added crisp `i` info callouts in `Routing & Proxy`, and fixed background-polling dropdown insta-close.
  - **Android 4-Tab Navigation & Unified Vantablack QR:** Refactored Android `MainActivity` into a 4-tab bottom-nav layout (`Home | Devices | Privacy | Settings`), added `+ Scan QR | Invite QR | Paste Link` peer onboarding, fixed phone-to-phone LAN discovery (`WifiManager.MulticastLock` + `android_jni.rs`), dynamically synced APK `versionName`/`versionCode` from `Cargo.toml`, and unified the Android Invite QR renderer with PC's Connected Liquid Tracks + Stealth-Visor Ghost style (`ErrorCorrectionLevel.H`).

---

## [3.8.3] — 2026-11-28

- **Tier-2 Complete (`energy_currency` & `sharded_compute` in `src/daemon/research_hooks.rs`):**
  - **`repair_ledger` (`energy_currency`):** Wired `GHOST_REPAIR__` mutual erasure-repair receipts (`MutualRepairReceipt`) requiring distinct Ed25519 worker and witness signatures (`worker_pk != witness_pk`) with replay protection and `/api/status` counters.
  - **`compute_offload` (`sharded_compute::lagrange`):** Wired `LagrangeCodedInference` (`GHOST_SHARDED_COMPUTE=1`) enforcing the `d <= 2` scope rule (rejecting non-linear degree > 2 layers client-side) and distinct-ASN worker quorum, completing all 4 Tier-2 modules (`22` `research_hooks` unit tests passing, `0` clippy warnings).

---

## [3.8.2] — 2026-11-27

- **Codebase Cleanup:** Removed verbose inline `///` and `//` comments across `123` Rust files in `src/` (`7,857` `///` lines and `4,290` `//` lines) while preserving all `//!` module-level headers (file purpose, brief explanation, wire layouts/invariants) and `// SAFETY:` invariants (`cargo clippy --all-targets --features research -- -D warnings` clean, `20` `research_hooks` + `48` `layer_tests` passing).

---

## [3.8.1] — 2026-11-26

- **Tier-2 `metabolic` Wiring (`src/daemon/research_hooks.rs::metabolic_guard`):** Wired `MetabolicClock` (`GHOST_METABOLIC=1` default, `GHOST_METABOLIC_HALF_LIFE_SECS=300`, `GHOST_METABOLIC_THETA=2.0`) on `session_established` and `gossip_beat` using transport-verified `/16` (IPv4) and `/32` (IPv6) routing-cluster domains to collapse single-prefix Sybils to one saturated unit and surface `research.metabolic` (`domains`, `mass`, `theta`, `half_life_secs`, `authorized`, `projected_death_secs`) in `/api/status` (`20` daemon hook tests passing).

---

## [3.8.0] — 2026-11-26

- **Tier-2 `sheaf` Wiring (`src/daemon/research_hooks.rs::sheaf_monitor`):** Wired `SheafComplex` (`GHOST_SHEAF___` `OP_OBS` / `OP_EDGE` PDUs, `GHOST_SHEAF=1` default) using discrete protocol counters (`[grid_epoch, grid_cycle, rounds_frozen]`) instead of noisy WAN RTTs to detect split-world / eclipse cycles (`obstruction_cycles`) and surface `research.sheaf` in `/api/status` (`19` daemon hook tests passing, `0` clippy warnings).

---

## [3.7.3] — 2026-11-26

- **Voucher & Onion Unification (`src/daemon/research_hooks.rs`, `src/daemon/peer_loop.rs`):** Unified `BLND!` and `RLY!` transit admission onto a single shared `RelayBandwidthBank` nullifier; added `§6` session-bound relay voucher documentation to `docs/anti_abuse.md`.
- **Control-Plane Telemetry (`src/control.rs`):** Exposed `research_hooks::status_json` (`entropy_beacon`, `braid`, `vault`, `voucher`) in `/api/status` under `#[cfg(feature = "research")]`.

## [3.7.2] — 2026-11-26

- **Configurable Erosion Windows & Keep-Proofs (`src/daemon/research_hooks.rs`):** Replaced hardcoded `3600s`/`900s` constants with floor-guarded `GHOST_EROSION_EPOCH_SECS` (floor `60`) and `GHOST_EROSION_TTL_SECS` (floor `1`); wired `dead_drop::prove_retention_interest` locally and via `OP_KEEP`.

## [3.7.1] — 2026-11-26

- **Multi-Host Vault Distribution (`src/daemon/research_hooks.rs`, `src/ghost/v2/erosion.rs`):** Added `EphemerizerCommittee::share_bytes` / `from_shares` and `GHOST_VSHARE__` (`STORE_SHARE`/`SHARD`/`CHUNK`, `FETCH`, `ITEMS`, `PURGE`) to distribute DTN erosion shares, archive shards, and dead-drop chunks across 3 sorted peers (falling back to local when `< 3` peers are connected).

---

## [3.7.0] — 2026-11-26

> **Versioning Policy:** `vX.0.0` = full major release; `v0.X.0` = module(s) wired, added, or upgraded; `v0.0.X` = bugfixes and small incremental changes (`3.7.x` tracks multi-host hardening toward `v4.0.0`).

### Added / Wired
- **Tier-1 `research` Daemon Hooks (`src/daemon/research_hooks.rs`, `tests/research_tier1.rs`):** Wired all 7 Tier-1 primitives (`braid_identity`, `erosion`, `dead_drop`, `entropy_beacon`, `polysemy`, `mesh_archive`, `bandwidth_voucher`) with durable `.braid`/`.journal` persistence, publish-gate protection, frozen beacon rounds, and DTN vault sealing (`9` integration tests + `12` daemon hook unit tests passing).
- **Architecture & Anti-Abuse Docs:** Added `docs/anti_abuse.md` and `docs/DORMANT_MODULES.md`.

### Removed / Rolled Back
- **SDR & QKD Hardware Backends (`20b7f7d`):** Removed `sdr` (`abos`), `qkd-tls`, `src/ghost/layers/l10_qel_etsi.rs`, and `tests/qkd_etsi014_kme.rs`; removed `landauer.rs` and `photonic_orbit.rs` (`a9a3ea2`).

### Earlier `v3.0.0+` Unreleased Notes

Implements the four primitives `DEV/UNPRECEDENTED_PRIMITIVES.md` lists as
"not yet implemented". They are `research`-gated like every other dormant
module, add no node state, and are not promoted until benchmarked against the
production path.

- **Braid-Locked Identity (`src/ghost/net/braid_identity.rs`):** each ratchet
  step rotates the Ed25519 identity key and signs
  `(height, next_pk, braid)` with the retiring key, where
  `braid = H(prev_braid || next_pk || transcript)`; the transition is a
  200-byte certificate. One key may have exactly one child, so a cloned node's
  second signed child is a self-authenticating `CloneProof` under the fork key
  — no ledger, no witness vote. Also implements the epidemic bound
  `R <= (ln N + ln ln(1/delta)) / (2 ln f)`. Tests:
  `a_linear_braid_extends_without_a_fork`,
  `two_transitions_from_one_key_are_a_self_authenticating_proof`,
  `a_fork_at_a_later_height_still_proves_the_clone`,
  `a_tampered_transition_is_refused`, `a_replayed_transition_is_stale`,
  `a_transition_is_two_hundred_bytes_and_round_trips`,
  `the_collision_bound_is_the_theorem_bound`.
- **Metabolic Cryptography (`src/ghost/net/metabolic.rs`):** authority is the
  sum over physically distinct domains of the saturated max-potential
  `2^{-(t - t_p)/half_life}` in `[0, 1]`, so a Sybil flood inside one domain is
  worth one pulse. A seized node fed unbounded Sybils across `k < theta`
  domains still falls below threshold by
  `t0 + half_life * log2(m_honest / (theta - k))`, with no revocation packet.
  Tests: `a_domain_contributes_at_most_one_however_many_sybils_pulse`,
  `mass_halves_every_half_life`,
  `an_infinitely_fed_adversary_still_dies_at_the_theorem_deadline`,
  `a_mass_already_below_the_threshold_dies_now`,
  `collusion_at_the_threshold_has_no_finite_bound`,
  `a_fresh_pulse_restores_capability`, `a_clock_needs_a_real_half_life`.
- **Photonic Secret Orbit (`src/ghost/net/photonic_orbit.rs`):** a 256-bit key
  is split into three XOR shares whose phases around a fiber loop are
  validated to leave no two inside silicon at once. Reports the duty cycle
  (`n * dwell / T`, 0.015 % for the 40,000 km / 10 µs plan), the collision
  schedule, one-share seizure, and one-orbit evaporation after a fiber cut.
  Tests: `the_planetary_orbit_is_two_hundred_milliseconds`,
  `no_two_shares_are_ever_in_silicon_at_the_same_instant`,
  `the_matter_duty_cycle_is_the_silicon_fraction`,
  `overlapping_phases_are_refused`,
  `one_share_reveals_nothing_and_all_three_rebuild_the_key`,
  `a_planetary_seizure_captures_one_share_and_one_orbit_erases_the_key`.
- **Thermodynamic Exhaust (`src/ghost/net/landauer.rs`):** exact
  `H(S_{t-1} | S_t, X_t)` for a deterministic finite-state update map, the
  reflecting saturating-walk statistic (which erases `2/levels` bits per
  symbol at fair input — only the two clamped boundaries merge histories —
  and less for a predictable stream), and the `k_B T ln 2` power floor. Tests:
  `a_bounded_walk_erases_two_bits_per_level_at_fair_input`,
  `more_memory_means_less_irreversible_erasure`,
  `a_predictable_stream_leaves_less_history_to_erase`,
  `a_shift_register_erases_exactly_the_bit_that_falls_off`,
  `an_injective_update_erases_nothing`,
  `the_landauer_power_is_the_erasure_rate_times_kt_ln2`,
  `a_room_temperature_wiretap_is_a_physical_bound_not_a_denial_mechanism`,
  `a_walk_round_trips_its_levels`.

## [3.0.0] - 2026-11-25 - Full Epistemic Mesh Release (V3 Stage 7)

Completes [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md). Stage 7 closes the pipeline
by landing the four frontier tracks the stage names as research-gated modules and
by making the release gate measurable instead of asserted. No production packet
path changes: every new primitive is behind `--features research`, matching the
existing dormant-module policy, and each one is only promoted once benchmarked.

- **Chrono-Erosion (`src/ghost/v2/erosion.rs`):** a `(t, n)` Shamir committee
  over Ristretto255 holds an epoch secret and publishes `K = k * G`. A bundle key
  is wrapped under `H(k * M)` where `M = H_G("VB-EROSION-BUNDLE-V1" || bundle_id)`;
  the mask is obtained by a blinded threshold evaluation (`B = r * M`, `t`
  partials each carrying a Chaum–Pedersen DLEQ against the member's published
  share commitment, Lagrange interpolation at zero, unblind with `r^-1`), so the
  committee never learns which bundle it served. At the expiry epoch members
  volatile-zeroize their share bytes: once fewer than `t` remain, the wrapped
  key is unreadable without breaking CDH, whatever the archive holds. Shares are
  stored as canonical scalar bytes precisely so the wipe is a `zeroize` call and
  not a dropped reference. Tests: `a_bundle_is_readable_only_before_its_epoch`,
  `the_committee_forgetting_is_what_kills_the_bundle`,
  `fewer_than_threshold_partials_cannot_unblind`,
  `a_partial_evaluation_not_bound_to_its_commitment_is_refused`,
  `the_mask_binds_the_bundle_and_its_epoch`, `a_dead_committee_refuses_to_seal`.
- **LC-Vantablack (`src/ghost/net/sharded_compute/lagrange.rs`):** the raw byte
  RS(2,1) path only commutes with byte-linear operations, so an arbitrary layer
  destroys it. `K` quantized input tensors plus `T` uniform masks are
  interpolated into a degree-`K+T-1` Lagrange polynomial over `F_{2^31-1}`, each
  worker evaluates a degree-`d` layer element-wise, and the client
  Berlekamp–Welch-decodes the degree-`d(K+T-1)` composite codeword, tolerating
  `S` silent stragglers and `A` liars exactly when
  `N >= d(K+T-1) + 1 + S + 2A`. The `T` masks are information-theoretic privacy,
  not obfuscation. Tests: `the_worker_bound_is_the_theorem_bound`,
  `a_linear_layer_survives_one_straggler_and_one_liar`,
  `a_quadratic_layer_needs_and_gets_the_bound`,
  `one_worker_learns_nothing_about_the_input`, `malformed_jobs_are_refused`,
  `field_arithmetic_round_trips`.
- **Causal Polysemy (`src/ghost/net/polysemy.rs`):** an `(n, k, r)` additive code
  over `F_{2^8}` carries one decryptable message per `k`-subset of physical
  paths. Whichever `k` paths survive collapse to that world; the censor's own cut
  selects the reality that materializes, while every world needing the lost path
  stays information-theoretically invisible. Shard size is exactly the
  counterfactual capacity `C(n-1, k-1) * r`. Tests:
  `every_world_collapses_from_its_own_paths`,
  `a_cut_path_selects_the_world_that_survives`,
  `a_lost_path_leaves_the_hidden_world_a_bijection`,
  `the_shard_is_exactly_the_counterfactual_capacity`, `malformed_frames_are_refused`.
- **Epistemic Sheaf Cohomology (`src/ghost/net/sheaf.rs`):** authenticated
  sessions carry a 1-cochain of observation discrepancies. A spanning-forest
  potential fit decides exactness — `H^1` vanishes iff one global reality
  explains every local view — and each contradicting non-tree session yields a
  fundamental cycle with non-zero holonomy, i.e. a witness that a split-world
  MitM or eclipse boundary exists even when 100% of nodes pass their own local
  checks. Tests: `one_consistent_reality_has_no_obstruction`,
  `a_split_horizon_leaves_a_non_zero_cohomology_class`,
  `a_single_falsified_session_is_localised_and_quantified`,
  `holonomy_is_invariant_under_a_gauge_shift`, `malformed_sessions_are_refused`.
- **Live census over PEX (`src/ghost/v2/xray.rs::census`, `src/daemon/discovery.rs`,
  `src/daemon/peer_loop.rs`):** the Stage 6 census was verifiable but never fed,
  so a running daemon reported `census_population: unknown`. Each node now
  announces its signed epoch ticket in a `GHOST_CENSUS__` PEX frame. The
  receiver verifies the epoch signature and then **discards the claimed cell**:
  it counts the cell it derives from the address the encrypted frame actually
  arrived from (`observed_cell`, a `/24` for IPv4 and `/48` for IPv6), and the
  lottery value is derived from that cell alone. That closes two holes a naive
  gossip path would have opened — fifty identities in one subnet stay one cell,
  and nobody can grind a small order statistic, because a cell has exactly one
  value per epoch. Relayed third-party entries are dropped: without the endpoint
  that carried them there is no cell to count. Cells are only gossiped as
  hashes, so the wire form still carries no address. Tests:
  `a_live_announcement_counts_the_observed_cell_not_the_claimed_one`,
  `sybils_in_one_subnet_are_one_cell_whatever_they_claim`,
  `a_grinded_value_cannot_move_the_census`,
  `a_stale_or_mislabelled_announcement_is_refused`,
  `the_pex_batch_round_trips_and_carries_no_address`,
  `two_hundred_routing_domains_clear_the_anonymity_floor` (512 distinct `/24`s
  clear the 200-relay floor), plus the daemon-side
  `only_the_senders_own_announcement_is_accepted` and
  `a_frame_without_an_observed_endpoint_counts_nothing`.
- **Reproducible release gate (`scripts/reproducible_hash.sh`):** a deterministic
  source manifest plus two release builds in fresh target directories. Measured
  here, the two builds differed in exactly 24 bytes until the MSVC linker was
  told not to stamp the COFF header and debug directory; with
  `-C link-arg=/Brepro` both builds hash
  `5f5cc0a1871b0f3bacf071c0e946f4a212bbef4c5d51a2c680436bc835ba32da`. The script
  applies the flag automatically on a `windows-msvc` host.
- **Version:** `3.0.0` in `Cargo.toml`, `Cargo.lock`, `assets/app.rc`
  (`3,0,0,0`), Android `versionCode 300` / `versionName "3.0.0"`.

Verification: `cargo test --lib --features research --no-fail-fast` → 760
passed, 0 failed, 1 ignored (732 before this stage, +28); `cargo test --lib` →
720 passed (714 before). Full `cargo test --features research --no-fail-fast`
green including the multi-NAT and multi-hop integration suites;
`cargo clippy --all-targets -- -D warnings` and the `research` variant clean;
`cargo fmt -- --check` clean. ProVerif 2.05 was run in WSL over all five models
via the new `scripts/formal_verify.sh`: every model reproduces the committed
attestation's RESULT lines exactly, including the positive reachability
witnesses. No signed packages were produced — this host has no signing keys, so
installers remain withheld. See `DEV/STAGE7_PROGRESS.md` for the open items.

---

## [2.7.0] - 2026-11-24 - Physical & Coercion-Resistant Hardening (V3 Stage 6)

Completes Stage 6 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md). The release adds
the four physical/epistemic primitives the stage names — light-cone jurisdiction
proofs, a coercion-proof dual-plane tail, a zero-address population proof, and
RF reciprocity key extraction — and wires the census and jurisdiction evidence
into the truth ledger rather than leaving them as library code. One existing
behaviour changes on the wire path: the GTF jitter tail is now random per
message (see below), which is required for deniability under key coercion.

- **Vanta-Subliminal Tail (`src/ghost/layers/l2_aead.rs`, `src/ghost/net/mod.rs`,
  `src/daemon/framing.rs`):** the 64-byte tail was a deterministic HMAC of the
  session key and seal metadata. An auditor handed the coerced decoy key could
  therefore recompute it and detect a substituted tail — the one thing a hidden
  channel must not permit. Tails are now 64 uniform random bytes drawn once per
  message (`net::random_tail`) and carried on the header/`SealCtx` so every shard
  and the receiver use the same bytes; they remain authenticated as AEAD
  associated data. `l2_aead::subliminal_tail_seal`/`subliminal_tail_open` add the
  optional 48-byte hidden plane (XChaCha20-Poly1305 into the 64-byte tail, fresh
  domain-separated nonce), so an unused random tail and a used one are the same
  length and both leave the decoy frame opening cleanly. Tests:
  `the_hidden_plane_round_trips_and_is_exactly_one_tail_long`,
  `a_random_tail_opens_no_hidden_plane_and_neither_does_a_tampered_one`,
  `the_hidden_plane_is_bound_to_epoch_direction_and_frame_nonce`, and the framing
  test now asserts two messages do not share a tail.
- **LightCone-Proof + causal hops (`src/ghost/net/sovereign_cloud.rs`):** a
  device's jurisdiction is no longer its own declaration. `LightConeProof`
  carries ≥3 anchor measurements; `verify` rejects impossible RTTs (faster than
  fibre), stale/thin/duplicate proofs, recomputes the cone intersection in a
  tangent plane, and `verify_in` requires the whole certified disc to sit inside
  the requested perimeter (EU/US/CH/APAC bounding regions). Placement only
  accepts attested devices; `SovereignDevice::jurisdiction` is reporting-only.
  `CausalHopWitness::classify` composes three proofs and refuses overlapping
  regions, reporting `KeyDisjoint` unless keys are hardware-bound in a
  `hardware-tpm` build. Tests:
  `a_light_cone_proof_certifies_a_position_inside_every_cone`,
  `a_claim_faster_than_light_is_refused`,
  `a_stale_or_thin_proof_is_not_evidence`,
  `placement_requires_a_proof_rather_than_a_declaration`,
  `a_swiss_proof_cannot_hold_an_eu_object_without_being_inside_the_perimeter`,
  `a_causal_hop_witness_requires_pairwise_disjoint_cones`,
  `a_proof_needs_configured_anchors`. (The module is `research`-gated, as before.)
- **Blind Census (`src/ghost/v2/xray.rs`):** VRF-shaped per-epoch tickets
  (deterministic Ed25519 over a hashed cell commitment — no IP, port or static
  key), an `m`-minimum sketch that keeps the 64 smallest distinct cells, and the
  `(m-1)/U_(m)` estimator with an exact 99% lower confidence bound computed from
  the binomial order-statistic law. Sybils in one cell collapse to one entry. The
  ledger gains a `census_population` invariant: anonymity needs a *proven* lower
  bound of 200 distinct cells, not a reachable relay count. Tests:
  `the_sketch_is_an_unbiased_estimator_of_a_population`,
  `sybils_in_one_cell_collapse_to_one_entry`,
  `a_ticket_is_bound_to_its_epoch_cell_and_key`,
  `the_gossiped_sketch_carries_no_address`,
  `the_lower_bound_is_never_above_the_truth_for_a_small_sketch`.
- **RF-CRKG + monotone combiner (`src/ghost/layers/l10_qel.rs`):**
  `ReciprocityCapture` → quantized excursions → Hamming(7,4) syndrome
  reconciliation (single-error-per-block, 3 leaked bits per 7) → HKDF privacy
  amplification, refusing a channel whose Maurer capacity is non-positive or
  whose surviving bits are below 256+128. `combine_monotone` implements
  `HMAC(K_ML-KEM, HMAC(K_X25519, K_L10 ‖ transcript))`, so uniformity in any one
  key survives the other two being known. Tests:
  `reciprocity_derives_the_same_secret_on_both_ends`,
  `reciprocity_refuses_a_channel_an_eavesdropper_can_follow`,
  `reciprocity_refuses_a_capture_too_short_to_amplify`,
  `a_real_sounding_capture_flows_through_quantization_and_agrees`,
  `the_monotone_combiner_binds_every_input`.
- **Version:** `Cargo.toml` / `Cargo.lock` / `assets/app.rc` at 2.7.0 /
  2,7,0,0; Android `versionCode 270`, `versionName 2.7.0`.
- **Verification:** `cargo test --lib --no-fail-fast` → **714 passed, 0 failed,
  1 ignored**; `cargo test --lib --features research --no-fail-fast` → **732
  passed, 0 failed, 1 ignored**; full `cargo test --features research
  --no-fail-fast` green across bins and integration tests; `cargo clippy
  --all-targets --features research -- -D warnings` clean; `cargo fmt -- --check`
  clean; `DEV/V3_PIPELINE.md` unchanged at 9,132 bytes.
- **Honest boundaries:** no HF sounder is attached to this host, so RF-CRKG is
  exercised on synthetic/worker-supplied captures; `GHOST_QEL_BACKEND=rf_reciprocity`
  is refused as a label backend because the exchange is interactive. Light-cone
  proofs are evidence about the signing key's location, not silicon — only a
  `hardware-tpm` build upgrades causal hops to `PhysicallyDisjoint`. Census
  tickets are verified by the node but no live ticket-ingestion path feeds the
  process-wide sketch yet, so `census_population` is `unknown` until peers send
  them (by design, not a pass).

## [2.6.0] - 2026-11-24 - Adoption Engine (V3 Stage 5)

Completes Stage 5 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md): the everyday
surfaces now have one-click entry points, and the claims that cannot be proven
locally are withheld rather than asserted. The transport is unchanged; this
release is the adoption layer over the Stage 1–4 primitives.

- **One-click surfaces (`src/ghost/v2/adopt.rs`, `src/control.rs`,
  `assets/wan_dashboard.html`):** the dashboard exposes TUN, DNS, Drop, Expose
  and Party actions backed by `GET /api/v2/adopt/status` and
  `POST /api/v2/adopt/{drop,expose,party,dns,tun}`. Drop starts a real
  `PortalRegistry` session, Expose starts the token-gated relay, Party preflights
  both UDP ports before claiming success, and DNS starts the loopback stub. Drops
  carry typed, expiring `vb-drop://` room codes; Expose and Party do the same.
  Room parsing rejects wrong schemes, malformed hex and expired codes. Tests:
  `room_codes_round_trip_and_reject_the_wrong_family_or_expiry`,
  `a_one_click_drop_returns_a_parsable_room_code`,
  `a_one_click_expose_returns_a_token_and_room_code`,
  `a_one_click_party_preflights_both_ports_and_returns_a_room_code`,
  `a_one_click_dns_stub_binds_and_answers_with_an_address`.
- **TUN/DNS one-click:** DNS starts the loopback stub. `POST /api/v2/adopt/tun`
  now opens the platform device (`ggn0`) and holds it for the process, reporting
  the real interface and MTU; a second call reports `already_running`, and
  `{"action":"stop"}` releases it. A refused device is a `409` with a typed
  reason — `feature_missing`, `privilege_denied` (Administrator or
  CAP_NET_ADMIN/root), `device_missing` (`wintun.dll` or `/dev/net/tun`) or
  `unsupported` — never a started interface. Status reports `tun_running`.
  Tests: `the_tun_device_really_opens_and_is_released_instead_of_being_claimed`,
  `a_refused_tun_device_is_classified_by_privilege_or_driver`,
  `dns_is_one_click_and_tun_starts_or_refuses_with_a_reason`. The test exercises
  the in-memory device (`GHOST_VPN_FAKE_TUN`); a real interface still needs the
  host's privilege, which CI cannot supply.
- **Opt-in AC-powered Blind Relay (BTCr v2):** `blind_relay_enabled` and
  `blind_relay_ac_only` are persisted consumer settings. Enabling refuses with a
  reason when the AC-only promise cannot be measured (no reading, battery, or a
  stale reading), and the boot path (`src/daemon/node.rs`) creates the relay role
  only when that same measured policy says `Serving`. BTCr v2 still issues
  tickets only for signed relay receipts; the toggle does not mint anything.
  Tests: `blind_relaying_is_off_until_opted_in_and_withholds_without_fresh_ac`
  (disabled, unmeasured, battery, stale AC, fresh AC, explicit no-AC opt-in).
- **Installer signing gate wired into status:** `packaging/verify_signed_release.sh
  [--json] [dist]` verifies Authenticode, Homebrew bottle, `.deb` and APK, emits
  per-family `{kind, artifact, signed, sha256}` evidence with the failure
  reasons, and exits non-zero unless all four verify. `adopt::installer_report`
  runs it only when `GGN_SIGNED_DIST` names a release directory (optionally with
  `GGN_SIGNED_RELEASE_VERIFIER`), caches the verdict for 300 s, and feeds it to
  `installer_claim`; `GET /api/v2/adopt/status` reports `installers` plus
  `installer_evidence {ran, source, checked_at, ttl_secs}`. A withheld or
  unparseable verdict is reported as withheld, never as partial success. Tests:
  `the_signed_release_verifier_decides_the_installer_claim`,
  `a_signed_installer_claim_needs_all_four_families_and_real_signatures`. The
  script's success path was checked with stub signers (four families, real
  digests). No production key material exists here, so the release claim stays
  **withheld**.
- **Power probe cached off the request path:** `adopt::PowerCache` keeps one
  reading for `POWER_TTL_SECS` (60 s), so status and relay reporting read the
  same observation instead of spawning PowerShell on every poll. An explicit
  opt-in calls `probe_power_evidence()` for one real measurement, and a clock
  that moves backwards forces a re-probe. Test:
  `the_ac_probe_is_cached_for_the_ttl_instead_of_running_per_request`.
- **One-line relay container:** `deploy/docker-compose.relay.yml` runs
  `ggn --relay-only` with `GHOST_EXIT=0` and `GHOST_NO_GUI=1`; test
  `the_relay_container_really_runs_relay_only` fails if that command drifts.

Stage 5 verification: `cargo test --lib --no-fail-fast` 701 passed, 0 failed, 1
ignored; `cargo clippy --all-targets -- -D warnings` and `cargo fmt -- --check`
clean; 2.6.0 resource test passes. `DEV/V3_PIPELINE.md` is unchanged at 9,132
bytes. Open items are listed in `DEV/STAGE5_PROGRESS.md`: relay activation still
applies on the next daemon restart, a real TUN device needs host privilege
(only the in-memory path is exercised here), and no installer family has a
production signature until the release signing keys are configured.

## [2.5.0] - 2026-11-24 - Traffic & Clock Physics (V3 Stage 4)

Completes Stage 4 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md): the renewal
shaper now has a measured burst contract, clock pacing evidence expires, and
the NVIS profile is enforced as physics rather than prose. All three are gated
to `ghost`/`vantablack`; `fast` and `shielded` inherit no timing requirement.

- **Shaped-RACS (`src/ghost/v2/racs.rs`):** the renewal schedule no longer wraps
  ON across a cycle boundary, and slot 0 of every cycle is a guard OFF slot.
  That makes the burst bound real: max ON run 3 slots (750 ms), duty ≤ 0.35,
  576-byte frames, measured over a 240-slot window with at least 48 slots before
  shaping counts as evidence. `shaping_evidence()` reports the schedule window,
  emissions, max run, duty and last emission; the ledger verifies
  `cover_traffic` only when that evidence is fresh and within contract. Frames
  emitted with no shaping evidence are `Unknown`, a burst/duty violation is
  `Failed`, and neither can produce the anonymity claim. Tests:
  `measured_windows_never_exceed_the_burst_or_duty_contract`,
  `the_contract_rejects_a_long_burst_or_a_high_duty_cycle`,
  `too_short_a_window_is_not_shaping_evidence_yet`,
  `cover_claim_is_withheld_without_fresh_shaping_evidence`,
  `a_shaping_burst_violation_fails_the_cover_claim` (10 `racs` tests).
- **Horizon-Chronos (`src/ghost/v2/chronos.rs`):** `ChronosEvidence` carries the
  measured inner/outer RTTs, stationary horizon, residual, observation count and
  unix timestamp. It is verified only when both clocks were observed, the
  evidence is at most 120 s old, the inner flow is at or inside the horizon, and
  the classifier says `Consistent`. The ledger adds `layer_clocks` only for the
  Umbra planes: stale evidence is `Unknown`, a circuit past the horizon is
  `Failed`. Tests: `the_horizon_boundary_is_inclusive_and_one_millisecond_past_it_fails`,
  `clock_evidence_expires_at_the_ttl_boundary`,
  `a_single_observation_is_not_a_clock_claim`,
  `stale_chronos_evidence_is_unmeasured_not_verified`,
  `a_circuit_outside_the_stationary_horizon_fails_the_clock_claim` (12
  `chronos` tests).
- **Narrowband NVIS (`src/ghost/v2/nvis.rs`, `abos/WHITEPAPER.md`):** an
  executable GhostCell-Nano contract — carrier 2,000–10,000 kHz, occupied
  bandwidth 3,000–24,000 Hz, information rate 24–48 bps, 30–60 s per 180-byte
  cell, spreading gain 20.9–27 dB. Measurements outside those bounds are
  refused, never clamped (the withdrawn 1 Mcps plan fails validation). A profile
  is evidence for 900 s; `/api/v2/nvis` and the ledger's `nvis_profile` invariant
  report `unmeasured`/`stale` rather than inventing a channel. Tests:
  `documented_corners_produce_thirty_and_sixty_seconds`,
  `an_impossible_wideband_plan_is_refused_rather_than_clamped`,
  `a_missing_or_stale_measurement_withholds_the_claim`,
  `nvis_claim_requires_a_fresh_measurement`, plus the API's unmeasured test (5
  `nvis` tests). No on-air SDR measurement path ships in this build, so the
  endpoint honestly remains `unmeasured` until the radio layer calls
  `note_channel_sample`.
- **Regime isolation (`src/ghost/v2/regime.rs`):** `timing_hardened`,
  `shaping_required` and `chronos_required` are true only for `ghost` and
  `vantablack`; `fast`/`shielded` keep their existing policy and gain no ledger
  requirement. Tests: `timing_hardening_is_strictly_the_umbra_planes`,
  `effective_fast_policy_is_unchanged_by_timing_hardening`,
  `fast_and_shielded_are_not_charged_timing_hardening` (9 `regime` tests).
- **Verification:** `cargo test --lib --no-fail-fast` → 688 passed, 0 failed,
  1 ignored; `clippy --all-targets -- -D warnings` clean; `fmt -- --check`
  clean; the version-resource test passes with `FILEVERSION 2,5,0,0`. The
  formal-attestation gate was re-probed on this tree: appending one comment to
  `formal/ghost_session.pv` failed the build with exit 101 and the hash
  mismatch; restoring the file rebuilt with exit 0.

## [2.4.0] - 2026-11-24 - Epistemic Truth Ledger (V3 Stage 3)

Completes Stage 3 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md): a `Verified`
wire claim now requires a token only the measurement layer can mint, stale
tokens degrade to `Unknown`, and the binary carries the hashes of the formal
models it was built from.

- **`WireWitness<P>` type-level gate (`src/ghost/v2/xray.rs`):** the ledger's
  `circuit_hops`, `cover_tx` and `nonce_echo_hops` fields are no longer `u8` /
  `u64` values. They are typed tokens whose fields are private and whose only
  constructor is visible inside `xray`. `api.rs` can pass a witness through but
  cannot write `Some(3)` from a regime flag, a peer's claim, or a JSON body; the
  CLI has the same restriction. Tokens expire (circuit 300 s, cover 120 s, echo
  300 s) and `build` demotes stale ones to `Unknown` for every invariant and
  observation at once.
- **Measured producers:** `circuit_hops_witness()` reads the route the SOCKS5
  proxy recorded (with its timestamp), `cover_tx_witness()` reads the RACS
  emission counter and the time of the last frame, and `nonce_echo_witness()`
  reads the last verified signed echo. `control.rs` now passes those through
  instead of raw counters.
- **Live signed echo:** the daemon's NECHO tick no longer falls back to
  `unwrap_or(1)` when no circuit exists; it skips the challenge. A one-hop claim
  can no longer be manufactured from "no route yet", and the existing
  three-hop signature test still covers the verified path.
- **N_eff in the API:** `xray_endpoint_uses_neff_domain_clustering` drives
  `Witnesses` with 400 relays in one `/24` and asserts the API reports the
  `relay_population` invariant as failed, with N_eff named, and withholds the
  claim. The xray-side Sybil tests remain.
- **Proof-Carrying Claim Graph (`build.rs`, `formal/attestations.json`,
  `scripts/formal_attest.sh`):** the attestation records the SHA-256 of every
  formal model and the `RESULT` lines ProVerif 2.05 produced (5 models, 18
  results). `build.rs` verifies every hash, refuses unattested `.pv` files, and
  embeds the table; the ledger exposes it as `formal` provenance. Editing a
  model without re-running the attestation fails the build — verified by
  appending one comment to `ghost_session.pv` (build exit 101, hash mismatch)
  and restoring it (build exit 0). A unit test also compares the embedded hashes
  with the files on disk so a stale attestation cannot be committed silently.
- **Verification:** `cargo test --lib` → 668 passed, 0 failed, 1 ignored;
  `ghost::v2::xray` 15 passed; `ghost::v2::api` 6 passed;
  `cargo clippy --all-targets -- -D warnings` clean; `cargo fmt -- --check`
  clean; the version-resource test passes with `FILEVERSION 2,4,0,0`.

## [2.3.0] - 2026-11-24 - Honest Multipath (V3 Stage 2)

Completes Stage 2 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md): the
`m >= c + f + 1` bound is enforced by one constructor, L3 threshold sharing runs
on the same ramp engine as L4, and bonding refuses carriers that are not
physically distinct.

- **Bonding refuses non-distinct paths (`src/ghost/v2/hpeb.rs`):** `bond_with`
  selected `available()`, so two unpinned sockets, or two interfaces behind one
  local address, produced a "bonded" set while `is_bonded()` already returned
  false. Selection is now `bondable()` — live, pinned, one per distinct local
  address, cheapest wins an address collision — so an unpinned path cannot
  receive a shard or inflate `m`. `live_interfaces()` reports the same set. The
  test `bonding_refuses_paths_that_are_not_physically_distinct` was written
  first and failed on the old code at the unpinned case.
- **Theorem 1 enforced in one place (`src/ghost/layers/l4_rs.rs`):**
  `RampParams::for_paths(m)` refuses `m < 3` and `m > 255` and returns
  `(c = 1, r = m - 2, f = 1)`; `hpeb` uses it instead of recomputing the triple.
  `m >= c + f + 1` holds by construction and is asserted for every parameter set
  in the sweep.
- **Exhaustive `m = 3..=8` sweep (`l4_rs`):** for every `(c, r, f)` with
  `r >= 1` and `m = r + c + f` in `3..=8`, all `2^m` shard subsets are decoded:
  subsets of size `>= r + c` return the payload, smaller subsets return `None`.
  Boundary coverage: 255 shards including index 254, `c = 0` availability-only,
  duplicate / out-of-range / mismatched shards, empty and short payloads, and
  every ramp scheme's wire encoding.
- **HPEB path sweep (`hpeb`):** for `m = 3..=8`, one shard leaves per interface,
  every single-path outage recovers, every two-path outage fails, and one shard
  never recovers. `path_changes_reselect_the_scheme_and_honour_the_new_path_count`
  drops two of five paths (`m = 3`), restores them (`m = 5`), and falls back to the
  explicit `Xor2` / `Duplicate2` modes at two paths.
- **L3 on the ramp engine (`src/ghost/layers/l3_shamir.rs`):**
  `split_secret_ramp` / `join_secret_ramp` express threshold sharing as
  `(c, r = 1, f)`; shares are self-describing (`index + 4-byte frame + 32 secret
  bytes`). `ThresholdGroupKey` (3-of-5 is `c = 2, r = 1, f = 2`) is built on it:
  all ten 3-share subsets reconstruct, and `c = 0`, `r != 1`, `m < 3`, duplicate
  indices, out-of-range indices, wrong share lengths and below-threshold sets are
  refused. The legacy 2-of-3 encoding is retained because OMR envelopes outlive
  an upgrade; new threshold work uses the unified primitive.
- **Verification:** `cargo test --lib` → 665 passed, 0 failed, 1 ignored;
  `cargo clippy --all-targets -- -D warnings` clean; `cargo fmt -- --check`
  clean; `ghost::icon::tests::version_resource_is_readable_by_the_shell` passes
  with `FILEVERSION 2,3,0,0`; ProVerif 2.05 was re-run on all five models and
  their witness/secrecy results are unchanged (Stage 2 does not list ProVerif,
  but the models were not left unchecked).

## [2.2.0] - 2026-11-24 - Cryptographic & Formal Credibility (V3 Stage 1)

Completes Stage 1 of [`DEV/V3_PIPELINE.md`](DEV/V3_PIPELINE.md). The BTCr v2 and
ProVerif work that stage specified was already in the tree; this entry gates it
and fixes the one required property that was still process-local.

- **BTCr spend state now survives a restart (`src/ghost/v2/btcr.rs`):** Ticket
  nullifiers and redeemed work-receipt nullifiers lived only in a process-global
  `HashSet`, so restarting forgot every spend: the same beneficiary-signed receipt
  could mint another ticket and the same ticket could be spent again. Both sets are
  written atomically to `v2/btcr_spend_journal.json` beside the wallet (both
  governed by `GHOST_DATA_DIR`), reloaded on first use, and persisted before the
  operation reports success. A failed write removes the in-memory entry again; an
  unreadable journal refuses mints and spends rather than starting empty. Tests:
  `spend_history_survives_a_restart`,
  `a_corrupt_journal_refuses_instead_of_forgetting`.
- **Issuer key is private and bucketed (`src/ghost/v2/btcr.rs`, `src/ghost/v2/api.rs`):**
  `k_root = HKDF-SHA256(identity.key, "VB-BTCR-V2")`; the fingerprint is never an
  input. `k_{day,tier}` is derived per quantized UTC-day/work-tier bucket and
  `K_{day,tier}` is the published key, so tickets in one bucket share an anonymity
  set and re-labelling metadata selects a different key. Tests:
  `the_root_key_is_private_and_seed_determined`,
  `bucket_keys_are_distinct_per_day_and_tier`,
  `a_ticket_does_not_verify_outside_its_bucket`.
- **Receipts and tickets are single-use:** issuance requires a beneficiary-signed
  `btcr-receipt:v1` with non-zero work, and the 81-byte ticket is checked against
  its own bucket before spending. Tests:
  `a_work_receipt_can_only_be_redeemed_once`, `a_replayed_ticket_is_refused`,
  `ticket_encoding_round_trips_in_81_bytes`.
- **Formal models are non-vacuous:** `ghost_session.pv` transmits the KEM
  ciphertext and defines DH commutativity; `session_ratchet.pv` runs initiator and
  responder as separate processes with an explicit state leak; `ghost_circuit_unlinkability.pv`
  uses `origin_id` to derive the reply tag, and `ghost_circuit_equiv.pv` carries the
  observational-equivalence check. ProVerif 2.05 result on 2026-11-24: all five
  models return their expected results, with every positive reachability witness
  reported as reachable (`not event(...) is false`).
- **Verification:** `cargo test --lib btcr` → 14 passed; `cargo test --lib` →
  656 passed, 0 failed, 1 ignored; `cargo fmt -- --check` clean; `cargo clippy
  --all-targets -- -D warnings` clean; ProVerif 2.05 on all models with witnesses.

## [2.0.0] - 2026-11-22 - The Everyday Layer: Drop, Expose, Party, Regimes, `.vb` Names & X-Ray

Implements the Tier-1 items of `DEV/v2_roadmap_ranked.md` plus five Tier-2 items,
with an item-by-item status (including what is deliberately deferred and why) in
[`DEV/V2_BUILD_STATUS.md`](DEV/V2_BUILD_STATUS.md). New code is `src/ghost/v2/`.

Evidence build: `target/debug/ggn.exe` SHA-256 `78e9dffdd7c0d6b9c61be6e4c7ebf177d527a4da0fb803b872823a3446f52c84`, built with `--features quic,reality-front,pq-tls` from HEAD `a94f2bddb5eea8e6c70ef3c6125710e621aa032a` plus this worktree.

- **HPEB multipath — `ggn hpeb` (`src/ghost/v2/hpeb.rs`):** Real per-path UDP binding feeding the existing AONT+RS(2,1) scheduler. Live run with a 32,000-byte payload: shard 0/2 left from `127.0.0.2:65368`, shard 1 from `127.0.0.3:65369`; the server recovered 32,000 bytes, reported two distinct sources, and both files hashed to `6cb8e2a8…8ea8`. A `--single-source` run made the server log `distinct_sources=1` and exit 1 with `all shards arrived from one source binding`. No second physical uplink was used for this host test; distinct loopback aliases exercised the real binding path.
- **HTTP/3 MASQUE — `ggn masque` (`src/ghost/v2/masque.rs`, features `quic`/`pq-tls`):** A real RFC 9114 endpoint on quinn: SETTINGS and control/QPACK streams, QPACK header decode (static table + Huffman) and encode, extended CONNECT (RFC 9220) with `:protocol=connect-udp` and `capsule-protocol: ?1`, RFC 9297 capsules and RFC 9221 datagrams. aioquic 1.9.0 observed QUICv1, ALPN h3, TLS_AES_256_GCM_SHA384, `:status 200`, capsule and datagram echoes. SPKI-pinned Chrome 157 loaded the HTTP/3 GET page. `pq-tls` selects aws-lc-rs, which negotiates `X25519MLKEM768` on the TLS front and QUIC. Certificate indistinguishability still needs the borrowed origin's private key; local ACK pacing remains kernel/quinn-owned.
- **REALITY front — `ggn reality` (`src/ghost/v2/front.rs`, feature `reality-front`):** A real rustls TLS 1.3 listener with a ClientHello knock on the SNI label and a byte-for-byte splice to a borrowed origin for everything else. Proven live with OpenSSL and headless Chrome: the decoy completed a genuine `example.com` TLS 1.3 handshake (`CN=example.com`, `X25519MLKEM768`, AES-256-GCM) while the knock terminated locally and carried HTTP, raw echo and an RFC 9297 capsule over TLS 1.3. The tunnel certificate is self-signed and its group is X25519; PQ tunnel identity and HTTP/3 MASQUE remain open.
- **GhostPortal — `ggn drop` (`src/ghost/v2/portal.rs`):** One file served to any browser with the key only in the URL fragment (`#k=…`), 4 MiB AES-256-GCM chunks with `prefix‖index` nonces, plaintext SHA-256 in the manifest, `--once`/TTL expiry, `no-store`/`no-referrer`/`nosniff`, and a recipient page that decrypts with WebCrypto and streams to disk through the File System Access API. Verified in a real browser: the served chunk decrypted to the original bytes and matched the manifest hash. The same page is also a **WebRTC DataChannel sender**: `/f/<id>/recv` is the receiving peer and `/f/<id>/signal/{sender,receiver}` carries SDP only. Proven with two separate headless Chrome processes: the drop server was stopped before the payload was sent, 5 000 000 bytes crossed the DataChannel, and both ends reported the manifest SHA-256.
- **`ggn expose` (`src/ghost/v2/expose.rs`):** Token-gated relay to exactly one local target (path or `X-VB-Expose` header, constant-time compare), same `404` for a wrong token and a wrong path, head forwarded once with the prefix stripped and the rest raw, so WebSocket/SSE work.
- **`ggn party` (`src/ghost/v2/party.rs`):** UDP bridge with `GPY1`-framed sequences, a 1024-sequence dedupe bitmap, a jitter buffer that skips gaps instead of waiting for them, and optional duplicate transmission.
- **Four regimes (`src/ghost/v2/regime.rs`):** `fast`/`shielded`/`ghost`/`vantablack` derive plane, hop class, SOCKS5 port, cover traffic and diversity requirement; strict regimes fail closed with a typed reason instead of silently degrading.
- **`.vb` DNS stub (`src/ghost/v2/vbdns.rs`):** `127.0.0.53` responder for `<name>.vb` → deterministic `fd7b::<NodeID>`, self-certifying hex labels, maintained reverse index, AAAA + PTR, `NXDOMAIN` inside the zone and `REFUSED` outside it.
- **Chronos-Splice (`src/ghost/v2/chronos.rs`):** Bounded ACK pacing that closes the `ARTT − TRTT` gap, with residual reporting and a bounded FIFO pacer (never sends early, counts what it drops).
- **REALITY / MASQUE / SRTP (`src/ghost/v2/reality.rs`):** HMAC knock bound to SNI + ClientHello random with a 60 s window, splice-on-any-unauthenticated-probe (no reject path), RFC 9297 capsule codec across all QUIC varint widths, and RTP/Opus-shaped framing with an inverse. No TLS/QUIC stack is added.
- **Boomerang home-exits, live (`src/ghost/v2/boomerang.rs`, `discovery.rs`, `socks.rs`, `main.rs`, `control.rs`):** A node with `GHOST_EXIT=1 GHOST_HOME_EXIT=1` advertises the distinct `CAP_HOME_EXIT` bit in its signed descriptor; verified descriptors populate a runtime candidate registry; `GET /api/v2/home-exit`, `POST /api/v2/home-exit/select` and `/clear` drive selection; and SOCKS5 pins the exit before any adaptive choice, failing closed (`0x05`) when the pinned exit has no session. The direct exit branch also accepts the client's explicit `STREAM!` CONNECT marker when simultaneous handshakes leave the initiator role, so the selected exit actually opens the tunnel. The proxy also assembles the full guard → middle → home onion when three peers are present: a middle relay now forwards a sealed layer unchanged instead of re-wrapping a header naming itself, and sealed layers carry an `ONS1` marker that a middle opens with its originator session key. Proven by a two-node direct run and a four-node loopback run (`GHOST_ADVERTISE_ADDR` lets each node bind a distinct loopback address) that returned `home-exit-live-path-ok` through both relays, with `GET /api/v2/home-exit` reporting the observed 3-hop route.
- **BTCr / Blind-Pass (`src/ghost/v2/btcr.rs`, `ggn btcr`, `/api/v2/btcr`):** Ristretto255 VOPRF with Chaum–Pedersen DLEQ, 81-byte bearer tickets verified as `N == k·M`, nullifier double-spend refusal, beneficiary-signed `btcr-receipt:v1` work receipts required for issuance, an atomic JSON wallet with union merge, and `ggn btcr --demo` / `POST /api/v2/btcr/{issue,spend}`. Issuance without a configured beneficiary refuses with `400`.
- **Continuum Ladder + GhostCell-Nano (`src/ghost/v2/continuum.rs`, `ggn ladder`, `/api/v2/ladder`):** Fixed 180-byte XChaCha20-Poly1305 cells with deterministic `cell_id‖seq` nonces, a six-rung ladder that names and refuses unavailable rungs (`stealth_web`, `lora_kiss`, non-`sdr` `abos_hf`), a content-addressed mule DTN store with Merkle roots and idempotent CRDT union sync, real UDP send/receive, and `ggn ladder --demo`.
- **RACS / LEDBAT++ (`src/ghost/v2/racs.rs`, `ggn racs`, `/api/v2/racs`):** Four-state burst-shaping PFSM with steady/bursty/Pareto templates, a scavenger whose real-vs-background decision is measured (mean 0.028 µs, p99 0.1 µs over 10 000 preemptions), a 60 ms-target LEDBAT++ controller, and a live `GHOST_RACS=1` gate that pauses the existing cover task for 25 ms after SOCKS traffic.
- **Build hygiene:** two pre-existing `-D warnings` lints fixed (`l0_identity.rs`, `socks.rs`) so the CI lint gate is clean on the current toolchain; `aes-gcm` is now a direct dependency (already in the lockfile via `wry`) for browser-native decryption.
- **HPEB (`src/ghost/v2/hpeb.rs`):** AONT + RS(2,1) across pinned interfaces, recovery from any two shards, a proven no-plaintext-in-one-shard property, and cooldown-bounded handover state.
- **X-Ray / truth ledger (`src/ghost/v2/xray.rs`, `api.rs`, dashboard):** ISP/guard/website views plus invariants with verified/failed/**unknown** states; anonymity is claimed only by `vantablack` and only above 200 public relays, and a failing check changes the headline. Dashboard tab (keyboard `6`) fed by `GET /api/v2/xray`, `/api/v2/regime`, `/api/v2/capabilities`; `POST /api/v2/regime` persists the choice and reports that a restart is needed.
- **Continuum dashboard tab (`assets/wan_dashboard.html`, keyboard `5`):** Live cards for home exits (advertisement, candidates, pin/clear actions, last observed circuit route), BTCr credits (issuer, process counters, wallet), the six-rung ladder with per-rung refusal reasons and mule Merkle root, and RACS state (gate, machine state, real/cover packets, preemption samples or “no live sample yet”). Every value comes from `/api/v2/{home-exit,btcr,ladder,racs}`; API refusals are rendered verbatim, and `/api/v2/capabilities` lists the capabilities that are still deferred.
- **Fleet subkeys (`src/ghost/v2/fleet.rs`):** Offline Ed25519 fleet root, per-device certificates with expiry, 85-byte gossipped revocations merged monotonically, forged entries rejected and counted.
- **Regime wiring (`src/main.rs`, `src/socks.rs`, `src/control.rs`):** A configured `GHOST_V2_REGIME` or persisted regime now replaces the four fixed SOCKS5 ports at daemon startup: one listener on the regime's canonical port with its hop policy, and cover traffic enabled for `ghost`/`vantablack`. Observed: `fast` bound only `:1081` and `GET /api/v2/regime` reported `fast:1081, shielded:1082, ghost:1083, vantablack:1083`.
- **`ggn party` peer listener (`src/ghost/v2/party.rs`, `src/cli.rs`):** The peer-facing socket now binds a known `--peer-listen` address (default game port + 1) instead of an ephemeral port, and incoming frames go to the local game endpoint learned from the game socket rather than back to the sender. Observed with two bridge processes: B's game socket received A's `hello-from-A`.
- **Fleet CLI and `vb-fleet://` onboarding (`src/ghost/v2/fleet.rs`, `src/cli.rs`):** `ggn fleet --init|--issue|--admit|--revoke` issues certificates, prints the `vb-fleet://` QR payload, verifies admission, and prints the 85-byte revocation entry. Observed: issue → admit → revoke → admit refused as revoked.
- **Verification:** 574 library tests pass (98 of them in `v2`), `cargo clippy --all-targets --no-default-features -- -D warnings` is clean, the headless binary builds, and the drop, expose, party, `.vb` DNS, regime, home-exit, BTCr, ladder, RACS and fleet surfaces were exercised against running nodes or the CLI.

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [1.4.0] - 2026-11-21 - End-to-End WAN Discovery, Live Telemetry & Invite Wiring

- **Blind WAN Discovery & Tier-1 Cache Wiring (`src/main.rs`):** Wired `LocalPeerCache::{load_v2, save_v2}` (`peers.bin` with legacy `peers.cache` fallback), `BlindMailboxClient` (`GHOST_RENDEZVOUS_URL`, preserving `http_bootstrap` fallback only when unset), and signed `GHOST_PEX2____` (`PeerDescriptorV2`) gossip alongside backward-compatible `GHOST_PEX_____` v1 frames, installing peer `IceOffer`s into `NatHolePuncher` and `CAP_RELAY` peers into `Fallback`.
- **Live WAN Telemetry & `vb://2.` / `vb-net://` Invites (`src/ghost/net/mesh.rs`, `src/control.rs`, `assets/wan_dashboard.html`):** Connected `wan_telemetry_snapshot()` and per-peer `PeerTopologyTelemetry` (`public_addr`, `nat_type`, `stun_ok`, `upnp_ok`, `relay_count`, `relayed_peer_count`, `rtt_ms`, `transport`, `via_relay_fp`) into `GET /api/topology` and `GET /api/status`; added PIN-protected `GET /api/invite`, `vb://2.` / `vb-net://` support in `POST /api/peers/add`, and a "Copy Signed `vb://` Invite" button in the Pairing Studio.
- **Full Cross-Subsystem E2E Tests (`tests/wan_full_e2e.rs`):** Added end-to-end integration tests covering blind-mailbox publish/fetch with zero plaintext leakage on the wire, `LocalPeerCache` v2 roundtrip & Tier-1 boot, live `/api/topology` telemetry, and `GET /api/invite` + `POST /api/peers/add` pairing.

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [1.3.0] - 2026-11-21 - Single-Socket WAN Transport, Relay Discovery & Safe Exits

- **Single-Socket STUN/ICE Mux (`src/ghost/net/stun.rs`, `src/ghost/net/ice.rs`, `src/ghost/net/mesh.rs`, `src/main.rs`):** Eliminated split `nat_socket`; STUN discovery, UPnP/NAT-PMP mapping, ICE checks, ~25s NAT keepalives, and GTF frames now share `nc.socket` via bounded `broadcast` STUN demuxing (`is_stun_packet`, `gather_reflexive_mux`), with `NatHolePuncher::nominated_addr` routing and initiating handshakes on ICE nomination.
- **Decoupled Relay Discovery & `PORT` TLV (`src/ghost/net/fallback.rs`, `src/main.rs`):** Added `known_relays` and `Fallback::{record_relay, relay_candidates}` tracked on every node regardless of `GHOST_RELAY`, plus backward-compatible `PORT` (`BEACON_SECTION_PORT`) TLV for accurate `(src.ip(), advertised_mesh_port)` peer addressing.
- **Primary-Only RS Shard Routing & NAT Pool (`src/ghost/net/mesh.rs`, `src/main.rs`):** Fixed `send3_adaptive` and added `AdaptiveShardRouter::assign_shards_to_primary` so all 3 Reed-Solomon shards target `primary_fp`; added async `DEFAULT_STUN_SERVERS` pool (`resolve_stun_pool`), `NatType` classification, and `WanTelemetrySnapshot`.
- **Unified ML-KEM-768 Handshakes, Safe Exit Defaults & `--relay-only` (`src/main.rs`, `src/cli.rs`, `tests/wan_single_socket.rs`):** Replaced inline ML-KEM-512 `build_handshake_pdu` with `initiate_handshake`, made `resolve_trusted_exits` fail-closed in `GHOST_MODE=public` unless `GHOST_EXIT=1`/`GHOST_EXIT_ALLOWLIST` is set, added `--relay-only` CLI mode, and added `tests/wan_single_socket.rs`.

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [1.2.0] - 2026-11-21 - Control Center API v2 & Interactive Mesh View UI

- **Control Center REST API v2 (`src/control.rs`):** Added PIN-protected `GET /api/topology` (with `TopologySelfHint` / `TopologyPeerHint` snapshot structs), `GET /proxy.pac`, `vb://` URI decoding & signature verification in `POST /api/peers/add`, `POST /api/peers/disconnect` (session/carrier teardown with `GHOST_BYE_MAGIC`), `/api/mesh/scan` & `/api/mesh/config` aliases, and dynamic `version`, `multicast_addr` (`239.255.0.1:2270`), and `socks_ports` in `GET /api/status`.
- **Interactive Mesh View & Dashboard Overhaul (`assets/wan_dashboard.html`):** Added zero-CDN inline SVG Ego-Graph (`tab-mesh`) with Ring 1 LAN/WAN & Ring 2 relayed arcs, toggleable Circuit Hop Overlay, `Ego Graph` / `Peer Table` switcher, filter chips, click-to-inspect Peer Drawer, WAN & NAT Readiness Pipeline card, Pairing Studio (`IP:Port` / `vb://`), Multi-Port SOCKS5 (`:1080`–`:1083`) + `/proxy.pac` copy + visual Split-Tunnel Bypass editor, Crypto/RS Pipeline Benchmark, styled in-app PIN Unlock Modal, and keyboard shortcuts (`1–5`, `Esc`).
- **Control Center Integration Tests (`tests/control_center_api.rs`):** Added tests covering `/api/topology`, `/proxy.pac`, `/api/mesh/{scan,config}` aliases, `vb://` URI verification, peer disconnect, and `GHOST_PIN` enforcement.

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [1.1.0] - 2026-11-21 - Zero-Knowledge WAN Discovery v2 & Testbed Repairs

- **Random-Nonce Blind Rendezvous (`src/ghost/net/discovery.rs`):** Replaced static AEAD nonce in `BlindRendezvous` with fresh 12-byte `OsRng` nonces prepended to ciphertext, and added fixed-1024B chaff-padded `encrypt_blob`/`decrypt_blob` and `encrypt_descriptor_v2`/`decrypt_descriptor_v2`.
- **Signed PeerDescriptorV2 & Invite Links:** Added Ed25519-signed `PeerDescriptorV2` (`VBP2`), `vb://2.<b64>` and `NetworkInvite` (`vb-net://<b64>`) codecs, and `LocalPeerCache::{save_v2, load_v2}` (`VBPCACHE2`) with expiry and signature pruning while preserving v1 compatibility.
- **Blind Mailbox Client & Cloudflare Worker (`deploy/worker/blind_rendezvous.js`, `deploy/worker/wrangler.toml`):** Added `BlindMailboxClient` (`publish_descriptor`, `fetch_descriptors` with `epoch_hour - 1` rollover/fallback) and a zero-logging KV-backed Cloudflare Worker (1024B max payload, 900s TTL, 32-entry slot cap).
- **Deploy & Smoke-Testbed Repairs (`deploy/docker-compose*.yml`, `scripts/mesh_smoke_test.sh`, `scripts/smoke_test.sh`):** Fixed `docker/Dockerfile.wan` build paths, added headless `--relay-only` relay compose configuration, updated binary discovery (`ggn.exe`/`ggn`/`vantablack.exe`), and replaced stub smoke assertions with real container, socket, netem, and HTTP telemetry checks.

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [1.0.0] - 2026-11-09 - Production Release: Formally Verified WAN Mesh

### 🛡️ Formal Verification & Mathematical Guarantees (Keller & ProVerif)
- **Keller SMT Verification Platform:** Verified over 2,500 functions and 1,290+ mathematical assertions across the entire workspace via Z3 SMT solving.
- **Zero SMT Counterexamples:** Resolved all 104 counterexample `FAIL` obligations (integer overflow, underflow, slice boundary violations, division/remainder hazards) across 23 core modules.
- **Symbolic Secrecy & Authentication (ProVerif 2.05):** Formally proved injective agreement, payload secrecy, and forward secrecy against active Dolev-Yao network adversaries (`formal/ghost_session.pv` and `formal/shardsec_space_time.pv`).
- **Absence of Panic Paths:** Hardened all live network packet ingest, PDU framing, and reassembly paths against untrusted payloads (elimination of unmodelled `.unwrap()` / `.expect()` panics in network streams).

### 🔒 Cryptography, Onion Routing & Penetration Fixes
- **PEN-2 Sphynx Shard Onion Nonce Security:** Resolved fixed-nonce keystream reuse in `SphinxShardOnion`. Every hop (Guard, Middle, Exit) now utilizes cryptographically fresh 96-bit ephemeral nonces directly within the 576-byte fixed-size onion frame.
- **GTFv2 High-Entropy Wire Framing:** Elimination of slack-padding null runs; pseudo-random stream filling ensures Shannon entropy $> 7.92\text{ bits/byte}$ across all payload sizes to prevent Deep Packet Inspection (DPI) fingerprinting.
- **Post-Quantum Hybrid Core:** Hybrid ML-KEM-768 + X25519 key encapsulation and ML-DSA-65 post-quantum identity signatures with constant-time SessionGuard (sliding-window anti-replay at 31+ Mpps).
- **Fast-Path Reed-Solomon Reassembly:** Monotone ring-buffer reassembly achieving zero-copy erasure reconstruction ($> 20\text{ GiB/s}$).

### 🌐 System Hardening & Code Hygiene
- **Control Center Origin Security:** Strict localhost binding (`127.0.0.1:2270`) and origin authentication eliminating CSRF and cross-origin DNS rebinding vectors.
- **Strict Lint Compliance:** 100% clean pass under `cargo clippy --all-targets -- -D warnings` across all features (`hardware-tpm`, `pkcs11`, `quic`, `sdr`, `qkd-tls`, `research`).
- **Comprehensive Test Suite:** 451 unit tests passing with zero regressions.
- **Turnkey Multi-Platform Release:** Automated builds for Windows (Inno Setup Installer), Linux (`.deb` + server binaries), macOS (Apple Silicon), and Android (APK).

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [0.8.21] - 2026-11-07
- Security hardening sprints 1–4.
- Origin validation in local web control center.
- Coalescing data-plane optimizations.

---

## [1.5.0] - 2026-11-22 - Android Parity, Divergent Sharding, Self-Healing Watchdog, Anti-Abuse, Vouchers & Multi-NAT E2E

- **Android & Mobile Parity (`src/ghost/net/vpn/android_jni.rs`, `android/`):** Upgraded JNI tunnel framing to GTF v2 (`build_gtf_v2_frame`, `V2FrameMeta`, `FLAG_V2`), `parse_packet_counter_u64`, STUN/ICE demux, and `BLND!` DERP relay fallback; added `vb-net://` / `vb://` QR invite scan/import, `GHOST_RENDEZVOUS_URL` support, and live connection path / RTT / handover telemetry in `MainActivity.kt`.
- **Divergent Sharding, Watchdog & Anti-Abuse (`src/main.rs`, `src/ghost/net/{fallback,mesh,relay}.rs`, `tests/wan_resilience_e2e.rs`):** Added `GHOST_DIVERGENT_SHARDS=1` `BLND!` multi-carrier RS sharding in `send3_adaptive`, self-healing network-change & dead-peer/TUN watchdog, and `WanRateLimiter` per-IP token bucket + stateless handshake cookies under load.
- **Guest Exit Vouchers (`src/control.rs`, `assets/wan_dashboard.html`, `tests/control_center_api.rs`):** Added PIN-protected `POST /api/exit/voucher` (`ExitCapability::issue`) and Guest Exit Voucher generator UI.
- **Multi-NAT E2E Harness (`deploy/docker-compose.nat-e2e.yml`, `scripts/wan_nat_e2e.sh`, `tests/multi_nat_e2e.rs`):** Added reproducible Cone/Symmetric/Relay Docker Compose topology and 3-test multi-NAT & multi-hop onion E2E suite.

---

## [0.8.12] - 2026-10-18
- Initial hardened mesh baseline and Android foreground service integration.
