# Vantablack — Project Whitepaper & Claim Ledger

**Version 3.8.28** · State of the tree: 11 December 2026 (`9439ed6`) · Platform measured: `x86_64-pc-windows-msvc`

> This is the **project-wide** whitepaper covering the whole tree: the daemon, the cryptographic
> stack, the wire format, every delivery surface, every opt-in tier, and a ledger that marks
> each published claim as verified, implemented, partial, simulated, absent or deferred.
> (The standalone `abos/` and `Quantum Entanglement Link/` workspaces were removed from the
> repository in `v3.8.23+`; their in-tree bridge/layer modules remain documented in §10.)

---

## How to read this document

Every capability is a checkbox. The checkbox is ticked only when the claim has an anchor in
this tree *and* the anchor was read or executed for this revision. The status word after each
row says how far the evidence goes:

| Status | Meaning |
| :--- | :--- |
| **Verified** | Executed on this host against this tree, or read line-by-line in the implementing module. |
| **Implemented** | The code exists and a test target or unit test names the property; that specific test was not run here. |
| **Partial** | Real, but narrower than the headline, or conditional on configuration that is not the default. |
| **Simulated** | Runs against a loopback/virtual backend rather than the physical medium the claim is about. |
| **Documented** | Described in a document; no independent check was performed in this pass. |
| **Absent** | Claimed or implied, but no implementation was found in `src/`. |
| **Deferred** | Deliberately not shipped; the repository says so itself. |

Nothing in this file was inferred from the README alone. Where the README and the code
disagree, the disagreement is recorded in [§13](#13-the-unticked-box-register) rather than
smoothed over. The `DEV/` directory already contains two adversarial reviews of this project;
this document is written to survive them.

**Measured in this pass (not copied from another document):**

| Check | Result |
| :--- | :--- |
| `cargo test --lib -- --test-threads=1` | **832 passed, 0 failed, 1 ignored** (12.87 s; includes the §13 gate and the G13 producer tests) |
| `cargo test --lib --features research -- --test-threads=1` | **841 passed, 0 failed, 1 ignored** (10.78 s) |
| `cargo fmt -- --check` | **passes** (exit 0; G12 resolved) |
| Source inventory | 134 Rust files, 89,097 lines under `src/` |
| Integration targets | 38 files under `tests/` |
| Formal models | 13 ProVerif files, all 13 attested in `formal/attestations.json` |
| Working tree | `9439ed6` (`v3.8.28`) plus the unreleased Phase 1 changes recorded in §13 |

---

## Contents

1. [What Vantablack is](#1-what-vantablack-is)
2. [Threat model and design axioms](#2-threat-model-and-design-axioms)
3. [Architecture: the L0–L10 stack](#3-architecture-the-l0l10-stack)
4. [The wire](#4-the-wire)
5. [Routing, reachability and the return path](#5-routing-reachability-and-the-return-path)
6. [Delivery surfaces](#6-delivery-surfaces)
7. [Control-plane API](#7-control-plane-api)
8. [Configuration surface](#8-configuration-surface)
9. [Opt-in tiers: experimental and research](#9-opt-in-tiers-experimental-and-research)
10. [Physical anchors: ABOS and QEL](#10-physical-anchors-abos-and-qel)
11. [Verification infrastructure](#11-verification-infrastructure)
12. [The claim ledger](#12-the-claim-ledger)
13. [The unticked-box register](#13-the-unticked-box-register)
14. [Reproducing every result](#14-reproducing-every-result)
15. [Documentation map](#15-documentation-map)
16. [Annex A: What the truth ledger exposes](#annex-a-what-the-truth-ledger-exposes)

---

## 1. What Vantablack is

Vantablack (`ggn`, historically Global Ghost Net) is a pure-Rust peer-to-peer mesh routing
daemon with a desktop application on top. It carries IP traffic between devices without a
central coordinator, a commercial VPN provider or a certificate authority, using:

- a **hybrid post-quantum handshake** (X25519 + ML-KEM-768, with ML-KEM-512 compatibility),
- **Reed–Solomon RS(2,1) erasure sharding** across divergent carrier paths,
- **per-shard authenticated encryption** (ShardSec),
- **constant-size 576-byte privacy frames** with a keyed, authenticated jitter tail,
- **onion circuits** (`RLY!`) with a symmetric return path, and
- a **control centre** that is simultaneously a native window, a tray icon and a local HTTP UI.

It is best described as **research-grade infrastructure**: unusually well tested for a
single-maintainer project, deliberately honest about its boundaries, and not a substitute for
an audited anonymity system. The repository says this itself in `DEV/VANTABLACK_REVIEW.md`,
`DEV/EPISTEMIC_AUDIT_V2.md` and `DEV/RELEASE_GATE.md`; this whitepaper keeps that posture.

**Language and shape.** Rust 2021, tokio async runtime, two binaries beyond the daemon
(`scale_mesh`, `wan_mesh`), one library crate with a `cdylib` surface for Android JNI.
Default features are `webview` (native frameless window, implies `tray`) and `vpn` (LAN over
WAN). A headless server is `--no-default-features`.

**What it is not.** It is not a mixnet with a global anonymity set, not a formally verified
protocol end-to-end, and not a product with a security audit. Section 13 lists the specific
places where the public text is stronger than the code.

---

## 2. Threat model and design axioms

The threat model the code is built against, stated positively:

| Adversary | What the design does |
| :--- | :--- |
| Passive fibre tap / SNDL archivist | Hybrid KEM so recorded traffic is not decryptable by a future quantum adversary; per-shard sealing so a tapped carrier holds a shard, not a message. |
| Single malicious carrier | RS(2,1): any one of three shards is insufficient; ShardSec rejects a mutated shard on its own tag before reconstruction. |
| On-path DPI / classifier | Constant 576-byte frames, keyed authenticated tail, Poisson cover traffic, optional REALITY front and MASQUE carrier. |
| Replay attacker | `SessionGuard` sliding-window bitmask checked before decryption. |
| Relay/exit observer | Three-hop onion with strict refusal below N=3, and a symmetric return path so the exit never learns the client address. |
| Network-level censor | Pluggable carriers (QUIC, REALITY, MASQUE, SRTP shaping) and a fallback ladder down to HF skywave (opt-in). |
| Local forensic seizure | Zeroizing key material, plus an XTS RAM-region primitive that is constructed at init but not applied to all RAM. |
| Central infrastructure seizure | No coordinator is required: disk cache, out-of-band `vb://` URIs, and blind rendezvous. |

**Design axioms** (from `DEV/EPISTEMIC_MANIFESTO.md`, and visible in the code): information has
geometry, absence is a signal, and claims must be executable. The third axiom is why
`xray.rs` refuses to print "anonymous" below 200 public relays, and why `nvis.rs` refuses a
measurement outside physical bounds instead of clamping it.

---

## 3. Architecture: the L0–L10 stack

The layer table is the spine of the project. Each row names the implementing module; the
checkbox is ticked because the module exists and is compiled by default (or by its declared
feature), not because the layer is complete.

| Layer | Role | Implementation | Status |
| :---: | :--- | :--- | :--- |
| **L0** | Permanent identity | `src/ghost/layers/l0_identity.rs` — Ed25519 + ML-DSA-65 (FIPS 204) | [x] **Implemented** |
| **L1** | Hybrid KEM | `src/ghost/layers/l1_kem.rs` — X25519 + ML-KEM-768 / ML-KEM-512, HKDF-SHA256, optional PSK | [x] **Implemented** |
| **L2** | Authenticated AEAD | `src/ghost/layers/l2_aead.rs` — ChaCha20-Poly1305 / XChaCha20-Poly1305 | [x] **Implemented** |
| **L3** | Threshold secret sharing | `src/ghost/layers/l3_shamir.rs` — (2,3) over GF(256), 32-byte secret | [x] **Implemented** |
| **L4** | Erasure coding | `src/ghost/layers/l4_rs.rs` — RS(2,1) over GF(2⁸), zero-allocation, AONT helpers | [x] **Implemented** |
| **L5** | Traffic shaping | No standalone `l5_*.rs`: implemented in `src/ghost/net/framing.rs` (576 B frame + keyed tail) and `src/daemon/cover.rs` (Poisson cover) | [x] **Implemented** |
| **L6** | Anti-replay | `src/ghost/layers/l6_session.rs` — sliding-window bitmask, 64/128-bit | [x] **Implemented** |
| **L7** | Forward error correction | `src/ghost/layers/l7_ldpc.rs` — LDPC belief propagation | [x] **Implemented** |
| **L8** | Memory defence | `src/ghost/layers/l8_memsec.rs` — zeroize-on-drop, AES-256-XTS RAM region, ring-buffer checks | [x] **Partial** — primitives exist; not applied to all process RAM |
| **L9** | Infrastructure trust | `src/ghost/layers/l9_infra.rs` — TPM/NTS abstraction; `src/ghost/net/security/{attest,hsm}.rs` | [x] **Partial** — stubs behind `hardware-tpm` / `pkcs11` |
| **L10** | Physical anchors (opt-in) | `src/ghost/layers/l10_qel.rs`, `l10_qel_etsi.rs`, `src/ghost/net/sdr_bridge.rs` | [x] **Simulated** — see §10 |

**Boundary worth stating once:** L5 is a behaviour, not a file. A reader looking for
`l5_shaping.rs` will not find it, and that is not an omission; `docs/SPECIFICATIONS.md` §2.3
is the normative description, `framing.rs` is the implementation, and `cover.rs` supplies the
silence channel.

---

## 4. The wire

### 4.1 GTF v2 privacy frame

- [x] **Verified** — Constant **576 bytes** on the wire in privacy mode: 512 bytes of
  authenticated frame plus a fixed 64-byte tail. Normative layout in
  `docs/SPECIFICATIONS.md` §2.1; construction in `src/ghost/net/framing.rs`.
- [x] **Verified** — The tail is **keyed and authenticated**: derived with
  HMAC-SHA256 over key/nonce/epoch/direction and passed to the AEAD as associated data, so a
  single flipped byte fails the tag. This is the change that closed the length channel and
  the tail-stripping channel at once.
- [x] **Partial** — A `GHOST_SHARDSEC=off` kill switch still exists (`src/daemon/framing.rs`).
  ShardSec is on by default, but a build can be run without it.

### 4.2 Sharding and coalescing

- [x] **Implemented** — Outbound streams coalesce into **984-byte** blocks
  (`COALESCE_TARGET_BYTES`, `src/ghost/net/coalesce.rs`) with a **200 µs** window and
  immediate preemption.
- [x] **Implemented** — RS(2,1): two 492-byte data shards plus one parity shard, parity as a
  direct XOR pass, reconstruction from any two (`src/ghost/layers/l4_rs.rs`). Adaptive
  `ParityPolicy` (`fast`/`shielded` single-path streams bypass the 3rd shard below `0.2%` loss
  and re-enable it at `>= 0.5%` loss or on multi-path; `ghost`/`vantablack` always send all 3).
- [x] **Implemented** — ShardSec seals each shard under its own HKDF-derived key
  (`src/ghost/net/shardsec.rs`) using a per-epoch `EpochKeyring` PRK cache, rejects Byzantine
  mutations before reconstruction, and drops the 3rd shard un-decrypted once 2-of-3 succeed.
- [x] **Implemented** — Ephemeral KEM `KeyPool` (`src/ghost/layers/keypool.rs`, `v3.8.28`):
  pre-generates `(X25519, ML-KEM-512, ML-KEM-768)` handshake bundles on a background thread
  (`ggn-keypool`, `DEFAULT_DEPTH = 4`) so `initiate_handshake` does not stall the UDP pump thread.
- [ ] **Absent** — **20.4 GiB/s** fast-path reassembly. The figure appears in `README.md` and
  `docs/SOTA.md` and nowhere else. The repository's own benchmark page reports
  **350.88 MiB/s** erasure recovery and **204.06 MiB/s** end-to-end, and no benchmark in
  `tests/` produces 20.4 GiB/s. Treat the headline as withdrawn (see §13, G3).

### 4.3 Replay and flow control

- [x] **Implemented** — `SessionGuard` / `SessionGuardU64` two-stage sliding-window bitmask
  (`peek` before AEAD, `commit` after AEAD) scoped per ratchet epoch (`prev_epoch` retained for
  one step; older epochs rejected) in `src/ghost/layers/l6_session.rs` and `src/ghost/session/guard.rs`.
- [x] **Implemented** — Per-peer `TransitGovernor` (`src/ghost/net/vpn/` / `src/daemon/node.rs`):
  BBR-style pacing and congestion rate control per peer rather than a single global ceiling.
- [x] **Documented** — A 64 KB sliding window per sub-stream bounds memory across multi-hop
  paths. The mechanism is in the flow-control path; no test in `tests/` is named for the
  64 KB figure specifically.

### 4.4 Cover traffic

- [x] **Implemented** — Poisson cover traffic (`src/daemon/cover.rs`), verified by
  `tests/cover_traffic.rs` (interleaved dummy frames, ratio within shaping bounds).
- [x] **Implemented** — RACS (`src/ghost/v2/racs.rs`): a four-state burst shaper, a scavenger
  that yields to real traffic, and a LEDBAT++ controller. `ggn racs --bench` measures the
  preemption decision. **Partial** in the honesty sense: `DEV/EPISTEMIC_AUDIT_V2.md` §5
  argues the 25 ms yield window is itself a burst-endpoint signal. That criticism is
  recorded, not resolved, in this tree.

---

## 5. Routing, reachability and the return path

### 5.1 Ingress

- [x] **Partial** — SOCKS5 on `:1080`–`:1083`. The four-listener form is what
  `spawn_socks5_server` creates when `GHOST_SOCKS5` is set and **no regime is saved**
  (`src/socks.rs`); with a saved regime it binds **one** listener on that regime's port
  (`src/daemon/node.rs`). The README's "built-in proxies by default" is therefore not the
  default: a bare `ggn` starts no SOCKS listener until either variable is set. See §13, G7.
- [x] **Verified** — Strict 3-hop mode refuses with RFC 1928 `0x05 Connection Refused`
  when the verified swarm is smaller than three, rather than degrading silently
  (`src/socks.rs`, and the refusal reasons in `src/ghost/v2/regime.rs`).
- [x] **Implemented** — Credit-based flow control per sub-stream (§4.3).

### 5.2 Circuits

- [x] **Implemented** — Onion encapsulation: `RLY!` + destination fingerprint + inner
  ciphertext, sealed again to the relay. `docs/ONION_ARCHITECTURE.md` is the design;
  `src/ghost/net/relay.rs` and `src/daemon/peer_loop.rs` are the implementation.
- [x] **Implemented** — Symmetric return path: exit-side responses (`OK!{id}!` and TCP
  chunks) are sealed with the client's `exit_key` and wrapped back through the same relay, so
  client and exit exchange no direct packet. Gate: `tests/p1_relay.rs`.
- [x] **Implemented** — Home exits (`src/ghost/v2/boomerang.rs`): pin an exit, plan a
  guard → middle → home circuit when at least three peers exist, and report the route actually
  built (`GET /api/v2/home-exit`, `planned_circuit.state`).

### 5.3 Discovery and NAT traversal

- [x] **Implemented** — Tier 1 local authenticated cache (`peers.cache` in the per-user data
  directory), Tier 2 out-of-band `vb://` / `vb-net://` URIs, Tier 3 blind rendezvous
  (`src/ghost/net/rendezvous.rs`, `src/daemon/rendezvous.rs`).
- [x] **Implemented** — STUN (`src/ghost/net/stun.rs`), ICE (`ice.rs`), TURN (`turn.rs`),
  UPnP (`upnp.rs`), and a fallback ladder Direct → `BLND!` relay → TURN
  (`src/ghost/net/fallback.rs`, `relay_fallback.rs`).
- [x] **Implemented, tested in-process** — NAT matrix and hole punching:
  `tests/p1_nat.rs` (10 tests), `tests/multi_nat_e2e.rs`, `tests/wan_single_socket.rs`.
  **Not** re-run here; the Docker/real-hardware claims live in `DEV/RELEASE_GATE.md`.
- [x] **Implemented** — First contact is HTTPS. Until this pass the default bootstrap URL was **plain HTTP on a hardcoded IP**
  (`http://83.136.248.61:8080/peers?port=55225`, `src/main.rs`). It is optional and
  overridable (`GHOST_SEEDS`, `GHOST_DNS_SEED`, `GHOST_BOOTSTRAP_URL`). A fresh node now
  reaches the tracker over TLS, and `src/daemon/discovery.rs` refuses any URL whose scheme is
  not `https` unless `GHOST_BOOTSTRAP_ALLOW_HTTP=1` is set for a LAN or a test rig. The fetch
  logs the scheme and authority only, never the `id=` fingerprint or the `lan=` address.
  Descriptors are still signature-verified on install. The peer list itself is still unsigned,
  so enumeration and bootstrap denial remain possible, but no longer over a plain-text first
  hop (G20 resolved, §13).

### 5.4 LAN over WAN (the VPN layer)

- [x] **Implemented** — Dual-path hub: Linux **kernel-TUN fastpath** (`vbhub0`, `GHOST_VPN_KERNEL_TUN=1`)
  with an async UDP reactor (`v3.8.24`), bypassing userspace `smoltcp`; `smoltcp` netstack
  TCP/UDP/ICMP NAT proxy remains as the non-Linux / fallback path (`src/ghost/net/vpn/`).
- [x] **Implemented** — Client TUN at `1280`-byte `TUN_MTU` with DPLPMTUD probe ladder (`pmtud.rs`,
  `1200..1280`) and `UplinkQueue` ACK-only priority; tunnel datagrams as unacknowledged GTFv2
  compact/bulk frames, per-direction replay window, and client-side DNS cache with RFC 8767
  serve-stale (`dns_cache.rs`).
- [x] **Implemented** — E2E multi-hop VPN relay (`GHOP1`/`GRET1` in `relay_hop.rs`) with
  per-relay `SessionRatchet`, Make-Before-Break network handover (`handover.rs`), and a re-anchor
  ladder (signed handshake evicts epoch; in-window counter moves endpoint). Gates:
  `tests/vpn_gates.rs`, `tests/vpn_resilience.rs`, `tests/vpn_transport.rs`.
- [x] **Implemented, platform-specific** — Windows Wintun (`tests/vpn_wintun.rs`, CI job
  `windows-vpn`), Android via JNI (`crates/vantablack-android/src/android_jni/pump.rs`) using `epoll` + `eventfd`
  `AndroidTun`, `recvmmsg` (`MSG_WAITFORONE`, dual-stack `AF_INET6`/`AF_INET`) + `sendmmsg`,
  `nice -8` + ADPF, and Make-Before-Break socket staging (`v3.8.25–v3.8.28`).

---

## 6. Delivery surfaces

| Surface | Implementation | Status |
| :--- | :--- | :--- |
| Native frameless desktop window | `src/webview.rs` (wry + tao), default feature | [x] **Implemented** |
| System tray | `src/tray.rs`, feature `tray` | [x] **Implemented** |
| Headless HTTP-only node | `--no-default-features`, `GHOST_NO_GUI=1` | [x] **Implemented** |
| Browser control centre | `src/control.rs`, dashboard HTML embedded | [x] **Implemented** |
| Interactive console | `src/daemon/node.rs` — 24 top-level command words, tabulated in §6.2 | [x] **Verified** (dispatch arms read) |
| `ggn` CLI | `src/cli.rs`, 19 dispatch arms (below) | [x] **Verified** |
| Windows installer | `installer/ggn.iss`, `scripts/build_installer.ps1`; per-user, no admin | [x] **Documented** (not built here) |
| Packaging | `packaging/{aur,debian,homebrew,macos,rpm,winget}`, `verify_signed_release.sh` | [x] **Documented** |
| Docker deployment | `deploy/docker-compose*.yml`, `docker/` | [x] **Documented** |
| Android | `android/` Gradle project + Rust JNI core | [x] **Implemented** — no signing material in the tree (G11 resolved, §13); no APK was built in this pass |
| Cloudflare bootstrap worker | `deploy/worker-bootstrap/`, `deploy/worker/` | [x] **Implemented** |
| Control-centre dashboard | `assets/wan_dashboard.html`, embedded with `include_str!` and served at `/` and `/dashboard` | [x] **Implemented** |
| Marketing landing page | `index.html` — static project site, distinct from the generated `docs/index.html` | [x] **Implemented** |

### 6.1 Command-line surface

Every command word reachable from `src/cli.rs`:

| Command | Function | Module |
| :--- | :--- | :--- |
| `ggn split-key` | Split a 32-byte secret into 2-of-3 Shamir shares | `l3_shamir.rs` |
| `ggn join-key` | Reconstruct from any two shares | `l3_shamir.rs` |
| `ggn hpeb --paths A,B` | AONT + RS(2,1) multipath, one socket per path | `v2/hpeb.rs` |
| `ggn masque --token L` | HTTP/3 CONNECT-UDP endpoint (feature `quic`) | `v2/masque.rs` |
| `ggn reality --token L` | TLS 1.3 front with authenticated SNI knock | `v2/reality.rs` |
| `ggn drop <file>` | Browser file drop; key in the URL fragment; WebRTC path | `v2/portal.rs` |
| `ggn expose <host:port>` | Token-gated relay to one local server | `v2/expose.rs` |
| `ggn party [--peer A]` | UDP game bridge with sequencing and jitter buffer | `v2/party.rs` |
| `ggn mode [name]` | Switch fast / shielded / ghost / vantablack | `v2/regime.rs` |
| `ggn fleet …` | Offline fleet root, certificates, 85-byte revocations | `v2/fleet.rs` |
| `ggn vb-dns` | Loopback `.vb` DNS stub answering `fd7b::<NodeID>` | `v2/vbdns.rs` |
| `ggn xray [--json]` | Adversary Goggles / truth ledger | `v2/xray.rs` |
| `ggn btcr [--demo]` | Blind-signed relay credits (VOPRF + DLEQ) | `v2/btcr.rs` |
| `ggn ladder` / `continuum` | Six-rung `GhostCell-Nano` ladder | `v2/continuum.rs` |
| `ggn racs [--bench]` | Adaptive cover shaping | `v2/racs.rs` |
| `ggn skywave-status` | Reports ABOS carrier state (disabled) | `cli.rs` |
| `ggn service` | Install/uninstall as a system service | `cli.rs` |
| `ggn version` / `help` | Version and usage | `cli.rs` |
| *(flags)* | `--quantum`, `--skywave`, `--relay-only`, `--service`, `--zero-admin`, `--low-latency`, `--mix-batch-ms` | `cli.rs` |

### 6.2 Interactive console

The terminal console is a separate surface from the CLI: it reads lines while the node runs.
All 24 top-level command words dispatched by `src/daemon/node.rs` (`SPLIT` and `JOIN` are
sub-commands of `SHAMIR`, not separate top-level words):

| Command | What it does |
| :--- | :--- |
| `PEER <ip:port>` | Initiate a handshake with an address |
| `PEERS` | List known peers and their addresses |
| `FINGERPRINT` | Print this node's identity fingerprint |
| `STATUS` | Uptime, session count, fingerprint, local address |
| `STATS` | TX/RX rates and totals, retransmits, drops |
| `BEACON on\|off` | Toggle discovery beacons |
| `CHAT <fp> <msg>` | End-to-end encrypted direct message (max 900 B) |
| `SENDRELAY <dest> <guard> [middle] <payload>` | Send a multi-hop onion message |
| `REP <from> <to>` | Show reputation between two peers |
| `REVOKE <fp>` | Publish a signed key-compromise revocation |
| `EXIT` | Set the exit node this node routes through |
| `EXITNODE on\|off\|status` | Toggle this node as an exit service with round-robin egress |
| `EXITAUTH` | Clear the exit allowlist (exit service closed by default) |
| `EXITVOUCHER <fp> <host> [ttl]` | Issue a signed exit-capability voucher |
| `EXITS` | Show the configured egress IP rotation pool |
| `EXPORTTOPOLOGY` | Write the mesh topology as JSON |
| `TFT [fp]` | Tit-for-Tat fair-share accounting and eviction status |
| `FEC` | L4 Reed-Solomon and L7 LDPC status |
| `MEMSEC` | Memory-encryption and verified-ring status |
| `SHAMIR SPLIT\|JOIN` | 2-of-3 Shamir split (`SPLIT [hex]`) or reconstruct (`JOIN <s1> <s2>`) |
| `LEASES` | VPN hub: client leases |
| `VPNSTATS` | VPN in/out/dropped/flow totals |
| `VPN STATUS` | Per-lease detail on the hub, or client state |
| `HELP` | Print the command list |

---

## 7. Control-plane API

The control centre binds **`127.0.0.1:2270`** by default (`GHOST_CONTROL_BIND`, `GHOST_WEB_PORT`
/ `GHOST_METRICS_PORT`). Every route actually dispatched by `src/control.rs`:

| Route | Method | Purpose | Status |
| :--- | :--- | :--- | :--- |
| `/`, `/dashboard` | GET | `assets/wan_dashboard.html`, embedded with `include_str!` | [x] **Implemented** |
| `/api/status` | GET | Live node status; unmeasured fields are `null` | [x] **Implemented** |
| `/api/connect` | POST | Toggle/set connection state | [x] **Implemented** |
| `/api/mode` | POST | `public` / `private` | [x] **Implemented** |
| `/api/peers` | GET | Peer list with name, OS, presence, fingerprint | [x] **Implemented** |
| `/api/peers/add` | POST | Add by address or `vb://` / `vb-net://` URI | [x] **Implemented** |
| `/api/peers/disconnect` | POST | Drop a peer | [x] **Implemented** |
| `/api/settings` | GET/POST | Egress mode, bypass rules, listener state | [x] **Implemented** |
| `/api/scan`, `/api/mesh/scan` | POST | Active LAN scan | [x] **Implemented** |
| `/api/pipeline_probe` | POST | Encrypt → shard → rebuild → decrypt probe | [x] **Implemented** |
| `/api/wan_telemetry` | GET | Level-2 simulation metrics | [x] **Implemented** |
| `/api/topology` | GET | Topology graph | [x] **Implemented** |
| `/api/invite` | GET | Pairing invite | [x] **Implemented** |
| `/proxy.pac` | GET | Generated PAC for split tunnelling | [x] **Implemented** |
| `/api/threat_shield` | GET | Local threat list state | [x] **Implemented** |
| `/api/exit/voucher` | POST | Relay voucher issuance | [x] **Implemented** |
| `/api/update/{check,download,apply}` | GET/POST | Signed self-update | [x] **Implemented** |
| `/api/v1/anchors/status` | GET | L10 anchors status | [x] **Implemented** |
| `/api/v1/anchors/qel/route` | POST | QEL route request | [x] **Implemented** |
| `/api/v2/xray`, `regime`, `capabilities`, `home-exit`, `btcr`, `fleet`, `ladder`, `racs`, `chronos`, `nvis` | GET | v2 read surfaces | [x] **Implemented** |
| `/api/v2/home-exit/{select,clear}`, `/api/v2/regime`, `/api/v2/btcr/{issue,spend}`, `/api/v2/fleet/{invite,revoke}`, `/api/v2/adopt/*` | POST | v2 mutations | [x] **Implemented** |
| `/metrics` | GET | Prometheus exposition | [x] **Implemented** |
| `/healthz` | GET | Health check | [ ] **Absent from the control centre** — exists only on the `ggn drop` portal server |
| `/api/telemetry` | GET | Level-2 telemetry | [ ] **Absent from the control centre** — exists only in the `wan_mesh` simulation binary |
| `/api/speedtest` | POST | Staged pipeline timing | [ ] **Absent** — no route, no handler anywhere in `src/` |
| `/api/peers/rename` | POST | Friendly-name rename | [ ] **Absent** — the README describes it and `assets/wan_dashboard.html` contains `rename-peer` controls, but no route or handler exists anywhere in `src/` |

The last four rows are the concrete, reproducible version of what
`DEV/VANTABLACK_REVIEW.md` called M8. They are still true at 3.8.15.

**Security posture of the control plane.** Default bind is loopback (the README's
`0.0.0.0` statement is stale but *safer* than described). `GHOST_PIN` enforces an `X-Pin`
header on every POST and on identity-bearing GETs; `GET /api/status` keeps answering 200
for health polling but nulls identity fields and sets `pin_required`. CORS is
loopback-scoped. There is no TLS: it is a local control plane.

---

## 8. Configuration surface

### 8.1 Cargo features (11 including default)

| Feature | Effect | Default |
| :--- | :--- | :---: |
| `default` | `webview` + `vpn` | yes |
| `tray` | System tray icon | via `webview` |
| `webview` | Frameless native window (implies `tray`) | yes |
| `vpn` | LAN-over-WAN hub + client | yes |
| `quic` | QUIC carrier under GTF | no |
| `reality-front` | TLS 1.3 REALITY front | no |
| `pq-tls` | AWS-LC rustls provider, `X25519MLKEM768` preferred | no |
| `hardware-tpm` | TPM 2.0 stubs | no |
| `pkcs11` | HSM / PKCS#11 stubs | no |
| `research` | 14 research primitives | no |
| `fuzzing` | Fuzz-target hooks | no |

### 8.2 Environment

The daemon reads **101 distinct `GHOST_*` names** through literal `env::var` calls (plus a
handful more through named constants, and `GGN_*`, `BYZANTINE_TAMPER`, `NODE_ROLE`,
`MESH_NODES`). They fall into six groups:

- **Identity and data** — `GHOST_DATA_DIR`, `GHOST_IDENTITY_FILE`, `GHOST_CONSUMER_CONFIG`,
  `GHOST_LOG`, `GHOST_PSK`, `GHOST_SWARM_SECRET`
- **Binding** — `GHOST_BIND`, `GHOST_ADVERTISE_ADDR`, `GHOST_CONTROL_BIND`, `GHOST_WEB_PORT`,
  `GHOST_METRICS_PORT`, `GHOST_SOCKS5`, `GHOST_SOCKS5_PORT`, `GHOST_VPN_BIND`
- **Discovery** — `GHOST_SEEDS`, `GHOST_DNS_SEED`, `GHOST_BOOTSTRAP_URL`,
  `GHOST_RENDEZVOUS_URL`, `GHOST_PUBLIC_GENESIS`, `GHOST_ZK_DISCOVERY`, `GHOST_STUN*`,
  `GHOST_TURN_*`
- **Egress** — `GHOST_EXIT`, `GHOST_EXIT_ALLOWLIST`, `GHOST_EXIT_IPS`, `GHOST_EXIT_EGRESS_*`,
  `GHOST_HOME_EXIT`, `GHOST_EGRESS_MODE`, `GHOST_RELAY`, `GHOST_RELAY_VOUCHERS`
- **Regime and v2** — `GHOST_MODE`, `GHOST_V2_REGIME`, `GHOST_ONION_HOPS`,
  `GHOST_LOW_LATENCY`, `GHOST_RACS`, `GHOST_BTCR_BENEFICIARY`, `GHOST_CONTINUUM_DIR`
- **Opt-in anchors and transports** — `GHOST_QUANTUM`, `GHOST_QEL_BACKEND`,
  `GHOST_QEL_TOPOLOGY`, `GHOST_SKYWAVE`, `GHOST_SKYWAVE_ONLY`, `GHOST_SKYWAVE_UDP`,
  `GHOST_QUIC*`, `GHOST_REALITY_FRONT*`, `GHOST_MASQUE*`, `GHOST_SRTP`

`docs/config.env.example` is the reference template but is **stale**: it sets
`GHOST_LISTEN_PORT` and `GHOST_WEB_BIND`, neither of which the code reads (see G8). The
authoritative names are the ones in `src/`, and `docs/OPERATOR_GUIDE.md` §8 documents most of
them.

### 8.3 Persistent state

One per-user directory, relocatable with `GHOST_DATA_DIR`:

| Platform | Path |
| :--- | :--- |
| Windows | `%APPDATA%\GlobalGhostNet` |
| macOS | `~/Library/Application Support/GlobalGhostNet` |
| Linux | `~/.local/share/global-ghost-net` (`$XDG_DATA_HOME`) |

Contents: `identity.key`, `peers.cache`, `ghost-consumer.json`, `ghost-topology.json`,
`ghost.log`, and the regime/continuum state files. The README says `peers.bin` in one bullet
and `peers.cache` everywhere else; `peers.cache` is what the code uses.

---

## 9. Opt-in tiers: experimental and research

### 9.1 Six experimental toggles (all off by default, all wired)

`docs/EXPERIMENTAL_FEATURES.md` states all six are wired into the packet path. The toggles are
real fields in the consumer config and are read/written by `src/control.rs`:

- [x] **`exp_pow_shield`** — proof-of-work admission gate. Challenge is
  SHA-256("GGN_POW_SHIELD_V1" ‖ port ‖ epoch), difficulty 8–24, default 12; no round trip.
- [x] **`exp_dtn_reconcile`** — per-peer Merkle bundle reconciliation, 64 pending bundles per
  peer, flushed every 5 s when a session returns.
- [x] **`exp_universal_tunnel`** — `GHOST_TUNNEL_PORTS` local ports spliced over the mesh to
  `GHOST_TUNNEL_EXIT`, with exact-match `GHOST_TUNNEL_ALLOW` and `GHOST_TUNNEL_PEERS`
  allowlists. Inert without all three.
- [x] **`exp_collective_defense`** — 15-byte beacon section carrying a hashed /24 or /48,
  epoch, and bucketed share; k-anonymity floor 3.
- [x] **`exp_rendezvous`** — 2-of-3 blind mailbox slots by rendezvous hash, plus a XOR
  Kademlia routing table used as a bootstrap fallback.
- [x] **`exp_diffusion`** — bounded epidemic flood on `Routed::Unroutable`, 4 hops, fanout 3,
  5-minute seen cache, nested `DIFF` dropped.

**Status: Implemented.** Each is genuinely routed through a daemon hook. The honest caveats are
in the document itself: several do nothing without operator-supplied lists, and diffusion is
explicitly high-amplification emergency-only.

### 9.2 Fourteen research modules (`--features research`)

Tiered by how far they are from the default packet path (`DEV/DORMANT_MODULES.md`):

**Tier 1 — wired (7):** `braid_identity`, `erosion`, `dead_drop`, `entropy_beacon`,
`polysemy`, `mesh_archive`, `bandwidth_voucher`. Each has a named hook in
`src/daemon/research_hooks.rs` and a property pinned by `tests/research_tier1.rs` (9 tests).
**Status: Verified present; suite green in this pass** — research build ran 773 tests, 0 failed.

**Tier 2 — scoped (4):** `sharded_compute` (+ `lagrange`), `sheaf`, `metabolic`,
`energy_currency`. Wired only under the scope rules the document states (e.g. only linear
layers offloaded, domains bound to ASN/RPKI clusters). **Status: Partial by design.**

**Tier 3 — deliberately unwired (3):** `sovereign_cloud`, `model_gossip`, `stego_physics`.
The document instructs contributors **not** to wire them without new hardware or
infrastructure. **Status: Deferred.**

The README also lists `landauer` and `photonic_orbit`, which have been **removed** from the
tree; `DEV/DORMANT_MODULES.md` records the removal. That bullet is stale (G9-adjacent).

---

## 10. Physical anchors: ABOS and QEL

Both are opt-in, both are wired into the daemon's fallback ladder / ratchet, and both are
honest about what they are today.

**ABOS — Atmospheric Broadcast OS (`src/ghost/net/sdr_bridge.rs`, `src/ghost/v2/nvis.rs`; standalone `abos/` removed in `v3.8.23+`).**
- [x] **Implemented** — Bridge into the daemon: `src/ghost/net/sdr_bridge.rs`, rung 4 of the
  ladder (Direct → Mesh Relay → TURN → Skywave), `--skywave` / `GHOST_SKYWAVE=1`.
- [x] **Simulated** — SDR drivers are zero-fill stubs; the virtual carrier
  (`GHOST_SKYWAVE_UDP`) is what the end-to-end test exercises
  (`tests/skywave_fallback_e2e.rs`, 1 end-to-end test). No over-the-air transmission has been made.
- [x] **Verified-honest** — The 3–24 kHz, 24–48 bps, 30–60 s per cell NVIS profile is enforced
  by `src/ghost/v2/nvis.rs`, which refuses out-of-bounds measurements instead of clamping them.

**QEL — Quantum Entanglement Link (`src/ghost/layers/l10_qel*.rs`; standalone `Quantum Entanglement Link/` removed in `v3.8.23+`).**
- [x] **Implemented** — Quantum key material mixed into the session ratchet via
  HKDF-SHA256(root_key, qkd_key, "GHOST-L10-QUANTUM-ENTROPY-MIX-V1"), both peers proving
  agreement before either moves.
- [x] **Partial** — Two backends: a local BB84/decoherence simulator (`SimulatedQel`, constant
  seed `0x51EE` — epoch agreement, not secrecy) and a real **ETSI GS QKD 014** client with
  mTLS for a QKD appliance, tested against a mock appliance.
- [ ] **Deferred** — No optical hardware has been used. A simulated anchor adds structural
  entropy, not a secret; the repository says this in `DEV/ANCHORS_CODEBASE_INTEGRATION.md`
  and `docs/SOTA.md` §2.9.

---

## 11. Verification infrastructure

| Asset | What it holds | Status in this pass |
| :--- | :--- | :--- |
| Unit tests in `src/` | Default + `research` lib suites | [x] **Verified** — **832 passed, 0 failed, 1 ignored** in the default lib target after the Phase 1–5 tests and G13; **841 passed, 0 failed, 1 ignored** under `--features research` (run with `--test-threads=1` due to shared global state in `threat_shield::tests`). |
| `tests/` integration | 38 targets | [x] **Implemented** — subset (`vpn_gates`, `vpn_transport`, `sota_benchmarks`) run; full integration matrix needs Docker, Wintun or real sockets |
| `formal/` | 13 ProVerif models, all SHA-256 attested | [x] **Verified present** — not re-run (needs ProVerif 2.05) |
| `fuzz/` | libFuzzer targets + committed seed corpus | [x] **Implemented** — CI job `fuzz` |
| `.github/workflows/ci.yml` | 7 jobs: test, clippy-fmt, windows-installer, windows-vpn, docker-wan, fuzz, formal-model | [x] **Verified** (jobs read) |
| `scripts/verify.sh` | fmt + clippy + lib/daemon suites with and without `quic` | [x] **Implemented** |
| `scripts/formal_verify.sh` | Re-runs every attested model | [x] **Documented** |
| `scripts/reproducible_hash.sh` | Source manifest + two byte-identical release builds | [x] **Documented** — `DEV/RELEASE_GATE.md` reports identical hashes on Windows/MSVC |
| `tests/dpi_fingerprint.rs` | Entropy ≥ 7.90 bits/byte, zero plaintext signatures, 576 B constancy | [x] **Implemented** (5 tests) |
| `tests/sota_benchmarks.rs` | Benchmarks the quantitative SOTA claims | [x] **Implemented** — but see G3: it does not reproduce the headline throughput figure |

**What this does not establish.** A green unit suite is not an audit. The formal models cover
narrow properties. `formal/README.md` describes four of the 13 attested models and states what
none of them establish: no reduction for the signature, KEM or AEAD primitives, nothing about
the wire format or about the Rust implementation matching the model, forward secrecy and
post-compromise security only inside `session_ratchet.pv`, and no key-compromise-impersonation,
unknown-key-share or multi-session analysis. The other nine models are described only by their
`RESULT` lines in `formal/attestations.json`. The Docker WAN testbed was not launched here, so
"≤55 ms failover" remains a reported simulation result, not a measurement in this document.

---

## 12. The claim ledger

### 12.1 README feature bullets

| # | Claim | Evidence | Status |
| :---: | :--- | :--- | :--- |
| 1 | Hybrid ML-KEM-768 + X25519, ML-KEM-512 fallback | `src/ghost/layers/l1_kem.rs`; `tests/layer_tests.rs` | [x] **Implemented** |
| 2 | ShardSec per-shard AEAD, default-on | `src/ghost/net/shardsec.rs`, `src/daemon/framing.rs` | [x] **Partial** — off-switch exists |
| 3 | 984 B coalescing, 200 µs timer, RS(2,1) | `src/ghost/net/coalesce.rs`, `l4_rs.rs` | [x] **Implemented** |
| 4 | 20.4 GiB/s fast-path reassembly | withdrawn from `README.md` and `docs/SOTA.md` | [x] **Withdrawn** — measured 140.12 MiB/s end to end and 1,646.46 MiB/s RS recovery (`v3.8.23`); both documents now quote those |
| 5 | 3-tier discovery (`peers.cache`, `vb://`, blind rendezvous) | `discovery.rs`, `rendezvous.rs`, `control.rs` | [x] **Implemented** |
| 6 | Uniform 576 B frames, ≥ 7.92 bits/byte | `framing.rs`; `tests/dpi_fingerprint.rs` (≥ 7.90) | [x] **Implemented** |
| 7 | Four SOCKS5 proxies `:1080`–`:1083` | `src/socks.rs` | [x] **Partial** — conditional on `GHOST_SOCKS5` or a regime |
| 8 | Symmetric multi-hop return path (`RLY!`, `exit_key`) | `src/ghost/net/relay.rs`; `tests/p1_relay.rs` | [x] **Implemented** |
| 9 | 64 KB per-sub-stream flow-control window | flow-control path | [x] **Documented** |
| 10 | Tit-for-tat QoS reciprocity | `src/daemon/node.rs` console arm `TFT` (fair-share accounting and eviction), plus `v2/btcr.rs` and research `energy_currency` | [x] **Partial** — accounting and eviction are live; there is no default-on bandwidth scheduler |
| 11 | Self-healing failover, ≤ 55 ms, zero loss | `src/ghost/net/routing.rs`; Docker WAN testbed | [x] **Simulated** |

### 12.2 v2 "everyday layer" commands

| Command | Anchor | Status |
| :--- | :--- | :--- |
| `hpeb` | `src/cli.rs`, `src/ghost/v2/hpeb.rs` | [x] **Implemented** — live proof used loopback aliases; no 3-radio handover measured (stated) |
| `masque` | `v2/masque.rs`, feature `quic` | [x] **Implemented** — proven against aioquic 1.9.0 and pinned Chrome, per README |
| `reality` | `v2/reality.rs`, feature `reality-front` | [x] **Implemented** |
| `drop` | `v2/portal.rs` | [x] **Implemented** |
| `expose` | `v2/expose.rs` | [x] **Implemented** |
| `party` | `v2/party.rs` | [x] **Implemented** |
| `mode` | `v2/regime.rs` | [x] **Verified** — regime policy tests pass in the lib suite |
| `fleet` | `v2/fleet.rs` | [x] **Implemented** |
| `vb-dns` | `v2/vbdns.rs` | [x] **Implemented** |
| `xray` | `v2/xray.rs` | [x] **Implemented** — see Annex A for the invariant-by-invariant exposure and G13 for the inferred inputs |
| `btcr` | `v2/btcr.rs` | [x] **Implemented** — the three v2.1.8 findings in `DEV/EPISTEMIC_AUDIT_V2.md` §4 were addressed: the issuer now holds per-day/per-tier secrets (`secret_for`, `verify_ticket` checks `secret_for(bucket.day, bucket.tier) * m == n`), receipts are recorded and a repeat is refused as `ticket already spent (nullifier replay refused)`. Residual limit: `verify_ticket` does not compare `expires_at` to a clock — expiry is bound at day granularity through the per-day secret, and `is_expired` is checked at spend |
| `ladder` | `v2/continuum.rs` | [x] **Implemented** — hardware/web rungs refuse with a reason rather than pretend |
| `racs` | `v2/racs.rs` | [x] **Partial** — preemption measured; yield window criticised in the audit |

### 12.3 Delivery and operations

| Item | Status |
| :--- | :--- |
| Desktop window, tray, hide-to-tray, drag strip (`?native=1`) | [x] **Implemented** |
| Headless server build with no GTK/WebKit | [x] **Implemented** — CI `cargo check --no-default-features` |
| Dashboard with QR pairing (`assets/wan_dashboard.html`; ISO/IEC 18004 encoder in `v2/fleet.rs`, ECC-L, version table to V22) | [x] **Implemented** — the encoder is real and tested; `README.md` and `docs/SPECIFICATIONS.md` now state its level L, V1–V22, 1003-byte limit and the `vb://` payload (G19 resolved, §13) |
| Console PIN (`X-Pin`, 401 on missing) | [x] **Implemented** |
| Split-tunnel PAC + bypass rules | [x] **Implemented** |
| Self-update (`/api/update/*`) | [x] **Implemented — signature-verified (unreleased).** `src/update_verify.rs` checks a detached Ed25519 signature over the exact installer bytes before the file is written, and again before launch; with no key configured the updater refuses (G17 resolved, §13) |
| Per-user Windows installer, data preserved on uninstall | [x] **Documented** — not exercised here |
| Native packages (AUR, deb, RPM, Homebrew, macOS, winget) | [x] **Documented** |
| Reproducible release hashes | [x] **Documented** — Windows/MSVC only, per `DEV/RELEASE_GATE.md` |
| Signed artifacts | [ ] **Withheld** — no key is in the repository. The updater now verifies a release signature, but the release pipeline does not yet publish one, so in-app update refuses by design (§13 G17) |
| `wan_mesh` binary | [x] **Implemented** — the Level-2 carrier simulation and chaos/telemetry harness (`src/bin/wan_mesh.rs`) |
| `scale_mesh` binary | [x] **Implemented** — 5,000-node WAN scale verification harness with live UDP I/O (`src/bin/scale_mesh.rs`) |
| No entitlement gate | [x] **Verified** — no commercial gate, licence key, billing or subscription check exists in `src/`; the only other matches for those words are Apple's Network Extension *entitlement* (`vpn/apple.rs`) and neural-network *activations* (`sharded_compute`) |
| Release and Android pipelines | [x] **Documented** — `.github/workflows/release.yml` and `android-apk.yml` exist; signing depends on secrets held outside the repository |

### 12.4 Privacy and anonymity claims

| Claim | Status |
| :--- | :--- |
| No central coordinator required | [x] **Implemented** — optional bootstrap, not required |
| Anonymity claimed only above 200 public relays | [x] **Verified** — `regime.rs` and `xray.rs` refuse below the floor |
| Exit never learns client IP (symmetric return) | [x] **Implemented** |
| DPI resistance by construction | [x] **Implemented** — constant length + keyed tail + cover |
| DPI resistance by measurement | [x] **Partial** — `tests/dpi_fingerprint.rs` measures the frame, not a live ISP classifier |
| Formal proof of the handshake | [x] **Partial** — narrow queries only; `formal/README.md` lists the gaps |
| Forward secrecy / post-compromise security proven | [ ] **Absent** — explicitly unmodelled |

### 12.5 Level-2 WAN simulation scenarios

The README advertises four resilience scenarios. Each is a behaviour of the simulation binary
and its Docker testbed, not of a production carrier network. The counters and alerts are
rendered by `assets/wan_dashboard.html`, which `wan_mesh` serves on `:8080` and the control
centre serves at `/dashboard`.

| Scenario | Mechanism | Anchor | Status |
| :--- | :--- | :--- | :--- |
| 1. Byzantine tamper isolation | Carrier 2 mutates 4 bytes every 3 cycles; ShardSec rejects the shard on its own tag; the simulation additionally checks pairwise Poly1305 on the assembled ciphertext | `src/bin/wan_mesh.rs` (`BYZANTINE_TAMPER`, `tamper_enabled`), `docker/docker-compose.wan.yml` | [x] **Simulated** |
| 2. L6 anti-replay | Duplicate shard with a stale counter is dropped by the sliding-window bitmask before decryption | `wan_mesh.rs` replay guards and `REPLAY_ATTACK_BLOCKED` telemetry | [x] **Simulated** |
| 3. L5 shaping | The daemon holds 576 B constant; the simulation demonstrates the variable variant with `apply_l5_jitter_padding` (2-byte length + 16–64 random bytes) | `wan_mesh.rs:173`, `docs/SPECIFICATIONS.md` §2.3 | [x] **Simulated** |
| 4. Chaos convergence | Carrier 3 is severed on 5 of every 10 cycles and traffic fails over to carrier 5, reported at ≤55 ms | `wan_mesh.rs` `chaos_mode`, carrier status `SEVERED (Chaos Monkey)` | [x] **Simulated** |

**Not executed in this pass.** These rows are implemented and documented; the Docker testbed
was not launched here, so the ≤55 ms figure remains the simulation's reported result.

### 12.6 Anti-abuse and egress policy

`docs/anti_abuse.md` describes a layered abuse-resistance design. Four of its five parts are
implemented; the fifth is not:

| Capability | Implementation | Status |
| :--- | :--- | :--- |
| Default exit egress policy | `src/ghost/net/egress.rs` — ports and destinations denied unless allowlisted | [x] **Implemented** |
| Local threat / malware shield | `src/ghost/net/threat_shield.rs` | [x] **Implemented** |
| Signed threat-feed snapshots | `src/ghost/net/threat_feed.rs` (`GHOST_THREAT_FEED_*`) | [x] **Implemented** |
| Adblock list | `src/ghost/net/adblock.rs` | [x] **Implemented** |
| Anonymous multi-ASN strike system (`exp_anonymous_abuse_strikes`, BLAC/Nymble) | no module, toggle or hook found | [x] **Withdrawn** — `docs/anti_abuse.md` §5 now says "Entwurf, nicht implementiert" (G21 resolved, §13) |

---

## 13. The unticked-box register

Ordered by how much damage the gap can do. Each entry is reproducible from the named file.
A closed entry keeps its number and its original text, with a **Resolution** paragraph under
it, so the numbering stays stable (the same rule G12 already followed). "Unreleased" means
the fix is in the working tree but not in a tagged release.
Severity: **Critical** breaks a security property the product claims; **High** is materially
misleading or exploitable; **Medium** changes operator behaviour; **Low** is hygiene.

| ID | Severity | In one line |
| :--- | :--- | :--- |
| G1 | **Critical** | PQ auth returned true with no commitment — **Resolved (unreleased)** |
| G2 | **Critical** | Legacy handshake set the PQ flag unconditionally — **Resolved (unreleased)** |
| G3 | **High** | 20.4 GiB/s had no benchmark behind it — **Resolved (unreleased)**: withdrawn and replaced |
| G4 | **High** | Two documented endpoints were absent — **Resolved (unreleased)**: all four exist |
| G5 | **Medium** | Bind documented as 0.0.0.0, code is loopback — **Resolved (unreleased)**: doc corrected |
| G6 | **High** | Mesh binds 0.0.0.0:55225, not an ephemeral port — **Resolved (unreleased)**: doc corrected |
| G7 | **Medium** | Four SOCKS ports are conditional — **Resolved (unreleased)**: doc corrected |
| G8 | **Medium** | Template set two variables the code never reads — **Resolved (unreleased)** |
| G9 | **Medium** | Version drift — **Resolved (unreleased)**: `scripts/check_versions.sh` passes (exit 0); packaging manifests templated, README & Android aligned |
| G10 | **Low** | Two README links pointed at missing files — **Resolved (unreleased)** |
| G11 | **High** | Android keystore committed with a fallback password — **Resolved (unreleased)** |
| G12 | **Resolved** | `cargo fmt --check` now passes cleanly (exit 0 at `v3.8.28`) |
| G13 | **Medium** | Truth-ledger inputs still mix inference, unwired fields and proxies — **Resolved (unreleased)**: every row now has a producer; `exit_ip` comes from the bound exit peer's signed endpoint and `relay_population` clusters the observed endpoint, with evictions pruned immediately |
| G14 | **Medium** | ABOS and QEL claims are simulation-bounded — **Resolved (unreleased)**: bound stated, checked |
| G15 | **Low** | Two incompatible L5 descriptions — **Resolved (unreleased)** |
| G16 | **Low** | Portal unverified, stale claims inside — **Resolved (unreleased)**: regenerated, `--check` passes |
| G17 | **High** | Self-updater verified only a byte length — **Resolved (unreleased)** |
| G18 | **Medium** | No `SECURITY.md`, `CONTRIBUTING.md` or `CODE_OF_CONDUCT.md` — **Resolved (unreleased)** |
| G19 | **Low** | QR parameters and payload differed from the encoder — **Resolved (unreleased)** |
| G20 | **High** | First contact used plain HTTP on a hardcoded IP — **Resolved (unreleased)** |
| G21 | **Medium** | Strike system documented but absent — **Resolved (unreleased)**: claim withdrawn |

**G1 — Post-quantum authentication fails open.**
`src/ghost/session/mod.rs:201` returns `true` from `is_pq_authenticated()` when
`peer_pq_commitment()` is `None`. A session with no PQ commitment is treated as
PQ-authenticated. That was the single most important defect in the tree, and it stood
since `DEV/VANTABLACK_REVIEW.md` filed it as C1. The fix was surgical (return `false`, gate legacy
behind an explicit flag) but it changes interoperability, so it is a security decision for the
maintainer, not a documentation edit.

**Resolution of G1 (unreleased).** `Session::is_pq_authenticated()` now returns `true` only
when a peer PQ commitment is pinned **and** `pq_auth_state == PQ_STATE_VERIFIED`. A commitment
on its own, an unset state, and a failed check all return `false`; the values are exported as
`PQ_STATE_UNSET` / `PQ_STATE_VERIFIED` / `PQ_STATE_FAILED`. The side effect that mattered as
much as the getter: `daemon/auth.rs` used the getter as its "already authenticated" shortcut,
so a commitment-less session also skipped the binding proof. It no longer can. Evidence:
`src/ghost/session/mod.rs` (`pq_auth_gate_tests`, 6 tests, lib suite now 793). The same test
exits 101 when the old expression is restored, which is how the fix was checked.

**G2 — Legacy handshake sets the PQ flag unconditionally.**
`src/daemon/peer_loop.rs:442` and `:677` call `set_pq_authenticated(true)` on the v1
compatibility path with no PQ proof. Combined with G1, a downgrade is silent. Filed as C2;
still present at `v3.8.28`.

**Resolution of G2 (unreleased).** Both v1 branches in `src/daemon/peer_loop.rs` leave the PQ
state unset and log a warning that names the peer. The application-traffic gate now refuses
such a session unless the operator sets `GHOST_ALLOW_LEGACY_V1=1`, and a failed check is never
covered by that flag. The un-negotiated V3 and uniform handshake paths carry no PQ commitment
either, so they follow the same rule. The negotiated (commitment-carrying) handshake, which is
what `initiate_handshake` sends by default, is unaffected. This is the interoperability
decision the entry asked the maintainer to make, and it is made in the fail-closed direction.

**G3 — The 20.4 GiB/s figure is unsupported.**
It appears in `README.md` and `docs/SOTA.md`. `DEV/VERIFICATION_AND_BENCHMARKS.md` reports 1,646.46 MiB/s for 2-of-3 RS recovery and 140.12 MiB/s
end to end in its `v3.8.23` column; 141–351 MiB/s and 204.06 MiB/s are that table's `v0.8.0` baseline. No code constant or benchmark
produces 20.4 GiB/s. Recommendation: replace the headline with the measured figure.

**Resolution of G3 (unreleased).** The headline is withdrawn from `README.md` and
`docs/SOTA.md` and replaced with the `v3.8.23` measured column of the repository's own table.
The correction matters: the 141–351 MiB/s and 204.06 MiB/s figures this register used to quote
are that table's **`v0.8.0` baseline**, not current numbers. Current: RS(2,1) encode
1,793.73 MiB/s at 900 B and 2,311.74 MiB/s at 1400 B, 2-of-3 recovery 1,646.46 MiB/s, and the
end-to-end pipeline 140.12 MiB/s single-threaded. The two `Reassembly` rows in that table
(246 TB/s at `0.00 µs` per batch) sit below the timer's resolution and are not used as a
throughput claim.

**G4 — Two documented endpoints do not exist.**
`POST /api/speedtest` and `POST /api/peers/rename` have no route or handler in `src/`.
`assets/wan_dashboard.html` ships `rename-peer` controls with no backend. `/healthz` and
`/api/telemetry` exist only in other binaries, not the control centre the README places them
in.

**Resolution of G4 (unreleased).** All four routes exist in the control centre now:
`POST /api/peers/rename` (253-character cap, control characters stripped, the FNV-1a default
restored on an empty name, persisted in the existing `ghost-consumer.json`),
`POST /api/speedtest` (in-process AEAD → RS(2,1) → drop a data shard → rebuild → decrypt, every
field taken from a clock or a counter, `isp_probe` opt-in), `GET /healthz`, and
`GET /api/telemetry`. Telemetry sits inside the PIN gate because `active_routes` carries
fingerprints. A field with no producer is omitted and named in an `omitted` object rather than
filled with a constant. Evidence: `tests/control_center_api.rs`.

**G5 — Control-plane bind description is stale (in the safe direction).**
README says the control centre binds `0.0.0.0`; `src/control.rs:523` defaults to `127.0.0.1`.
The code is safer than the documentation. Correct the doc, not the code.

**Resolution of G5 (unreleased).** `README.md` now says the control centre binds `127.0.0.1` and
that `GHOST_CONTROL_BIND=0.0.0.0` is the opt-out, with a PIN. The contradictory line that
placed the browser UI on the network is gone. The code was not changed.

**G6 — Mesh bind default is not ephemeral.**
README says "default: ephemeral port"; `src/daemon/node.rs:92` defaults to
`0.0.0.0:55225`. This is a wider default exposure than the text implies.

**Resolution of G6 (unreleased).** `README.md` states the real default, `0.0.0.0:55225` from
`GHOST_BIND`, and says to narrow it. The code was not changed, so the exposure is unchanged;
only the text stopped understating it.

**G7 — "Four built-in SOCKS5 proxies" is conditional.**
`src/daemon/node.rs:112`: SOCKS starts only when `GHOST_SOCKS5` is set or a regime is saved.
With a regime, one listener is bound, not four. The four-port description is the legacy form.

**Resolution of G7 (unreleased).** `README.md` says the listener starts only with
`GHOST_SOCKS5` or a saved regime, and that a regime binds **one** port (`:1081`–`:1083`)
instead of the four fixed ones. The four-port layout is labelled as the no-regime case.

**G8 — `docs/config.env.example` names variables the code does not read.**
`GHOST_LISTEN_PORT` (line 15) and `GHOST_WEB_BIND` (line 30). The code reads `GHOST_BIND` and
`GHOST_CONTROL_BIND`. A user following the template will set two dead variables.

**Resolution of G8 (unreleased).** `GHOST_LISTEN_PORT` and `GHOST_WEB_BIND` are gone from
`docs/config.env.example`; `GHOST_BIND` and `GHOST_CONTROL_BIND` replace them. The same line was
also missing `GHOST_SOCKS5`, so setting only the port started nothing — fixed. All 26 names left
in the template are read by a quoted literal under `src/`, each checked one by one.

**G9 — Version and changelog drift.**
`Cargo.toml` is `3.8.28`; `CHANGELOG.md` ends at `3.8.17`. The README's silent-install example
still says `ggn-0.4.1-windows-setup.exe`. Packaging manifests have been consolidated into
`packaging/README.md` with `<version>` placeholders, while `android/app/build.gradle.kts`
retains a `"3.8.3"` fallback. One version, one place, generated.

**Resolution of G9 (unreleased).** `scripts/check_versions.sh` compares the crate version
with `CHANGELOG.md`, `packaging/`, `android/app/build.gradle.kts` and `README.md`, and now
exits `0`: `CHANGELOG.md` names `3.8.28` under `[Unreleased]`, `README.md` uses
`ggn-<version>-windows-setup.exe`, `android/app/build.gradle.kts` derives its version from
`Cargo.toml` with no literal fallback, and the stale `0.8.x` / `0.4.1` literals under
`packaging/` have been replaced with `<version>` / `#{version}` templates (with
`publish_winget.ps1` deriving `$Version` from `Cargo.toml`).

**G10 — Two documentation links are dead.**
`README.md` links `docs/VERIFICATION_AND_BENCHMARKS.md` (the file is at
`DEV/VERIFICATION_AND_BENCHMARKS.md`) and `DEV/V2_BUILD_STATUS.md` (the file does not exist).
`DEV/` is tracked, so the first is a wrong path, not a gitignore problem.

**Resolution of G10 (unreleased).** The benchmark link points at
`DEV/VERIFICATION_AND_BENCHMARKS.md`, and the `DEV/V2_BUILD_STATUS.md` link is removed because
no such file exists and none is planned; `/api/v2/capabilities` is named instead. All 11
relative links in `README.md` resolve.

**G11 — Android signing material is in the repository.**
`android/app/vantablack.keystore` is committed. `android/app/build.gradle.kts` reads
`ANDROID_KEYSTORE_PASSWORD` / `ANDROID_KEY_PASSWORD` from the environment but **falls back**
to the literal `vantablack_mesh_key`. Anyone can produce an APK the platform accepts as an
update to the same package. Filed as C3; partially mitigated, not fixed at `v3.8.28`.

**Resolution of G11 (unreleased).** `android/app/vantablack.keystore` is untracked, and
`*.keystore` / `*.jks` are ignored. The literal fallback is gone: `build.gradle.kts` throws
unless `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and
`ANDROID_KEY_PASSWORD` are set, and debug builds sign with the standard local debug keystore
instead of the release key. `scripts/new_android_key.sh` generates a replacement key outside
the repository and prints no secret. Not closed by code: the committed key is burnt and must
be replaced, and a package-signature change forces a reinstall on every device. Both Gradle
paths were subsequently verified locally with Gradle `8.11.1`: `assembleRelease` fails fast
without `ANDROID_*` env vars and both `assembleRelease` and `assembleDebug` build cleanly when
the external signing env is loaded.

**G12 — Formatting gate (Resolved).**
`cargo fmt -- --check` now exits `0` across the workspace (`v3.8.28`). Kept in the register
only as a resolved reference so the prior G12 numbering remains stable.

**G13 — The truth ledger's inputs are not all measurements.**
The v2.1.8 audit (`DEV/EPISTEMIC_AUDIT_V2.md` §1) reported `ledger_input` deriving
`circuit_hops`, `cover_traffic`, `public_relays` and `pq_hybrid` from configuration. Much of
that is fixed: `circuit_hops` now reads the route the SOCKS proxy recorded, `cover_tx` reads
the RACS emission counter, `relay_population` / `relay_domains` read the signed-descriptor
registry, and `nonce_echo_hops` reads a verified signed echo (which proves liveness, not path
length — Annex A.4). What remains is three classes of problem. **Inferred:** `public_relays`
falls back to the connected peer count when no witness population exists, and `pq_hybrid` is
`connected.then_some(true)`, which cannot see a legacy ML-KEM-512 peer. **Unwired:**
`circuit_asns` and `dns_leak` are read from `Witnesses`, but no code writes those fields, so
`asn_diversity` and `dns_path` are always `Unknown`. **Proxy:** `transport` is `"udp"`
whenever a session exists, `exit_ip` is never set, and `relay_population` clusters the
descriptor's advertised endpoint (cached entries are re-stamped at boot), so N_eff is not
Sybil-resistant on its own. Annex A.4 (the unwired pair) and A.5 (the inferred and proxy
inputs) are the full register.

**Resolution of G13 (unreleased).** The unwired pair now has a writer, and the two inferred
inputs are gone. `Witnesses.circuit_asns` is written by `xray::circuit_network_witness()`:
it reads the last route `boomerang::record_circuit` stored and counts the distinct attested
network groups (`/24` for IPv4, `/48` for IPv6) of its hops. Every hop must have a fresh
verified peer witness, so an unwitnessed hop gives `None` rather than a free +1, and the
route expires after 300 s. It is a lower bound on ASN diversity, not an ASN lookup: two
`/24`s can belong to one operator. `Witnesses.dns_leak` is written by
`xray::dns_leak_witness()`. Every query that reaches the client's TUN is recorded in
`client.rs::dns_plan` before the cache decides anything, and the three paths that really call
the host resolver record a direct lookup: `GHOST_SEEDS` / `GHOST_DNS_SEED` names
(`node.rs`), exit host names (`peer_loop.rs`, once for all five branches), and the STUN pool
(`mesh.rs`). The row is `Some(false)` only when a tunnelled query was observed and no direct
lookup happened in the last 900 s, `Some(true)` when one did within that window, and `None`
when nothing was observed. `pq_hybrid` now asks every live session's `is_pq_authenticated()`
and is `None` with no session; `public_relays` no longer falls back to the connected peer
count; `transport` comes from the recorded per-peer telemetry; and `ggn xray` prints the
node's own ledger instead of rebuilding one from `/api/status`. The two producers were
mutation-checked: with the direct-lookup branch removed, `a_direct_lookup_fails_the_dns_path`
exits 101, and with the missing-witness branch turned into a skip,
`an_unwitnessed_hop_does_not_count_as_diverse` exits 101. **Closed (2026-12-14).**
`Witnesses.exit_ip` now has a producer: `boomerang::selected_exit_ip()` returns the host part
of the endpoint of the exit peer the operator bound with `select`, and `None` while nothing is
bound or the peer stopped advertising `CAP_HOME_EXIT` — never a guess. `relay_population`
clusters the endpoint the node actually reached: `note_observed_peer_endpoint` records it when
a peer session is registered, the grouping prefers it over the advertised address, and an
eviction (`GHOST_BYE`, a stale endpoint mapping, the dead-peer watchdog) prunes the entry and
its observation immediately instead of waiting out the 7-day witness TTL. The remaining
limits are the network's size and the fact that an observed address is still an address, not
an ASN lookup.

**G14 — Physical-layer claims are bounded by simulation.**
ABOS SDR drivers are stubs; QEL's default backend is a constant-seed simulator; no antenna
or optical hardware was used. Both the README and SOTA mark this, but any downstream summary
that drops the qualifier overstates the system.

**Resolution of G14 (unreleased).** `README.md` now states, in the ABOS/QEL section itself,
that the SDR drivers are stubs, QEL's default backend is a constant-seed simulator, and no
antenna or optical hardware was used. `scripts/check_claims.sh` fails a line in `README.md` or
`docs/SOTA.md` that names SDR, antenna, radio or optical hardware without a simulation bound,
so the qualifier cannot be dropped by a later edit.

**G15 — Two L5 descriptions coexist in the README.**
The feature list says constant 576 B with a fixed 64-byte tail (true for the daemon); the
scenario section describes variable 16–64-byte padding (`apply_l5_jitter_padding`, true for
the `wan_mesh` simulation binary). `docs/SPECIFICATIONS.md` §2.3 reconciles them; the README
does not.

**Resolution of G15 (unreleased).** The scenario section labels the 16–64-byte padding as the
`wan_mesh` simulation binary's and states the daemon's constant 576 B form, which is what
`docs/SPECIFICATIONS.md` §2.3 already reconciled.

**G16 — The generated docs portal is not verified fresh.**
`docs/index.html` is a 292 KB generated mirror of the README and docs. It embeds the same
stale claims (including 20.4 GiB/s). `scripts/build_docs_portal.py --check` is the intended
gate and was not run here.

**Resolution of G16 (unreleased).** `docs/index.html` was regenerated from the current sources.
`python scripts/build_docs_portal.py --check` failed before and passes now. The portal is
generated, so it has to be regenerated after any `README.md` or `docs/` edit; that check is the
gate.

**G17 — The self-updater is not signed.**
`download_github_update` (`src/control.rs`) fetches the installer from the release URL and
writes it to temp; `apply_github_update` checks only that the file is at least 100,000 bytes
before launching it with `/VERYSILENT`. There is no signature, hash or Authenticode check in
the path. That is not a claim the README makes, but the operation must not be described as a
signed update: a compromised release asset would run with the user's privileges.

**Resolution of G17 (unreleased).** `src/update_verify.rs`, included by `src/control.rs`,
verifies a detached Ed25519 signature over the exact installer bytes before anything is written
to disk, and verifies again before the `/VERYSILENT` launch, so a stale temp file cannot slip
through. `check_github_update` returns `windows_setup_sig_url`, and only a `.sig` whose name
matches the chosen installer is accepted. The trusted key comes from
`option_env!("VANTABLACK_UPDATE_PUBKEY")` (build time), then `GHOST_UPDATE_PUBKEY` (run time);
with neither, the updater refuses and tells the user to install manually. The 100 000-byte
check is gone. Evidence: `tests/update_signature.rs` (14 tests) plus the module's own 7. Still
open outside the code: a release must publish `<installer>.exe.sig` and bake the public key,
or in-app update stays disabled by design (`docs/BUILDING.md`, "Signing a release").

**G18 — No security-disclosure or contribution policy.**
`SECURITY.md`, `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md` are absent; the earlier review filed
them as L1–L3. For a project that ships its own cryptography, the missing disclosure policy
is the material one.

**Resolution of G18 (unreleased).** `SECURITY.md`, `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`
exist. Private reporting goes through GitHub Security Advisories on the project repository; no
email address or PGP key is published, and `SECURITY.md` says so instead of implying one. That
file also lists what is **not** a vulnerability — a self-declared `CAP_RELAY`, the unsigned
peer list over an HTTPS hop, simulation-only ABOS/QEL claims, a legacy peer refused traffic
without `GHOST_ALLOW_LEGACY_V1=1`, and the updater refusing without a key — so a report is
triaged the same way twice.

**G19 — QR parameters and payload differ from the README.**
`README.md` says the pairing modal shows an ISO/IEC 18004 symbol "versions 1–10, error
correction level M" encoding a `ggn://pair` link. In this tree, `src/ghost/v2/fleet.rs`
implements ECC-L with a version table through V22 (its over-capacity error still names V14,
which is stale), and the invite handler in `src/control.rs` renders the QR from a `vb://`
`PeerDescriptorV2`, not from `ggn://pair`. The encoder is real and tested; the parameters and
the payload description are not what the README says.

**Resolution of G19 (unreleased).** `README.md` and `docs/SPECIFICATIONS.md` state the
encoder's real parameters — ISO/IEC 18004 level **L**, versions 1–22, byte mode, 1003-byte
maximum — and that the QR carries the `vb://` `PeerDescriptorV2` invite URI, while `ggn://pair`
is a separate `pair_uri` text field for dialling. `fleet::qr_symbol_parameters()` exposes the
values and `the_qr_symbol_parameters_match_the_implemented_encoder` pins them; the
over-capacity error now names V22 and 1003 bytes instead of V14.

**G20 — First contact uses plain HTTP on a hardcoded IP.**
`src/main.rs:113` sets `DEFAULT_BOOTSTRAP_URL` to
`http://83.136.248.61:8080/peers?port=55225`. The peer list is fetched without transport
authentication from an address baked into the binary, so an on-path attacker can answer
first. Peer descriptors are still signature-verified by the normal install path, so this is
not key compromise; it is enumeration, bootstrap denial, and a first-contact metadata leak.
`GHOST_SEEDS`, `GHOST_DNS_SEED` and `GHOST_BOOTSTRAP_URL` override it. The README calls this a
Cloudflare worker; at the time of the finding it was not one.

**Resolution of G20 (unreleased).** `DEFAULT_BOOTSTRAP_URL` is the project's HTTPS worker on
desktop (`src/main.rs`) and on Android (`GhostVpnService.DEFAULT_RENDEZVOUS_URL`); no IP
literal remains in either, so the README's "Cloudflare worker" description is now accurate.
`src/daemon/discovery.rs` refuses any URL whose scheme is not `https`, including a
user-supplied `GHOST_BOOTSTRAP_URL`, unless `GHOST_BOOTSTRAP_ALLOW_HTTP=1` is set for a LAN or
a test rig, and it logs scheme plus authority only. Evidence: 6 tests in
`bootstrap_transport_tests`, one of which asserts the default is HTTPS and names no IPv4
literal. Still open by design: the peer list is not signed, so enumeration and bootstrap
denial remain possible through an authenticated channel.

**G21 — The anti-abuse strike system is documented but absent.**
`docs/anti_abuse.md` §5 specifies `exp_anonymous_abuse_strikes`: blacklistable anonymous
credentials (BLAC/Nymble on Ristretto255), a re-entry cost against identity deletion, and
protection against using the ban system as a censorship weapon. No module, configuration
toggle or daemon hook implements it — a search for strike, Nymble, blacklist or non-membership
logic in `src/ghost` and `src/daemon` returns nothing. The other four parts of that document
(egress policy, threat shield, signed threat feed, adblock) are implemented and tabulated in
§12.6.

---

**Resolution of G21 (unreleased).** The claim is withdrawn, not implemented.
`docs/anti_abuse.md` §5 is marked "Entwurf, nicht implementiert" and states that no module,
toggle or daemon hook exists, plus what an implementation would need. No placeholder code was
added: a Nymble-shaped stub with no non-membership proof would be worse than an honest gap,
because it would make a censorship-resistance claim that nothing tests. §1–§4 of that document
stay as implemented.

---

## 14. Reproducing every result

```bash
# 1. The suite this document measured (no external services)
cargo test --lib -- --test-threads=1                 # 832 passed, 0 failed, 1 ignored
cargo test --lib --features research -- --test-threads=1  # 841 passed, 0 failed, 1 ignored

# 2. Formatting and lints
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings

# 3. Integration gates that need no containers
cargo test --test layer_tests --test simulation --test handshake_interop
cargo test --features vpn --test vpn_gates --test vpn_dns --test vpn_mss --test vpn_resilience

# 4. Wire and privacy measurements
cargo test --test dpi_fingerprint --test cover_traffic --test crypto_vectors

# 5. The seven-node WAN testbed (Docker + Linux sch_netem)
docker compose -f docker/docker-compose.wan.yml up --build -d

# 6. Formal models (ProVerif 2.05, Linux/WSL)
./scripts/formal_verify.sh

# 7. Reproducible hashes (Windows/MSVC)
./scripts/reproducible_hash.sh
```

---

## 15. Documentation map

The repository ships one Markdown file per question below (this one included), plus a non-Markdown configuration
template. They are not redundant; each answers a different question. This is the reading order
that avoids contradiction.

| Document | Answers | Freshness |
| :--- | :--- | :--- |
| `README.md` | What it is, how to run it, the feature list | Current (G3–G7, G9, G10, G15 resolved in working tree) |
| `WHITEPAPER.md` (this file) | Whole-project description + which claims hold | Current at `3.8.28` |
| `docs/SPECIFICATIONS.md` | Normative wire formats, frame offsets, SessionGuard, QUIC/MASQUE/HPEB | Current, deepest technical source |
| `docs/SOTA.md` | Comparison against WireGuard/Tailscale/Tor | Current (G3 resolved in working tree) |
| `docs/ONION_ARCHITECTURE.md` | `RLY!` peeling, return path, replay mitigations | Current |
| `docs/LAN_OVER_WAN.md` | VPN address plan, tunnel frames, re-anchor ladder, verification gates | Current |
| `docs/OPERATOR_GUIDE.md` | Deployment topologies, install, discovery, exit nodes, `GHOST_*` | Current |
| `docs/EXPERIMENTAL_FEATURES.md` | The six toggles, their hooks, their costs | Current |
| `docs/anti_abuse.md` | Exit egress policy, threat shield, anonymous strikes (German) | Current (G21 strike claim withdrawn in working tree) |
| `docs/BUILDING.md` | Windows toolchain paths, WSL/Linux, what CI covers | Current |
| `docs/config.env.example` *(template, not Markdown)* | Configuration template | Current (G8 resolved in working tree) |
| `DEV/RELEASE_GATE.md` | Measured release-gate status, reproducible hashes, explicit non-claims | Current at 3.0.0 |
| `DEV/VERIFICATION_AND_BENCHMARKS.md` | Throughput, DPI entropy, NAT matrix, formal models | Current |
| `DEV/EPISTEMIC_AUDIT_V2.md` | Six verified illusions, including BTCr and the truth ledger | **Essential counterweight** |
| `DEV/VANTABLACK_REVIEW.md` | Full-project review at 3.8.9 (C1–C4, H1–H7) | Dated; C1/C2/C3 and M8 still open |
| `DEV/DORMANT_MODULES.md` | The 14 research modules, tiers, hooks, verification checklist | Current |
| `DEV/ANCHORS_CODEBASE_INTEGRATION.md` | QEL and ABOS integration, what is real | Current |
| `DEV/ARES_PQC_REVIEW.md` | Adversarial cryptographic audit and roadmap | Current |
| `DEV/AGENT_PRIMER.md` | Bottom-to-top orientation for contributors (German) | Current |
| `DEV/EPISTEMIC_MANIFESTO.md` | Why the project refuses unmeasured claims | Current |
| `DEV/INVENTIONS_AND_PROOFS.md` | Eleven proposed primitives with theorems | Research proposals, not shipped claims |
| `DEV/IMPOSSIBLE_MACHINES.md` | Twelve speculative constructions and where each breaks | Explicitly speculative |
| `DEV/EXPERIMENTAL_CANDIDATES_DRAFT.md` | 50+ candidate experiments, not implemented | Draft |
| `DEV/UNPRECEDENTED_PRIMITIVES.md` | Seven frontier primitives, prior-art audit | Research proposals |
| `DEV/FREE_SOFTWARE.md` | No license gate, no payments | Current |
| `abos/WHITEPAPER.md` | The HF/NVIS radio subsystem | Current (self-corrected §3.3) |
| `abos/README.md` | ABOS build, crates, known gaps | Current |
| `android/README.md` | Android build and JNI surface | Current |
| `deploy/README.md` | Worker and compose deployment | Current |
| `formal/README.md` | Four of the 13 attested models in prose, plus what none of them establish | **Partial** — nine models have no prose description |
| `packaging/README.md` | Native package builds | Current |
| `CHANGELOG.md` / `RELEASE_NOTES.md` | Change history | Current (`[Unreleased]` covers `3.8.28`, G9 resolved) |

---

## Annex A: What the truth ledger exposes

*§12.2 marks `xray` "Implemented — see Annex A ... and G13". This annex is the detail
behind that pointer. For every field the ledger publishes it states what the field claims
when it says `verified`, names the code that produced it, and says what it would take to
make the claim true and check it from outside the process. G13 covers the input classes; the
registers below give the detail. Two of the rows that had no production path were filled by
G13 and are marked as such; the rest are still proxies, and the text says which.*

### A.1 Two things called "ledger"

§12 is the **claim ledger**: a document that marks published claims against file anchors.
This annex is about the **truth ledger**: `src/ghost/v2/xray.rs` ("Adversary Goggles"),
reached by `ggn xray [--json]`, by `GET /api/v2/xray`, and by the control centre's X-Ray
tab. The two share a word and nothing else. The truth ledger is a runtime evaluator, not a
record of what happened.

The finding worth carrying up front: when this annex was written, the ledger's top-line
anonymity claim was unreachable because `asn_diversity` and `dns_path` had no production
producer (A.4). G13 gave both a producer, so the gate can now open; the claim still does not
print, because no 200-relay population exists and two rows remain proxies. A.4's census
figures are estimator trials, not network measurements; A.8 lists what was and was not
executed for this annex.

### A.2 The output surface

`TruthLedger` (`xray.rs:1050-1059`) serialises to exactly eight fields:

| Field | Type | What it carries | Produced by |
| :--- | :--- | :--- | :--- |
| `headline` | string | one-line verdict derived from the invariant counts | `xray.rs:1420-1432` |
| `claim` | string | one of three forms: "no anonymity claim", "claim withheld", or "anonymous among N independent public relays" | `xray.rs:1405-1418` |
| `regime`, `plane` | string | the active regime and its plane (`phantom` or `umbra`) | `LedgerInput` |
| `observations` | array of 3 | `{observer, sees[], does_not_see[]}` for the ISP, the guard and the website | `xray.rs:1434-1520` |
| `invariants` | array of 3–11 | `{id, state, detail}`, where state is `verified`, `failed` or `unknown` | `xray.rs:1111-1390` |
| `formal` | object | `{proverif, attested_at, models, all_queries_hold}` | `xray.rs:794-820` |
| `generated_at` | u64 | Unix seconds at request time | `now_secs()` |

There are two entry points, and they do **not** build the same input:

- **HTTP** — `GET /api/v2/xray`. `control.rs:838-864` assembles `ApiState` from the live node
  and `api.rs:76-100` maps it to `LedgerInput`. This is the richer view: it supplies the
  circuit witness, the cover witness, the nonce-echo witness, the relay registry and its
  domain grouping, and the census estimate.
- **CLI** — `ggn xray [--json]` (`cli.rs:768-825`) fetches only `/api/status`, reads
  `peers_count`, and passes `public_relays: Some(peers)`, `transport: "udp"` and
  `pq_hybrid: Some(true)` when that count is non-zero. It supplies no circuit, cover, echo,
  DNS, ASN or census witness, so those rows are `Unknown` by construction.

`build()` (`xray.rs:1083`) is a pure function of its input. The output is not signed, not
persisted and not versioned beyond `generated_at`; two requests a second apart can differ.
It is the node's self-report, not an attestation.

### A.3 The three observer views

| Observer | What the ledger says it sees | Where that sentence comes from | Measured? |
| :--- | :--- | :--- | :--- |
| Your ISP | one encrypted flow, named by `transport` when a peer recorded one; an outer RTT that "matches the circuit's" only when Chronos is verified; the SNI only if `outer_sni` is supplied | `transport` now comes from the per-peer telemetry (G13); `outer_sni` has no writer in `src/` | Transport: read from the mesh, `None` when unrecorded. SNI: never shown. RTT: measured, only with a Chronos plan |
| The guard relay | `N hops`; "a relay population of N" | `circuit_hops` witness; `public_relays` from the signed-descriptor registry only | Hops: real when a strict SOCKS circuit was recorded. Population: real when the registry has signed `CAP_RELAY` descriptors; `unknown` otherwise, in every entry point |
| The website | the exit address, or "the exit node's address, not yours" in Umbra; "your normal TLS fingerprint" only when an exit IP is supplied | `exit_ip`; the Umbra fallback is hard-coded | `exit_ip` is `None` in both entry points, so no address or fingerprint is shown and the plane line is an assumption |

Two consequences follow. First, the `sees` lists are a **model of the regime**, not a
measurement of a live path: only the hop count and the RTT clause change with observation,
and the rest is selected by plane. Second, the `does_not_see` lists are design claims. "The
ISP does not see your exit address or the sites it reaches" is what the onion is supposed to
ensure; the ledger does not test it, and the `dns_path` row that would test part of it has
no producer (A.4).

The website row has a further modelling wrinkle. When `exit_ip` is absent and the plane is
`phantom`, it prints "your own address — this plane does not hide it" (`xray.rs:1487-1495`).
That is a plane-level assumption, not the path: `shielded` is two hops and `fast` still
selects an exit session in `socks.rs:422-423`, so the website would normally see that peer.
The line is conservative in the useful direction, but it is not an observation, and the
website's `does_not_see` list is static in every plane.

### A.4 The invariant register

Which rows exist depends on the regime: `fast` and `shielded` produce three, `ghost` nine,
`vantablack` ten, and an NVIS profile adds one. The table names the producer and what it
actually reads.

| Invariant | Planes | What "verified" claims | Producer and what it really reads | To reach `verified` |
| :--- | :--- | :--- | :--- | :--- |
| `pq_hybrid_handshake` | all | "handshake used X25519 + ML-KEM-768 (hybrid)" | `control.rs` reads `Session::is_pq_authenticated()` for every live session (G13); `None` when no session exists, so an idle node withholds | A live session whose PQ binding verified. One legacy session makes the count `false`, which is the honest answer for a mixed host |
| `circuit_length` | all | the recorded route has at least the regime's hop count | `socks.rs:401` (3-hop) and `:419` (2-hop) call `boomerang::record_circuit`; `last_circuit_measurement` becomes a `WireWitness` at `xray.rs:940-943` | Open a SOCKS connection through `:1082` or `:1083`; the witness expires after 300 s. `:1081` and `Auto` never record, so `fast` is always `unknown` here |
| `relay_capability` | Umbra | at least 3 peers whose signed descriptor advertises `CAP_RELAY` | `discovery.rs:221-223` records only after `desc.verify(7 days)`; `control.rs:854` aliases the registry count | Three signed descriptors with the bit set. The bit is a self-declaration, not a forwarding test |
| `nonce_echo` | Umbra | "a 3-hop signed nonce echo returned within the horizon" | `node.rs:2112-2120` sends `NECHO` with `hops` taken from the local circuit; `peer_loop.rs:1033-1046` signs `(nonce, hops)` and returns `NECH2`; `xray.rs:905-935` verifies and stores `(hops, now)` | See the note below: the signature proves liveness and identity, not the hop count |
| `asn_diversity` | Vantablack | at least 3 distinct networks across the circuit | `xray::circuit_network_witness()`: the route from `boomerang::last_circuit()` and each hop's attested `/24` or `/48` group from its verified peer witness (G13); `None` if a hop is unwitnessed or the route is older than 300 s | A recorded 2- or 3-hop SOCKS route whose hops sit in three distinct groups. The group is a lower bound on an ASN, not an ASN |
| `relay_population` | Umbra | N_eff ≥ 200 independent relays | `xray::relay_population` (`xray.rs:980`) over signed `CAP_RELAY` descriptors installed within 7 days; N_eff is the inverse Simpson index over the /24 (v4) or /48 (v6) group of the **advertised** endpoint | 200 distinct groups, each with a signed relay descriptor. The group is self-declared, and "reachable" is not a liveness measurement (see below) |
| `census_population` | Umbra | the 99% lower bound of distinct observed cells is ≥ 200 | Census gossip (`GHOST_CENSUS_MAGIC`) → `ingest_census_gossip` → `note_announcement`; `api.rs:98` reads a 64-entry bottom-k sketch per 24 h epoch | About 320 distinct cells in one epoch for a 97.5% pass; the estimator, not the floor, sets the real bar (measured below) |
| `dns_path` | all | "DNS resolution goes through the mesh" | `xray::dns_leak_witness()` (G13): tunnelled queries at `client.rs::dns_plan`, direct lookups at the seed (`node.rs`), exit-name (`peer_loop.rs`) and STUN (`mesh.rs`) resolvers. `Some(false)` needs a tunnelled query and no direct lookup in 900 s | Use the tunnel for every name. `None` until a query is observed; a stale observation expires after 1 h |
| `cover_traffic` | Ghost, Vantablack | at least one cover frame, ≥ 48 slots of evidence, max burst ≤ 3 slots, duty ≤ 0.35, last emission ≤ 120 s old | `racs::cover_measurement` (`racs.rs:399-405`, cumulative count and last emission) plus `racs::shaping_evidence` (`racs.rs:407-416`), whose burst and duty are computed from `slot_is_on`, not from the emissions | Record emission timestamps and compute burst and duty from those. As written, the live producer cannot make it fail (note below) |
| `layer_clocks` | Umbra | inner RTT within the stationary horizon, verdict `consistent`, fresh | `chronos::evidence()` (`chronos.rs:313-330`) needs both an inner and an outer RTT; `discovery.rs:298-305` feeds the inner RTT only on a `MeshRelay` fallback path | Run a circuit over a mesh relay with measured RTTs on both sides |
| `nvis_profile` | opt-in | a fresh NVIS channel measurement | `nvis::last_profile`; no radio path calls `note_channel_sample` in this build | An SDR and an on-air measurement |

#### The claim gate is now reachable, and still off

The `claim` field is `anonymous among N independent public relays` only when the regime is
`vantablack` and neither `failed > 0` nor `unknown > 0` (`xray.rs:1405-1418`). Before G13 two
of those rows — `asn_diversity` and `dns_path` — could only be `unknown`, so the gate was
unreachable by construction. Both now have producers, so the gate can open: a 200-group
`relay_population`, a census floor, a fresh 3-hop route in three network groups, a DNS path
with no direct lookup, a PQ-bound session and a cover witness would be enough. Two things
still keep it off in this tree, and neither is instrumentation. First, an installed base of
200 independent relays does not exist, so `relay_population` fails. Second, `exit_ip` is
unset, so the website row stays an assumption, although that row is not part of the gate.
The shipped behaviour is still honest — Vantablack withholds rather than claims — but the
reason is now the network, not the measurement layer. The unit test
`a_fully_measured_vantablack_node_may_claim_anonymity` still constructs `LedgerInput`
directly; that proves the gate's logic. The producer tests above prove the wiring.

#### `nonce_echo` does not measure hops

The challenger (`node.rs:2112-2120`) puts its own `last_circuit_hops()` into the `NECHO`
request. The peer signs `VB-NONCE-ECHO-V1 || nonce || hops` and returns it
(`peer_loop.rs:1033-1046`). The verifier checks the signature and stores the same number
(`xray.rs:905-935`). The result proves that the peer holds the session identity key, is
alive, and answered a fresh nonce within 120 s. It does **not** prove the echo traversed
that many hops: the peer echoes a number it was handed and cannot observe. A one-hop peer
would answer "3" and the invariant would pass. To make this a path witness, the echo has to
carry something the relay derived — the number of onion layers it peeled, or a per-hop
signature chain — and the verifier has to compare that.

#### `cover_traffic` is shaped by the schedule, not by the traffic

`shaping_evidence_for` (`racs.rs:120-148`) computes `max_on_run` and `duty` by walking
`slot_is_on(seed, slot)` for the window; it never looks at when frames left. The schedule
picks an ON run of 1–3 slots in every 12-slot cycle, so the values are at most 3 and 0.25,
both inside the 3 / 0.35 contract by construction: `within_contract()` cannot return false
for evidence this function produced. The only failing branch left is `cover_tx == Some(0)`,
and the live witness cannot be zero (it is only minted when `last_emission != 0`, so at least
one frame was counted). In production `cover_traffic` is therefore `verified` or `unknown`,
never `failed`; the unit test that exercises the failure branch constructs
`ShapingEvidence { max_on_run: 4, .. }` by hand (`xray.rs:1662-1672`), which the producer
cannot emit. Two further imprecisions: the emission count is lifetime, while the window
is "since process start, capped at 240 slots", and with `GHOST_RACS` unset the cover task
follows its own exponential gaps (`cover.rs:126-137`) while the evidence still describes the
slot schedule that was not applied. The numbers are a bound on the intended shape, not a
measurement of the emitted shape.

#### `relay_population` is a seven-day seen census

`live_witnesses` filters on `seen_at`, which is stamped when a descriptor is installed —
including when a cached descriptor is loaded at boot (`node.rs:678-687`). `forget_verified_peer`
exists, but its only caller is `boomerang::forget_peer`, which has no caller in `src/` — a
disconnect does not remove a peer from the registry; only the TTL does. Two consequences:
a relay that announced once and went offline still counts for seven days, and a cached
entry is re-stamped on every restart while its descriptor is under 7 days old
(`discovery.rs:217`), so it can count for up to about two weeks from its timestamp — not
indefinitely, because the descriptor itself is refused after seven days. Separately, the domain is taken from the descriptor's
advertised endpoint (`discovery.rs:223`), not from an observed source, so a host that can
sign many descriptors can claim many /24s and inflate N_eff without controlling them. The
census row is the counterweight because it hashes the endpoint supplied at ingest rather
than the ticket's claimed cell (`xray.rs:474-491`), but it is a separate check with its own
floor.

#### What N_eff and the census floor actually require

`effective_population` is the inverse Simpson index. Two hundred relays spread evenly over
200 groups give N_eff = 200; over 100 groups it is 100; over 50 it is 50; over one it is 1.
"200 public relays" and "N_eff ≥ 200" are therefore different quantities, and a hosting
provider with 200 relays in a handful of /24s cannot satisfy the second.

The census sketch keeps the 64 smallest cell values and estimates the population from the
64th (`xray.rs:272`), with a 99% lower bound from `binomial_tail` / `lower_confidence_bound`
(`xray.rs:296-330`). Replicating that estimator with 2,000 trials per row and a true
population of distinct cells:

| Distinct cells | P(lower bound ≥ 200) | Median lower bound |
| :---: | :---: | :---: |
| 200 | 1.3% | 157 |
| 240 | 26.2% | 186 |
| 280 | 76.5% | 214 |
| 320 | 97.5% | 244 |
| 360 | 99.9% | 274 |
| 400 | 100% (2,000/2,000) | 303 |

The ledger's floor is a floor on *observed distinct cells*, not on the population the regime
text implies. In a network of exactly 200 independent /24s, `census_population` fails 98.7%
of the time. These are estimator trials, not a live-network measurement. The trial loop is
small enough to reproduce from this page: draw n uniform 64-bit values, take the 64th
smallest, and call `census::lower_confidence_bound(64, (v + 1) / 2^64)`; the repository's
own `the_sketch_is_an_unbiased_estimator_of_a_population` test pins the estimator's bias.

The sketch is per process and epoch-bound, but the reset is **lazy**: `note_announcement`
and `note_ticket` replace it when the epoch changes (`xray.rs:470-492`), while
`current_estimate()` (`xray.rs:494-499`) never compares `sketch.epoch` to `current_epoch()`,
and `CensusEstimate` carries no epoch or timestamp (`xray.rs:184-191`). A node that receives
no census traffic after 00:00 UTC therefore keeps the previous epoch's estimate, and `build`
can still mark it `verified` (`xray.rs:1243-1252`). That is the one path by which the ledger
can report a **stale verified**; A.9 lists the fix. A restart does start the sketch at zero.

### A.5 The inference register

These are the inputs that are set by policy or by a proxy rather than by a measurement. G13
replaced the first three (marked "fixed by G13"); the rest are the same class of problem.

| Input | Set by | What it actually means | Risk |
| :--- | :--- | :--- | :--- |
| `pq_hybrid` | `control.rs` reads `Session::is_pq_authenticated()` per live session (fixed by G13) | every live session proved its PQ binding | No longer inferred. The CLI no longer sets it at all, so a process without session state reports `unknown` |
| `public_relays` | `api.rs` witness population only (fixed by G13) | signed `CAP_RELAY` descriptors installed in the last 7 days | No fallback to `peers` any more; a node with peers but no witness reports `unknown`. `ggn xray` prints the node's own ledger instead of a count of known addresses |
| `relay_population` | `xray::relay_population` | signed `CAP_RELAY` descriptors installed in the last 7 days; cached entries are re-stamped at boot; the domain is the advertised endpoint | No liveness prune, and self-declared prefixes inflate N_eff; see A.4 |
| `cap_relay_verified` | `control.rs:854` | the same registry count as `relay_population` | Correct as "signed self-declarations", not as "peers able to forward" |
| `transport` | the per-peer telemetry the mesh recorded (fixed by G13) | the carrier most peers actually used | `None` when no peer recorded one, so the ISP view says "one encrypted flow" instead of naming a carrier. The Android surface still passes `None` |
| `exit_ip` | never set in either entry point | the website view's exit line | In both planes the line is a plane-level assumption; for `shielded` (two hops) and `fast` (exit session) the website would normally see that peer, not the user (A.3) |
| `relay_domains` | `control.rs:853` | group sizes per /24 or /48 | A routing prefix is a proxy for an administrative domain, not the same thing |
| Observer text | `xray.rs:1434-1520` | the regime's model of what each party sees | Only the hop count and RTT clause vary with measurement |

The type-level gate around `circuit_hops`, `cover_tx` and `nonce_echo_hops` is real: the
fields are private and the only production constructor is `pub(super)` inside `xray`
(tests have `test_witness`), so `api.rs` can pass a witness through but cannot mint `Some(3)`. That protection does not extend to the
plain `Option<usize>` / `Option<bool>` fields above, which any in-tree caller could set. In
practice `control.rs` is the only producer, and it uses the witness functions.

### A.6 Formal provenance

`formal` is `{proverif: "2.05", attested_at: "2026-11-25", models: 13, all_queries_hold}`.
`build.rs:55-140` verifies the SHA-256 of every `.pv` against `formal/attestations.json`,
refuses a model that is not attested, and refuses an attested hash that no longer matches,
so the embedded table is consistent with the tree it was built from. That is a real gate.

Two caveats. First, `all_queries_hold` is computed as "every model has at least one `RESULT
... is true.` line" (`xray.rs:812-818`). It is not "every query holds": a model with one
true secrecy result and a failed agreement query still sets it true, and it cannot
distinguish a deliberate reachability witness (`is false`, as `formal/README.md` explains)
from a query that failed. The name promises more than the computation. Second, 13 models
are attested but `formal/README.md` still says "Four ProVerif files" and describes four
(§11 corrects the count); the other nine — `blind_census`, `braid_identity`, `btcr_v2`,
`causal_polysemy`, `chrono_erosion`, `ghost_circuit_equiv`, `lightcone_causal_hop`,
`monotone_combiner`, `vanta_subliminal_tail` — have no prose description in
`formal/README.md`. The field is not signed; it is a build-time table serialised at
runtime, so a third party has to rebuild and re-hash the binary to trust it.

### A.7 What the ledger cannot expose

- **History.** No time series, no per-epoch record, no "was I anonymous yesterday".
- **Per-connection detail.** One global view; a specific SOCKS circuit is not addressable.
- **The other side.** It says nothing measured about the exit's view, the destination's view,
  or a censor's classifier; the observer lists are models.
- **Wire-level proof.** Hop count comes from the local route record; cover shape comes from a
  schedule; the census comes from gossip the node happened to receive.
- **Liveness.** A descriptor seen once can count for up to about two weeks across restarts (A.4).
- **Sybil resistance beyond prefixes.** N_eff clusters claimed /24 and /48 endpoints; the
  census clusters the endpoint supplied at ingest. Neither knows an operator.
- **Authentication of the output.** No signature, no MAC, no transparency log. The loopback
  HTTP API is protected like the rest of the control plane, but the JSON itself is not
  attestable.

### A.8 How to verify it for real

**Executed for this annex:** the 30 `ghost::v2::xray` tests and 7 `ghost::v2::api` tests,
source reading, and the census Monte Carlo in A.4. **Not executed:** a live daemon, the
four-node loopback, a 200-relay or 320-cell testbed, a packet capture for cover shape, and
the ProVerif models. The levels below say which check establishes what.

What each level establishes, and what it costs:

| Level | Establishes | How | Cost |
| :--- | :--- | :--- | :--- |
| 0 | the evaluator's logic and the witness TTLs | `cargo test --lib ghost::v2::xray` (30 tests) and `cargo test --lib ghost::v2::api` (7) | seconds |
| 1 | the empty view and the honest default | With the default `ghost` regime and no known addresses, `ggn xray --json` reports every row `unknown`, the headline "9 checks are unmeasured", and the claim "ghost (umbra) — no anonymity claim"; for Vantablack the claim is withheld. With a non-empty address map the CLI flips `pq_hybrid` to `verified` — the false positive in A.5 | minutes |
| 2 | `circuit_length`, `nonce_echo`, `cover_traffic` | Four-node loopback as in the README (`GHOST_ADVERTISE_ADDR`, e.g. `127.0.0.2:19771`), `ggn mode vantablack`, **restart the node** (the regime is applied at startup), SOCKS through `:1083`, then `curl -s 127.0.0.1:2270/api/v2/xray`. `layer_clocks` needs a mesh-relay fallback path with both inner and outer RTTs, so a direct loopback leaves it `unknown` | one host, about half an hour |
| 3 | `relay_population` can be made `verified` | 200 distinct /24s (v4) or /48s (v6), each with a signed `CAP_RELAY` descriptor installed within 7 days — 200 VMs, or 200 network namespaces behind distinct prefixes. This proves the row, **not** that 200 independent operators exist: the groups are the descriptors' advertised endpoints; the census is the observed-endpoint counterweight | infrastructure; not run here |
| 4 | `census_population` can be made `verified` | About 320 distinct cells observed in one 24 h epoch (one signed announcement each, from distinct /24s). There is no debug endpoint that dumps the sketch; a verifier reads `current_estimate()` or adds one | infrastructure; not run here |
| 5 | `asn_diversity`, `dns_path` | Both have a producer now (G13). Run a 3-hop SOCKS circuit over peers in three `/24`s, then a DNS query through the client TUN, and read `GET /api/v2/xray`: `asn_diversity` must be `verified` and `dns_path` `verified` within 300 s / 900 s of the observations. A host-side lookup in that window turns `dns_path` to `failed` — that is the test | one host, two to three peers, minutes |
| 6 | the real cover shape | `GHOST_RACS=1`, capture 60 s of UDP, compute gaps and ON runs from timestamps, compare with the 250 ms slot grid | tcpdump and a script |
| 7 | the formal provenance | `./scripts/formal_verify.sh` with ProVerif 2.05 on Linux/WSL, then compare every `RESULT` line with `formal/attestations.json` | a WSL/Linux host |

The 200-relay and 320-cell levels are the honest answer to "how could you verify this": they
are the only way to turn those rows green without changing the code, and they are network
builds, not flags. For the rows with no producer, the answer is not a test — it is an
implementation.

### A.9 Punch list, in the order the exposures mislead most

1. ~~**`pq_hybrid`** — read the session's negotiated suite.~~ Done (G13): the row now reads
   `Session::is_pq_authenticated()` and is `unknown` with no session.
2. ~~**`asn_diversity` and `dns_path`** — add the ASN and resolver observations.~~ Done
   (G13): the group count and the resolver observation exist. An ASN lookup in place of the
   network group is still a possible improvement.
3. **`nonce_echo`** — sign a relay-derived layer count, or rename the row to what it proves
   (`peer_liveness`) and stop comparing it to the hop requirement.
4. **`cover_traffic`** — compute the burst and duty from emission timestamps, apply the slot
   schedule unconditionally, and count emissions inside the window rather than lifetime.
5. **CLI parity** — `ggn xray` and `GET /api/v2/xray` should evaluate the same input, or the
   CLI should say it is a policy-only view. Today the CLI cannot see what the HTTP surface
   can, and it counts known addresses as relays.
6. **`relay_population`** — prune on disconnect, say "seen in 7 days" instead of "reachable",
   and make N_eff consume an ASN source rather than a routing prefix.
7. **Census freshness and calibration** — add `epoch`/`observed_at` to `CensusEstimate` and
   reject a mismatch in `current_estimate()` or `build`, so yesterday's sketch cannot be
   `verified` today. Separately, document that the 99% floor needs about 320 observed cells;
   persist the sketch within an epoch across restarts if it is meant to get there, and expose
   it behind a debug endpoint if it is meant to be independently checkable.
8. **`formal`** — rename `all_queries_hold` to what it computes, or compute all-hold; update
   `formal/README.md` from four models to thirteen.
9. **Signed output** — only if the ledger is meant to convince anyone but the operator. If it
   is, a signature over the JSON (and a stated key) belongs here; today the operator's only
   assurance is that the binary is the one they built.

**Bottom line.** The ledger's *logic* is unusually honest: three states, a hard floor, stale
witnesses demoted, and a claim withheld on any doubt. After G13 its *inputs* are closer to
that standard: `pq_hybrid`, `public_relays`, `transport`, `asn_diversity` and `dns_path` now
read a producer instead of a policy. What remains is two proxies (`relay_population`,
`cover_traffic`), one self-declared grouping (`relay_domains`), one challenger-supplied
value (`nonce_echo`) and one unset field (`exit_ip`). The anonymity claim is therefore still
not printable from a normal deployment — but the reason is now the size of the network and
two proxies, not a missing measurement layer.

---

## What this document does not claim

- It does not claim Vantablack is audited, formally verified end-to-end, or anonymous at
  small swarm sizes. The code itself refuses the anonymity claim below 200 relays.
- It does not claim the Docker WAN testbed, the Windows installer, the ProVerif models or
  the reproducible-build script were executed for this revision. They were read, not run;
  the rows say so. The Android Gradle release/debug build, `scripts/check_versions.sh`,
  `scripts/check_claims.sh` and the unit/integration suites were executed in the working tree.
- It does not claim the 20.4 GiB/s figure, and it records that the repository's own benchmark
  contradicts it.
- In the unreleased working tree, G1–G12 and G14–G21 are resolved, and G13 is partly
  resolved: the `circuit_asns` and `dns_leak` producers exist, while `exit_ip` and the
  advertised-endpoint clustering of `relay_population` remain open.
- It does not claim the `abos/` or `Quantum Entanglement Link/` standalone workspaces are
  present (both were removed in `v3.8.23+`); the main-tree unit suites above (`832` lib tests
  plus integration suites) are the measured results.

*Updated from the working tree at version `3.8.28` (`9439ed6`) on 11 December 2026.*
