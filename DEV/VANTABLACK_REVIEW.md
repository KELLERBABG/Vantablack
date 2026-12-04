# Vantablack — Full Project Review

**Scope:** whole repo at `main` (`8c16c6e`), version **3.8.9**, ~127 Rust files / ~3.17 MB.
**Method:** read the core daemon, control, SOCKS, crypto, framing, discovery, Android build, deploy worker, CI/release workflows, README/CHANGELOG/docs; ran the library test suite; spot-verified every high-severity claim against source. **No files were changed.**
**Finding IDs:** `C*` critical, `H*` high, `M*` medium, `L*` low, `F*` missing, `A*` suggested additions. Each item uses a **letter + number** code.

---

## 1. Overall verdict

**Distance to "perfection": roughly 75–80%.**

Vantablack is a genuinely impressive *research-grade* system. The architecture is coherent, the test suite is unusually large and mostly real, the cryptographic layering is deliberate, and the project is honest enough to ship a `DEV/RELEASE_GATE.md` that names its own boundaries. That is rare.

But it is **not yet a production-security product**, and several public claims outrun the implementation. The gap is concentrated in four places:

1. **PQ authentication fails open** in more than one path. (C1, C2)
2. **Discovery/bootstrap is effectively unauthenticated** and invites beacon-driven handshake amplification. (C4, H1)
3. **The Android build ships a public signing key.** (C3)
4. **Docs, CI gates, and release mechanics drift from the code.** (H7, M5–M8, L1–L5)

Fix those and this moves from "very good research artifact" to "credible hardened release."

---

## 2. What genuinely works

| Area | Evidence |
|---|---|
| **Test volume/signal** | `cargo test --lib --no-fail-fast` → **704 passed, 0 failed, 1 ignored**. |
| **Modular structure** | Clean separation: `daemon/`, `ghost/`, `crypto/`, `control`, `socks`, `discovery`, `beacon`, `transport`. |
| **Crypto layering** | Hybrid PQ/classical construction, identity binding (`l0_identity`), per-session master keys, sealed frames. |
| **Formal-ish assurance** | ProVerif attestations, fuzzing harnesses, property-oriented tests. |
| **Operational honesty** | `DEV/RELEASE_GATE.md` correctly states what is and isn't guaranteed. |
| **Configurability** | Regimes, hop policies, discovery modes, DERP/relay roles, PSK/ZK discovery. |
| **Build surface** | Desktop + Android + worker deployments all present and buildable in principle. |

This is not a toy. The bones are strong.

---

## 3. Critical findings

### C1 — PQ authentication is fail-open
`src/ghost/session/mod.rs:201-203`

```rust
pub fn is_pq_authenticated(&self) -> bool {
    self.peer_pq_commitment().is_none() || self.pq_auth_state.load(...) == 1
}
```

If a session has **no pinned PQ commitment**, `is_pq_authenticated()` returns `true`. Any path reaching this check without a commitment is treated as PQ-authenticated. This contradicts the security model implied by the name and the docs. **Single most important defect in the codebase.**

### C2 — Legacy v1 handshake marks peers PQ-authenticated unconditionally
`src/daemon/peer_loop.rs:442` and `:677`

```rust
responder_session.set_pq_authenticated(true);
...
initiator_session.set_pq_authenticated(true);
```

The v1 compatibility path flips the flag without any PQ proof. Combined with C1, downgrade-to-v1 becomes a silent bypass of the post-quantum guarantee.

### C3 — Android signing key is public and hardcoded
`android/app/build.gradle.kts:32-34` + git-tracked `android/app/vantablack.keystore`

```kotlin
storePassword = "vantablack_mesh_key"
keyPassword   = "vantablack_mesh_key"
```

A committed keystore with a known password means anyone can produce builds Android accepts as updates to the same package. Breaks update integrity and any "verified publisher" story. Move to CI secrets / Play App Signing and **rotate the key**.

### C4 — Beacon listener auto-initiates handshakes to unauthenticated advertisers
`src/daemon/node.rs` (beacon discovery path, ~1067–1337)

The node accepts self-signed beacon advertisements and initiates handshakes toward them. An attacker can spoof beacons to drive connection/handshake work (**amplification / resource exhaustion**); no admission control runs before the expensive path. Discovery needs authenticity or at least rate limiting and a signed-admission / proof-of-work gate.

---

## 4. High-severity findings

- **H1 — Unauthenticated bootstrap directory.** `deploy/worker-bootstrap/worker.js` stores fingerprint/IP/LAN/public data in KV and returns *all* peers with no auth, no rate limit, no signing. Anyone can poison or enumerate the network directory. `src/main.rs:113` hardcodes this worker as default bootstrap (`https://red-star-512e.papababg02.workers.dev/peers?port=55225`).
- **H2 — SOCKS server panics instead of degrading.** `src/socks.rs:899` panics if primary bind fails. A port conflict should disable SOCKS with a clear error, not abort the daemon.
- **H3 — No timeouts on exit CONNECT.** `src/daemon/peer_loop.rs` (~1557–1625): the exit path can hang on a stalled upstream, tying up sessions.
- **H4 — v1 framing is permissive and under-protected.** `src/daemon/framing.rs`: receive tries both directions, skips `commit_open` (~230–250), **empty AAD for bulk frames** (~221); `GHOST_SHARDSEC=off` kill switch (~8–17). Weakens the guarantee.
- **H5 — Control center security is opt-in.** `src/control.rs:523` binds `127.0.0.1` by default (README says otherwise); **PIN optional**; several sensitive `GET` endpoints reachable without auth. CORS is loopback-scoped but surface is broad.
- **H6 — Default mesh bind is `0.0.0.0:55225`.** `src/daemon/node.rs:92`; not loopback-scoped.
- **H7 — CI gates are advisory; release lacks gating.**
  - `.github/workflows/ci.yml` (~318–328): Docker/WAN gate only *warns* on failure; DPI tests use test helpers not real transport.
  - `.github/workflows/release.yml`: no test or version gate; signs *after* building installer; silently skips signing when secrets absent.

---

## 5. Medium-severity findings

- **M1 — No SOCKS IPv6 (`ATYP 4`) support.** v6 destinations fail to proxy.
- **M2 — Discovery blocks.** `src/daemon/discovery.rs:63-76` `record_active_peer` does blocking work on a path that should be async.
- **M3 — LAN sweep scans a full `/24`.** `src/daemon/discovery.rs` (~801–920); noisy and slow on large networks.
- **M4 — Wrong example config.** `docs/config.env.example` references `GHOST_LISTEN_PORT` and `GHOST_WEB_BIND`, which the code doesn't read.
- **M5 — Version drift.** Source `3.8.9`; Homebrew/Winget `0.8.12`; README installer example `0.4.1`.
- **M6 — Docs portal is stale.** `python scripts/build_docs_portal.py --check` exits `1` against `docs/index.html`.
- **M7 — README claims no longer match code.** "4 SOCKS ports by default," "control binds `0.0.0.0`," "ephemeral mesh bind," removed ETSI backend, removed `sdr`/`landauer`/`photonic_orbit` modules, **20.4 GiB/s** headline figure; SOCKS only active when `GHOST_SOCKS5`/regime set (`src/socks.rs`, `src/daemon/node.rs:112`).
- **M8 — Documented endpoints that don't exist.** `/api/peers/rename`, `/api/speedtest`, `/healthz`, `/api/telemetry`.

---

## 6. Low-severity / hygiene

- **L1 — Missing `SECURITY.md`.**
- **L2 — Missing `CONTRIBUTING.md`.**
- **L3 — Missing `CODE_OF_CONDUCT.md`.**
- **L4 — Dead doc links.** Many README/CHANGELOG links point into `DEV/`, which is **gitignored** — broken in a clean clone.
- **L5 — Untracked workspace noise.** `data/`, `deploy/worker-bootstrap/.wrangler/`, `deploy/worker/.wrangler/` present.
- **L6 — No dependency/license audit or SBOM** emitted in CI.

---

## 7. Missing files / capabilities

**F1 — `SECURITY.md`** (disclosure policy, scope, response time).
**F2 — `CONTRIBUTING.md`.**
**F3 — `CODE_OF_CONDUCT.md`.**
**F4 — `/healthz`** (documented, absent).
**F5 — `/api/telemetry`** (documented, absent).
**F6 — `/api/peers/rename`.**
**F7 — `/api/speedtest`.**
**F8 — SOCKS IPv6 (`ATYP 4`).**
**F9 — Authenticated, signed bootstrap directory.**
**F10 — `vantablack doctor`** config validator.
**F11 — Reproducible builds + signed release artifacts.**
**F12 — SBOM** output.
**F13 — `docs/config.env.example` corrections** (`GHOST_LISTEN_ADDR`/`GHOST_MESH_BIND`, not `GHOST_LISTEN_PORT`/`GHOST_WEB_BIND`).

---

## 8. Highest-value additions

- **A1 — Fail-closed PQ gate.** `is_pq_authenticated()` returns `false` when no commitment exists unless explicit `GHOST_ALLOW_LEGACY=1`; log/metric every legacy fallback; add regression test that a v1 peer is *never* PQ-authenticated. Closes C1 + C2.
- **A2 — Signed bootstrap + admission control.** Ed25519-sign worker responses; rate-limit; require verifiable proof before handshake. Closes C4 + H1.
- **A3 — Secrets-based Android signing.** Remove keystore from git; rotate; CI secrets; Play App Signing; CI check fails if a keystore is committed. Closes C3.
- **A4 — Honest CI.** Make Docker/WAN gate blocking (or label "advisory"); run full test suite + version-consistency check in `release.yml`; fail release if signing secrets missing. Closes H7.
- **A5 — Single source of truth for docs.** Generate README claims from code/config; link checker + `build_docs_portal.py --check` in CI; stop linking to `DEV/`. Closes M5–M8, L4.
- **A6 — Observability.** Prometheus metrics + structured audit log for handshakes, auth outcomes, discovery, SOCKS failures. Turns "trust us" into "here's the evidence."
- **A7 — Real-socket integration harness.** Move DPI/WAN tests off helpers onto loopback/container harness so CI exercises actual transport. Closes part of H7.
- **A8 — Release engineering.** SBOM, reproducible builds, signed tags/artifacts, automated version bumping across Homebrew/Winget/README. Closes F11/F12/M5.
- **A9 — `vantablack doctor`.** Validate config, ports, keys, bootstrap reachability. Closes F10/M4.
- **A10 — Bound discovery cost.** Rate-limit beacons; cap `/24` sweep; make `record_active_peer` async. Closes C4/M2/M3.

---

## 9. Bottom line

- **Strengths:** real architecture; 704 passing tests; formal-ish assurance; honest `DEV/RELEASE_GATE.md`; broad configurability.
- **Blockers to "perfection":** C1/C2 PQ auth fail-open; C3 public Android signing key; C4 + H1 unauthenticated discovery/bootstrap; H7 weak CI/release gates; M5–M8 stale docs.
- **Effort:** crypto fixes are surgical (days); discovery/signing/CI is the bulk (weeks); docs truth-up is ongoing hygiene.

**Fix C1–C4 first** — they are the difference between "claims post-quantum security" and "actually has it."

*No code or files were modified during this review. This file (`DEV/VANTABLACK_REVIEW.md`) is the only artifact added.*
