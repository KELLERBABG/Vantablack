# Research modules (`#[cfg(feature = "research")]`)

> **Scope:** This document inventories the **14** modules that compile only under
> `#[cfg(feature = "research")]` (each file opens with `#![cfg(feature = "research")]`;
> the feature itself is declared in `Cargo.toml`). They are **wired**, not dormant:
> `src/daemon/research_hooks.rs` owns the daemon-side state for each primitive and has a
> named hook in the running packet path, and `tests/research_tier1.rs` pins the seven
> Tier 1 properties. The feature is **off by default** and enabled in CI, so a
> production build ships none of this code.
> **Note:** `landauer.rs` and `photonic_orbit.rs` were removed (`a9a3ea2`), and `sdr`
> (`abos`) / `qkd-tls` (`l10_qel_etsi`) hardware backends were rolled back (`20b7f7d`).

---

## Tier 1 — Wired (`7` Modules, Pure Software)

The daemon hooks these directly. In a `research` build the braid advances on every
session and the vault is on by default; the other hooks are no-ops until their toggle is set.

| Module | What It Does | Live Hook(s) | Formal / Test Anchor |
|---|---|---|---|
| `src/ghost/net/braid_identity.rs` | Hash-chained, transcript-braided key evolution with atomic `fsync` and `400 B` epidemic Clone-Suicide Proofs (`O(ln N)` gossip collision). | `research_hooks::braid` on every session, on auth and on PEX beats; a fork proof revokes the peer. Targets `src/ghost/session/ratchet.rs`, `src/daemon/auth.rs`, `src/daemon/peer_loop.rs` (`GHOST_PEX2` gossip tips), `src/daemon/dtn.rs` | `formal/braid_identity.pv` |
| `src/ghost/v2/erosion.rs` | Threshold ephemerizer (`Chrono-Erosion`) using Ristretto255 + DLEQ + `l8_memsec` zeroize for unconditional post-expiry oblivion. | `research_hooks::vault` seals DTN chunks under an erosion epoch; `src/daemon/dtn.rs`, `src/ghost/net/dead_drop.rs` | `formal/chrono_erosion.pv` |
| `src/ghost/net/dead_drop.rs` | Autonomous encrypted mesh dead-drop & self-eating storage for asynchronous shard handoff. | `research_hooks::vault` stores DTN bundles as blind dead-drop chunks (`src/daemon/dtn.rs`) | `formal/chrono_erosion.pv` |
| `src/ghost/net/entropy_beacon.rs` | Cooperative threshold randomness beacon across mesh peers for epoch/slot unpredictability. | `research_hooks::beacon_wire` folds a share in on every PEX beat; the threshold output drives the beacon grid epoch (`src/daemon/beacon.rs`) | `formal/entropy_beacon` properties via `cargo test --lib --features research entropy_beacon` |
| `src/ghost/net/polysemy.rs` | `Causal Polysemy` — encodes $k$-subset contingency realities into $n$ path shards (`Wi-Fi`, `5G`, etc.) with 0-bit counterfactual leakage. | `research_hooks::worlds` probes a bonded link's surviving path subsets (`src/daemon/bonding.rs`, requires $\ge 3$ live paths) | `formal/causal_polysemy.pv` |
| `src/ghost/net/mesh_archive.rs` | Unlinkable public archival mirroring of erasure-coded shards across the mesh. | imported and driven by `research_hooks` (`src/daemon/node.rs`, `src/ghost/net/shardsec.rs`) | `cargo test --lib --features research mesh_archive` |
| `src/ghost/net/bandwidth_voucher.rs` | Lightweight anti-Sybil bandwidth vouchers (largely superseded/complemented by `src/ghost/v2/btcr.rs` v2). | `research_hooks::voucher` charges `BLND!` and `RLY!` forwarding against a presented voucher (`GHOST_RELAY_VOUCHERS=1`, `src/ghost/net/relay.rs`) | `formal/btcr_v2.pv` |

---

## Tier 2 — Scoped (`4` Modules)

Wired only within these scope rules. Changing one of them means preserving the rule:

| Module | What It Does | Scope Rule | Target Hook(s) |
|---|---|---|---|
| `src/ghost/net/sharded_compute.rs` (+ `lagrange.rs`) | Private, straggler- & Byzantine-resilient inference (`LC-Vantablack`) over $\mathbb{F}_p$. | Only offload linear/quadratic layers ($d \le 2$); keep non-linear activations (`Softmax`/`GELU`) client-side so $N$ stays small. | `src/daemon/node.rs`, `src/ghost/net/sharded_compute/lagrange.rs` |
| `src/ghost/net/sheaf.rs` | Epistemic Sheaf Cohomology ($H^1$ obstruction & Hodge curl) for split-world/eclipse detection. | Avoid raw noisy WAN RTTs unless calibrated; prefer discrete $\mathbb{F}_2^m$ key/cert discrepancy cochains first to avoid false positives. | `src/ghost/v2/xray.rs`, `src/ghost/net/collective_defense.rs` |
| `src/ghost/net/metabolic.rs` | Radioactive half-life authority decay ($W_a(t) \le 1$ per domain). | Must bind domains $a$ to verified ASN/RPKI clusters (not self-declared IDs). | `src/ghost/net/security.rs`, `src/ghost/v2/xray.rs` |
| `src/ghost/net/energy_currency.rs` | Proof-of-Erasure-Repair credit accounting. | Require mutually signed receipts between distinct Sybil-resistant peers (`btcr.rs` / `pow.rs`) to prevent self-repair inflation. | `src/ghost/net/relay.rs`, `src/ghost/v2/btcr.rs` |

---

## Tier 3 — Not Wired (`3` Modules)

**Do NOT wire these into the daemon** unless external hardware/infrastructure is explicitly added:

| Module | What It Does | Why Unwired |
|---|---|---|
| `src/ghost/net/sovereign_cloud.rs` | Relativistic `LightCone-Proof` jurisdiction enforcement. | Software RTT alone only proves `KeyDisjoint`; true `PhysicallyDisjoint` requires non-exportable `hardware-tpm` + $\ge 3$ trusted geographic anchors. |
| `src/ghost/net/model_gossip.rs` | Decentralized behavioral model gossip over mesh metadata. | Vulnerable to Byzantine model poisoning without heavy robust aggregation + Sybil staking. |
| `src/ghost/net/stego_physics.rs` | Theoretical physical-layer covert shard modulation prototype. | Requires real SDR hardware (`abos-hal`) calibration; SDR hardware support was rolled back. |

---

## Verification Checklist

After changing any Tier 1 or Tier 2 module or its hook:
1. `cargo check --lib` and `cargo check --lib --features research`
2. `cargo test --lib --features research` and `cargo test --features research --test research_tier1`
3. `cargo clippy --all-targets --features research -- -D warnings`
4. If any `.pv` model in `formal/` changed, re-run ProVerif `2.05` (`scripts/formal_verify.sh`) and update `formal/attestations.json` (enforced by `build.rs`).
