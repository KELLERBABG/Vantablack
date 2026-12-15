<div align="center">

# Vantablack

**Autonomous Post-Quantum WAN Mesh Routing & Serverless Traffic Sharding**

<br>

[![Release](https://img.shields.io/github/v/release/KELLERBABG/Vantablack?color=22d3ee&style=flat-square)](https://github.com/KELLERBABG/Vantablack/releases)
[![Downloads](https://img.shields.io/github/downloads/KELLERBABG/Vantablack/total?color=0284c7&style=flat-square)](https://github.com/KELLERBABG/Vantablack/releases)
[![License](https://img.shields.io/badge/License-MIT-059669?style=flat-square)](LICENSE)
[![Language](https://img.shields.io/badge/Language-Rust%20(Pure)-orange?style=flat-square)](https://www.rust-lang.org/)
[![Runtime](https://img.shields.io/badge/Runtime-Tokio%20Async-blue?style=flat-square)](https://tokio.rs/)
[![Crypto](https://img.shields.io/badge/Crypto-ML--KEM--768%2F512%20%7C%20X25519-blueviolet?style=flat-square)](docs/SPECIFICATIONS.md)

<br>

[**Technical Specifications**](docs/SPECIFICATIONS.md) &bull; [**SOTA Benchmark**](docs/SOTA.md) &bull; [**Onion Routing Architecture**](docs/ONION_ARCHITECTURE.md) &bull; [**LAN over WAN**](docs/LAN_OVER_WAN.md) &bull; [**Configuration Reference**](docs/config.env.example)

</div>

---

## What is Vantablack?

**Vantablack** is an autonomous peer-to-peer mesh routing daemon written in pure Rust. It enables personal computers, servers, and edge devices to communicate securely across the public internet without central servers, commercial VPN providers, or trusted Certificate Authorities.

Instead of funneling traffic through a central VPN provider where it can be monitored, logged, or intercepted, Vantablack encrypts traffic with **post-quantum cryptography**, breaks it into **Reed-Solomon mathematical shards**, and routes them across multiple independent intermediary carrier nodes simultaneously over divergent WAN paths.

---

## Why Use It?

* **Quantum-Resilient Privacy:** Uses hybrid ML-KEM-768 (Kyber / FIPS 203) and ephemeral X25519 ECDH, falling back to ML-KEM-512 for peers that only speak the legacy construction. Data captured by state surveillance today cannot be decrypted when cryptographically relevant quantum computers arrive.
* **Per-Shard Authentication (ShardSec, default-on):** Every Reed-Solomon shard is sealed under its own HKDF-derived key, so a corrupted or maliciously altered shard fails its own Poly1305 tag and is discarded *before* reconstruction — tampering is rejected rather than propagated. Receivers accept legacy frames too, so mixed fleets interoperate.
* **Asymmetric Shard Routing & Coalescing:** Outbound streams coalesce into 984-byte blocks ($2 \times 492$ B data shards) with a 200 µs timer and `FLAG_IMMEDIATE` preemption. Erasure coding generates an in-place parity shard via SIMD Reed-Solomon RS(2,1), so any 2 of the 3 shards rebuild the payload with zero packet retransmission. Measured on `x86_64-pc-windows-msvc` (`DEV/VERIFICATION_AND_BENCHMARKS.md` §1.1, `v3.8.23`): RS(2,1) encode **1,793.73 MiB/s** at a 900 B payload and **2,311.74 MiB/s** at 1400 B, erasure recovery **1,646.46 MiB/s**, and the end-to-end pipeline (AEAD + RS + GTFv2) **140.12 MiB/s** single-threaded. The same table's `v0.8.0` baseline column reads 141–351 MiB/s for the RS stages and 204 MiB/s end to end. The earlier "20.4 GiB/s" reassembly headline is withdrawn: the only reassembly rows in that table time at `0.00 µs` per batch, which is below the timer's resolution and is not a throughput measurement.
* **Zero Infrastructure Costs & 3-Tier Zero-Knowledge Discovery:** Connect devices without central servers using local authenticated disk cache (`peers.bin`), compact out-of-band URIs (`vb://<hex>`), and epoch-keyed blind rendezvous over Cloudflare Workers or DHTs that reveals zero node graphs or routing topology to third parties.
* **Anti-Traffic Fingerprinting & PRF Slack Masking:** Privacy frames maintain a strictly uniform 576 bytes on the wire with $\ge 7.92$ bits/byte Shannon entropy. Keyed PRF slack padding and a fixed 64-byte authenticated jitter tail prevent deep packet inspection (DPI) classification, with 100% rejection against wire tampering.
* **Port-Multiplexed SOCKS5 Ingress (`:1080`–`:1083`, when enabled):** Built-in proxies provide instant integration without client-side plugins. The listener does not start on its own: `src/daemon/node.rs` starts it only when `GHOST_SOCKS5` is set or a regime is saved, and with a saved regime it binds **one** listener on that regime's port (`:1081`/`:1082`/`:1083`) instead of all four. The four fixed ports below are the no-regime layout:
  - `127.0.0.1:1080` (**Auto Mode**): Adapts hop count dynamically based on active swarm size.
  - `127.0.0.1:1081` (**1-Hop Fast Path**): Direct low-latency path for high-throughput trusted streams.
  - `127.0.0.1:1082` (**2-Hop Circuit**): `Client -> Relay -> Exit`.
  - `127.0.0.1:1083` (**Strict 3-Hop Onion**): Hard requirement for 3 distinct hops; immediately rejects with `0x05 Connection Refused` if swarm size $N < 3$ to prevent silent deanonymization.
* **Symmetric Multi-Hop Return Path (`Exit -> Relay -> Client`):** True bidirectional circuit isolation. Return packets (`OK!{stream_id}!` connection acks and TCP egress chunks) are sealed with the client's `exit_key` via XChaCha20-Poly1305 and packed into `RLY!` envelopes back through the middle hop. The Exit and Client never exchange a single direct IP packet, completely defeating asymmetric deanonymization and traversing symmetric CGNAT seamlessly.
* **Credit-Based Stream Flow Control:** Features a 64 KB sliding window per sub-stream to eliminate bufferbloat over multi-carrier and multi-hop paths.
* **Autonomous Tit-for-Tat QoS Reciprocity:** Peer-to-peer reciprocity engine. Nodes that forward traffic or repair damaged Reed-Solomon shards earn prioritized bandwidth credits during high swarm congestion with zero centralized coordinators.
* **Self-Healing & Chaos Resilience:** Autonomous multi-path failover seamlessly switches around severed carrier links with zero packet loss or connection drops.

---

## Level 2 Multi-Hop Mesh WAN Architecture

Vantablack includes a complete **Level 2 Multi-Hop WAN Mesh Simulation Environment** built on Docker Compose, replicating realistic transcontinental carrier links using Linux `tc netem` (traffic control network emulator).

```mermaid
flowchart TD
    Client["Client Node<br/>(172.28.1.10:8000)"]
    C1["Carrier 1 (Transatlantic)<br/>172.28.1.11 · 45ms / 1% loss"]
    C2["Carrier 2 (Transpacific)<br/>172.28.1.12 · 85ms / 3% loss<br/>(Byzantine Tamper)"]
    C3["Carrier 3 (Satellite)<br/>172.28.1.13 · 160ms / 8% loss<br/>(Chaos Sever Target)"]
    C4["Carrier 4 (Core Backbone)<br/>172.28.1.14 · 25ms / 0.5% loss"]
    C5["Carrier 5 (Hot Reserve)<br/>172.28.1.15 · 55ms / 1% loss"]
    Exit["Exit Node<br/>(172.28.1.20:8000)"]
    WAN["Public Internet (WAN)<br/>Egress IP Rotation (198.51.100.x)"]

    Client -->|"Shard 0 (Hop 1 of 2)"| C1
    C1 -->|"Shard 0 (Hop 2 of 2)"| C4
    C4 --> Exit
    Client -->|"Shard 1 (1 Hop)"| C2
    C2 --> Exit
    Client -->|"Shard 2 (Primary)"| C3
    C3 -.->|"Chaos Sever Failover (≤55ms)"| C5
    C3 --> Exit
    C5 --> Exit
    Exit --> WAN
```

### 7-Node Carrier Topology

| Node Name | Container Name | Subnet IP | Linux `tc netem` Condition | Simulated Role |
| :--- | :--- | :--- | :--- | :--- |
| **mesh-client** | `vantablack-client` | `172.28.1.10` | Unconstrained | Protected Client Node (Dashboard & SOCKS5) |
| **mesh-carrier-1**| `vantablack-carrier-1`| `172.28.1.11`| `delay 45ms 5ms loss 1%` | Transatlantic Fiber (Hop 1 of 2) |
| **mesh-carrier-2**| `vantablack-carrier-2`| `172.28.1.12`| `delay 85ms 15ms loss 3%` | Transpacific Edge (`BYZANTINE_TAMPER=1`) |
| **mesh-carrier-3**| `vantablack-carrier-3`| `172.28.1.13`| `delay 160ms 25ms loss 8%`| High-Latency Satellite Uplink (Chaos Target) |
| **mesh-carrier-4**| `vantablack-carrier-4`| `172.28.1.14`| `delay 25ms 3ms loss 0.5%`| Continental Core Backbone (Hop 2 of 2) |
| **mesh-carrier-5**| `vantablack-carrier-5`| `172.28.1.15`| `delay 55ms 8ms loss 1%` | Dynamic Hot Standby Failover Reserve |
| **mesh-exit** | `vantablack-exit` | `172.28.1.20` | Unconstrained | Egress Gateway & IP Rotator |

---

## 4 Active Test Scenarios (Level 2 Simulation)

The Level 2 WAN simulation autonomously evaluates 4 resilience invariants. These are **validation scenarios for the defenses listed above**, exercised under controlled netem impairments; where the simulation demonstrates a mechanism differently from the shipped daemon (noted inline), the daemon's production mechanism is the one described in the feature list and the threat table.

### Scenario 1: Byzantine Tamper Isolation (RS(2,1) + Combinatorial Poly1305)
* **Mechanics:** `mesh-carrier-2` acts as an active Byzantine adversary (`BYZANTINE_TAMPER=1`), deliberately corrupting 4 bytes of in-flight encrypted shard payloads every 3 cycles.
* **Defense:** The daemon rejects corrupted shards via ShardSec per-shard AEAD (default-on). The simulation additionally demonstrates a pairwise combinatorial reconstruction check on the fully assembled ciphertext:
  - Pair $(0, 1)$ testing (excludes Shard 2)
  - Pair $(0, 2)$ testing (excludes Shard 1)
  - Pair $(1, 2)$ testing (excludes Shard 0)
* **Outcome:** The ChaCha20-Poly1305 AEAD tag authentication fails on corrupted pairs and succeeds on pristine pairs. The router isolates the adversarial carrier, marks it as `TAMPER REJECTED`, and reconstructs pristine plaintext with zero data loss.

### Scenario 2: Layer 6 Anti-Replay Sliding Window Defense (SessionGuard)
* **Mechanics:** The test harness periodically launches duplicate clone transmissions of Shard 0 with stale sequence counters ($T_x$) to simulate network replay attacks.
* **Defense:** Both Client and Exit nodes maintain a `SessionGuard` tracking packet counters across a 64-bit/128-bit sliding window bitmap.
* **Outcome:** Counters trailing the window or already recorded in the bitmask are unconditionally dropped before reaching decryption buffers (`REPLAY_ATTACK_BLOCKED`), preventing replay side-channels.

### Scenario 3: Layer 5 Traffic Shaping & Analysis Resistance (Randomized Jitter)
* **Mechanics:** DPI and timing-correlation attacks analyze packet size patterns and interval histograms to infer traffic types.
* **Defense (simulation binary):** In the Level 2 `wan_mesh` simulation, every outbound frame is wrapped with a 2-byte big-endian original length prefix, followed by the ciphertext and $16..64$ cryptographically randomized padding bytes (`apply_l5_jitter_padding`). The shipped daemon uses the other variant: every privacy frame is a constant **576 bytes** (a 512-byte authenticated body plus a fixed, keyed, authenticated 64-byte jitter tail), which removes the length channel instead of randomizing it (`docs/SPECIFICATIONS.md` §2.3).
* **Outcome (simulation):** Wire lengths vary continuously between 528 and 576 bytes, masking MTU signatures and frustrating deep packet inspection. In the daemon the frame length never varies; size analysis learns nothing, and Poisson cover traffic removes the silence channel.

### Scenario 4: Real-time Convergence Latency Measurement (Autonomous Chaos Monkey)
* **Mechanics:** An integrated Chaos Monkey routine severs the link to `mesh-carrier-3` on alternating cycles (5 out of every 10 cycles).
* **Defense:** The `AdaptiveShardRouter` registers link loss, updates Poisson path fitness metrics, and dynamically redirects the shard through the hot standby `mesh-carrier-5`.
* **Outcome:** Real-time failover convergence occurs in $\le 55\text{ ms}$ (the RTT of the standby carrier) without dropping TCP streams or invalidating session crypto.

---

## Running the Level 2 WAN Mesh Simulation

### Prerequisites
- Docker & Docker Compose
- Linux kernel with `sch_netem` support (available by default on Linux; WSL2 on Windows supports `cap_add: NET_ADMIN`)

### Step 1: Start the 7-Node Carrier Mesh
```bash
# Build and start all 7 nodes in detached mode
docker compose -f docker/docker-compose.wan.yml up --build -d

# View live container logs
docker compose -f docker/docker-compose.wan.yml logs -f mesh-client
```

### Step 2: Access the Live Telemetry Dashboard
Open your browser to:
```
http://localhost:8080
```
The real-time dashboard monitors:
- Live network topology diagram with dynamic link color-coding.
- Shard delivery rates (RS(2,1) quorum progress: 2/3 and 3/3).
- Active security alerts (Byzantine tamper detection, Replay attacks blocked).
- Live RTT per carrier under Linux `tc netem` rules.
- Autonomous Chaos Monkey link severance and failover convergence latency.
- Egress IP rotation (`198.51.100.x`).
- Live HTTP headers ingested from upstream targets.

The JSON telemetry feed is available programmatically at `http://localhost:8080/api/telemetry`.

### Step 3: Route Client Traffic via Mesh SOCKS5
While the simulation runs, you can route terminal commands and browser traffic through the multi-hop mesh on port `1080`:
```bash
curl --socks5 127.0.0.1:1080 http://httpbin.org/ip
```

### Step 4: Stop the Simulation
```bash
docker compose -f docker/docker-compose.wan.yml down
```

---

## Install on Windows

The recommended way to install on Windows is the setup file attached to every
[release](https://github.com/KELLERBABG/Vantablack/releases):

```
ggn-<version>-windows-setup.exe
```

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

It installs **for the current user only**, so it never asks for administrator
rights:

| What | Where |
|---|---|
| Program | `%LOCALAPPDATA%\Programs\GlobalGhostNet` |
| Start Menu | `Vantablack` |
| Uninstall | *Settings → Apps → Installed apps* (or *Programs and Features*) |
| Your data | `%APPDATA%\GlobalGhostNet` — untouched by upgrades and uninstalls |

Uninstalling removes the program, the Start Menu entry, the registry entry and
the WebView2 cache, and then **asks** whether to delete your identity key and
settings. Answer *No* and a later reinstall comes back as the same device, with
the same name and pairings. An unattended uninstall (`/VERYSILENT`) always keeps
the data.

<details>
<summary>Unattended install / uninstall, and building the installer yourself</summary>

```powershell
# Silent install
.\ggn-<version>-windows-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# Silent uninstall (keeps your data)
"$env:LOCALAPPDATA\Programs\GlobalGhostNet\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# Build it from a checkout (needs Inno Setup 6: winget install JRSoftware.InnoSetup)
.\scripts\build_installer.ps1
```

On Linux and macOS, and for servers or containers, use the archive from the same
release instead — it needs no installer.
</details>

---

## Quick Start (Standalone Binary)

### Option 1: Running the Desktop App

Vantablack is a desktop application. A plain `cargo build --release` produces it:

1. **Launch the app:**
   ```bash
   cargo run --release
   # Or run the built binary directly: target/release/ggn (same program as target/release/vantablack)
   ```
   - Binds its mesh data socket per `GHOST_BIND` (default: `0.0.0.0:55225`, that is every interface on port 55225; set `GHOST_BIND` to narrow it). Port `2270/UDP` is used for discovery beacons.
   - Starts the local SOCKS5 listener on `127.0.0.1:1080` only when `GHOST_SOCKS5` is set or a regime is saved; a saved regime moves it to `:1081`/`:1082`/`:1083`.
   - Opens its **own window** (frameless, with a tray icon) hosting the full control center. Closing the window hides it to the tray; use the tray menu to quit.
   - Starts the HTTP control center on `http://localhost:2270` (`GHOST_WEB_PORT` / `GHOST_METRICS_PORT`) at the same time. It listens on `127.0.0.1` only; set `GHOST_CONTROL_BIND=0.0.0.0` to reach the same UI from another machine on your network.
   - Mirrors logs to `ghost.log` (`GHOST_LOG=off` disables, `GHOST_LOG=<path>` moves it), because the Windows build is a GUI process with no console.
   - Automatically queries DNS seeds and connects to active mesh peers.

   The executable is relocatable — copy it anywhere, to a USB stick or `C:\Program Files`; its identity and settings do not move with it. Everything persistent is kept in one per-user directory:

   | Platform | Location |
   |---|---|
   | Windows | `%APPDATA%\GlobalGhostNet` |
   | macOS | `~/Library/Application Support/GlobalGhostNet` |
   | Linux | `~/.local/share/global-ghost-net` (`$XDG_DATA_HOME`) |

   That directory holds `identity.key`, `peers.cache`, `ghost-consumer.json` (device names, egress mode, bypass list), `ghost-topology.json` and `ghost.log`. `GHOST_DATA_DIR` moves the whole directory; the older `GHOST_IDENTITY_FILE` / `GHOST_CONSUMER_CONFIG` / `GHOST_LOG` overrides still work. If an older build left a state file in the working directory, it is copied into the new location on first use — the original is never deleted.

   On Linux the desktop build needs GTK/WebKit development headers:
   ```bash
   # Debian / Ubuntu
   sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
   # Fedora
   sudo dnf install webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel
   ```
   Servers and containers should skip all of that with the headless build, which is HTTP-only:
   ```bash
   cargo build --release --no-default-features
   GHOST_NO_GUI=1 ./target/release/ggn      # no window; browser control center only
   ```

2. **The control center (also available in a browser at `http://localhost:2270`):**
   - **Dashboard UI (`GET /` or `GET /dashboard`):** A single-column, dark-mode interface in the same visual language as the landing page — Space Grotesk for text, JetBrains Mono only for values. One card connects or disconnects and picks who may join ("Open mesh" vs "Only my devices"), the next shows this device and how to pair it, then the device list with friendly names, platform icons, presence and rename-in-place. Measured figures (paths in use, per-packet overhead, bytes sent/received) stay behind a collapsed **Mesh details** disclosure instead of four shouting tiles, so the default screen is just the connection state. Tabs: **Connect**, **Settings** (egress mode, split-tunnel bypass list, speed test, console PIN) and **Simulation** (the seven-node WAN viewer). The pairing modal shows a real ISO/IEC 18004 QR symbol — error correction level L, versions 1–22, byte mode, so the largest invite is 1003 bytes — encoding the `vb://` `PeerDescriptorV2` invite URI (`src/ghost/v2/fleet.rs`, `render_qr_svg`). The `ggn://pair` string returned as `pair_uri` is a separate text field for dialling; the QR does not carry it. Appending `?native=1` turns the top row into the drag strip and adds Hide/Quit, which is what the desktop window loads; it is a normal page, so the browser remains a complete way in.
   - **`GET /api/status`:** Returns live node status JSON. Every field is either measured or explicitly `null` — nothing is a placeholder constant:
     ```json
     {
       "connected": true,
       "mode": "public",
       "network_id": "a9c7482f1b0e457d",
       "device_name": "amber-otter-457d",
       "device_os": "linux",
       "host": "192.168.1.42:2270",
       "pair_uri": "ggn://pair?nid=a9c7482f1b0e457d&fp=a9c7482f1b0e457d&host=192.168.1.42:2270",
       "route_mode": "app_socks",
       "route_mode_active": true,
       "bypass_count": 1,
       "socks_listening": true,
       "socks_port": 1080,
       "vpn_available": false,
       "pin_protected": false,
       "uptime_seconds": 124,
       "peers_count": 2,
       "active_sessions": 2,
       "latency_ms": null,
       "active_carrier_paths": 3,
       "reed_solomon_active": true,
       "throughput": { "bytes_sent": 4096, "bytes_recv": 8192, "packets_sent": 8, "packets_recv": 16 },
       "peers": [...]
     }
     ```
     `latency_ms` is `null` because this build runs no per-peer RTT probe; `active_carrier_paths` counts the primary route plus up to two additional live sessions.
   - **`POST /api/connect`:** Toggles or sets connection state (`{"connected": bool}`).
   - **`POST /api/mode`:** Updates operating mesh mode (`{"mode": "public" | "private"}`).
   - **`GET /api/peers`:** Returns JSON list of all discovered and active peers, each with `name`, `custom_name`, `os`, `status` (`online` / `idle` / `offline`) and fingerprint.
   - **`POST /api/peers/rename`:** Sets or clears a device's friendly name (`{"fingerprint": "...", "name": "LivingRoom-PC", "os": "linux"}`). An empty name restores the deterministic default.
   - **`GET /api/settings`:** Returns the consumer control-plane state: `route_mode` (`system_vpn` / `app_socks`), `route_mode_active` (whether that choice is genuinely in force), `bypass` rules, SOCKS5 listener state and TUN availability.
   - **`POST /api/settings`:** Applies `route_mode`, `bypass_add`, `bypass_remove` (or a replacement `bypass` array). Rules accept hosts (`banking.example.de`), wildcards (`*.netflix.com`), IPv4 addresses and CIDR blocks (`192.168.1.0/24`); anything that could never match is rejected with HTTP 400. Persisted to `ghost-consumer.json` (override path with `GHOST_CONSUMER_CONFIG`).
   - **`POST /api/speedtest`:** Pushes a real payload through encrypt → 3-carrier shard → rebuild-from-two-shards → decrypt (one carrier is cut every packet) and returns measured per-stage timings, plus live TX/RX from this node's real byte counters over a 1 s window. `{"isp_probe": true}` additionally measures the internet round-trip by TCP-connecting to `1.1.1.1:443`.
   - **`GET /api/telemetry`:** Returns full Level 2 WAN carrier simulation metrics.
   - **`GET /healthz` & `GET /metrics`:** Health check and Prometheus metrics exposition.

   Setting `GHOST_PIN=<pin>` *enforces* the console PIN: every `POST` endpoint rejects a request without a matching `X-Pin` header with HTTP 401, and the read endpoints that carry identity (`GET /api/peers`, `GET /api/wan_telemetry`) are refused outright. `GET /api/status` still answers 200 without a PIN, because health polling needs it, but `network_id`, `device_name`, `pair_uri` and `peers` come back `null`, and `pin_required` tells the caller why. The dashboard prompts for the PIN once per browser session and resends the header. The control center binds `127.0.0.1` by default (`GHOST_CONTROL_BIND` overrides the address), so it is not reachable from the network unless you set `GHOST_CONTROL_BIND=0.0.0.0`; if you do, set a PIN as well.

   Split tunneling is enforced in the SOCKS5 initiator: destinations matching a bypass rule are dialed directly over the local ISP instead of being tunnelled through the mesh. Set the egress mode with `GHOST_EGRESS_MODE=system_vpn|app_socks` for the first run, then the saved choice wins.

   The tray-only build (a tray icon that opens the browser, no native window) is still available:
   ```bash
   cargo build --release --no-default-features --features tray
   ```

3. **Exit Node (Transit Provider):**
   ```bash
   GHOST_EXIT_ALLOWLIST=any cargo run --release
   ```
   - Acts as an egress gateway that routes external internet traffic for mesh computers.

4. **Browse Securely:**
   Configure your browser proxy or terminal to use `127.0.0.1:1080`:
   ```bash
   curl --socks5 127.0.0.1:1080 https://httpbin.org/ip
   ```

---

### Option 2: Zero-Cost Peer Discovery via Cloudflare

You do not need to rent a virtual private server. You can bootstrap your mesh with any domain managed on Cloudflare:

1. In your **Cloudflare Dashboard**, navigate to **DNS** &rarr; **Records**.
2. Add an **A** record (e.g. `seeds.yourdomain.com`) pointing to the public IP of one of your stable nodes.
3. Set proxy status to **DNS only (Grey Cloud)**.
4. Copy `config.env.example` to `config.env` and set:
   ```env
   GHOST_DNS_SEED=seeds.yourdomain.com:2270
   ```
Connecting nodes automatically query this record, establish the post-quantum mesh, and persist verified nodes to `peers.cache` for offline-first reconnection.

---

### Option 3: Terminal & Interactive Console

When running in a terminal, Vantablack provides an interactive command console for live mesh management:

```bash
# Connect to a remote peer directly
PEER 198.51.100.24:2270

# Display connected peers and link latency
PEERS

# View node health, active sessions, and tunnel state
STATUS

# View live throughput and error correction stats
STATS

# Send an end-to-end encrypted direct message across the mesh
CHAT 9a4f7e2c hello-mesh   # one token only - the console splits on spaces
```

---

## v2 — The Everyday Layer

v1 was a strong transport with a cold start: one device was not useful until a
second one joined, and the privacy claims lived in a README rather than in the
running node. v2 adds the part a single user can use on day one, and makes the
privacy claims checkable. Everything below is in the default build — there is no
entitlement gate.

| Command | What it does |
| :--- | :--- |
| `ggn hpeb --paths <addrA,addrB>` | HPEB multipath: AONT + RS(2,1) shards, one UDP socket bound to each path address. `--client --file F` sends each shard from its own source; the server reassembles from any two and reports the distinct source addresses and SHA-256. Live proof used loopback aliases `127.0.0.2`/`127.0.0.3`; this host has no second physical uplink, so no three-radio handover was measured. |
| `ggn masque --token <label>` | Real HTTP/3 (RFC 9114) MASQUE endpoint (feature `quic`): SETTINGS/control streams, QPACK, extended CONNECT `:protocol=connect-udp`, `capsule-protocol: ?1`, RFC 9297 capsules and RFC 9221 bidirectional datagrams. Proven with aioquic 1.9.0 and SPKI-pinned Chrome 157. `--cert-out` writes the certificate for pinning; `--client` runs a probe. Build with `pq-tls` for the hybrid `X25519MLKEM768` group. |
| `ggn reality --token <label>` | Real TLS 1.3 front (feature `reality-front`). A ClientHello whose SNI is `<label>.<origin>` is terminated locally and tunnelled; every other probe is copied byte-for-byte to `--origin`, which keeps the real certificate and hybrid `X25519MLKEM768` handshake in front of a prober. |
| `ggn drop <file>` | Serves one file to any browser. The key lives in the URL fragment (`#k=…`), which browsers never transmit, so the sender's server cannot read what it serves. Each 4 MiB chunk is sealed with AES-256-GCM and decrypted by the page with `crypto.subtle`; large files stream to disk through the File System Access API. The page is also a WebRTC DataChannel sender: open `<link>` and `/f/<id>/recv` in two browsers and the file moves peer-to-peer, with only SDP passing through the drop server (no payload relay). `--once` makes it single-use. |
| `ggn expose <host:port>` | Token-gated relay to exactly one local server (`localhost:3000`, an AI endpoint, …) with no port forwarding and no third-party tunnel. WebSocket and streaming pass through; a wrong token gets the same `404` as a wrong path. |
| `ggn party [--peer ADDR]` | UDP bridge for LAN games: sequences datagrams, drops duplicates with a 1024-sequence window, re-orders through a configurable jitter buffer, and can send each datagram twice so one loss cannot end a frame. Each side binds a printed `--peer-listen` address (game port + 1 by default) that the other side points `--peer` at, so a two-machine bridge has a real address to connect to. |
| `ggn mode [name]` | Switches between the four regimes — `fast` (1 hop), `shielded` (2), `ghost` (3 strict), `vantablack` (3 strict + network diversity + cover traffic) — and prints the exact hop policy and SOCKS5 port each implies. A saved regime is applied by the daemon at its next start: it binds one listener on that regime's port (`:1081`/`:1082`/`:1083`) instead of the four fixed ports. |
| `ggn fleet [--init\|--issue PK\|--admit URI\|--revoke PK]` | Offline fleet root, per-device certificates and 85-byte revocations. `--issue` prints a `vb-fleet://` onboarding payload for a QR code; `--admit` verifies it and refuses revoked or tampered devices. |
| `ggn vb-dns [--map name=NODEID]` | Loopback DNS stub answering `<name>.vb` with the deterministic ULA `fd7b::<NodeID>`. Self-certifying (the address is a function of the node id), local only, and `REFUSED` outside the zone so normal browsing falls through. |
| `ggn xray [--json]` | The Adversary Goggles view: what your ISP, the guard relay and the website can each see, plus live invariant checks. It refuses to print "anonymous" below 200 public relays, and a failing check changes the headline. |
| `ggn btcr [--demo\|--wallet]` | Relay credits as Ristretto255 VOPRF blind-signed tickets. The issuer proves its key with a Chaum–Pedersen DLEQ, tickets verify as `N == k·M`, and a spent ticket's nullifier cannot be spent twice. Issuance requires a beneficiary-signed work receipt. `--demo` runs issue → verify → spend → replay-refused. |
| `ggn ladder [--demo\|--json]` | The Continuum Ladder: fixed 180-byte `GhostCell-Nano` frames across six rungs. IP and mesh rungs send over UDP, the mule rung is a content-addressed DTN store with Merkle roots and CRDT union sync, and the hardware/web rungs (`stealth_web`, `lora_kiss`, `abos_hf` without `--features sdr`) refuse with their reason instead of pretending. |
| `ggn racs [--bench]` | Cover that yields: a four-state burst shaper, a scavenger that gives real traffic priority, and a LEDBAT++ controller. `--bench` measures the real preemption decision (mean 0.028 µs, p99 0.1 µs here). With `GHOST_RACS=1` the daemon's cover task pauses for 25 ms after SOCKS traffic. |

Home exits are live: start a node with `GHOST_EXIT=1 GHOST_EXIT_ALLOWLIST=any
GHOST_HOME_EXIT=1`, add its `vb://2.` invite on the client, then
`POST /api/v2/home-exit/select`. SOCKS5 traffic is pinned to that exit and
**refuses** rather than silently using another one if it is unreachable. With at
least three peers the proxy assembles a real guard → middle → home onion, and
`GET /api/v2/home-exit` reports the route it actually built
(`planned_circuit.state = "live"`). Several nodes on one host can be told to
bind and advertise distinct addresses with `GHOST_BIND` and
`GHOST_ADVERTISE_ADDR` (for example `127.0.0.2:19771`), which is how the
four-node loopback test ran.

The **X-Ray** tab in the control center (`6`) reads `GET /api/v2/xray`, alongside
`GET /api/v2/regime` and `POST /api/v2/regime`. The **Continuum** tab (`5`) shows
home-exit advertisement/candidates with pin and clear actions, the last observed
onion circuit, BTCr credits and wallet, all six ladder rungs (including each
refusal reason), and live RACS counters from
`GET /api/v2/{home-exit,btcr,ladder,racs}`. Pinning a home exit makes SOCKS5
assemble a real guard → middle → home circuit when the swarm has at least three
peers; `GET /api/v2/home-exit` reports the route it actually built, and
`GET /api/v2/capabilities` lists capabilities that remain deferred, and reports the
reason for each.

---

## Operational Capabilities & Boundaries

| Threat / Scenario | Defense Mechanism | Protection Level |
| :--- | :--- | :---: |
| **Quantum Computing Decryption** | Hybrid ML-KEM-768 (Kyber) + Ephemeral X25519 ECDH; `formal/` holds ProVerif models of the handshake and of one sealed shard, with their queries and gaps listed in `formal/README.md` | **Resistant** |
| **Single-Node Eavesdropping** | RS(2,1) Reed-Solomon sharding across divergent paths — no single carrier holds a whole message | **Resistant** |
| **Byzantine Node Tampering** | ShardSec per-shard AEAD (default-on): a corrupted shard fails its own Poly1305 tag and is discarded before reconstruction | **Detected & isolated** |
| **Deep Packet Inspection (DPI)** | Constant-size privacy frames + fixed 64-byte keyed jitter tail (AEAD-associated) + Poisson cover traffic. No published traffic-analysis experiments; resistance is by design, not yet by measurement | **Mitigated** |
| **Packet Replay Attacks** | 64-bit sliding-window bitmask guard (`SessionGuard` / `SessionGuardU64`), enforced before decryption | **Blocked** |
| **Carrier Failover / Severance** | Dynamic `AdaptiveShardRouter` with Poisson fitness tracking | **Resilient (≤55ms, measured in simulation)** |
| **In-Memory Scraping** | Volatile zeroization of key material on drop; XTS RAM-region and verified ring-buffer primitives ship in `l8_memsec` (constructed at node init, not runtime-applied to all RAM) | **Hardened** |
| **Central Server Seizure** | Pure decentralized P2P architecture with local `peers.cache`; DNS seeds are optional rendezvous points, not infrastructure | **No central point exists** |

---

## Technical Architecture (L0-L10)

Vantablack implements the GHOST protocol stack (L0–L9 core + L10 opt-in physical anchors):

| Layer | Component | Specification |
| :---: | :--- | :--- |
| **L0** | Permanent Identity | Hybrid Ed25519 + ML-DSA-65 (FIPS 204) cryptographic identity keys |
| **L1** | Hybrid KEM | Ephemeral X25519 + ML-KEM-768 (Kyber / FIPS 203) with HKDF-SHA256 |
| **L2** | Authenticated AEAD | XChaCha20-Poly1305 / ChaCha20-Poly1305 + Hybrid Double Ratchet |
| **L3** | Secret Sharing | Shamir SSS ($\text{GF}(256)$, $2$-of-$3$ threshold secret splitting) |
| **L4** | Erasure Coding | Reed-Solomon RS(2,1) shards over $\text{GF}(2^8)$ + ShardSec per-shard AEAD |
| **L5** | Traffic Shaping | Constant 576B privacy frames, keyed 64B AAD jitter tail + Poisson cover traffic |
| **L6** | Session Guard | 64-bit / 128-bit sliding window anti-replay bitmask (`SessionGuardU64`) |
| **L7** | Forward Error Correction | LDPC belief-propagation codec (compiled library primitive for high-BER links) |
| **L8** | Memory Defense | Volatile key zeroization on drop + AES-256-XTS RAM-region protection |
| **L9** | Infrastructure Trust | Hardware security / TPM / NTS time-sync abstraction layer |
| **L10** | Physical Anchors *(Opt-In)* | **QEL** quantum ratchet entropy (`l10_qel` / ETSI GS QKD 014) + **ABOS** NVIS HF skywave carrier (`sdr_bridge`) |

---

## Technical Documentation & Deep Dives

Interactive documentation portal is live at [**vantablack.kellersystems.dev/docs**](https://vantablack.kellersystems.dev/docs).

For engineers, cryptographers, and contributors wishing to inspect the mathematics, security models, and implementation details:

* [**Project Whitepaper & Claim Ledger**](WHITEPAPER.md) — The whole system in one document: architecture, wire format, every delivery surface, and a ledger marking each published claim verified, partial, simulated, absent or deferred.
* [**Operator & Configuration Guide**](docs/OPERATOR_GUIDE.md) — Complete installation, Cloudflare DNS seed setup, `GHOST_PSK` private meshes, SOCKS5/Exit nodes, and `GHOST_*` reference.
* [**Technical Specifications**](docs/SPECIFICATIONS.md) — Low-level frame layouts, Level 2 multi-hop headers, L5 jitter wire structures, and SessionGuard bitmasks.
* [**SOTA Architectural Benchmark**](docs/SOTA.md) — Architectural and cryptographic benchmark matrix comparing Vantablack against WireGuard, Tailscale, and Tor.
* [**Verification & Benchmarks**](DEV/VERIFICATION_AND_BENCHMARKS.md) — Real release-mode A/B throughput benchmarks, DPI Shannon entropy data, RFC 4787 NAT matrix, and ProVerif symbolic models.
* [**Clean-Room Onion Routing**](docs/ONION_ARCHITECTURE.md) — In-depth breakdown of the multi-hop onion peeling protocol, `RLY!` headers, and zero-legacy design.
* [**LAN over WAN (VPN Layer)**](docs/LAN_OVER_WAN.md) — Road-warrior userspace VPN architecture, TUN drivers, and mobile network roaming.
* [**Cryptographic Deep Dive**](docs/SPECIFICATIONS.md#appendix-a--cryptographic-deep-dive) — Formal analysis of ML-KEM-768, X25519 hybrid key exchange, directional nonces, and memory security (Appendix A).
* [**Configuration Reference**](docs/config.env.example) — Parameter reference for network ports, transit rate limits, and egress allowlists.

---

## Building from Source

Vantablack is written in pure Rust. `cargo build --release` produces the desktop
application (native window + tray); the headless server build needs no C toolchain,
no GTK/WebKit and no display.

A Rust toolchain alone is not enough on Windows: `reqwest` pulls in `ring`, which
compiles C, so the compiler family matters. See [**Building and verifying on
Windows**](docs/BUILDING.md) for the two supported toolchain paths, the exact
failure each one produces when the machine is incomplete, and the helper scripts
(`scripts/cargo-msvc.ps1`, `scripts/build-gate.sh`) that set up the environment
for you:

```bash
# Desktop application (default features)
cargo build --release

# Headless server / container build
cargo build --release --no-default-features

# Run comprehensive unit & integration test suite
cargo test --lib
cargo test --test simulation

# Full verification gate: formatting, clippy, and the lib + daemon test suites
# both with and without the `quic` feature
./scripts/verify.sh

# Build and run the Level 2 Multi-Hop WAN binary (headless)
cargo run --bin wan_mesh --no-default-features
```

---

## Experimental Research Modules & Opt-In Physical Anchors

### Opt-In Physical Anchors (wired into the daemon, disabled by default)

Two research subsystems are fully wired into the daemon's live fallback ladder and session ratchet, but remain **strictly opt-in** so default IP deployments carry zero extra active surface:

* **ABOS (Atmospheric Broadcast OS — Skywave Carrier):** Shipped in `abos/` and bridged via `src/ghost/net/sdr_bridge.rs`. When armed (`--skywave` / `GHOST_SKYWAVE=1`), it activates rung 4 of the connectivity fallback ladder (Direct UDP $\rightarrow$ Mesh Relay $\rightarrow$ TURN $\rightarrow$ **Skywave NVIS HF**), routing sealed GTF shards through the 2–10 MHz NVIS OFDM/DSSS/LDPC DSP pipeline (`--features sdr`) or a virtual UDP carrier (`GHOST_SKYWAVE_UDP`). **Simulation only:** the ABOS SDR drivers are stubs, no radio hardware was used, and every figure here is simulated (`WHITEPAPER.md` §13 G14).
* **QEL (Quantum Entanglement Link — L10 Entropy Anchor):** Shipped in `Quantum Entanglement Link/` and `src/ghost/layers/l10_qel.rs` (`l10_qel_etsi.rs`). When armed (`--quantum` / `GHOST_QUANTUM=1`), live sessions mix out-of-band quantum key material into the hybrid session ratchet (`HKDF-SHA256(root_key, qkd_key, "GHOST-L10-QUANTUM-ENTROPY-MIX-V1")`) using either the local BB84 fiber/decoherence simulator (`quantumnet`) or a hardware QKD appliance speaking **ETSI GS QKD 014** (`GHOST_QEL_BACKEND=etsi014` with mTLS). **Bound:** the ABOS SDR drivers are stubs, QEL's default backend is a constant-seed simulator, and no antenna or optical hardware was used for any figure in this README. Every physical-layer statement here is simulation-bounded (`WHITEPAPER.md` §13 G14).

### Dormant Research Primitives (gated behind `--features research`)

The `src/ghost/net/` tree also ships unit-tested research modules that are **not invoked by the node's data path** and are excluded from default builds behind the opt-in `research` Cargo feature (`cargo test --lib --features research`):

`bandwidth_voucher`, `braid_identity` (handshake-braided key rotation with self-authenticating clone-suicide proofs), `collective_defense` (k-anonymous regional threat aggregation), `dead_drop` (blind commitment-addressed storage with Poisson decay), `diffusion` (epidemic emergency shard dispersal), `dtn_reconcile` (Merkle anti-entropy after partitions), `energy_currency` (signed erasure-repair credit proofs), `entropy_beacon` (threshold public randomness), `landauer` (exact Landauer erasure accounting for finite-memory observers), `mesh_archive` (content-hashed public RS(2,1) archives), `metabolic` (per-domain half-life authority with a Sybil-proof starvation deadline), `model_gossip` (federated cover-traffic parameter learning), `photonic_orbit` (XOR key shares phased around a continental fiber loop so no two are ever in silicon), `pow` (Equihash-style bandwidth Sybil filter), `rendezvous` (blinded introduction points), `polysemy` (causal-polysemy world collapse), `sharded_compute` (RS-sharded inference with ASN diversity, plus `lagrange` private Byzantine LC-Vantablack decoding), `sheaf` (H¹ split-world censorship detection), `sovereign_cloud` (jurisdiction-tagged storage placement), `erosion` (threshold ephemerizer / chrono-erosion), `stego_physics` (physical side-channel shard carriage: acoustic/thermal/optical — modulation math only, no device I/O), `universal_tunnel` (multi-protocol censorship encapsulation).

## License

Vantablack is open-source software distributed under the [MIT License](LICENSE).

Every capability a build contains is available to everyone who has that build: there is no activation step, no license key, no entitlement check and no payment path anywhere in the product.
