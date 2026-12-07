# Vantablack (GGN) — Bottom-to-Top Technical Paper & Agent Primer

> **Stand:** `v3.8.23`  
> **Zielgruppe:** KI-Agenten und Entwickler, die neu in dieses Repository einsteigen.  
> **Zweck:** Vollständiges Bottom-to-Top-Modell darüber, **wie** Vantablack agiert, **was** es tut, **warum** jede Schicht so entworfen wurde und **was es ausdrücklich nicht kann**.

---

## 0. Orientierung im Repository (Quick Map)

| Pfad | Rolle |
|---|---|
| [Cargo.toml](../Cargo.toml) | Crate `vantablack` (`rlib` + `cdylib` für Android JNI), Binaries `ggn`, `scale_mesh`, `wan_mesh`; Feature-Gates (`default = ["webview", "vpn"]`, optional `quic`, `reality-front`, `pq-tls`, `research`), Profile (`release` mit `panic = "abort"`, `bench-transport` mit `panic = "unwind"`). |
| [src/main.rs](../src/main.rs) | Dünner Prozess-Orchestrator (Bootstrap, CLI/Webview/Tray, Wiring der Daemon-Module). |
| [src/ghost/mod.rs](../src/ghost/mod.rs) | `GhostNode` und die 11 Protokollschichten (`L0`–`L10`). |
| [src/daemon/mod.rs](../src/daemon/mod.rs) | Laufzeit-Engine des Daemons (`framing`, `cover`, `discovery`, `peer_loop`, `ratchet`, `bonding`, `dtn`, `tunnel`, `relay_fallback`). |
| [src/ghost/net/vpn/mod.rs](../src/ghost/net/vpn/mod.rs) | LAN-over-WAN & Exit-VPN (`hub.rs`, `client.rs`, `netstack.rs`, `relay_hop.rs`, `tun/`, `android_jni.rs`, `apple.rs`). |
| [src/ghost/v2/regime.rs](../src/ghost/v2/regime.rs) | Die 4 Betriebs-Regimes (`fast`, `shielded`, `ghost`, `vantablack`) und ehrliche Anonymitäts-Schwellen. |
| [android/app/src/main/kotlin/dev/globalghost/net/GhostCore.kt](../android/app/src/main/kotlin/dev/globalghost/net/GhostCore.kt) | Android-App (`GhostCore.kt`, `GhostVpnService.kt`, `MainActivity.kt`), gebunden über `libvantablack.so`. |
| [DEV/DORMANT_MODULES.md](DORMANT_MODULES.md) | Inventar der 14 `#[cfg(feature = "research")]`-Module (Tier 1 Wired, Tier 2 Scoped, Tier 3 Unwired). |
| [formal/README.md](../formal/README.md) | ProVerif-`2.05`-Modelle (`*.pv`) + `attestations.json` (wird von `build.rs` beim Build geprüft). |

---

## 1. Bottom-to-Top Architektur: Schicht für Schicht

```mermaid
flowchart BT
    L0["Schicht 0: Krypto & Memory (L0 Identity, L1 PQ-KEM, L2 AEAD, L6 Ratchet, L8 AES-XTS)"]
    L1["Schicht 1: Wire & Resilienz (GTF 576B/1472B, L3 Shamir, L4 RS(2,1), L5 Cover/Jitter, L7 LDPC)"]
    L2["Schicht 2: Mesh, Discovery & Transport (PEX, Beacon, Bootstrap, STUN/ICE/TURN/DERP, HPEB, DTN)"]
    L3["Schicht 3: Regimes & Egress (fast/shielded/ghost/vantablack, SOCKS5 :1080-1083, VPN 10.66.0.0/24 + smoltcp)"]
    L4["Schicht 4: Control & Apps (HTTP Control Center, CLI, Desktop Webview/Tray, Android JNI, Headless VPS)"]

    L0 --> L1 --> L2 --> L3 --> L4
```

### Schicht 0 — Kryptographisches Fundament (`L0`, `L1`, `L2`, `L6`, `L8`)

- **Was es macht:**
  - **L0 (`l0_identity.rs`):** Hybride Knoten-Identität aus **Ed25519 + ML-DSA-65** (Fingerprint identifiziert jeden Node unabhängig von seiner IP).
  - **L1 (`l1_kem.rs`):** Hybrider Schlüsselaustausch aus **X25519 + ML-KEM-512/768**, optional mit PSK- und Transkript-Binding (`derive_hybrid_master_key_with_transcript`).
  - **L2 (`l2_aead.rs`):** Authentifizierte Verschlüsselung mit **ChaCha20-Poly1305** und **XChaCha20-Poly1305**, strikt getrennt nach Richtung (`NonceDirection`) und Kontext-AAD.
  - **L6 (`l6_session.rs`, `session/ratchet.rs`, `session/guard.rs`):** Vorwärts-sicherer Session-Ratchet + Sliding-Window-Replay-Schutz.
  - **L8 (`l8_memsec.rs`):** AES-XTS-Speicherverschlüsselung und `VerifiedRingBuffer` mit Zeroize-Semantik.
- **Wie es agiert:**
  - Peers authentifizieren sich über ihre kryptographische Identität, nicht über IP/Port. Roaming (z. B. Handy wechselt von WLAN auf 5G) bricht die Session nicht, solange Signatur/Session-Key stimmen.
- **Warum:**
  - Schutz gegen *Harvest Now, Decrypt Later* durch Post-Quantum-Hybride (klassisch + PQ müssen beide brechen, um den Master-Key zu kompromittieren) und strikte Trennung von Control-Channel-Nonces und Tunnel-Nonces.

---

### Schicht 1 — Wire-Format, Fehlerkorrektur & Traffic-Tarnung (`GTF`, `L3`, `L4`, `L5`, `L7`)

- **Was es macht:**
  - **GTF (Ghost Transport Frame, `src/ghost/net/mod.rs`, `src/daemon/framing.rs`):** Einheitliches UDP-Datagramm-Format in zwei Hauptgrößen:
    - **Privacy Frame (`576 B`):** Konstante Paketgröße gegen Längenkorrelation.
    - **Bulk Frame (`1472 B`, `GTF_BULK_SIZE`):** Max. `1446 B` Payload (`1418 B` unter GTFv2) für hohen Durchsatz (z. B. VPN-Tunnel); `fast`/`shielded` nutzen zudem kompakte GTFv2-Bulk-Frames (`try_build_gtf_v2_compact_frame`), während 3-Hop-Multi-Hop (`GHOP1`) in reguläre GTFv2-Frames passt.
  - **L3 (`l3_shamir.rs`):** 2-of-3 Shamir Secret Sharing (`ggn split-key` / `join-key`) für Schlüsselaufteilung.
  - **L4 (`l4_rs.rs`):** **Reed-Solomon `(2,1)`** Erasure Coding — teilt kritische Payloads/Handshakes in Shards (`3` Shards für Control/Handshake), sodass Paketverlust geheilt wird.
  - **L5 (`GhostMimic` / `src/daemon/cover.rs`):** Randomisiertes Jitter-Padding (`16..64 B` auf VPN-Frames) und Poisson-verteilter Cover-Traffic (`CoverShapingMode::Adaptive` mit `2.0` Frames/s im aktiven Tail und `0.05` Frames/s im Leerlauf, `Always`, oder `Off`).
  - **L7 (`l7_ldpc.rs`):** Link-Layer LDPC Forward Error Correction.
  - **Optionale Carrier-Tarnung:** `quic` (MASQUE Datagrams + Streams mit Channel-Binding), `reality-front` (TLS 1.3 Listener mit SNI-Knock und Byte-für-Byte-Splice zu einem Borrowed-Origin für unbekannte Probes), `pq-tls` (`rustls` mit `aws_lc_rs` + `X25519MLKEM768`), `srtp` (RTP/SRTP-Optik).
- **Warum:**
  - Klassische VPNs (WireGuard/OpenVPN) haben triviale DPI-Signaturen und feste Handshake-Muster. GTF + L5-Padding + optionale TLS/QUIC/SRTP-Carrier erschweren DPI-Fingerprinting und heilen UDP-Paketverluste auf Mobilfunkstrecken.

---

### Schicht 2 — Discovery, NAT-Traversal, Mesh-Routing & Regimes

- **Was es macht:**
  - **Discovery (`daemon/discovery.rs`, `daemon/beacon.rs`):**
    1. **LAN-Multicast-Beacon** (`BEACON_MULTICAST_ADDR` / `BEACON_PORT`) & LAN-Subnet-Sweep.
    2. **Peer Exchange (`GHOST_PEX2`)** zwischen verbundenen Peers.
    3. **HTTP-Bootstrap-Tracker** (self-hosted, z. B. `/peers`) & `peers.cache`.
    4. **Blind Rendezvous (`daemon/rendezvous.rs`)** über Multi-Slot-Rendezvous.
  - **NAT-Traversal & Resilienz (`daemon/relay_fallback.rs`, `daemon/bonding.rs`, `daemon/dtn.rs`):**
    - UPnP, STUN/ICE, TURN, Onion-Relay-Fallback (`BLND!`, `RLY!`), DTN-Bundle-Store (speichert Nachrichten, bis ein Peer wieder online ist) und HPEB Multi-Interface-Bonding (Wi-Fi + 5G).
  - **Die 4 Betriebs-Regimes (`src/ghost/v2/regime.rs`):**

| Regime | Plane | Hops | SOCKS5-Port | Cover-Traffic | Darf Anonymität beanspruchen? |
|---|---|---|---|---|---|
| `fast` | `Phantom` | 1 (Direct) | `:1081` | Nein | **Nie** |
| `shielded` | `Phantom` | 2 | `:1082` | Nein | **Nie** |
| `ghost` | `Umbra` | 3 strict | `:1083` | Ja | **Nie** (`N` ist zu klein) |
| `vantablack` | `Umbra` | 3 strict + Diversity | `:1083` | Ja | **Nur bei `N >= 200` Relays** |

- **Warum:**
  - Ein schnelles 1-Hop-VPN (`fast`) hat ein völlig anderes Bedrohungsmodell als ein 3-Hop-Mixnet (`vantablack`). Statt Anonymität vorzutäuschen, erzwingt `RegimePolicy` harte Ablehnungen (`refuse_reason`), wenn `N < 200` Relays im Netz sind.

---

### Schicht 3 — Egress: App-SOCKS5 & LAN-over-WAN / Exit-VPN

Vantablack bietet zwei Egress-Modi (`src/ghost/net/consumer.rs`):

1. **`app_socks` (Standard auf Desktop):**
   - Lokale SOCKS5-Proxys (`:1080`–`:1083`, `src/socks.rs`) mit Split-Tunnel-Bypass (`ConsumerSettings::should_bypass`, max. `500` Regeln) und DNS/SNI-Adblock/Shield (`src/ghost/net/adblock.rs`).
2. **`system_vpn` (Feature `vpn`, Road-Warrior & Mobile):**
   - **Overlay-Netz:** `10.66.0.0/24` (`10.66.0.1` Hub, `10.66.0.10..254` Client-Leases gebunden an Ed25519-Fingerprint).
   - **MTU `1280` (`OVERLAY_MSS = 1240`):** Budget `1280 + 36 (GVPN1) + 35 (GHOP1 3-hop) + 23 (GTFv2) = 1374 B` — passt sowohl im 1-Hop-`fast`- als auch im 3-Hop-`vantablack`-Modus in einen einzigen `1472 B`-UDP-Datagramm-Frame ohne Fragmentierung.
   - **Wire-Isolation (`GVPN1`) & Multi-Hop-Relay (`GHOP1` / `GRET1`):** Eigener XChaCha20-Poly1305 AEAD-Kontext und Counter-Space (`VpnIngress` / `ClientState`); im Multi-Hop-Betrieb (`shielded`/`ghost`/`vantablack`, `vpn/relay_hop.rs`) kapseln `GHOP1` (Forward) und `GRET1` (Return) das Paket mit per-Relay `SessionRatchet` über Zwischen-Relays zum Exit-Hub.
   - **Non-Negotiable Transport Rule:** Tunnel-Datagramme fahren **unzuverlässig** (kein `AckEngine`, kein `RxState`, kein Retransmit, kein Reordering), weil inneres TCP sein eigenes Retransmit besitzt und äußeres Retransmit auf LTE/5G zu *TCP-over-TCP-Meltdown* führen würde.
   - **Hub-Pipeline (`vpn/hub.rs`, `vpn/netstack.rs`):** Standardmäßig terminiert ein unprivilegierter Userspace-`smoltcp`-Netstack (`10.200.0.1/30` <-> NAT `10.200.0.2/30`, Port-Pool `20000..40000`, event-driven Wakeups) TCP und proxyt über OS-Sockets (plus UDP/ICMP Userspace-Flows). Auf Linux-VPS-Hubs steht optional der Kernel-TUN-Fastpath (`GHOST_VPN_KERNEL_TUN=1`, `vbhub0`) zur Verfügung, der `smoltcp` umgeht.

---

### Schicht 4 — Control Plane, Plattformen & Verifikation

- **Desktop (`ggn`):** Frameless `tao` + `wry` Webview + System-Tray (`webview`, `tray`) + HTTP Control Center (`src/control.rs`) + CLI (`src/cli.rs`).
- **Headless / VPS Exit Node:** Kompilierbar mit `--no-default-features --features vpn` (`ggn --exit-node --headless`).
- **Android (`android_jni.rs` + Kotlin):** `libvantablack.so` (`cdylib`), `GhostVpnService` verwaltet `tun`-FD, Rust treibt `pump_once` + `AndroidTun` (`poll(50ms)` + `AtomicI32` FD-Swap), `pinned_hub` (damit LAN-Peers den gewählten Exit-Hub nicht hijacken), Multi-Hop-Filter (keine privaten LAN-Peers ohne Wi-Fi-IP, Port-443-Relay-Präferenz auf Mobilfunk, `GRET1` in `receiver_open`) und sofortiger Connect zum Builtin-Exit-Hub beim Auto-Start.
- **Formale Verifikation:** `build.rs` prüft bei jedem Build die SHA-256-Attestierung der ProVerif-Modelle in `formal/` gegen `formal/attestations.json`.

---

## 2. Was Vantablack NICHT kann (Grenzen, Non-Goals & Fallstricke)

1. **Keine Anonymität im `fast`- oder `shielded`-Modus (oder bei kleinem Mesh):**
   - Im 1-Hop-Exit-Betrieb (`fast`, typisch für den eigenen VPS) sieht der Exit-VPS alle Ziel-IPs und unverschlüsselte Metadaten; dein ISP sieht, dass du mit dem VPS kommunizierst.
   - `ghost` und `vantablack` können keine Anonymität gegen globale Beobachter garantieren, solange das Live-Netz unter `MIN_ANONYMITY_RELAYS = 200` Relays liegt (`vantablack` verweigert dann den Anonymitäts-Claim explizit).
2. **Kein universeller Kernel-L3-Router auf dem Hub:**
   - Weil der Hub bewusst unprivilegiert im Userspace läuft (`smoltcp`), werden nur **IPv4 TCP, UDP und ICMP** unterstützt. Exotische IP-Protokolle (GRE, ESP, Raw-IPv6-Forwarding) gehen nicht durch den Hub-Proxy.
   - UDP-Flows auf dem Hub sind gedeckelt (`64` pro Fingerprint, `1024` global, TTL `10s` DNS / `45s` allgemein).
3. **Kein echtes SDR (ABOS Skywave) und kein echtes Hardware-QKD im Produktions-Binary:**
   - SDR-Hardware-Support (`abos`) und `l10_qel_etsi` wurden zurückgerollt (`cli.rs`: `Status: Disabled (SDR hardware support removed for now)`).
   - Tier-3-Research-Module (`sovereign_cloud.rs` für physisch disjunkte Jurisdiktion ohne TPM+Anker, `model_gossip.rs`, `stego_physics.rs`) sind **nicht verdrahtet** und dürfen ohne explizite Hardware/Infrastruktur nicht aktiviert werden.
4. **Research-Primitives sind im Standard-Release AUS:**
   - Die 14 Module unter `#[cfg(feature = "research")]` (`braid_identity`, `erosion`, `dead_drop`, `polysemy`, etc.) werden nur im `research`-Build (CI) mitkompiliert, nicht im Standard-Release.
5. **Android- und Bootstrap-Realitäten:**
   - **Keystore-Signatur:** Lokale ADB-Builds kollidieren mit signierten GitHub-Release-APKs (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`); offizielle Updates laufen über GitHub-Releases + In-App-Updater.
   - **Bootstrap-Tracker:** Ein nackter Bootstrap-Tracker liefert nur Peers, die sich dort registriert haben — ein VPS-Exit-Node muss entweder per QR/Invite gepinnt werden oder sich selbst im Tracker ankündigen.
   - **IPv6:** Android-TUN setzt gezielt IPv4-Routing ohne globales `::/0`, weil kein IPv6-Tunnel-Forwarding im Hub existiert.
6. **Build-Spezifika für Agenten:**
   - In `Cargo.toml` ist `lto = false` absichtlich gesetzt (`cdylib` + `bin` kollidieren unter LTO auf MSVC), und `[profile.release]` setzt `panic = "abort"`. Benchmarks/Tests mit `opt-level = 3` daher immer mit `--profile bench-transport` (`panic = "unwind"`) ausführen, nicht mit `--release`.
   - `cargo clippy --all-targets -- -D warnings` ist in der CI hart geschaltet (nur `too_many_arguments`, `type_complexity`, `result_large_err` sind global erlaubt).

---

## 3. Checkliste für KI-Agenten vor Änderungen

1. **Feature-Kontext prüfen:** Läuft die Änderung im Default-Build (`webview,vpn`), Headless-VPS (`--no-default-features --features vpn`), Android (`cargo ndk -t arm64-v8a check --no-default-features --features vpn`) oder `research`?
2. **Hot-Path-Regel achten:** Niemals VPN-Tunnel-Traffic (`GVPN1`) durch `AckEngine`/`RxState` schicken und keine unbeschränkten Channels im VPN-Pfad anlegen.
3. **Verifikation ausführen:** `cargo test --lib --quiet`, `cargo check --all-targets`, VPN-Gates (`cargo test --profile bench-transport --features vpn --test vpn_gates --test vpn_dns --test vpn_mss --test vpn_resilience --test vpn_transport`) und bei `android_jni.rs`-Änderungen zwingend `cargo ndk -t arm64-v8a check --no-default-features --features vpn`.
4. **Doku synchron halten:** Bei Architektur-/Protokoll-Updates auch `DEV/AGENT_PRIMER.md` und `DEV/VERIFICATION_AND_BENCHMARKS.md` (inkl. Obsidian-Vault-Kopien unter `Vantablack Brain/00.5_DEV/`) aktuell halten.
5. **Release-Regel beachten:** Jede Code-Änderung wird mit erhöhter Versionsnummer in `Cargo.toml` und `assets/app.rc` als Commit + Tag (`vX.Y.Z`) auf GitHub gepusht.
