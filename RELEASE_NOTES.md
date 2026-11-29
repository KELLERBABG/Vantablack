# Vantablack v3.8.6 — 5G Handover Failover, Android WAN Tracker & Keepalive Acks

Vantablack **v3.8.6** eliminates 5G internet blackholes on Wi-Fi → 5G handover by automatically downgrading `tun` to DNS-only Ad-Shield mode whenever a LAN hub becomes unreachable (until a WAN peer connects), wires Android's default bootstrap tracker URL to match PC, clears stale Wi-Fi subnets on handover, and adds `KA` → `KP` keepalive acks in PC's `peer_loop.rs` so idle phones never trigger unnecessary re-handshakes.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
