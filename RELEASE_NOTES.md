# Vantablack v3.8.9 — Zero-Config WAN Rendezvous & STUN Port Advertisement

Vantablack **v3.8.9** adds the KV-backed Cloudflare bootstrap worker (`deploy/worker-bootstrap/`) and updates `http_bootstrap()` in `src/daemon/discovery.rs` to advertise each node's STUN-mapped external port (`wan_telemetry_snapshot().public_addr.port()`) so 5G and remote peers target the exact open NAT pinhole for simultaneous hole-punching.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
