# Vantablack v3.8.39 — 1-Hop Android Fixes & Honest Status

Vantablack **v3.8.39** fixes Android connectivity and performance for 1-hop / self-hosted operation: defaults to `fast` (1-hop, compact frames) with a cached regime, unblocks TCP/443 REALITY & WSS fallback (loopback bridge handshake + liveness detection), resolves DNS hostnames in `hub_addr`, honors `EXTRA_RENDEZVOUS_URL` with proper JSON parsing, moves Ad-Shield DNS forwarding off the pump thread, trims LAN subnet probing, records live keepalive RTT, and reports honest connection labels instead of stale VPS names.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
