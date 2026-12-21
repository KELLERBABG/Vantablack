# Vantablack v3.8.34 — Android TCP/443 REALITY Fallback Wiring

Vantablack **v3.8.34** wires `GhostVpnService.kt` to automatically fall back to the `reality-front` TLS 1.3 TCP/443 bridge (`GhostCore.startTcpFallback`) when UDP/443 cannot reach an exit hub (such as on UDP-blocked corporate Wi-Fi). Configured via `reality_sni` (or `reality_token` + `reality_origin`) in `vantablack_prefs`.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
