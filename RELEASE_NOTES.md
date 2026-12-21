# Vantablack v3.8.36 — Cloudflare-Fronted WSS Fallback

Vantablack **v3.8.36** adds a zero-dependency RFC 6455 WebSocket (`WSS`) carrier (`GHOST_WS_FRONT=1`, default port `8443`) behind Cloudflare-proxied domains (e.g. `edge.kellersystems.dev`), allowing Android clients to bypass subnet-blocked VPS IPs by setting `Borrowed origin` to `edge.kellersystems.dev` in the **REALITY TCP/443 Fallback** card.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
