# Vantablack v3.8.38 — Immediate Cloudflare WSS Fallback

Vantablack **v3.8.38** triggers the Cloudflare-fronted `WSS` fallback immediately on connect (without waiting for `fetchBootstrapPeers` or a 15 s tick delay) whenever a custom `reality_origin` (such as `edge.kellersystems.dev`) is configured and no UDP hub is active.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
