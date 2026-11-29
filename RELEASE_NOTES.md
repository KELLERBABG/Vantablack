# Vantablack v3.8.5 — Full Mesh Convergence, Phone-to-Phone Handshakes & 5G Keepalive Stability

Vantablack **v3.8.5** fixes asymmetric/partial mesh peer lists and frequent connection drops across PC, Wi-Fi phones, and 5G cellular devices:
- **Zero spurious drops:** PC no longer evicts active LAN/Android sessions every 90s, and both PC and Android now send 15–20s encrypted keepalives to keep 5G CGNAT UDP pinholes alive.
- **Full mesh convergence:** PCs always gossip peers via PEX and merge live Cloudflare tracker peers with cached peers; Android now processes PEX peer lists, responds natively to incoming handshakes (enabling Phone ↔ Phone pairing), passes its real Wi-Fi subnet past `tun0`, and runs non-blocking LAN discovery without stealing VPN packets or resetting live sessions.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
