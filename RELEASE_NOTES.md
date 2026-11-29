# Vantablack v3.8.7 — Android QR & Invite Link Handshake Fix

Vantablack **v3.8.7** fixes QR code and invite-link pairing on Android: `GhostCore.importInvite` now immediately initiates non-blocking handshakes to both the peer's public WAN endpoint and LAN endpoints and pins them for automatic retry across 5G handovers, instead of only populating the text box.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
