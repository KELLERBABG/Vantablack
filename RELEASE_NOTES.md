# Vantablack v3.8.32 — Android IPv6 Stall Fix & 16× Batched TUN Uplink

Vantablack **v3.8.32** eliminates Android dual-stack IPv6 stalls by returning instant ICMPv6 Destination Unreachable replies for unroutable external IPv6 traffic (keeping `::/0` leak protection intact) and batches up to 16 Android TUN uplink packets per JNI call via `sendmmsg`.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
