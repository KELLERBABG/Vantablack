# Vantablack v3.8.30 — Isolated Control Runtime, Linux GSO/SO_REUSEPORT & `ggn` FAIL: 0

Vantablack **v3.8.30** isolates the HTTP Control Center onto its own `ggn-control` runtime thread, adds opt-in Linux `GHOST_GSO=1` (`UDP_GRO` / `UDP_SEGMENT`) and `GHOST_REUSEPORT=1` support for exit hubs, completes G13/C3 updates, modularizes `daemon::node` and `daemon::research_hooks`, and brings `ggn` to `keller-verify` `FAIL: 0`.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
