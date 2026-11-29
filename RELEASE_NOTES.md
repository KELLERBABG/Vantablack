# Vantablack v3.8.8 — Critical PC Daemon Deadlock Fix (Keepalive & Update Checker)

Vantablack **v3.8.8** fixes a critical `DashMap` self-deadlock in the PC daemon's keepalive loop (`src/daemon/node.rs`) that could freeze all Tokio worker threads and wedge `127.0.0.1:2270` (breaking Windows update checks, dashboard polling, and peer handshakes).

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
