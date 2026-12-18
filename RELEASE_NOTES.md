# Vantablack v3.8.31 — B1/B4 Data-Plane, VPS Bootstrap & Automated Winget Releases

Vantablack **v3.8.31** wires `SlabPool`/`FrameBuf` and Linux `UDP_SEGMENT` GSO (`GHOST_GSO=1`) into the TUN send path, adds thread-local `LocalSessionCache`, splits the Android `cdylib` into `crates/vantablack-android`, retires the `red-star-512e` Cloudflare KV tracker in favor of direct VPS UDP/443 seeds, eliminates the remaining 22 `keller-verify` source-level `FAIL` findings in `vantablack`, and automates `KellerSystems.Vantablack` Winget manifest releases.

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
