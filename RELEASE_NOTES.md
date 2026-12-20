# Vantablack v3.8.33 — REALITY TCP/443 Fallback, Android `REKEY` Fix & Log Throttle

Vantablack **v3.8.33** enables the `reality-front` TLS 1.3 TCP/443 fallback in desktop and headless VPS releases (with `TCP_NODELAY`), adds the Android `TcpFrontBridge` JNI fallback (`startTcpFallback` / `stopTcpFallback`), fixes the 30 s `REKEY_MAGIC` (`amt=1472`) false decrypt error on Android, and throttles the hot-path `drain_once` receive log to `RX_LOG_EVERY` (`4096`).

For full release notes and version-by-version changes, see the [**Detailed Update Logs**](https://vantablack.kellersystems.dev/docs#changelog).
