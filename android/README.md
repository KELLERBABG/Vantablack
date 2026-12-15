# Android client (M3) — LAN over WAN

Code-complete shell for the Android VPN client. The entire protocol lives in
the Rust core (`src/ghost/net/vpn/`, feature `vpn`); Kotlin only owns the two
things Android reserves for the Java process: `VpnService.protect()` and the
TUN/socket file descriptors.

## Layout

```
android/app/src/main/kotlin/dev/globalghost/net/
├── GhostCore.kt         JNI binding to libvantablack.so
└── GhostVpnService.kt   VpnService: TUN config, protect(), handover
```

`crates/vantablack-android/src/android_jni/` (compiled only on
`target_os = "android"`, built from the `vantablack-android` workspace crate)
implements the natives: `init`, `setSessionKey`, `start`, `stats`, `pump`,
`drain`, `destroy`.

## Build the native library

```bash
cargo install cargo-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo ndk -t arm64-v8a -t armeabi-v7a -o android/app/src/main/jniLibs build --release -p vantablack-android --no-default-features --features vpn --lib
```

`vantablack-android` is the workspace member in `crates/vantablack-android/`.
It depends on the core `vantablack` library with `default-features = false` and
`features = ["vpn"]`, and its lib target is named `vantablack` with
`crate-type = ["cdylib"]`, so cargo-ndk emits `libvantablack.so` exactly where
Gradle expects it. The core `Cargo.toml` no longer builds a `cdylib`.
Typecheck without the NDK: `cargo check -p vantablack-android --target aarch64-linux-android --no-default-features --features vpn --lib` (and the same for `armv7-linux-androideabi`). The core library itself can still be checked for Android with `cargo check --target aarch64-linux-android --no-default-features --features vpn --lib`.

## Manifest (snippet)

```xml
<service
    android:name=".GhostVpnService"
    android:permission="android.permission.BIND_VPN_SERVICE"
    android:exported="false">
    <intent-filter>
        <action android:name="android.net.VpnService" />
    </intent-filter>
</service>
```

## Signing

No signing material is in the repository (WHITEPAPER §13 G11). A release build
throws unless all four variables are set; there is no fallback password.

| Variable | Meaning |
| :--- | :--- |
| `ANDROID_KEYSTORE_PATH` | Path to the `.jks` file, outside the repository |
| `ANDROID_KEYSTORE_PASSWORD` | Store password |
| `ANDROID_KEY_ALIAS` | Key alias inside the store (`vantablack` by default) |
| `ANDROID_KEY_PASSWORD` | Key password |

Generate a key once:

```bash
./scripts/new_android_key.sh          # from the repository root
```

It writes `~/.vantablack/vantablack-release.jks`, a `0600` env file, and a
base64 copy for the `ANDROID_KEYSTORE_B64` CI secret. It prints no secret.
Then for a local build:

```bash
set -a; . "$HOME/.vantablack/android-signing.env"; set +a
cd android && gradle assembleRelease
```

Debug builds do not need this: they sign with the standard local debug keystore
(`~/.android/debug.keystore`).

**Rotation.** Changing the key changes the APK signature. Devices that installed
an APK signed with the old key cannot update in place; they must uninstall and
reinstall. The keystore that earlier releases committed is burnt: treat any APK
signed with it as untrusted, and say both facts in the release notes.

## Gradle (app module, essentials)

```kotlin
android {
    defaultConfig { minSdk = 26 }          // NetworkCallback + addSearchDomain
    packaging { jniLibs.useLegacyPackaging = false }
}
```

## Start the service

```kotlin
val intent = Intent(context, GhostVpnService::class.java)
    .putExtra(GhostVpnService.EXTRA_HUB_FP, hubFingerprint)   // Ed25519 fp (hex)
    .putExtra(GhostVpnService.EXTRA_HUB_ADDR, "203.0.113.7:45001") // post-STUN hub endpoint
ContextCompat.startForegroundService(context, intent)
```

The session key is adopted automatically: upon `start()` the Rust core runs the
legacy ML-KEM-512 + X25519 hybrid handshake — the construction the desktop binary
still accepts as its fallback suite — derives the master key and wraps all
traffic in GTF bulk wire frames (`0x02` tunnel bit).

## Verification Status

- **Unit & Layer Gates:** 100% green (`cargo ndk -t arm64-v8a -t armeabi-v7a check -p vantablack-android --no-default-features --features vpn --lib` and the same for the core library with `cargo check --target aarch64-linux-android --no-default-features --features vpn --lib`).
- **Physical Device:** Tested on Xiaomi 2506BPN68G (Android 14). `GhostVpnService` active, `tun0` interface allocated (`10.66.0.10`), `ggn-pump` and `ggn-drain` threads verified via `dumpsys` and `ps -T`.
- **Automated handover path:** `ConnectivityManager.NetworkCallback` rebinds the protected UDP socket to the newly available `Network` before reconnecting; the TUN fd, Rust session epoch, lease and pumps remain intact.
- **DNS policy:** the Android shell defaults to the hub overlay resolver `10.66.0.1` and accepts an optional search domain from the service intent; it never silently falls back to the handset's LAN DNS.
- **Pending:** Physical cross-subnet Wi-Fi→LTE roaming gate pending network route alignment and OEM-specific callback behavior.

## Invariants (from PROTOTYPE.md — do not break)

1. `protect(socket)` **before** the socket sends anything — otherwise the
   core's own mesh traffic loops into the TUN and the tunnel dies instantly.
2. MTU 1360 (`setMtu`) must match `AndroidTun::mtu()` (= `vpn::TUN_MTU`); the
   mesh never fragments tunnel packets — a sealed tunnel datagram (36 B of
   overhead) must fit one bulk GTF frame.`cargo test --lib` asserts that budget.
3. On network change (Wi-Fi → LTE): bind the new socket to the callback's
   `Network`, protect it before connect, and call `start` again — never tear
   down the TUN, the epoch, or the native core.
   The hub re-anchors the endpoint on the first window-advancing packet.
4. Pumps are unreliable-datagram movers: no ACK/retransmit/queue growth
   anywhere in the path (inner TCP owns reliability).

## Pending hardware gate

Hard Wi-Fi→LTE handover mid-SSH without session loss (needs physical devices;
everything short of it is covered by the automated gates in `tests/vpn_gates.rs`).
