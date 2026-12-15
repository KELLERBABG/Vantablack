//! Android JNI cdylib for Vantablack (track B4.2).
//!
//! The JNI surface lives in its own workspace crate so the desktop `ggn`
//! binaries keep the core library as an `rlib` with thin LTO, while the
//! Android `cdylib` has its own profile and LTO settings. The protocol core is
//! the same `vantablack` library crate; this crate only compiles the Android
//! TUN pump and the `Java_dev_globalghost_net_GhostCore_*` exports, and only
//! for `target_os = "android"`.
//!
//! The lib target name is `vantablack`, so cargo-ndk still emits
//! `libvantablack.so`, which is the name `GhostCore.kt` loads.

#[cfg(target_os = "android")]
mod android_jni;

#[cfg(target_os = "android")]
pub use android_jni::*;

/// Keep the workspace `vpn` feature meaningful for `cargo check` of the
/// cdylib crate on any host: the Android-only module compiles only for
/// Android, but the dependency feature is still resolved through this crate.
#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
fn vpn_feature_anchor() {
    let _ = core::any::type_name::<vantablack_core::ghost::net::vpn::VpnIngress>();
}
