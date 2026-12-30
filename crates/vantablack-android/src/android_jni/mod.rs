//! Android (M3): fd-based TUN + the JNI surface for the Kotlin VpnService.
//!
//! Compiled only on `target_os = "android"` — desktop builds never see this
//! module, so the v0.4.0/`vpn` surface is untouched. The Rust core (ClientState,
//! VpnIngress, pump logic) is the exact same code the desktop binary runs.
//!
//! Ownership model (mirrors WireGuard/Android conventions):
//! - **Kotlin owns the sockets it must protect.** `VpnService.protect(fd)` can
//!   only be called from the Java process, so the Kotlin layer creates the
//!   outer UDP DatagramChannel, protects it, and hands its fd to `start()`.
//!   Rust wraps that fd with `FromRawFd` and uses it for all mesh traffic.
//! - **Kotlin owns the TUN fd.** `VpnService.Builder.establish()` returns a
//!   `ParcelFileDescriptor`; its fd is handed to `start()` and wrapped in
//!   `AndroidTun` (a `TunDevice`).
//! - `destroy()` frees the native core. The fds themselves are closed by the
//!   JVM when the `ParcelFileDescriptor`/channel are closed on the Java side;
//!   Rust intentionally does not `close()` them (double-close hazards).

#![cfg(target_os = "android")]
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, MlKem512};
use parking_lot::Mutex;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use vantablack_core::ghost::layers::l0_identity::GhostIdentity;
use vantablack_core::ghost::layers::l1_kem::{
    build_handshake_pdu, build_response_pdu, compute_session_hash, derive_hybrid_master_key,
    generate_kyber_keypair, generate_x25519_keypair, kyber_encapsulate, parse_handshake_pdu,
    parse_response_pdu, DecapsulationKey512, HANDSHAKE_BLOB_LEN, RESPONSE_BLOB_LEN,
};
use vantablack_core::ghost::layers::l2_aead::{decrypt_in_place_with_context, NonceDirection};
use vantablack_core::ghost::layers::l4_rs;
use vantablack_core::ghost::net::vpn::client::{open_to_tun, seal_from_tun, ClientState};
use vantablack_core::ghost::net::vpn::tun::TunDevice;
use vantablack_core::ghost::net::vpn::VpnIngress;
use vantablack_core::ghost::net::{
    build_gtf_frame, frame_shard, parse_flags, parse_packet_counter, unframe,
    BULK_OFFSET_AUTH_TAG_START, BULK_OFFSET_PAYLOAD_START, MIN_FRAME_SIZE, OFFSET_AUTH_TAG_START,
    OFFSET_FLAGS, OFFSET_PAYLOAD_START, OFFSET_SHARD_INDEX,
};
use x25519_dalek::PublicKey;

pub(crate) fn canonicalize_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V6(v6) => {
            let oct = v6.ip().octets();
            if oct[0..10] == [0; 10] && oct[10] == 0xff && oct[11] == 0xff {
                let v4 = std::net::Ipv4Addr::new(oct[12], oct[13], oct[14], oct[15]);
                std::net::SocketAddr::new(std::net::IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        std::net::SocketAddr::V4(_) => addr,
    }
}

/// Resolve either a literal `ip:port` or a DNS `host:port` (preferring IPv4).
pub(crate) fn resolve_socket_addr(raw: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(canonicalize_addr(sa));
    }
    let addrs: Vec<std::net::SocketAddr> = trimmed
        .to_socket_addrs()
        .ok()?
        .map(canonicalize_addr)
        .collect();
    addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first().copied())
}

/// Cached operating regime (defaults to `Fast` / 1-hop) so the packet path
/// never hits `std::env::var` per frame.
static CACHED_REGIME: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub(crate) fn cached_regime() -> vantablack_core::ghost::v2::regime::Regime {
    use vantablack_core::ghost::v2::regime::Regime;
    match CACHED_REGIME.load(Ordering::Relaxed) {
        1 => Regime::Shielded,
        2 => Regime::Ghost,
        3 => Regime::Vantablack,
        _ => Regime::Fast,
    }
}

pub(crate) fn set_cached_regime(regime: vantablack_core::ghost::v2::regime::Regime) {
    use vantablack_core::ghost::v2::regime::Regime;
    let v = match regime {
        Regime::Fast => 0,
        Regime::Shielded => 1,
        Regime::Ghost => 2,
        Regime::Vantablack => 3,
    };
    CACHED_REGIME.store(v, Ordering::Relaxed);
}

use std::ffi::c_void;

extern "C" {
    fn read(fd: i32, buf: *mut c_void, len: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, len: usize) -> isize;
    fn __android_log_print(prio: i32, tag: *const u8, fmt: *const u8, ...) -> i32;
}

macro_rules! alog {
    ($($arg:tt)*) => {
        let msg = format!($($arg)*);
        let tag = b"GhostCore\0";
        let fmt = b"%s\0";
        let mut c_msg = msg.into_bytes();
        c_msg.push(0);
        unsafe {
            __android_log_print(4 /* INFO */, tag.as_ptr(), fmt.as_ptr(), c_msg.as_ptr());
        }
    };
}

pub struct AndroidTun {
    fd: std::sync::atomic::AtomicI32,
    running: Arc<AtomicBool>,
    epoll: std::sync::atomic::AtomicI32,
    wake_fd: std::sync::atomic::AtomicI32,
    registered: std::sync::atomic::AtomicI32,
}

unsafe impl Send for AndroidTun {}
unsafe impl Sync for AndroidTun {}

impl AndroidTun {
    pub fn from_fd(fd: i32) -> Self {
        Self {
            fd: std::sync::atomic::AtomicI32::new(fd),
            running: Arc::new(AtomicBool::new(true)),
            epoll: std::sync::atomic::AtomicI32::new(-1),
            wake_fd: std::sync::atomic::AtomicI32::new(-1),
            registered: std::sync::atomic::AtomicI32::new(-1),
        }
    }

    pub fn fd(&self) -> i32 {
        self.fd.load(Ordering::Acquire)
    }

    pub fn set_fd(&self, fd: i32) {
        self.fd.store(fd, Ordering::Release);
        // The old fd is gone; `read_packet` re-registers lazily.
        self.registered.store(-1, Ordering::Release);
        self.wake();
    }

    /// Break a blocked epoll wait (stop, or a fd swap).
    pub fn wake(&self) {
        let wf = self.wake_fd.load(Ordering::Acquire);
        if wf >= 0 {
            let one: u64 = 1;
            unsafe {
                libc::write(wf, &one as *const u64 as *const c_void, 8);
            }
        }
    }

    /// Non-blocking readiness check so `pump_batch` can drain queued TUN packets without blocking.
    #[cfg(target_os = "android")]
    pub(super) fn has_pending_read(&self) -> bool {
        let fd = self.fd.load(Ordering::Acquire);
        if fd < 0 {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        rc > 0 && (pfd.revents & libc::POLLIN) != 0
    }

    #[cfg(not(target_os = "android"))]
    pub(super) fn has_pending_read(&self) -> bool {
        false
    }
}

impl TunDevice for AndroidTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let fd = self.fd.load(Ordering::Acquire);
        if fd < 0 {
            std::thread::sleep(Duration::from_millis(20));
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        if let Some((ep, wf)) = pump::ensure_epoll(&self.epoll, &self.wake_fd) {
            if self.registered.load(Ordering::Acquire) != fd {
                unsafe {
                    let old = self.registered.load(Ordering::Acquire);
                    if old >= 0 {
                        let _ = libc::epoll_ctl(ep, libc::EPOLL_CTL_DEL, old, std::ptr::null_mut());
                    }
                    let mut ev = libc::epoll_event {
                        events: libc::EPOLLIN as u32,
                        u64: fd as u64,
                    };
                    if libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    self.registered.store(fd, Ordering::Release);
                }
            }
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 2];
            let ready = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 2, 50) };
            if ready == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            if ready < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut tun_ready = false;
            for ev in events.iter().take(ready as usize) {
                if ev.u64 == wf as u64 {
                    // Woken on purpose: consume the counter and report idle.
                    let mut one: u64 = 0;
                    unsafe {
                        libc::read(wf, &mut one as *mut u64 as *mut c_void, 8);
                    }
                    return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                }
                if ev.u64 == fd as u64 {
                    tun_ready = true;
                }
            }
            if !tun_ready {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
        } else {
            // epoll is unavailable: keep the old one-fd poll as the fallback.
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
            if ready == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            if ready < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn write_packet(&self, buf: &[u8]) -> std::io::Result<usize> {
        let fd = self.fd.load(Ordering::Acquire);
        let n = unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            alog!(
                "AndroidTun::write_packet failed (fd={}, len={}): {}",
                fd,
                buf.len(),
                err
            );
            return Err(err);
        }
        Ok(n as usize)
    }

    fn mtu(&self) -> u16 {
        vantablack_core::ghost::net::vpn::TUN_MTU // must match VpnService.Builder.setMtu()
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
        self.wake();
    }

    fn name(&self) -> &str {
        "ggn0"
    }
}

pub type PendingAndroidHs = (
    x25519_dalek::StaticSecret,
    DecapsulationKey512,
    std::time::Instant,
);
pub type RxHsShards = (Vec<Option<Vec<u8>>>, std::time::Instant);

pub struct AndroidCore {
    pub state: Arc<ClientState>,
    pub ingress: Arc<VpnIngress>,
    pub tun: Option<AndroidTun>,
    pub sock: Option<Arc<UdpSocket>>,
    pub hub_addr: Option<std::net::SocketAddr>,
    pub hub_fp: String,
    pub stop: Arc<AtomicBool>,
    pub rx_ctr: Arc<AtomicU32>,
    pub tx_ctr: Arc<AtomicU32>,
    pub rx_bytes: Arc<AtomicU64>,
    pub tx_bytes: Arc<AtomicU64>,
    pub identity: GhostIdentity,
    pub session_key: Mutex<Option<[u8; 32]>>,
    pub session_hash: Mutex<[u8; 4]>,
    pub ratchet: Mutex<Option<vantablack_core::ghost::session::ratchet::SessionRatchet>>,
    pub tx_seq: AtomicU32,
    pub known_peers: Mutex<std::collections::HashMap<std::net::SocketAddr, ([u8; 32], [u8; 4])>>,
    pub bye_sent: AtomicBool,
    pub lan_ip: Mutex<Option<std::net::Ipv4Addr>>,
    pub pinned_hub: Mutex<Option<std::net::SocketAddr>>,
    pub pinned_peers: Mutex<Vec<std::net::SocketAddr>>,
    pub pending_hs: Mutex<std::collections::HashMap<std::net::SocketAddr, PendingAndroidHs>>,
    pub rx_hs_shards: Mutex<std::collections::HashMap<(std::net::SocketAddr, u32), RxHsShards>>,
    pub relay_ratchets: Mutex<
        std::collections::HashMap<
            std::net::SocketAddr,
            vantablack_core::ghost::session::ratchet::SessionRatchet,
        >,
    >,
    pub circuit_id: u64,
    pub multi_hop_logged: AtomicBool,
    /// A6: timestamp of the last path-MTU probe on the live socket.
    pub pmtu_last: Mutex<std::time::Instant>,
    /// A5: make-before-break state. The primary keeps carrying traffic until
    /// a staged candidate is proven, and a failed candidate never disturbs it.
    pub handover: Mutex<vantablack_core::ghost::net::vpn::handover::HandoverLadder>,
    /// A5: the candidate socket while a handover is in flight. It is owned here
    /// so the primary `sock` is untouched until `commitHandover`.
    pub pending_sock: Mutex<Option<Arc<UdpSocket>>>,
    /// A5: set once the candidate delivered a frame before the commit.
    pub handover_validated: AtomicBool,
    /// Optional TCP/443 REALITY front fallback bridge (used on UDP-blocked Wi-Fi).
    pub(super) tcp_bridge: Mutex<Option<tcp_fallback::TcpFrontBridge>>,
    /// Timestamp (ms since epoch) when the last keepalive probe was sent (for RTT).
    pub(super) ka_sent_ms: AtomicU64,
    /// Active non-blocking Ad-Shield DNS forwarding tasks (bounded).
    pub(super) dns_inflight: Arc<std::sync::atomic::AtomicUsize>,
}

impl AndroidCore {
    pub(super) fn is_tcp_bridge_addr(&self, peer: std::net::SocketAddr) -> bool {
        self.tcp_bridge
            .lock()
            .as_ref()
            .map(|b| b.is_alive() && canonicalize_addr(b.local_addr()) == canonicalize_addr(peer))
            .unwrap_or(false)
    }

    fn install_session(&self, key: [u8; 32], sh: [u8; 4]) {
        *self.session_key.lock() = Some(key);
        *self.session_hash.lock() = sh;
        *self.ratchet.lock() =
            Some(vantablack_core::ghost::session::ratchet::SessionRatchet::new(key));
        self.tx_seq.store(0, Ordering::Relaxed);
    }

    fn clear_session(&self) {
        *self.session_key.lock() = None;
        *self.ratchet.lock() = None;
    }

    fn maybe_activate_hub(&mut self, src: std::net::SocketAddr, key: [u8; 32], sh: [u8; 4]) {
        self.known_peers.lock().insert(src, (key, sh));
        self.relay_ratchets.lock().remove(&src);
        let pinned = *self.pinned_hub.lock();
        let should_switch = if let Some(pin) = pinned {
            // An explicitly configured/selected Exit Hub always takes priority over
            // LAN peers so two phones on the same Wi-Fi cannot hijack each other.
            src == pin || src.ip() == pin.ip()
        } else {
            let is_current_hub = self
                .hub_addr
                .map(|h| src == h || src.ip() == h.ip())
                .unwrap_or(false);
            self.hub_addr.is_none()
                || self.session_key.lock().is_none()
                || !pump::is_tunnel_healthy(self)
                || is_current_hub
        };
        if should_switch {
            self.hub_addr = Some(src);
            self.state.rotate_epoch();
            self.state.set_key(key);
            self.state.note_inbound();
            self.install_session(key, sh);
        }
    }
}

unsafe impl Send for AndroidCore {}

impl Drop for AndroidCore {
    fn drop(&mut self) {
        pump::send_goodbye(self);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.tun.as_ref() {
            t.shutdown();
        }
    }
}

static HANDOVER_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_RTT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

mod handover;
mod jni_exports;
mod pump;
mod tcp_fallback;

pub use jni_exports::*;
pub use pump::{drain_batch, drain_once, pump_once};
