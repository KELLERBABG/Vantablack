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

use super::client::{open_to_tun, seal_from_tun, ClientState};
use super::tun::TunDevice;
use super::VpnIngress;
use crate::ghost::layers::l0_identity::GhostIdentity;
use crate::ghost::layers::l1_kem::{
    build_handshake_pdu, build_response_pdu, compute_session_hash, derive_hybrid_master_key,
    generate_kyber_keypair, generate_x25519_keypair, kyber_encapsulate, parse_handshake_pdu,
    parse_response_pdu, DecapsulationKey512, HANDSHAKE_BLOB_LEN, RESPONSE_BLOB_LEN,
};
use crate::ghost::layers::l2_aead::{decrypt_in_place_with_context, NonceDirection};
use crate::ghost::layers::l4_rs;
use crate::ghost::net::{
    build_gtf_frame, frame_shard, parse_flags, parse_packet_counter, unframe,
    BULK_OFFSET_AUTH_TAG_START, BULK_OFFSET_PAYLOAD_START, MIN_FRAME_SIZE, OFFSET_AUTH_TAG_START,
    OFFSET_FLAGS, OFFSET_PAYLOAD_START, OFFSET_SHARD_INDEX,
};
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, MlKem512};
use parking_lot::Mutex;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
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

use std::ffi::c_void;

extern "C" {
    fn read(fd: i32, buf: *mut c_void, len: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, len: usize) -> isize;
    fn __android_log_print(prio: i32, tag: *const u8, fmt: *const u8, ...) -> i32;
}

/// A4 — epoll + eventfd readiness.
///
/// The old path called `poll(fd, 50 ms)` for every packet: a 20 Hz idle wakeup
/// that kept the CPU out of deep sleep and cost a syscall per packet even when
/// the TUN was hot. The TUN fd and an `eventfd` are registered once in an epoll
/// set; the eventfd is the only way to break a blocked wait, which is what
/// `shutdown()` and a `set_fd()` swap need.
#[cfg(target_os = "android")]
fn ensure_epoll(
    epoll: &std::sync::atomic::AtomicI32,
    wake_fd: &std::sync::atomic::AtomicI32,
) -> Option<(i32, i32)> {
    let ep = epoll.load(Ordering::Acquire);
    if ep >= 0 {
        return Some((ep, wake_fd.load(Ordering::Acquire)));
    }
    unsafe {
        let ep = libc::epoll_create1(libc::EPOLL_CLOEXEC);
        if ep < 0 {
            return None;
        }
        let wf = libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC);
        if wf < 0 {
            libc::close(ep);
            return None;
        }
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: wf as u64,
        };
        if libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, wf, &mut ev) < 0 {
            libc::close(wf);
            libc::close(ep);
            return None;
        }
        epoll.store(ep, Ordering::Release);
        wake_fd.store(wf, Ordering::Release);
        Some((ep, wf))
    }
}

/// A4 — batching syscalls (bionic, API 21+).
///
/// `libc` supplies the real `mmsghdr`/`sockaddr_in` layouts, which differ
/// between 32-bit and 64-bit Android; hand-rolled structs would be one ABI typo
/// away from corrupting the receive path.
mod batch {
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::unix::io::AsRawFd;

    pub const BUF_LEN: usize = 2048;

    /// Up to `max` datagrams in one syscall. Returns `(slot, len, src)`.
    /// Falls back to one `recv_from` when `recvmmsg` is unavailable.
    pub fn recv_many(
        sock: &UdpSocket,
        bufs: &mut [[u8; BUF_LEN]],
        max: usize,
    ) -> Vec<(usize, usize, SocketAddr)> {
        let max = max.min(bufs.len());
        if max == 0 {
            return Vec::new();
        }
        let mut iovs: Vec<libc::iovec> = bufs[..max]
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut c_void,
                iov_len: b.len(),
            })
            .collect();
        let mut names: Vec<libc::sockaddr_storage> =
            (0..max).map(|_| unsafe { std::mem::zeroed() }).collect();
        let mut hdrs: Vec<libc::mmsghdr> = (0..max)
            .map(|i| unsafe {
                let mut h: libc::mmsghdr = std::mem::zeroed();
                h.msg_hdr.msg_name = &mut names[i] as *mut libc::sockaddr_storage as *mut c_void;
                h.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                h.msg_hdr.msg_iov = &mut iovs[i];
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();
        let got = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                hdrs.as_mut_ptr(),
                max as u32,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if got <= 0 {
            let err = std::io::Error::last_os_error();
            if got < 0
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
            {
                return Vec::new();
            }
            // ENOSYS on an old kernel or EINVAL on a broken libc: keep the
            // single-frame path as the fallback.
            let mut single = [0u8; BUF_LEN];
            return match sock.recv_from(&mut single) {
                Ok((n, src)) => {
                    let n = n.min(BUF_LEN);
                    bufs[0][..n].copy_from_slice(&single[..n]);
                    vec![(0, n, src)]
                }
                Err(_) => Vec::new(),
            };
        }
        let mut out = Vec::with_capacity(got as usize);
        for i in 0..got as usize {
            let len = hdrs[i].msg_len as usize;
            if len == 0 || len > BUF_LEN {
                continue;
            }
            let family = names[i].ss_family as i32;
            if family == libc::AF_INET {
                let sin = unsafe {
                    &*(&names[i] as *const libc::sockaddr_storage as *const libc::sockaddr_in)
                };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                out.push((
                    i,
                    len,
                    SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sin.sin_port))),
                ));
            } else if family == libc::AF_INET6 {
                // Android DatagramChannel.open() is a dual-stack AF_INET6 socket,
                // so IPv4 peers arrive as IPv4-mapped ::ffff:a.b.c.d addresses
                // which `canonicalize_addr` in `handle_downlink` normalizes to V4.
                let sin6 = unsafe {
                    &*(&names[i] as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
                };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                out.push((
                    i,
                    len,
                    SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        u16::from_be(sin6.sin6_port),
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    )),
                ));
            }
        }
        out
    }

    /// All `frames` in one `sendmmsg`. Returns how many the kernel accepted.
    pub fn send_many(sock: &UdpSocket, frames: &[(Vec<u8>, SocketAddr)]) -> usize {
        if frames.is_empty() {
            return 0;
        }
        let mut iovs: Vec<libc::iovec> = frames
            .iter()
            .map(|(f, _)| libc::iovec {
                iov_base: f.as_ptr() as *mut c_void,
                iov_len: f.len(),
            })
            .collect();
        let mut names: Vec<(libc::sockaddr_storage, libc::socklen_t)> = frames
            .iter()
            .map(|(_, a)| {
                let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let slen = match a {
                    SocketAddr::V4(v4) => {
                        let sin = unsafe {
                            &mut *(&mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                        };
                        sin.sin_family = libc::AF_INET as u16;
                        sin.sin_port = v4.port().to_be();
                        sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                    }
                    SocketAddr::V6(v6) => {
                        let sin6 = unsafe {
                            &mut *(&mut ss as *mut libc::sockaddr_storage
                                as *mut libc::sockaddr_in6)
                        };
                        sin6.sin6_family = libc::AF_INET6 as u16;
                        sin6.sin6_port = v6.port().to_be();
                        sin6.sin6_flowinfo = v6.flowinfo();
                        sin6.sin6_addr.s6_addr = v6.ip().octets();
                        sin6.sin6_scope_id = v6.scope_id();
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
                    }
                };
                (ss, slen)
            })
            .collect();
        let mut hdrs: Vec<libc::mmsghdr> = (0..frames.len())
            .map(|i| unsafe {
                let mut h: libc::mmsghdr = std::mem::zeroed();
                h.msg_hdr.msg_name = &mut names[i].0 as *mut libc::sockaddr_storage as *mut c_void;
                h.msg_hdr.msg_namelen = names[i].1;
                h.msg_hdr.msg_iov = &mut iovs[i];
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();
        let sent =
            unsafe { libc::sendmmsg(sock.as_raw_fd(), hdrs.as_mut_ptr(), frames.len() as u32, 0) };
        if sent <= 0 {
            // Old libc or a transient error: fall back to one send per frame.
            return frames
                .iter()
                .filter(|(f, a)| sock.send_to(f, a).is_ok())
                .count();
        }
        sent as usize
    }
}

/// A4 — Android Dynamic Performance Framework hint (API 33+), best effort.
///
/// ADPF wants the actual work duration per pump iteration so the platform can
/// raise the CPU frequency ahead of a burst instead of after it. The symbols are
/// looked up at runtime: a device below API 33 has no `libandroid` session API,
/// and that must not break the pump.
mod adpf {
    use std::ffi::{c_char, c_void, CString};
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::OnceLock;

    static SESSION: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

    type GetManager = unsafe extern "C" fn() -> *mut c_void;
    type CreateSession = unsafe extern "C" fn(*mut c_void, *const i32, usize) -> *mut c_void;
    type ReportWork = unsafe extern "C" fn(*mut c_void, i64) -> i32;

    struct Api {
        manager: *mut c_void,
        create: CreateSession,
        report: ReportWork,
    }
    unsafe impl Send for Api {}
    unsafe impl Sync for Api {}

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let name = CString::new("libandroid.so").ok()?;
            let lib = libc::dlopen(name.as_ptr(), libc::RTLD_NOW);
            if lib.is_null() {
                return None;
            }
            let get_manager: GetManager = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_getManager\0".as_ptr() as *const c_char,
            ));
            let create: CreateSession = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_createSession\0".as_ptr() as *const c_char,
            ));
            let report: ReportWork = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_reportActualWorkDuration\0".as_ptr() as *const c_char,
            ));
            let manager = get_manager();
            if manager.is_null() {
                return None;
            }
            Some(Api {
                manager,
                create,
                report,
            })
        })
        .as_ref()
    }

    /// Bind the current thread to a hint session, once.
    pub fn attach() {
        if !SESSION.load(Ordering::Acquire).is_null() {
            return;
        }
        let Some(api) = api() else { return };
        let tid = unsafe { libc::gettid() };
        unsafe {
            let session = (api.create)(api.manager, &tid as *const i32, 1);
            if !session.is_null() {
                SESSION.store(session, Ordering::Release);
            }
        }
    }

    /// Report how long the last pump iteration took.
    pub fn report(nanos: i64) {
        let session = SESSION.load(Ordering::Acquire);
        if session.is_null() || nanos <= 0 {
            return;
        }
        if let Some(api) = api() {
            unsafe {
                (api.report)(session, nanos);
            }
        }
    }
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
}

impl TunDevice for AndroidTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let fd = self.fd.load(Ordering::Acquire);
        if fd < 0 {
            std::thread::sleep(Duration::from_millis(20));
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        if let Some((ep, wf)) = ensure_epoll(&self.epoll, &self.wake_fd) {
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
        crate::ghost::net::vpn::TUN_MTU // must match VpnService.Builder.setMtu()
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
        self.wake();
    }

    fn name(&self) -> &str {
        "ggn0"
    }
}

const MAGIC: &[u8; 5] = crate::ghost::net::vpn::hub::VPN_PAYLOAD_MAGIC;

/// Data-path frame counter (see `receiver_open`).
static RX_FRAMES: AtomicU64 = AtomicU64::new(0);
const RX_LOG_EVERY: u64 = 4096;
const GHOST_BYE_MAGIC: &[u8] = crate::ghost::net::vpn::hub::GHOST_BYE_MAGIC;
const GHOST_PEX_MAGIC: &[u8] = b"GHOST_PEX_____";
const GHOST_KA_MAGIC: &[u8] = b"KA";
const GHOST_KP_MAGIC: &[u8] = b"KP";

fn control_frame(
    key: &[u8; 32],
    sh: [u8; 4],
    epoch: u64,
    ctr: u64,
    dir: NonceDirection,
    payload: &[u8],
) -> Vec<u8> {
    let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(payload);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }
    let nonce = crate::ghost::layers::l2_aead::random_xnonce();
    let _ =
        crate::ghost::layers::l2_aead::xchacha_seal_in_place(key, &nonce, epoch, dir, &mut framed);
    let tag: [u8; 16] = framed[framed.len() - 16..].try_into().unwrap();
    let shard = frame_shard(&framed);
    let meta = crate::ghost::net::GtfV2Header {
        session_hash: sh,
        counter: ctr,
        shard_index: 0,
        epoch,
        nonce,
        bulk: true,
        flags: crate::ghost::net::FLAG_TUNNEL,
        tail: [0u8; crate::ghost::net::JITTER_MAX],
    };
    let compact = std::env::var(crate::ghost::v2::regime::REGIME_ENV)
        .ok()
        .and_then(|r| crate::ghost::v2::regime::Regime::parse(&r))
        .map(|r| !r.timing_hardened())
        .unwrap_or(false);
    if compact {
        crate::ghost::net::try_build_gtf_v2_compact_frame(&meta, &shard, &tag).unwrap_or_default()
    } else {
        crate::ghost::net::try_build_gtf_v2_frame(&meta, &shard, &tag).unwrap_or_default()
    }
}

fn tunnel_frame(
    key: &[u8; 32],
    sh: [u8; 4],
    epoch: u64,
    ctr: u64,
    dir: NonceDirection,
    wire: &[u8],
) -> Vec<u8> {
    let mut payload = MAGIC.to_vec();
    payload.extend_from_slice(wire);
    let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&payload);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }
    let nonce = crate::ghost::layers::l2_aead::random_xnonce();
    let _ =
        crate::ghost::layers::l2_aead::xchacha_seal_in_place(key, &nonce, epoch, dir, &mut framed);
    let tag: [u8; 16] = framed[framed.len() - 16..].try_into().unwrap();
    let shard = frame_shard(&framed);
    let meta = crate::ghost::net::GtfV2Header {
        session_hash: sh,
        counter: ctr,
        shard_index: 0,
        epoch,
        nonce,
        bulk: true,
        flags: crate::ghost::net::FLAG_TUNNEL,
        tail: [0u8; crate::ghost::net::JITTER_MAX],
    };
    let compact = std::env::var(crate::ghost::v2::regime::REGIME_ENV)
        .ok()
        .and_then(|r| crate::ghost::v2::regime::Regime::parse(&r))
        .map(|r| !r.timing_hardened())
        .unwrap_or(false);
    if compact {
        crate::ghost::net::try_build_gtf_v2_compact_frame(&meta, &shard, &tag).unwrap_or_default()
    } else {
        crate::ghost::net::try_build_gtf_v2_frame(&meta, &shard, &tag).unwrap_or_default()
    }
}

fn receiver_open(
    frame: &[u8],
    amt: usize,
    ratchet_lock: &Mutex<Option<crate::ghost::session::ratchet::SessionRatchet>>,
    key: &[u8; 32],
    sh: [u8; 4],
    ctr: u32,
) -> Option<Vec<u8>> {
    if let Some(h) = crate::ghost::net::parse_gtf_v2_header(&frame[..amt]) {
        let tag_start = if h.bulk {
            amt.saturating_sub(16)
        } else {
            crate::ghost::net::V2_OFFSET_AUTH_TAG_START
        };
        if tag_start > crate::ghost::net::V2_OFFSET_PAYLOAD_START {
            let shard_bytes = &frame[crate::ghost::net::V2_OFFSET_PAYLOAD_START..tag_start];
            if let Some(msg) = unframe(shard_bytes) {
                let aad: &[u8] = if h.bulk { &[] } else { &h.tail };
                let mut ratchet_guard = ratchet_lock.lock();
                if let Some(ratchet) = ratchet_guard.as_mut() {
                    for dir in [
                        NonceDirection::ResponderToInitiator,
                        NonceDirection::InitiatorToResponder,
                    ] {
                        let plan = ratchet.plan_open(h.epoch, dir, h.counter);
                        let open_key = match &plan {
                            crate::ghost::session::ratchet::OpenPlan::Forward { key, .. } => *key,
                            crate::ghost::session::ratchet::OpenPlan::Cached { key, .. } => *key,
                            crate::ghost::session::ratchet::OpenPlan::Refused => continue,
                        };
                        let mut trial = msg.clone();
                        if crate::ghost::layers::l2_aead::xchacha_open_with_aad(
                            &open_key, &h.nonce, h.epoch, dir, &mut trial, aad,
                        )
                        .is_ok()
                        {
                            ratchet.commit_open(h.epoch, dir, plan);
                            if trial.len() >= 2 {
                                let n = u16::from_be_bytes([trial[0], trial[1]]) as usize;
                                if let Some(payload) = trial.get(2..2 + n) {
                                    if payload.len() > MAGIC.len()
                                        && &payload[..MAGIC.len()] == MAGIC.as_slice()
                                    {
                                        return Some(payload[MAGIC.len()..].to_vec());
                                    } else if payload.starts_with(
                                        crate::ghost::net::vpn::relay_hop::VPN_RET_MAGIC,
                                    ) {
                                        return Some(payload.to_vec());
                                    } else if payload.starts_with(GHOST_BYE_MAGIC) {
                                        return Some(GHOST_BYE_MAGIC.to_vec());
                                    } else if payload.starts_with(GHOST_PEX_MAGIC) {
                                        return Some(payload.to_vec());
                                    } else if payload == GHOST_KA_MAGIC || payload == GHOST_KP_MAGIC
                                    {
                                        return Some(payload.to_vec());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let pe = BULK_OFFSET_AUTH_TAG_START.min(amt);
    if pe <= BULK_OFFSET_PAYLOAD_START {
        return None;
    }
    let b = &frame[BULK_OFFSET_PAYLOAD_START..pe];
    if b.len() < 2 {
        return None;
    }
    let l = u16::from_be_bytes([b[0], b[1]]) as usize;
    if l == 0 || 2 + l > b.len() {
        return None;
    }
    let msg = b[2..2 + l].to_vec();
    let mut decrypted = None;
    for dir in [
        NonceDirection::ResponderToInitiator,
        NonceDirection::InitiatorToResponder,
    ] {
        let mut trial = msg.clone();
        if decrypt_in_place_with_context(key, ctr, &sh, dir, &mut trial).is_ok() {
            decrypted = Some(trial);
            break;
        }
    }
    let Some(decrypted_msg) = decrypted else {
        alog!(
            "receiver_open: GTF v1 decrypt failed (ctr={}, amt={})",
            ctr,
            amt
        );
        return None;
    };
    if decrypted_msg.len() < 2 {
        return None;
    }
    let n = u16::from_be_bytes([decrypted_msg[0], decrypted_msg[1]]) as usize;
    let payload = decrypted_msg.get(2..2 + n)?;
    if payload.len() > MAGIC.len() && &payload[..MAGIC.len()] == MAGIC.as_slice() {
        // No per-packet logcat line here: at the measured 75 Mbps
        // this path decrypts ~6 500 frames per second, and a log
        // line each starved logd on the device. Count them and
        // report periodically instead; failures still log above.
        let frames = RX_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
        if frames % RX_LOG_EVERY == 0 {
            alog!(
                "receiver_open: {} tunnel frames decrypted (last wire_len={})",
                frames,
                payload.len() - MAGIC.len()
            );
        }
        Some(payload[MAGIC.len()..].to_vec())
    } else if payload.starts_with(crate::ghost::net::vpn::relay_hop::VPN_RET_MAGIC) {
        Some(payload.to_vec())
    } else if payload.starts_with(GHOST_BYE_MAGIC) {
        Some(GHOST_BYE_MAGIC.to_vec())
    } else if payload.starts_with(GHOST_PEX_MAGIC) {
        Some(payload.to_vec())
    } else if payload == GHOST_KA_MAGIC || payload == GHOST_KP_MAGIC {
        Some(payload.to_vec())
    } else {
        alog!("receiver_open: bad magic prefix in decrypted payload");
        None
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
    pub ratchet: Mutex<Option<crate::ghost::session::ratchet::SessionRatchet>>,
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
            crate::ghost::session::ratchet::SessionRatchet,
        >,
    >,
    pub circuit_id: u64,
    pub multi_hop_logged: AtomicBool,
    /// A6: timestamp of the last path-MTU probe on the live socket.
    pub pmtu_last: Mutex<std::time::Instant>,
    /// A5: make-before-break state. The primary keeps carrying traffic until
    /// a staged candidate is proven, and a failed candidate never disturbs it.
    pub handover: Mutex<crate::ghost::net::vpn::handover::HandoverLadder>,
    /// A5: the candidate socket while a handover is in flight. It is owned here
    /// so the primary `sock` is untouched until `commitHandover`.
    pub pending_sock: Mutex<Option<Arc<UdpSocket>>>,
    /// A5: set once the candidate delivered a frame before the commit.
    pub handover_validated: AtomicBool,
}

impl AndroidCore {
    fn install_session(&self, key: [u8; 32], sh: [u8; 4]) {
        *self.session_key.lock() = Some(key);
        *self.session_hash.lock() = sh;
        *self.ratchet.lock() = Some(crate::ghost::session::ratchet::SessionRatchet::new(key));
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
                || !is_tunnel_healthy(self)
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

fn send_goodbye(core: &AndroidCore) {
    if core.bye_sent.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(sock) = core.sock.as_ref() else {
        return;
    };
    let mut targets: Vec<(std::net::SocketAddr, [u8; 32], [u8; 4])> = core
        .known_peers
        .lock()
        .iter()
        .map(|(&addr, &(k, sh))| (addr, k, sh))
        .collect();
    if let (Some(hub), Some(k)) = (core.hub_addr, *core.session_key.lock()) {
        let sh = *core.session_hash.lock();
        if !targets.iter().any(|(a, _, _)| *a == hub) {
            targets.push((hub, k, sh));
        }
    }
    for (peer, key, sh) in targets {
        for _ in 0..2 {
            let ctr = core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64;
            let frame = tunnel_frame(
                &key,
                sh,
                0,
                ctr,
                NonceDirection::InitiatorToResponder,
                GHOST_BYE_MAGIC,
            );
            let _ = sock.send_to(&frame, peer).or_else(|_| sock.send(&frame));
        }
        alog!("send_goodbye: sent GHOST_BYE to peer {:?}", peer);
    }
}

fn perform_handshake(
    sock: &UdpSocket,
    hub_addr: std::net::SocketAddr,
    identity: &GhostIdentity,
) -> Option<([u8; 32], [u8; 4])> {
    let hub_addr = canonicalize_addr(hub_addr);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));

    for _attempt in 0..4 {
        let (xs, xp) = generate_x25519_keypair();
        let (kp, ks) = generate_kyber_keypair();
        let pdu = build_handshake_pdu(
            &identity.public_key_bytes(),
            |d| identity.sign(d).to_bytes(),
            &xp,
            &kp,
        );
        let mut c = pdu;
        let raw = l4_rs::encode(&mut c);
        let tag = [0u8; 16];
        for i in 0..3 {
            let framed = frame_shard(&raw[i]);
            let gtf = build_gtf_frame([0, 0, 0, 0], 0, i as u8, &framed, &tag, false);
            let _ = sock.send_to(&gtf, hub_addr).or_else(|_| sock.send(&gtf));
        }

        let mut shards: Vec<Option<Vec<u8>>> = vec![None; 3];
        let mut buf = vec![0u8; 2048];
        let start = std::time::Instant::now();

        while start.elapsed() < Duration::from_millis(1000) {
            if let Ok((amt, _src)) = sock
                .recv_from(&mut buf)
                .or_else(|_| sock.recv(&mut buf).map(|n| (n, hub_addr)))
            {
                if amt >= MIN_FRAME_SIZE {
                    let ctr = parse_packet_counter(&buf[..amt]);
                    if ctr == 1 {
                        let si = buf[OFFSET_SHARD_INDEX] as usize;
                        if si < 3 {
                            let is_bulk = buf[OFFSET_FLAGS] & 0x01 != 0;
                            let pe = if is_bulk {
                                BULK_OFFSET_AUTH_TAG_START.min(amt)
                            } else {
                                OFFSET_AUTH_TAG_START.min(amt)
                            };
                            let ps = if is_bulk {
                                BULK_OFFSET_PAYLOAD_START
                            } else {
                                OFFSET_PAYLOAD_START
                            };
                            if pe > ps {
                                if let Some(sd) = unframe(&buf[ps..pe]) {
                                    shards[si] = Some(sd);
                                }
                            }
                        }
                    }
                }
            }

            if shards.iter().filter(|s| s.is_some()).count() >= 2 {
                let m = shards
                    .iter()
                    .filter_map(|x| x.as_ref().map(|v| v.len()))
                    .max()
                    .unwrap_or(0);
                for ref mut v in shards.iter_mut().flatten() {
                    while v.len() < m {
                        v.push(0);
                    }
                }
                let mut w: Vec<_> = (0..3)
                    .map(|i| shards.get(i).and_then(|x| x.clone()))
                    .collect();
                if l4_rs::reconstruct(&mut w).is_ok() {
                    if let (Some(a), Some(b)) = (w[0].as_ref(), w[1].as_ref()) {
                        let resp_data = [a.as_slice(), b.as_slice()].concat();
                        if resp_data.len() >= RESPONSE_BLOB_LEN
                            && resp_data.starts_with(b"GHOST_RESPONSE__")
                        {
                            let mut rd = resp_data;
                            rd.truncate(RESPONSE_BLOB_LEN);
                            if let Some(resp) = parse_response_pdu(&rd) {
                                let ct = Ciphertext::<MlKem512>::from(resp.kyber_ct);
                                let ky_ss = ks.decapsulate(&ct);
                                let xs = xs.diffie_hellman(&PublicKey::from(resp.x25519_pub));
                                let d = derive_hybrid_master_key(xs.as_bytes(), ky_ss.as_slice());
                                let sh = compute_session_hash(&d);
                                let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                                return Some((d, sh));
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    None
}

fn detect_local_lan_subnets() -> (Vec<[u8; 3]>, std::collections::HashSet<std::net::Ipv4Addr>) {
    let mut subnets: Vec<[u8; 3]> = Vec::new();
    let mut local_ips: std::collections::HashSet<std::net::Ipv4Addr> =
        std::collections::HashSet::new();

    if let Ok(temp_sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        for third in 0..=254u8 {
            let target = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, third, 1)),
                80,
            );
            if temp_sock.connect(target).is_ok() {
                if let Ok(la) = temp_sock.local_addr() {
                    if let std::net::IpAddr::V4(v4) = la.ip() {
                        local_ips.insert(v4);
                        let vo = v4.octets();
                        if [vo[0], vo[1], vo[2]] == [192, 168, third] {
                            let sn = [192, 168, third];
                            if !subnets.contains(&sn) {
                                subnets.push(sn);
                            }
                        }
                    }
                }
            }
        }
        let extra_prefixes: &[[u8; 3]] = &[
            [10, 0, 0],
            [10, 0, 1],
            [10, 1, 0],
            [10, 1, 1],
            [10, 10, 10],
            [172, 20, 10],
            [172, 16, 0],
            [172, 16, 1],
        ];
        for p in extra_prefixes {
            let target = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(p[0], p[1], p[2], 1)),
                80,
            );
            if temp_sock.connect(target).is_ok() {
                if let Ok(la) = temp_sock.local_addr() {
                    if let std::net::IpAddr::V4(v4) = la.ip() {
                        local_ips.insert(v4);
                        let vo = v4.octets();
                        if [vo[0], vo[1], vo[2]] == *p && !subnets.contains(p) {
                            subnets.push(*p);
                        }
                    }
                }
            }
        }
    }

    (subnets, local_ips)
}

fn perform_lan_discovery(
    sock: &UdpSocket,
    identity: &GhostIdentity,
) -> Vec<(std::net::SocketAddr, [u8; 32], [u8; 4])> {
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));

    let xs = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let xp = x25519_dalek::PublicKey::from(&xs);
    let (kp, ks) = generate_kyber_keypair();
    let pdu = build_handshake_pdu(
        &identity.public_key_bytes(),
        |d| identity.sign(d).to_bytes(),
        &xp,
        &kp,
    );
    let mut c = pdu;
    let raw = l4_rs::encode(&mut c);
    let tag = [0u8; 16];

    let (subnets, local_ips) = detect_local_lan_subnets();
    alog!(
        "perform_lan_discovery: detected LAN subnets {:?}, local IPs {:?}",
        subnets,
        local_ips
    );

    let mut broadcast_targets: Vec<std::net::SocketAddr> = vec![
        "255.255.255.255:55225".parse().unwrap(),
        "255.255.255.255:2270".parse().unwrap(),
    ];
    for sn in &subnets {
        if let Ok(sa) = format!("{}.{}.{}.255:55225", sn[0], sn[1], sn[2]).parse() {
            broadcast_targets.push(sa);
        }
        if let Ok(sa) = format!("{}.{}.{}.255:2270", sn[0], sn[1], sn[2]).parse() {
            broadcast_targets.push(sa);
        }
    }

    let pk_bytes = identity.public_key_bytes();
    let mut beacon_buf = vec![0u8; 112];
    beacon_buf[0..16].copy_from_slice(b"GHOST_BEACON_V1\0");
    beacon_buf[16..48].copy_from_slice(&pk_bytes);
    let sig_bytes = identity.sign(&beacon_buf[16..48]).to_bytes();
    beacon_buf[48..112].copy_from_slice(&sig_bytes);

    for target in &broadcast_targets {
        let _ = sock.send_to(&beacon_buf, *target);
    }

    for sn in &subnets {
        for host in 1..=254 {
            let target_ip = std::net::Ipv4Addr::new(sn[0], sn[1], sn[2], host);
            if local_ips.contains(&target_ip) {
                continue;
            }
            if host % 16 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let target_sa: std::net::SocketAddr =
                std::net::SocketAddr::new(std::net::IpAddr::V4(target_ip), 55225);
            for i in 0..3 {
                let framed = frame_shard(&raw[i]);
                let gtf = build_gtf_frame([0, 0, 0, 0], 0, i as u8, &framed, &tag, false);
                let _ = sock.send_to(&gtf, target_sa);
            }
        }
    }

    let mut discovered = Vec::new();
    let mut peer_shards: std::collections::HashMap<std::net::SocketAddr, Vec<Option<Vec<u8>>>> =
        std::collections::HashMap::new();
    let mut buf = vec![0u8; 2048];
    let start = std::time::Instant::now();

    while start.elapsed() < Duration::from_millis(2000) {
        if let Ok((amt, raw_src)) = sock.recv_from(&mut buf) {
            let src = canonicalize_addr(raw_src);
            if amt >= MIN_FRAME_SIZE {
                let ctr = parse_packet_counter(&buf[..amt]);
                if ctr == 1 {
                    let si = buf[OFFSET_SHARD_INDEX] as usize;
                    if si < 3 {
                        let is_bulk = buf[OFFSET_FLAGS] & 0x01 != 0;
                        let pe = if is_bulk {
                            BULK_OFFSET_AUTH_TAG_START.min(amt)
                        } else {
                            OFFSET_AUTH_TAG_START.min(amt)
                        };
                        let ps = if is_bulk {
                            BULK_OFFSET_PAYLOAD_START
                        } else {
                            OFFSET_PAYLOAD_START
                        };
                        if pe > ps {
                            if let Some(sd) = unframe(&buf[ps..pe]) {
                                let entry = peer_shards.entry(src).or_insert_with(|| vec![None; 3]);
                                entry[si] = Some(sd);
                            }
                        }
                    }
                }
            }
        }

        let mut completed_peers = Vec::new();
        for (&src, shards) in peer_shards.iter_mut() {
            if shards.iter().filter(|s| s.is_some()).count() >= 2 {
                completed_peers.push(src);
            }
        }

        for src in completed_peers {
            if let Some(mut shards) = peer_shards.remove(&src) {
                let m = shards
                    .iter()
                    .filter_map(|x| x.as_ref().map(|v| v.len()))
                    .max()
                    .unwrap_or(0);
                for ref mut v in shards.iter_mut().flatten() {
                    while v.len() < m {
                        v.push(0);
                    }
                }
                let mut w: Vec<_> = (0..3)
                    .map(|i| shards.get(i).and_then(|x| x.clone()))
                    .collect();
                if l4_rs::reconstruct(&mut w).is_ok() {
                    if let (Some(a), Some(b)) = (w[0].as_ref(), w[1].as_ref()) {
                        let resp_data = [a.as_slice(), b.as_slice()].concat();
                        if resp_data.len() >= RESPONSE_BLOB_LEN
                            && resp_data.starts_with(b"GHOST_RESPONSE__")
                        {
                            let mut rd = resp_data;
                            rd.truncate(RESPONSE_BLOB_LEN);
                            if let Some(resp) = parse_response_pdu(&rd) {
                                let ct = Ciphertext::<MlKem512>::from(resp.kyber_ct);
                                let ky_ss = ks.decapsulate(&ct);
                                let xs = xs.diffie_hellman(&PublicKey::from(resp.x25519_pub));
                                let d = derive_hybrid_master_key(xs.as_bytes(), ky_ss.as_slice());
                                let sh = compute_session_hash(&d);
                                discovered.push((src, d, sh));
                            }
                        }
                    }
                }
            }
        }

        if !discovered.is_empty() && start.elapsed() > Duration::from_millis(800) {
            break;
        }
    }

    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    discovered
}

const LAN_SWEEP_KEY_ADDR: std::net::SocketAddr = std::net::SocketAddr::V4(
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
);

fn initiate_nonblocking_handshake(
    core: &AndroidCore,
    sock: &UdpSocket,
    peer: std::net::SocketAddr,
) -> bool {
    let peer = canonicalize_addr(peer);
    if let std::net::IpAddr::V4(v4) = peer.ip() {
        if v4.is_loopback() || v4.is_unspecified() {
            return false;
        }
        if *core.lan_ip.lock() == Some(v4) {
            return false;
        }
    }
    let healthy = is_tunnel_healthy(core);
    if core.hub_addr == Some(peer) && healthy {
        return false;
    }
    if core
        .known_peers
        .lock()
        .keys()
        .any(|k| *k == peer || k.ip() == peer.ip())
        && healthy
    {
        return false;
    }
    {
        let mut ph = core.pending_hs.lock();
        ph.retain(|k, (_, _, ts)| {
            *k == LAN_SWEEP_KEY_ADDR || ts.elapsed() < Duration::from_secs(20)
        });
        if let Some((_, _, ts)) = ph.get(&peer) {
            if ts.elapsed() < Duration::from_secs(4) {
                return false;
            }
        }
        let xs = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let xp = x25519_dalek::PublicKey::from(&xs);
        let (kp, ks) = generate_kyber_keypair();
        let pdu = build_handshake_pdu(
            &core.identity.public_key_bytes(),
            |d| core.identity.sign(d).to_bytes(),
            &xp,
            &kp,
        );
        let mut c = pdu;
        let raw = l4_rs::encode(&mut c);
        let tag = [0u8; 16];
        ph.insert(peer, (xs, ks, std::time::Instant::now()));
        drop(ph);
        for i in 0..3 {
            let framed = frame_shard(&raw[i]);
            let gtf = build_gtf_frame([0, 0, 0, 0], 0, i as u8, &framed, &tag, false);
            let _ = sock.send_to(&gtf, peer);
        }
    }
    true
}

fn send_lan_sweep_nonblocking(core: &AndroidCore, sock: &UdpSocket) -> usize {
    let (mut subnets, mut local_ips) = detect_local_lan_subnets();
    if let Some(v4) = *core.lan_ip.lock() {
        local_ips.insert(v4);
        let oct = v4.octets();
        let is_tun = oct[0] == 10 && oct[1] == 66 && oct[2] == 0;
        if !v4.is_loopback() && !is_tun {
            let sn = [oct[0], oct[1], oct[2]];
            if !subnets.contains(&sn) {
                subnets.insert(0, sn);
            }
        }
    }
    alog!(
        "send_lan_sweep_nonblocking: subnets={:?}, local_ips={:?}",
        subnets,
        local_ips
    );

    let mut broadcast_targets: Vec<std::net::SocketAddr> = vec![
        "255.255.255.255:55225".parse().unwrap(),
        "255.255.255.255:2270".parse().unwrap(),
    ];
    for sn in &subnets {
        if let Ok(sa) = format!("{}.{}.{}.255:55225", sn[0], sn[1], sn[2]).parse() {
            broadcast_targets.push(sa);
        }
        if let Ok(sa) = format!("{}.{}.{}.255:2270", sn[0], sn[1], sn[2]).parse() {
            broadcast_targets.push(sa);
        }
    }

    let pk_bytes = core.identity.public_key_bytes();
    let mut beacon_buf = vec![0u8; 112];
    beacon_buf[0..16].copy_from_slice(b"GHOST_BEACON_V1\0");
    beacon_buf[16..48].copy_from_slice(&pk_bytes);
    let sig_bytes = core.identity.sign(&beacon_buf[16..48]).to_bytes();
    beacon_buf[48..112].copy_from_slice(&sig_bytes);
    for target in &broadcast_targets {
        let _ = sock.send_to(&beacon_buf, *target);
    }

    if subnets.is_empty() {
        return 0;
    }

    let xs = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let xp = x25519_dalek::PublicKey::from(&xs);
    let (kp, ks) = generate_kyber_keypair();
    let pdu = build_handshake_pdu(
        &core.identity.public_key_bytes(),
        |d| core.identity.sign(d).to_bytes(),
        &xp,
        &kp,
    );
    let mut c = pdu;
    let raw = l4_rs::encode(&mut c);
    let tag = [0u8; 16];
    core.pending_hs
        .lock()
        .insert(LAN_SWEEP_KEY_ADDR, (xs, ks, std::time::Instant::now()));

    let known_ips: std::collections::HashSet<std::net::IpAddr> = {
        let mut s: std::collections::HashSet<std::net::IpAddr> =
            core.known_peers.lock().keys().map(|a| a.ip()).collect();
        if let Some(h) = core.hub_addr {
            s.insert(h.ip());
        }
        s
    };

    let mut probed = 0usize;
    for sn in &subnets {
        for host in 1..=254u8 {
            let target_ip = std::net::Ipv4Addr::new(sn[0], sn[1], sn[2], host);
            if local_ips.contains(&target_ip)
                || known_ips.contains(&std::net::IpAddr::V4(target_ip))
            {
                continue;
            }
            if host % 16 == 0 {
                std::thread::sleep(Duration::from_millis(4));
            }
            let target_sa = std::net::SocketAddr::new(std::net::IpAddr::V4(target_ip), 55225);
            for i in 0..3 {
                let framed = frame_shard(&raw[i]);
                let gtf = build_gtf_frame([0, 0, 0, 0], 0, i as u8, &framed, &tag, false);
                let _ = sock.send_to(&gtf, target_sa);
            }
            probed += 1;
        }
    }
    probed
}

fn handle_pex_payload(core: &AndroidCore, sock: &UdpSocket, payload: &[u8]) {
    let Some(body) = payload.strip_prefix(GHOST_PEX_MAGIC) else {
        return;
    };
    if body.is_empty() {
        return;
    }
    let count = body[0] as usize;
    let mut pos = 1usize;
    for _ in 0..count {
        if pos + 16 > body.len() {
            break;
        }
        pos += 16; // skip 16-byte fp
        let nul = body[pos..].iter().position(|&b| b == 0);
        let addr_end = pos + nul.unwrap_or(body.len() - pos);
        if addr_end > body.len() {
            break;
        }
        let addr_str = String::from_utf8_lossy(&body[pos..addr_end]);
        pos = addr_end + 1;
        if let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() {
            if initiate_nonblocking_handshake(core, sock, addr) {
                alog!(
                    "PEX: learned new peer {:?} — initiated non-blocking handshake",
                    addr
                );
            }
        }
    }
}

fn seal_hub_tunnel_frame(
    core: &AndroidCore,
    session_key: [u8; 32],
    session_hash: [u8; 4],
    wire: &[u8],
) -> Vec<u8> {
    let (epoch, ctr, seal_key) = {
        let mut rg = core.ratchet.lock();
        if let Some(r) = rg.as_mut() {
            let (c, k) = r.advance_seal(NonceDirection::InitiatorToResponder);
            (r.epoch(), c, k)
        } else {
            (
                0,
                core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64,
                session_key,
            )
        }
    };
    let frame = tunnel_frame(
        &seal_key,
        session_hash,
        epoch,
        ctr,
        NonceDirection::InitiatorToResponder,
        wire,
    );
    core.tx_ctr.fetch_add(1, Ordering::Relaxed);
    core.tx_bytes
        .fetch_add(frame.len() as u64, Ordering::Relaxed);
    frame
}

pub fn pump_once(core: &mut AndroidCore, buf: &mut [u8]) {
    let Some(tun) = core.tun.as_mut() else {
        std::thread::sleep(Duration::from_millis(50));
        return;
    };

    let n = match TunDevice::read_packet(tun, buf) {
        Ok(n) if n >= 20 && (buf[0] >> 4) == 4 => n,
        _ => return,
    };

    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    let is_udp_dns = buf[9] == 17
        && ihl >= 20
        && n > ihl + 8
        && u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]) == 53;

    if is_udp_dns {
        let dns_payload = &buf[ihl + 8..n];
        if let Some(qname) = crate::ghost::net::adblock::extract_dns_qname(dns_payload) {
            if crate::ghost::net::adblock::is_shielded_target(&qname) {
                crate::ghost::net::adblock::record_blocked();
                if let Some(nx) =
                    crate::ghost::net::adblock::build_dns_nxdomain_response(dns_payload)
                {
                    if let Some(reply_pkt) =
                        crate::ghost::net::adblock::synthesize_ipv4_udp_reply(&buf[..n], &nx)
                    {
                        if let Some(t) = core.tun.as_ref() {
                            let _ = t.write_packet(&reply_pkt);
                        }
                        core.rx_ctr.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
            }
        }

        if core.hub_addr.is_none() || core.session_key.lock().is_none() {
            if let Ok(dns_sock) = UdpSocket::bind("0.0.0.0:0") {
                let _ = dns_sock.set_read_timeout(Some(Duration::from_millis(1200)));
                let _ = dns_sock.send_to(dns_payload, "1.1.1.1:53");
                let mut dns_buf = [0u8; 1500];
                let recv_res = dns_sock.recv_from(&mut dns_buf).or_else(|_| {
                    let _ = dns_sock.send_to(dns_payload, "9.9.9.9:53");
                    dns_sock.recv_from(&mut dns_buf)
                });
                if let Ok((rn, _)) = recv_res {
                    let filtered = crate::ghost::net::adblock::filter_dns_response(&dns_buf[..rn]);
                    let reply_dns = filtered.as_deref().unwrap_or(&dns_buf[..rn]);
                    if let Some(reply_pkt) =
                        crate::ghost::net::adblock::synthesize_ipv4_udp_reply(&buf[..n], reply_dns)
                    {
                        if let Some(t) = core.tun.as_ref() {
                            let _ = t.write_packet(&reply_pkt);
                        }
                        core.rx_ctr.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return;
        }
    }

    let (Some(sock), Some(hub)) = (core.sock.as_ref(), core.hub_addr) else {
        return;
    };
    let Some(session_key) = *core.session_key.lock() else {
        return;
    };
    let session_hash = *core.session_hash.lock();

    // Client-side DNS: a fresh hit or an RFC 8767 stale answer is written back
    // to the TUN here instead of paying the tunnel round trip.
    if let crate::ghost::net::vpn::client::DnsAction::Answer(reply) = core.state.dns_plan(
        &buf[..n],
        std::time::Instant::now(),
        Duration::from_millis(1800),
    ) {
        if let Some(t) = core.tun.as_ref() {
            let _ = t.write_packet(&reply);
        }
        core.rx_ctr.fetch_add(1, Ordering::Relaxed);
        return;
    }

    if let Some(wire) = seal_from_tun(&core.state, &buf[..n]) {
        let wants_multihop = std::env::var(crate::ghost::v2::regime::REGIME_ENV)
            .ok()
            .and_then(|r| crate::ghost::v2::regime::Regime::parse(&r))
            .map(|r| r.hops().hops() > 1)
            .unwrap_or(false);

        let multihop_target = if wants_multihop {
            if let std::net::SocketAddr::V4(hub_v4) = hub {
                let wanted_relays = std::env::var(crate::ghost::v2::regime::REGIME_ENV)
                    .ok()
                    .and_then(|r| crate::ghost::v2::regime::Regime::parse(&r))
                    .map(|r| (r.hops().hops() as usize).saturating_sub(1))
                    .unwrap_or(1);
                let has_lan = core.lan_ip.lock().is_some();
                let kp = core.known_peers.lock();
                let mut candidates: Vec<(std::net::SocketAddrV4, [u8; 32], [u8; 4])> = kp
                    .iter()
                    .filter_map(|(&addr, &(rk, rsh))| match addr {
                        std::net::SocketAddr::V4(v4)
                            if v4.ip() != hub_v4.ip() && (has_lan || !v4.ip().is_private()) =>
                        {
                            Some((v4, rk, rsh))
                        }
                        _ => None,
                    })
                    .collect();
                // Prefer direct port-443 server relays (e.g. VB-S [GB-LO]) over NATed peers
                // when on cellular, and LAN peers when on Wi-Fi.
                candidates.sort_by_key(|(v4, _, _)| {
                    if has_lan && v4.ip().is_private() {
                        0u8
                    } else if v4.port() == 443 {
                        1u8
                    } else {
                        2u8
                    }
                });
                let mut relays: Vec<(std::net::SocketAddrV4, [u8; 32], [u8; 4])> =
                    candidates.into_iter().take(wanted_relays).collect();
                if relays.is_empty() {
                    None
                } else {
                    let (first_v4, first_key, first_sh) = relays.remove(0);
                    let mut hops_after_first: Vec<std::net::SocketAddrV4> =
                        relays.into_iter().map(|(a, _, _)| a).collect();
                    hops_after_first.push(hub_v4);
                    Some((first_v4, first_key, first_sh, hops_after_first))
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((first_v4, first_key, first_sh, hops_after_first)) = multihop_target {
            let mut gvpn_payload = Vec::with_capacity(MAGIC.len() + wire.len());
            gvpn_payload.extend_from_slice(MAGIC);
            gvpn_payload.extend_from_slice(&wire);
            if let Some(env) = crate::ghost::net::vpn::relay_hop::build_e2e_hop_envelope(
                core.circuit_id,
                &hops_after_first,
                session_hash,
                &gvpn_payload,
            ) {
                let (epoch, ctr, seal_key) = {
                    let mut rr = core.relay_ratchets.lock();
                    let r = rr
                        .entry(std::net::SocketAddr::V4(first_v4))
                        .or_insert_with(|| {
                            crate::ghost::session::ratchet::SessionRatchet::new(first_key)
                        });
                    let (c, k) = r.advance_seal(NonceDirection::InitiatorToResponder);
                    (r.epoch(), c, k)
                };
                let frame = control_frame(
                    &seal_key,
                    first_sh,
                    epoch,
                    ctr,
                    NonceDirection::InitiatorToResponder,
                    &env,
                );
                if frame.is_empty() {
                    alog!(
                        "pump_once: multi-hop GHOP1 frame exceeded GTF budget (env={})",
                        env.len()
                    );
                } else {
                    if !core.multi_hop_logged.swap(true, Ordering::Relaxed) {
                        alog!(
                            "pump_once: multi-hop GHOP1 active via {} -> {:?} ({} hops)",
                            first_v4,
                            hops_after_first,
                            hops_after_first.len() + 1
                        );
                    }
                    core.tx_ctr.fetch_add(1, Ordering::Relaxed);
                    core.tx_bytes
                        .fetch_add(frame.len() as u64, Ordering::Relaxed);
                    let _ = sock
                        .send_to(&frame, std::net::SocketAddr::V4(first_v4))
                        .or_else(|_| sock.send(&frame));
                    return;
                }
            }
        }

        let frame = seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
        if let Err(e) = sock.send_to(&frame, hub).or_else(|_| sock.send(&frame)) {
            // A WLAN ⇄ 5G switch or a restarted exit hub invalidates the
            // socket's local route. Waiting for the 30 s silence watchdog
            // would strand the user on a dead tunnel; re-handshake now so the
            // next `scanLan` tick finds a live session. Transient errors are
            // ignored, and `initiate_nonblocking_handshake` rate-limits the
            // retry itself (4 s per peer).
            if !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                alog!("drain_once: tunnel send failed ({e}) — re-handshaking");
                let _ = initiate_nonblocking_handshake(core, sock, hub);
            }
        }
    }
}

fn is_tunnel_healthy(core: &AndroidCore) -> bool {
    if core.session_key.lock().is_none() || core.hub_addr.is_none() {
        return false;
    }
    let tx_sent = core.tx_ctr.load(Ordering::Relaxed);
    if tx_sent < 6 {
        return true;
    }
    let last_in = core.state.last_inbound_ms();
    if last_in == 0 {
        return tx_sent < 30;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    now_ms.saturating_sub(last_in) < 30_000
}

/// A5 — before the commit, the staged candidate is validated by the first
/// frame that arrives on it. That frame is the reply to the probe sent by
/// `stageSocket`; the session itself never moves, so promoting a working path
/// cannot reorder or replay user data. The probe reply is consumed here and
/// only this one probe can be waiting: nothing else is sent on a staged socket
/// before the commit.
fn validate_candidate(core: &mut AndroidCore) {
    if let Some(candidate) = core.pending_sock.lock().clone() {
        let _ = candidate.set_read_timeout(Some(Duration::from_millis(1)));
        let mut probe = [0u8; 2048];
        if let Ok((n, _)) = candidate.recv_from(&mut probe) {
            if n >= MIN_FRAME_SIZE {
                core.handover_validated.store(true, Ordering::Release);
                core.handover.lock().commit();
                alog!("handover: candidate path validated ({} B frame)", n);
            }
        }
    }
}

pub fn drain_once(core: &mut AndroidCore, buf: &mut [u8]) -> bool {
    validate_candidate(core);

    let Some(sock) = core.sock.as_ref().cloned() else {
        std::thread::sleep(Duration::from_millis(50));
        return false;
    };

    let (n, raw_src) = match sock.recv_from(buf) {
        Ok(res) => res,
        Err(_) => return false,
    };
    handle_downlink(core, buf, n, raw_src)
}

/// A4 — receive up to `max` datagrams with one `recvmmsg` syscall.
///
/// `recvmmsg` is a bionic syscall since API 21; if it is refused (ENOSYS on an
/// old kernel, EINVAL on a broken libc) the helper falls back to one `recv_from`
/// so behaviour never depends on it.
pub fn drain_batch(core: &mut AndroidCore, max: usize) -> usize {
    validate_candidate(core);
    let Some(sock) = core.sock.as_ref().cloned() else {
        return 0;
    };
    let mut bufs = vec![[0u8; 2048]; max.max(1)];
    let received = batch::recv_many(&sock, &mut bufs, max);
    let mut handled = 0;
    for (slot, n, src) in received {
        if n == 0 {
            continue;
        }
        if handle_downlink(core, &mut bufs[slot], n, src) {
            handled += 1;
        }
    }
    handled
}

fn handle_downlink(
    core: &mut AndroidCore,
    buf: &mut [u8],
    n: usize,
    raw_src: std::net::SocketAddr,
) -> bool {
    let Some(sock) = core.sock.as_ref().cloned() else {
        return false;
    };
    let src = canonicalize_addr(raw_src);
    if crate::ghost::net::stun::is_stun_packet(&buf[..n]) {
        return false;
    }
    if n > 5 && &buf[..5] == b"BLND!" {
        return false;
    }
    if n < MIN_FRAME_SIZE {
        return false;
    }
    let flags = parse_flags(&buf[..n]);
    let ctr = crate::ghost::net::parse_packet_counter_u64(&buf[..n]) as u32;

    if (flags & 0x02 == 0) && (ctr == 0 || ctr == 1) {
        let si = buf[OFFSET_SHARD_INDEX] as usize;
        if si < 3 {
            let is_bulk = buf[OFFSET_FLAGS] & 0x01 != 0;
            let pe = if is_bulk {
                BULK_OFFSET_AUTH_TAG_START.min(n)
            } else {
                OFFSET_AUTH_TAG_START.min(n)
            };
            let ps = if is_bulk {
                BULK_OFFSET_PAYLOAD_START
            } else {
                OFFSET_PAYLOAD_START
            };
            if pe > ps {
                if let Some(sd) = unframe(&buf[ps..pe]) {
                    let reconstructed = {
                        let mut map = core.rx_hs_shards.lock();
                        map.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(10));
                        let entry = map
                            .entry((src, ctr))
                            .or_insert_with(|| (vec![None; 3], std::time::Instant::now()));
                        entry.0[si] = Some(sd);
                        entry.1 = std::time::Instant::now();
                        if entry.0.iter().filter(|s| s.is_some()).count() >= 2 {
                            map.remove(&(src, ctr)).map(|(shards, _)| shards)
                        } else {
                            None
                        }
                    };
                    if let Some(mut shards) = reconstructed {
                        let m = shards
                            .iter()
                            .filter_map(|x| x.as_ref().map(|v| v.len()))
                            .max()
                            .unwrap_or(0);
                        for v in shards.iter_mut().flatten() {
                            while v.len() < m {
                                v.push(0);
                            }
                        }
                        let mut w: Vec<_> = (0..3)
                            .map(|i| shards.get(i).and_then(|x| x.clone()))
                            .collect();
                        if l4_rs::reconstruct(&mut w).is_ok() {
                            if let (Some(a), Some(b)) = (w[0].as_ref(), w[1].as_ref()) {
                                let mut blob = [a.as_slice(), b.as_slice()].concat();
                                if ctr == 0
                                    && blob.len() >= HANDSHAKE_BLOB_LEN
                                    && blob.starts_with(b"GHOST_HANDSHAKE_")
                                {
                                    blob.truncate(HANDSHAKE_BLOB_LEN);
                                    if let Some(hs) = parse_handshake_pdu(&blob) {
                                        if let Ok((ky_ct, ky_ss)) = kyber_encapsulate(&hs.kyber_pub)
                                        {
                                            let (r_xs, r_xp) = generate_x25519_keypair();
                                            let x_ss = r_xs
                                                .diffie_hellman(&PublicKey::from(hs.x25519_pub));
                                            let key = derive_hybrid_master_key(
                                                x_ss.as_bytes(),
                                                ky_ss.as_slice(),
                                            );
                                            let sh = compute_session_hash(&key);
                                            let mut resp_pdu = build_response_pdu(
                                                &core.identity.public_key_bytes(),
                                                |d| core.identity.sign(d).to_bytes(),
                                                r_xp.as_bytes(),
                                                &ky_ct,
                                            );
                                            let raw_resp = l4_rs::encode(&mut resp_pdu);
                                            let tag = [0u8; 16];
                                            for i in 0..3 {
                                                let framed = frame_shard(&raw_resp[i]);
                                                let gtf = build_gtf_frame(
                                                    [0, 0, 0, 0],
                                                    1,
                                                    i as u8,
                                                    &framed,
                                                    &tag,
                                                    false,
                                                );
                                                let _ = sock.send_to(&gtf, src);
                                            }
                                            core.maybe_activate_hub(src, key, sh);
                                            alog!(
                                                "drain_once: responded to incoming handshake from {:?} (total peers={})",
                                                src,
                                                core.known_peers.lock().len()
                                            );
                                        }
                                    }
                                } else if ctr == 1
                                    && blob.len() >= RESPONSE_BLOB_LEN
                                    && blob.starts_with(b"GHOST_RESPONSE__")
                                {
                                    blob.truncate(RESPONSE_BLOB_LEN);
                                    if let Some(resp) = parse_response_pdu(&blob) {
                                        let derived = {
                                            let mut ph = core.pending_hs.lock();
                                            if let Some((xs, ks, _)) = ph.remove(&src) {
                                                let ct =
                                                    Ciphertext::<MlKem512>::from(resp.kyber_ct);
                                                let ky_ss = ks.decapsulate(&ct);
                                                let x_ss = xs.diffie_hellman(&PublicKey::from(
                                                    resp.x25519_pub,
                                                ));
                                                let key = derive_hybrid_master_key(
                                                    x_ss.as_bytes(),
                                                    ky_ss.as_slice(),
                                                );
                                                Some((key, compute_session_hash(&key)))
                                            } else if let Some((xs, ks, _)) =
                                                ph.get(&LAN_SWEEP_KEY_ADDR)
                                            {
                                                let ct =
                                                    Ciphertext::<MlKem512>::from(resp.kyber_ct);
                                                let ky_ss = ks.decapsulate(&ct);
                                                let x_ss = xs.diffie_hellman(&PublicKey::from(
                                                    resp.x25519_pub,
                                                ));
                                                let key = derive_hybrid_master_key(
                                                    x_ss.as_bytes(),
                                                    ky_ss.as_slice(),
                                                );
                                                Some((key, compute_session_hash(&key)))
                                            } else {
                                                None
                                            }
                                        };
                                        if let Some((key, sh)) = derived {
                                            core.maybe_activate_hub(src, key, sh);
                                            alog!(
                                                "drain_once: completed handshake with {:?} (total peers={})",
                                                src,
                                                core.known_peers.lock().len()
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    if flags & 0x02 != 0 {
        let non_hub = core
            .hub_addr
            .map(|h| h != src && h.ip() != src.ip())
            .unwrap_or(true);
        if non_hub {
            let peer_sess = core.known_peers.lock().get(&src).copied();
            if let Some((peer_key, peer_sh)) = peer_sess {
                if let Some(wire) =
                    receiver_open(&buf[..n], n, &core.ratchet, &peer_key, peer_sh, ctr)
                {
                    if wire.starts_with(GHOST_BYE_MAGIC) {
                        core.known_peers
                            .lock()
                            .retain(|k, _| *k != src && k.ip() != src.ip());
                        alog!(
                            "drain_once: peer {:?} sent GHOST_BYE — evicted from known_peers",
                            src
                        );
                        return false;
                    }
                    if let Some((_cid, inner)) =
                        crate::ghost::net::vpn::relay_hop::parse_return_envelope(&wire)
                    {
                        if let Some(gvpn_body) = inner.strip_prefix(MAGIC) {
                            if let Some(tun) = core.tun.as_mut() {
                                let (accepted, _adv) = open_to_tun(&core.state, gvpn_body, tun);
                                if accepted {
                                    core.rx_ctr.fetch_add(1, Ordering::Relaxed);
                                    core.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                    return true;
                                }
                            }
                        }
                        return false;
                    }
                }
            }
        }
    }

    let session_key_opt = *core.session_key.lock();
    let session_hash = *core.session_hash.lock();
    if let (Some(hub), Some(session_key)) = (core.hub_addr, session_key_opt) {
        if src == hub || src.ip() == hub.ip() {
            if src != hub {
                core.hub_addr = Some(src);
            }
            if flags & 0x02 != 0 {
                match receiver_open(&buf[..n], n, &core.ratchet, &session_key, session_hash, ctr) {
                    Some(wire) => {
                        if wire.starts_with(GHOST_PEX_MAGIC) {
                            core.state.note_inbound();
                            handle_pex_payload(core, &sock, &wire);
                            return false;
                        }
                        if wire == GHOST_KA_MAGIC || wire == GHOST_KP_MAGIC {
                            core.state.note_inbound();
                            return false;
                        }
                        if wire.starts_with(GHOST_BYE_MAGIC) {
                            let next_peer = {
                                let mut kp = core.known_peers.lock();
                                kp.retain(|k, _| *k != src && k.ip() != src.ip());
                                kp.iter().next().map(|(&a, &(k, s))| (a, k, s))
                            };
                            if let Some((next_addr, next_key, next_sh)) = next_peer {
                                core.hub_addr = Some(next_addr);
                                core.state.rotate_epoch();
                                core.state.set_key(next_key);
                                core.state.note_inbound();
                                core.install_session(next_key, next_sh);
                                alog!(
                                    "drain_once: hub {:?} sent GHOST_BYE — failed over to {:?}",
                                    src,
                                    next_addr
                                );
                            } else {
                                core.hub_addr = None;
                                core.clear_session();
                                alog!(
                                    "drain_once: hub {:?} sent GHOST_BYE — no remaining peers, awaiting discovery",
                                    src
                                );
                            }
                            return false;
                        }
                        if let Some(tun) = core.tun.as_mut() {
                            let (accepted, adv) = open_to_tun(&core.state, &wire, tun);
                            if accepted {
                                let c = core.rx_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                                core.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                if c % 10 == 1 || c <= 5 {
                                    alog!(
                                        "drain_once: ACCEPTED packet from hub (len={}, adv={})! total_rx={}",
                                        wire.len(),
                                        adv,
                                        c
                                    );
                                }
                                return true;
                            } else {
                                alog!(
                                    "drain_once: open_to_tun rejected wire datagram (cur_epoch={}, wire_len={})",
                                    core.state.current_epoch(),
                                    wire.len()
                                );
                            }
                        }
                    }
                    None => {
                        alog!(
                            "drain_once: receiver_open decrypt failed (ctr={}, amt={})",
                            ctr,
                            n
                        );
                    }
                }
            } else {
            }
        }
    }
    false
}

impl Drop for AndroidCore {
    fn drop(&mut self) {
        send_goodbye(self);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.tun.as_ref() {
            t.shutdown();
        }
    }
}

#[allow(unused_imports)]
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", msg);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_init(
    mut env: JNIEnv,
    _class: JClass,
    hub_fp: JString,
    storage_dir: JString,
) -> jlong {
    let fp: String = match env.get_string(&hub_fp) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    let dir: String = match env.get_string(&storage_dir) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    let identity = {
        let key_path = if !dir.is_empty() {
            std::path::PathBuf::from(dir).join("identity.key")
        } else {
            std::path::PathBuf::from("/data/data/dev.globalghost.net/files/identity.key")
        };
        if let Some(parent) = key_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let p_str = key_path.to_str().unwrap_or("identity.key");
        GhostIdentity::load_or_generate(p_str)
    };
    let effective_fp = if fp.is_empty() || fp == "auto" {
        hex::encode(&identity.public_key_bytes()[..8])
    } else {
        fp
    };
    let core = Box::new(AndroidCore {
        state: Arc::new(ClientState::new(effective_fp.clone(), [0u8; 32])),
        ingress: Arc::new(VpnIngress::new()),
        tun: None,
        sock: None,
        hub_addr: None,
        hub_fp: effective_fp,
        stop: Arc::new(AtomicBool::new(false)),
        rx_ctr: Arc::new(AtomicU32::new(0)),
        tx_ctr: Arc::new(AtomicU32::new(0)),
        rx_bytes: Arc::new(AtomicU64::new(0)),
        tx_bytes: Arc::new(AtomicU64::new(0)),
        identity,
        session_key: Mutex::new(None),
        session_hash: Mutex::new([0u8; 4]),
        ratchet: Mutex::new(None),
        tx_seq: AtomicU32::new(0),
        known_peers: Mutex::new(std::collections::HashMap::new()),
        bye_sent: AtomicBool::new(false),
        lan_ip: Mutex::new(None),
        pinned_hub: Mutex::new(None),
        pinned_peers: Mutex::new(Vec::new()),
        pending_hs: Mutex::new(std::collections::HashMap::new()),
        rx_hs_shards: Mutex::new(std::collections::HashMap::new()),
        relay_ratchets: Mutex::new(std::collections::HashMap::new()),
        circuit_id: rand::random::<u64>() | 1,
        multi_hop_logged: AtomicBool::new(false),
        pmtu_last: Mutex::new(std::time::Instant::now()),
        handover: Mutex::new(crate::ghost::net::vpn::handover::HandoverLadder::new(
            crate::ghost::net::vpn::handover::DEFAULT_HANDOVER_WINDOW,
        )),
        pending_sock: Mutex::new(None),
        handover_validated: AtomicBool::new(false),
    });
    Box::into_raw(core) as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setSessionKey(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    key: JByteArray,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return;
    };
    let Ok(k) = env.convert_byte_array(&key) else {
        return;
    };
    if k.len() != 32 {
        throw(&mut env, "session key must be 32 bytes");
        return;
    }
    let arr: [u8; 32] = k.try_into().unwrap();
    core.state.set_key(arr);
    core.install_session(arr, compute_session_hash(&arr));
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_updateTun(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    tun_fd: jint,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return;
    };
    if let Some(tun) = core.tun.as_ref() {
        tun.set_fd(tun_fd);
    } else {
        core.tun = Some(AndroidTun::from_fd(tun_fd));
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setAdblockEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    crate::ghost::net::adblock::set_enabled(enabled != 0);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getAdsBlocked(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    crate::ghost::net::adblock::blocked_count() as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setThreatShieldEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    crate::ghost::net::threat_shield::set_enabled(enabled != 0);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getThreatShieldBlocked(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    crate::ghost::net::threat_shield::blocked_total() as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_allowThreatShieldDomain(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) {
    let raw: String = match env.get_string(&domain) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if !clean.is_empty() {
        crate::ghost::net::threat_shield::allow_domain(&clean);
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getThreatShieldJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let recent: Vec<serde_json::Value> = crate::ghost::net::threat_shield::recent_blocks(16)
        .into_iter()
        .map(|ev| {
            serde_json::json!({
                "target": ev.value,
                "kind": ev.kind.as_str(),
                "timestamp_secs": ev.at,
            })
        })
        .collect();
    let json = serde_json::json!({
        "enabled": crate::ghost::net::threat_shield::is_enabled(),
        "blocked_total": crate::ghost::net::threat_shield::blocked_total(),
        "recent": recent,
    })
    .to_string();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setExperimentalFlag(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    enabled: jboolean,
) {
    let key_str: String = match env.get_string(&key) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    let on = enabled != 0;
    match key_str.as_str() {
        "exp_pow_shield" => crate::ghost::net::pow::set_enabled(on),
        "exp_dtn_reconcile" => crate::ghost::net::dtn_reconcile::set_enabled(on),
        "exp_universal_tunnel" => crate::ghost::net::universal_tunnel::set_enabled(on),
        "exp_collective_defense" => crate::ghost::net::collective_defense::set_enabled(on),
        "exp_rendezvous" => crate::ghost::net::rendezvous::set_enabled(on),
        "exp_diffusion" => crate::ghost::net::diffusion::set_enabled(on),
        _ => {}
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setRegime(
    mut env: JNIEnv,
    _class: JClass,
    regime: JString,
) {
    let raw: String = match env.get_string(&regime) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    if let Some(parsed) = crate::ghost::v2::regime::Regime::parse(&raw) {
        std::env::set_var(crate::ghost::v2::regime::REGIME_ENV, parsed.as_str());
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setQelEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    std::env::set_var("GHOST_QEL_ENABLED", if enabled != 0 { "1" } else { "0" });
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getXrayJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    ptr: jlong,
) -> jstring {
    let (peers, connected, fp, seed) = match unsafe { (ptr as *const AndroidCore).as_ref() } {
        Some(core) => {
            let peers = core.known_peers.lock().len();
            let connected = core.hub_addr.is_some() && core.session_key.lock().is_some();
            let fp = core.identity.fingerprint();
            let seed = core.identity.long_term_signing.to_bytes();
            (peers, connected, fp, Some(seed))
        }
        None => (0, false, String::new(), None),
    };
    let regime = std::env::var(crate::ghost::v2::regime::REGIME_ENV)
        .ok()
        .and_then(|s| crate::ghost::v2::regime::Regime::parse(&s))
        .unwrap_or(crate::ghost::v2::regime::Regime::Ghost);
    let state = crate::ghost::v2::api::ApiState {
        peers: if connected { peers.max(1) } else { peers },
        regime,
        socks_port: 1080,
        transport: connected.then(|| "gtf_v2".to_string()),
        exit_ip: None,
        node_fingerprint: fp,
        identity_seed: seed.map(crate::ghost::v2::api::NodeSecret::new),
        ..Default::default()
    };
    let json = crate::ghost::v2::api::xray(&state).to_string();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_start(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    tun_fd: jint,
    sock_fd: jint,
    hub_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        throw(&mut env, "core not initialized");
        return 0;
    };
    let addr: String = match env.get_string(&hub_addr) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    core.tun = Some(AndroidTun::from_fd(tun_fd));
    use std::os::fd::FromRawFd;
    let sock = Arc::new(unsafe { UdpSocket::from_raw_fd(sock_fd) });
    let sock_ref = socket2::SockRef::from(&*sock);
    let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(15)));

    *core.pinned_hub.lock() = None;
    if !addr.is_empty()
        && addr != "auto"
        && !addr.starts_with("0.0.0.0")
        && !addr.starts_with("192.0.2.1")
    {
        if let Ok(hub) = addr.parse::<std::net::SocketAddr>() {
            let hub = canonicalize_addr(hub);
            *core.pinned_hub.lock() = Some(hub);
            core.hub_addr = Some(hub);
            if let Some((key, sh)) = perform_handshake(&sock, hub, &core.identity) {
                core.known_peers.lock().insert(hub, (key, sh));
                core.state.rotate_epoch();
                core.state.set_key(key);
                core.state.note_inbound();
                core.install_session(key, sh);
            }
        }
    }

    if core.session_key.lock().is_none() {
        let has_pinned = core.pinned_hub.lock().is_some();
        let found = perform_lan_discovery(&sock, &core.identity);
        for (peer, key, sh) in found {
            core.known_peers.lock().insert(peer, (key, sh));
            if !has_pinned && core.session_key.lock().is_none() {
                core.hub_addr = Some(peer);
                core.state.rotate_epoch();
                core.state.set_key(key);
                core.state.note_inbound();
                core.install_session(key, sh);
            }
        }
        if !has_pinned {
            if let Ok(builtin_hub) = crate::ghost::net::directory::builtin()
                .addr
                .parse::<std::net::SocketAddr>()
            {
                let builtin_hub = canonicalize_addr(builtin_hub);
                *core.pinned_hub.lock() = Some(builtin_hub);
                if let Some((key, sh)) = perform_handshake(&sock, builtin_hub, &core.identity) {
                    core.hub_addr = Some(builtin_hub);
                    core.known_peers.lock().insert(builtin_hub, (key, sh));
                    core.state.rotate_epoch();
                    core.state.set_key(key);
                    core.state.note_inbound();
                    core.install_session(key, sh);
                } else {
                    core.hub_addr = Some(builtin_hub);
                }
            }
        }
    }

    core.sock = Some(sock);
    1
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getFingerprint(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return env.new_string("").unwrap().into_raw();
    };
    let fp = hex::encode(&core.identity.public_key_bytes()[..8]);
    env.new_string(fp).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getPeersCount(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return 0;
    };
    let count = core.known_peers.lock().len();
    if count > 0 {
        count as jint
    } else if core.session_key.lock().is_some() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setLanIp(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    lan_ip: JString,
) {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return;
    };
    let Ok(s) = env.get_string(&lan_ip) else {
        return;
    };
    let raw: String = s.into();
    match raw.trim().parse::<std::net::Ipv4Addr>() {
        Ok(v4) if !v4.is_loopback() && !v4.is_unspecified() => {
            *core.lan_ip.lock() = Some(v4);
        }
        _ => {
            *core.lan_ip.lock() = None;
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_sendKeepalives(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return;
    };
    let Some(sock) = core.sock.as_ref() else {
        return;
    };
    let mut targets: Vec<(std::net::SocketAddr, [u8; 32], [u8; 4])> = core
        .known_peers
        .lock()
        .iter()
        .map(|(&addr, &(k, sh))| (addr, k, sh))
        .collect();
    if let (Some(hub), Some(k)) = (core.hub_addr, *core.session_key.lock()) {
        let sh = *core.session_hash.lock();
        if !targets.iter().any(|(a, _, _)| *a == hub) {
            targets.push((hub, k, sh));
        }
    }
    // A4: build every frame first, then hand the whole batch to one
    // `sendmmsg`. Keepalives go to every known peer at once, so this turns N
    // syscalls into one.
    let mut pending: Vec<(Vec<u8>, std::net::SocketAddr)> = Vec::with_capacity(targets.len());
    for (peer, key, sh) in targets {
        let is_hub = core.hub_addr == Some(peer);
        let (epoch, ctr, seal_key) = if is_hub {
            let mut rg = core.ratchet.lock();
            if let Some(r) = rg.as_mut() {
                let (c, k) = r.advance_seal(NonceDirection::InitiatorToResponder);
                (r.epoch(), c, k)
            } else {
                (0, core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64, key)
            }
        } else {
            (0, core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64, key)
        };
        let frame = control_frame(
            &seal_key,
            sh,
            epoch,
            ctr,
            NonceDirection::InitiatorToResponder,
            GHOST_KA_MAGIC,
        );
        pending.push((frame, peer));
    }
    let sent = batch::send_many(sock, &pending);
    if sent < pending.len() {
        alog!("sendKeepalives: {sent}/{} datagrams sent", pending.len());
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_scanLan(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    if let Some(pin) = *core.pinned_hub.lock() {
        let on_pinned = core
            .hub_addr
            .map(|h| h == pin || h.ip() == pin.ip())
            .unwrap_or(false);
        if !on_pinned || core.session_key.lock().is_none() || !is_tunnel_healthy(core) {
            initiate_nonblocking_handshake(core, sock, pin);
        }
    } else if core.session_key.lock().is_none() || !is_tunnel_healthy(core) {
        if let Some(hub) = core.hub_addr {
            initiate_nonblocking_handshake(core, sock, hub);
        }
    }
    let pinned: Vec<std::net::SocketAddr> = core.pinned_peers.lock().clone();
    for peer in pinned {
        initiate_nonblocking_handshake(core, sock, peer);
    }
    let _probed = send_lan_sweep_nonblocking(core, sock);
    core.known_peers.lock().len() as jint
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_connectPeer(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    peer_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    let addr_str: String = match env.get_string(&peer_addr) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    let Ok(peer) = addr_str.parse::<std::net::SocketAddr>() else {
        return 0;
    };
    if initiate_nonblocking_handshake(core, sock, peer) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_selectHub(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    peer_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    let addr_str: String = match env.get_string(&peer_addr) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    if addr_str == "auto" {
        *core.pinned_hub.lock() = None;
        alog!("selectHub: cleared pinned hub (auto mesh)");
        return 1;
    }
    let Ok(peer) = addr_str.parse::<std::net::SocketAddr>() else {
        return 0;
    };
    let peer = canonicalize_addr(peer);
    *core.pinned_hub.lock() = Some(peer);
    core.hub_addr = Some(peer);
    core.multi_hop_logged.store(false, Ordering::Relaxed);
    let session = core
        .known_peers
        .lock()
        .get(&peer)
        .copied()
        .or_else(|| perform_handshake(sock, peer, &core.identity));
    if let Some((key, sh)) = session {
        core.known_peers.lock().insert(peer, (key, sh));
        core.hub_addr = Some(peer);
        core.state.rotate_epoch();
        core.state.set_key(key);
        core.state.note_inbound();
        core.install_session(key, sh);
        alog!("selectHub: switched active exit hub to {:?}", peer);
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHub(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let hub_str = if core.session_key.lock().is_some() && is_tunnel_healthy(core) {
        core.hub_addr.map(|a| a.to_string()).unwrap_or_default()
    } else {
        String::new()
    };
    match env.new_string(&hub_str) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Name and region of the exit gateway, for the UI: `VB-S [DE-FR]` and
/// `Germany · Frankfurt`. Deliberately never the address — a UI has no use for
/// it, and the person holding the phone has less. See `ghost::net::directory`.
fn exit_gateway_display(core: Option<&AndroidCore>) -> (String, String) {
    let builtin = crate::ghost::net::directory::builtin();
    match core {
        Some(core) if core.session_key.lock().is_some() && is_tunnel_healthy(core) => core
            .hub_addr
            .and_then(|a| crate::ghost::net::directory::for_addr(&a.to_string()))
            .map(|g| (g.name().to_string(), g.region()))
            .unwrap_or_else(|| (builtin.name().to_string(), builtin.region())),
        _ => (builtin.name().to_string(), builtin.region()),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHubLabel(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let (label, _) = exit_gateway_display(unsafe { (ptr as *const AndroidCore).as_ref() });
    match env.new_string(&label) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHubRegion(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let (_, region) = exit_gateway_display(unsafe { (ptr as *const AndroidCore).as_ref() });
    match env.new_string(&region) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getKnownPeers(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let mut list: Vec<String> = Vec::new();
    if let Some(hub) = core.hub_addr {
        if core.session_key.lock().is_some() {
            list.push(hub.to_string());
        }
    }
    for peer in core.known_peers.lock().keys() {
        let s = peer.to_string();
        if !list.contains(&s) {
            list.push(s);
        }
    }
    let joined = list.join(",");
    match env.new_string(&joined) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_stats(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jlongArray {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let vals: [jlong; 6] = [
        core.rx_ctr.load(Ordering::Relaxed) as jlong,
        core.tx_ctr.load(Ordering::Relaxed) as jlong,
        core.state.current_epoch() as jlong,
        core.state.tx_counter() as jlong,
        core.rx_bytes.load(Ordering::Relaxed) as jlong,
        core.tx_bytes.load(Ordering::Relaxed) as jlong,
    ];
    match env.new_long_array(6) {
        Ok(arr) => {
            let _ = env.set_long_array_region(&arr, 0, &vals);
            arr.into_raw()
        }
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_pump(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return;
    };
    if core.stop.load(Ordering::Relaxed) {
        return;
    }
    // A4: the pump is the latency-critical thread. Raise its priority once
    // (nice -8 is best effort — the platform may refuse) and bind an ADPF hint
    // session so the scheduler sees the real work duration.
    static PRIORITY: std::sync::Once = std::sync::Once::new();
    PRIORITY.call_once(|| {
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -8) };
        if rc == 0 {
            alog!("pump: nice -8 applied; epoll + eventfd readiness active");
        } else {
            alog!(
                "pump: nice -8 refused ({}), default priority kept",
                std::io::Error::last_os_error()
            );
        }
        adpf::attach();
    });
    let started = std::time::Instant::now();

    let mut buf = [0u8; 2048];
    pump_once(core, &mut buf);

    // A5: a candidate that never proved itself must not linger. Kotlin polls
    // `handoverValidated` and rolls back, but the native side must also stop
    // reading from a dead candidate if Kotlin dies first.
    if core.handover.lock().expire(std::time::Instant::now()) {
        core.pending_sock.lock().take();
    }

    // A6: one path-MTU probe per second on the live socket. The reply arrives
    // through the normal drain path and confirms the size.
    let due = {
        let mut at = core.pmtu_last.lock();
        if at.elapsed() >= Duration::from_secs(1) {
            *at = std::time::Instant::now();
            true
        } else {
            false
        }
    };
    if due {
        let now = std::time::Instant::now();
        if let Some(wire) = core.state.pmtu_probe_wire(now, Duration::from_millis(900)) {
            if let (Some(sock), Some(hub), Some(session_key)) =
                (core.sock.as_ref(), core.hub_addr, *core.session_key.lock())
            {
                let session_hash = *core.session_hash.lock();
                let frame = seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
                let _ = sock.send_to(&frame, hub).or_else(|_| sock.send(&frame));
            }
        }
    }
    adpf::report(started.elapsed().as_nanos() as i64);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_drain(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    if core.stop.load(Ordering::Relaxed) {
        return 0;
    }
    // A4: one `recvmmsg` for the whole burst instead of one `recv_from` per
    // datagram; the second call catches a burst that arrived while the first was
    // being decrypted. `drain_once` remains for the single-frame callers.
    let mut received = false;
    for _ in 0..2 {
        if drain_batch(core, 8) > 0 {
            received = true;
        } else {
            break;
        }
    }
    received as jboolean
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_destroy(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    if ptr != 0 {
        drop(unsafe { Box::from_raw(ptr as *mut AndroidCore) });
    }
}

static RENDEZVOUS_URL: Mutex<String> = Mutex::new(String::new());
static HANDOVER_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_RTT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_importInvite(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    invite: jni::objects::JString,
) -> jni::sys::jstring {
    let raw: String = match env.get_string(&invite) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("err:invalid string")
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let trimmed = raw.trim();
    let mut targets: Vec<std::net::SocketAddr> = Vec::new();
    let res = if trimmed.starts_with("vb-net://") {
        match crate::ghost::net::discovery::NetworkInvite::from_uri(trimmed) {
            Some(inv) => {
                if let Some(url) = inv.rendezvous_url.as_ref() {
                    *RENDEZVOUS_URL.lock() = url.clone();
                }
                if let Some(p) = inv.bootstrap_peer.as_ref() {
                    targets.push(p.endpoint);
                    for lan in &p.lan_endpoints {
                        if !targets.contains(lan) {
                            targets.push(*lan);
                        }
                    }
                }
                let ep = targets.first().map(|a| a.to_string()).unwrap_or_default();
                format!("ok:{ep}")
            }
            None => "err:invalid network invite".to_string(),
        }
    } else if trimmed.starts_with("vb://") {
        match crate::ghost::net::discovery::PeerDescriptorV2::from_uri(trimmed) {
            Some(desc) => {
                targets.push(desc.endpoint);
                for lan in &desc.lan_endpoints {
                    if !targets.contains(lan) {
                        targets.push(*lan);
                    }
                }
                let ep = desc.endpoint.to_string();
                format!("ok:{ep}")
            }
            None => "err:invalid peer descriptor".to_string(),
        }
    } else {
        "err:unsupported invite scheme".to_string()
    };

    if !targets.is_empty() {
        if let Some(core) = unsafe { (ptr as *const AndroidCore).as_ref() } {
            {
                let mut pinned = core.pinned_peers.lock();
                for &t in &targets {
                    let c = canonicalize_addr(t);
                    if !pinned.contains(&c) {
                        pinned.push(c);
                    }
                }
            }
            if let Some(sock) = core.sock.as_ref() {
                for t in targets {
                    if initiate_nonblocking_handshake(core, sock, t) {
                        alog!("importInvite: initiated handshake to {:?}", t);
                    }
                }
            }
        }
    }

    env.new_string(res)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_exportInvite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    ptr: jlong,
    endpoint: jni::objects::JString<'local>,
) -> jni::sys::jstring {
    let ep_str: String = env
        .get_string(&endpoint)
        .map(Into::into)
        .unwrap_or_default();
    let out = unsafe { (ptr as *mut AndroidCore).as_ref() }
        .and_then(|core| {
            let addr: std::net::SocketAddr = ep_str.trim().parse().ok()?;
            Some(
                crate::ghost::net::discovery::PeerDescriptorV2::sign_new(
                    &core.identity,
                    &[],
                    addr,
                    vec![addr],
                    addr.port(),
                    0,
                    0,
                    None,
                )
                .to_uri(),
            )
        })
        .unwrap_or_default();
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setRendezvousUrl(
    mut env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
    url: jni::objects::JString,
) {
    if let Ok(s) = env.get_string(&url) {
        let u: String = s.into();
        *RENDEZVOUS_URL.lock() = u.trim().to_string();
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getConnectionPath(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jni::sys::jstring {
    let path = if let Some(core) = unsafe { (ptr as *const AndroidCore).as_ref() } {
        if let Some(hub) = core.hub_addr {
            match hub.ip() {
                std::net::IpAddr::V4(v4) if v4.is_private() => "Wi-Fi Direct LAN",
                _ => "5G Direct ICE",
            }
        } else {
            "5G via DERP Relay"
        }
    } else {
        "Disconnected"
    };
    env.new_string(path)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getRttMs(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) -> jlong {
    let v = LAST_RTT_MS.load(Ordering::Relaxed);
    if v == u64::MAX {
        -1
    } else {
        v as jlong
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getHandoverCount(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) -> jlong {
    HANDOVER_COUNT.load(Ordering::Relaxed) as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_recordHandover(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) {
    HANDOVER_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// A5 — stage a candidate socket without touching the live one.
///
/// Kotlin creates and protects a second UDP socket, detaches its fd and passes
/// it here. Ownership of the fd moves into the core; the primary socket keeps
/// carrying traffic until [`commitHandover`]. A probe is sent immediately so
/// the hub's reply lands on the candidate and proves the new path.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_stageSocket(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    fd: jint,
) -> jboolean {
    use std::os::unix::io::FromRawFd;
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    if fd < 0 || core.sock.is_none() {
        return 0;
    }
    if core.pending_sock.lock().is_some() {
        return 0; // one candidate at a time: two callbacks cannot half-swap
    }
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let candidate = Arc::new(sock);
    core.handover_validated.store(false, Ordering::Release);
    core.handover.lock().begin(None, std::time::Instant::now());
    *core.pending_sock.lock() = Some(Arc::clone(&candidate));

    let now = std::time::Instant::now();
    if let (Some(hub), Some(session_key), Some(wire)) = (
        core.hub_addr,
        *core.session_key.lock(),
        core.state.pmtu_validation_probe(now),
    ) {
        let session_hash = *core.session_hash.lock();
        let frame = seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
        if let Err(e) = candidate.send_to(&frame, hub) {
            alog!("handover: candidate probe failed to send: {}", e);
        }
    }
    alog!("handover: candidate staged, primary still live");
    1
}

/// A6 — confirmed inner MTU. Kotlin rebuilds the TUN with this size when the
/// path is proven smaller than 1280, which is the only way an inner MTU can
/// change (`VpnService.Builder.setMtu` is not adjustable on a live TUN).
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_pmtuMtu(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return crate::ghost::net::vpn::TUN_MTU as jint;
    };
    core.state.confirmed_inner_mtu() as jint
}

/// A5 — true once the candidate delivered a frame. Kotlin waits on this.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_handoverValidated(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    core.handover_validated.load(Ordering::Acquire) as jboolean
}

/// A5 — promote the candidate. The old socket closes when its last `Arc` drops.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_commitHandover(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    let Some(candidate) = core.pending_sock.lock().take() else {
        return 0;
    };
    core.sock = Some(candidate);
    core.handover.lock().commit();
    core.handover_validated.store(false, Ordering::Release);
    HANDOVER_COUNT.fetch_add(1, Ordering::Relaxed);
    alog!("handover: candidate promoted, old socket released");
    1
}

/// A5 — drop the candidate. The primary socket was never replaced.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_rollbackHandover(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    let had_candidate = core.pending_sock.lock().take().is_some();
    let rolled_back = core.handover.lock().rollback();
    core.handover_validated.store(false, Ordering::Release);
    if had_candidate {
        alog!("handover: candidate rolled back, primary unchanged");
    }
    (had_candidate && rolled_back) as jboolean
}
