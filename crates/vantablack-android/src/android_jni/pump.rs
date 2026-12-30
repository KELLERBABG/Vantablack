use super::*;

/// A4 — epoll + eventfd readiness.
///
/// The old path called `poll(fd, 50 ms)` for every packet: a 20 Hz idle wakeup
/// that kept the CPU out of deep sleep and cost a syscall per packet even when
/// the TUN was hot. The TUN fd and an `eventfd` are registered once in an epoll
/// set; the eventfd is the only way to break a blocked wait, which is what
/// `shutdown()` and a `set_fd()` swap need.
#[cfg(target_os = "android")]
pub(super) fn ensure_epoll(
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
pub(super) mod batch {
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

const MAGIC: &[u8; 5] = vantablack_core::ghost::net::vpn::hub::VPN_PAYLOAD_MAGIC;

/// Data-path frame counter (see `receiver_open`).
static RX_FRAMES: AtomicU64 = AtomicU64::new(0);
const RX_LOG_EVERY: u64 = 4096;
const GHOST_BYE_MAGIC: &[u8] = vantablack_core::ghost::net::vpn::hub::GHOST_BYE_MAGIC;
const GHOST_PEX_MAGIC: &[u8] = b"GHOST_PEX_____";
pub(super) const GHOST_KA_MAGIC: &[u8] = b"KA";
const GHOST_KP_MAGIC: &[u8] = b"KP";

pub(super) fn control_frame(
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
    let nonce = vantablack_core::ghost::layers::l2_aead::random_xnonce();
    let _ = vantablack_core::ghost::layers::l2_aead::xchacha_seal_in_place(
        key,
        &nonce,
        epoch,
        dir,
        &mut framed,
    );
    let tag: [u8; 16] = framed[framed.len() - 16..].try_into().unwrap();
    let shard = frame_shard(&framed);
    let meta = vantablack_core::ghost::net::GtfV2Header {
        session_hash: sh,
        counter: ctr,
        shard_index: 0,
        epoch,
        nonce,
        bulk: true,
        flags: vantablack_core::ghost::net::FLAG_TUNNEL,
        tail: [0u8; vantablack_core::ghost::net::JITTER_MAX],
    };
    let compact = !cached_regime().timing_hardened();
    if compact {
        vantablack_core::ghost::net::try_build_gtf_v2_compact_frame(&meta, &shard, &tag)
            .unwrap_or_default()
    } else {
        vantablack_core::ghost::net::try_build_gtf_v2_frame(&meta, &shard, &tag).unwrap_or_default()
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
    let nonce = vantablack_core::ghost::layers::l2_aead::random_xnonce();
    let _ = vantablack_core::ghost::layers::l2_aead::xchacha_seal_in_place(
        key,
        &nonce,
        epoch,
        dir,
        &mut framed,
    );
    let tag: [u8; 16] = framed[framed.len() - 16..].try_into().unwrap();
    let shard = frame_shard(&framed);
    let meta = vantablack_core::ghost::net::GtfV2Header {
        session_hash: sh,
        counter: ctr,
        shard_index: 0,
        epoch,
        nonce,
        bulk: true,
        flags: vantablack_core::ghost::net::FLAG_TUNNEL,
        tail: [0u8; vantablack_core::ghost::net::JITTER_MAX],
    };
    let compact = !cached_regime().timing_hardened();
    if compact {
        vantablack_core::ghost::net::try_build_gtf_v2_compact_frame(&meta, &shard, &tag)
            .unwrap_or_default()
    } else {
        vantablack_core::ghost::net::try_build_gtf_v2_frame(&meta, &shard, &tag).unwrap_or_default()
    }
}

fn receiver_open(
    frame: &[u8],
    amt: usize,
    ratchet_lock: &Mutex<Option<vantablack_core::ghost::session::ratchet::SessionRatchet>>,
    key: &[u8; 32],
    sh: [u8; 4],
    ctr: u32,
) -> Option<Vec<u8>> {
    if let Some(h) = vantablack_core::ghost::net::parse_gtf_v2_header(&frame[..amt]) {
        let tag_start = if h.bulk {
            amt.saturating_sub(16)
        } else {
            vantablack_core::ghost::net::V2_OFFSET_AUTH_TAG_START
        };
        if tag_start > vantablack_core::ghost::net::V2_OFFSET_PAYLOAD_START {
            let shard_bytes =
                &frame[vantablack_core::ghost::net::V2_OFFSET_PAYLOAD_START..tag_start];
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
                            vantablack_core::ghost::session::ratchet::OpenPlan::Forward {
                                key,
                                ..
                            } => *key,
                            vantablack_core::ghost::session::ratchet::OpenPlan::Cached {
                                key,
                                ..
                            } => *key,
                            vantablack_core::ghost::session::ratchet::OpenPlan::Refused => continue,
                        };
                        let mut trial = msg.clone();
                        if vantablack_core::ghost::layers::l2_aead::xchacha_open_with_aad(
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
                                        vantablack_core::ghost::net::vpn::relay_hop::VPN_RET_MAGIC,
                                    ) {
                                        return Some(payload.to_vec());
                                    } else if payload.starts_with(GHOST_BYE_MAGIC) {
                                        return Some(GHOST_BYE_MAGIC.to_vec());
                                    } else if payload.starts_with(GHOST_PEX_MAGIC) {
                                        return Some(payload.to_vec());
                                    } else if payload == GHOST_KA_MAGIC || payload == GHOST_KP_MAGIC
                                    {
                                        return Some(payload.to_vec());
                                    } else if payload
                                        .starts_with(vantablack_core::ghost::session::REKEY_MAGIC)
                                        || payload.starts_with(
                                            vantablack_core::ghost::session::REKEY_RESPONSE_MAGIC,
                                        )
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
    } else if payload.starts_with(vantablack_core::ghost::net::vpn::relay_hop::VPN_RET_MAGIC) {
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

pub(super) fn send_goodbye(core: &AndroidCore) {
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

pub(super) fn perform_handshake(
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
        // Probe only common home/mobile LAN prefixes instead of all 255 192.168.x.1 subnets.
        let common_prefixes: &[[u8; 3]] = &[
            [192, 168, 0],
            [192, 168, 1],
            [192, 168, 2],
            [192, 168, 178],
            [192, 168, 43],
            [10, 0, 0],
            [10, 0, 1],
            [10, 1, 0],
            [10, 1, 1],
            [10, 10, 10],
            [172, 20, 10],
            [172, 16, 0],
            [172, 16, 1],
        ];
        for p in common_prefixes {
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

pub(super) fn perform_lan_discovery(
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

pub(super) fn initiate_nonblocking_handshake(
    core: &AndroidCore,
    sock: &UdpSocket,
    peer: std::net::SocketAddr,
) -> bool {
    let peer = canonicalize_addr(peer);
    if let std::net::IpAddr::V4(v4) = peer.ip() {
        if v4.is_unspecified() {
            return false;
        }
        // Allow loopback ONLY when targeting the active local TCP/443 fallback bridge.
        if v4.is_loopback() && !core.is_tcp_bridge_addr(peer) {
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

pub(super) fn send_lan_sweep_nonblocking(core: &AndroidCore, sock: &UdpSocket) -> usize {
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

pub(super) fn seal_hub_tunnel_frame(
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

/// Build an ICMPv6 Destination Unreachable (Type 1, Code 1 = Administratively Prohibited)
/// reply so dual-stack Android apps fall back from IPv6 to IPv4 immediately instead of
/// stalling on Happy-Eyeballs timeouts when the exit hub has no public IPv6 route.
pub(super) fn icmpv6_unreachable_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 40 || (req[0] >> 4) != 6 {
        return None;
    }
    // Never send an ICMPv6 error in response to another ICMPv6 error (< 128).
    if req[6] == 58 && req.len() >= 41 && req[40] < 128 {
        return None;
    }
    let quoted_len = req.len().min(1232);
    let icmp_len = 8 + quoted_len;
    let mut out = Vec::with_capacity(40 + icmp_len);
    out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&(icmp_len as u16).to_be_bytes());
    out.push(58); // Next Header: ICMPv6
    out.push(64); // Hop Limit
    out.extend_from_slice(&req[24..40]); // src = original dst
    out.extend_from_slice(&req[8..24]); // dst = original src
    out.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]); // Type 1, Code 1, csum 0, unused 0
    out.extend_from_slice(&req[..quoted_len]);

    let mut sum: u32 = 0;
    let mut add_bytes = |bytes: &[u8]| {
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
            i += 2;
        }
        if i < bytes.len() {
            sum += (bytes[i] as u32) << 8;
        }
    };
    add_bytes(&out[8..40]); // src + dst
    add_bytes(&(icmp_len as u32).to_be_bytes());
    add_bytes(&[0, 0, 0, 58]);
    add_bytes(&out[40..]);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    out[42..44].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

fn is_overlay_v6_dst(pkt: &[u8]) -> bool {
    pkt.len() >= 40 && pkt[24] == 0xfd && pkt[25] == 0x00 && pkt[26] == 0x00 && pkt[27] == 0x66
}

fn send_batch_frames(sock: &UdpSocket, frames: &[(Vec<u8>, std::net::SocketAddr)]) {
    if frames.is_empty() {
        return;
    }
    if frames.len() == 1 {
        let (ref frame, dst) = frames[0];
        let _ = sock.send_to(frame, dst).or_else(|_| sock.send(frame));
        return;
    }
    #[cfg(target_os = "android")]
    {
        let _ = batch::send_many(sock, frames);
    }
    #[cfg(not(target_os = "android"))]
    for (frame, dst) in frames {
        let _ = sock.send_to(frame, dst).or_else(|_| sock.send(frame));
    }
}

pub fn pump_batch(core: &mut AndroidCore, max: usize) {
    let mut buf = [0u8; 2048];
    let mut batch_out: Vec<(Vec<u8>, std::net::SocketAddr)> = Vec::with_capacity(max.min(16));
    for i in 0..max.max(1) {
        if i > 0 {
            let ready = core
                .tun
                .as_ref()
                .map(|t| t.has_pending_read())
                .unwrap_or(false);
            if !ready {
                break;
            }
        }
        if !pump_once_into(core, &mut buf, Some(&mut batch_out)) {
            break;
        }
    }
    if !batch_out.is_empty() {
        if let Some(sock) = core.sock.as_ref() {
            send_batch_frames(sock, &batch_out);
        }
    }
}

#[allow(dead_code)]
pub fn pump_once(core: &mut AndroidCore, buf: &mut [u8]) {
    let _ = pump_once_into(core, buf, None);
}

fn pump_once_into(
    core: &mut AndroidCore,
    buf: &mut [u8],
    mut out_batch: Option<&mut Vec<(Vec<u8>, std::net::SocketAddr)>>,
) -> bool {
    let Some(tun) = core.tun.as_mut() else {
        std::thread::sleep(Duration::from_millis(50));
        return false;
    };

    let n = match TunDevice::read_packet(tun, buf) {
        Ok(n) if n >= 20 => n,
        _ => return false,
    };

    let ver = buf[0] >> 4;
    if ver == 6 {
        if n < 40 {
            return true;
        }
        if !is_overlay_v6_dst(&buf[..n]) {
            if let Some(reply) = icmpv6_unreachable_reply(&buf[..n]) {
                let _ = tun.write_packet(&reply);
                core.rx_ctr.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
    } else if ver != 4 {
        return true;
    }

    let ihl = if ver == 4 {
        ((buf[0] & 0x0F) as usize) * 4
    } else {
        40
    };
    let is_udp_dns = ver == 4
        && buf[9] == 17
        && ihl >= 20
        && n > ihl + 8
        && u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]) == 53;

    if is_udp_dns {
        let dns_payload = &buf[ihl + 8..n];
        if let Some(qname) = vantablack_core::ghost::net::adblock::extract_dns_qname(dns_payload) {
            if vantablack_core::ghost::net::adblock::is_shielded_target(&qname) {
                vantablack_core::ghost::net::adblock::record_blocked();
                if let Some(nx) =
                    vantablack_core::ghost::net::adblock::build_dns_nxdomain_response(dns_payload)
                {
                    if let Some(reply_pkt) =
                        vantablack_core::ghost::net::adblock::synthesize_ipv4_udp_reply(
                            &buf[..n],
                            &nx,
                        )
                    {
                        if let Some(t) = core.tun.as_ref() {
                            let _ = t.write_packet(&reply_pkt);
                        }
                        core.rx_ctr.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                }
            }
        }

        if core.hub_addr.is_none() || core.session_key.lock().is_none() {
            // Forward DNS off the TUN pump thread so one slow lookup never stalls all packets.
            const MAX_INFLIGHT_DNS: usize = 8;
            let current = core.dns_inflight.load(Ordering::Relaxed);
            if current < MAX_INFLIGHT_DNS {
                let tun_fd = core.tun.as_ref().map(|t| t.fd()).unwrap_or(-1);
                if tun_fd >= 0 {
                    let pkt_copy = buf[..n].to_vec();
                    let query_copy = dns_payload.to_vec();
                    let inflight = Arc::clone(&core.dns_inflight);
                    let rx_ctr = Arc::clone(&core.rx_ctr);
                    inflight.fetch_add(1, Ordering::Relaxed);
                    let _ = std::thread::Builder::new()
                        .name("ggn-dns".into())
                        .spawn(move || {
                            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
                            impl Drop for Guard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            let _guard = Guard(inflight);
                            if let Ok(dns_sock) = UdpSocket::bind("0.0.0.0:0") {
                                let _ = dns_sock.set_read_timeout(Some(Duration::from_millis(750)));
                                let _ = dns_sock.send_to(&query_copy, "1.1.1.1:53");
                                let mut dns_buf = [0u8; 1500];
                                let recv_res = dns_sock.recv_from(&mut dns_buf).or_else(|_| {
                                    let _ = dns_sock.send_to(&query_copy, "9.9.9.9:53");
                                    dns_sock.recv_from(&mut dns_buf)
                                });
                                if let Ok((rn, _)) = recv_res {
                                    let filtered =
                                        vantablack_core::ghost::net::adblock::filter_dns_response(
                                            &dns_buf[..rn],
                                        );
                                    let reply_dns = filtered.as_deref().unwrap_or(&dns_buf[..rn]);
                                    if let Some(reply_pkt) =
                                        vantablack_core::ghost::net::adblock::synthesize_ipv4_udp_reply(
                                            &pkt_copy,
                                            reply_dns,
                                        )
                                    {
                                        unsafe {
                                            write(
                                                tun_fd,
                                                reply_pkt.as_ptr() as *const c_void,
                                                reply_pkt.len(),
                                            );
                                        }
                                        rx_ctr.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        });
                }
            }
            return true;
        }
    }

    let (Some(sock), Some(hub)) = (core.sock.as_ref(), core.hub_addr) else {
        return false;
    };
    let Some(session_key) = *core.session_key.lock() else {
        return false;
    };
    let session_hash = *core.session_hash.lock();

    // Client-side DNS: a fresh hit or an RFC 8767 stale answer is written back
    // to the TUN here instead of paying the tunnel round trip.
    if let vantablack_core::ghost::net::vpn::client::DnsAction::Answer(reply) = core.state.dns_plan(
        &buf[..n],
        std::time::Instant::now(),
        Duration::from_millis(1800),
    ) {
        if let Some(t) = core.tun.as_ref() {
            let _ = t.write_packet(&reply);
        }
        core.rx_ctr.fetch_add(1, Ordering::Relaxed);
        return true;
    }

    if let Some(wire) = seal_from_tun(&core.state, &buf[..n]) {
        let regime = cached_regime();
        let wants_multihop = regime.hops().hops() > 1;

        let multihop_target = if wants_multihop {
            if let std::net::SocketAddr::V4(hub_v4) = hub {
                let wanted_relays = (regime.hops().hops() as usize).saturating_sub(1);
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
            if let Some(env) = vantablack_core::ghost::net::vpn::relay_hop::build_e2e_hop_envelope(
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
                            vantablack_core::ghost::session::ratchet::SessionRatchet::new(first_key)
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
                    let dst = std::net::SocketAddr::V4(first_v4);
                    if let Some(batch) = out_batch.as_deref_mut() {
                        batch.push((frame, dst));
                    } else {
                        let _ = sock.send_to(&frame, dst).or_else(|_| sock.send(&frame));
                    }
                    return true;
                }
            }
        }

        let frame = seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
        if let Some(batch) = out_batch {
            batch.push((frame, hub));
        } else if let Err(e) = sock.send_to(&frame, hub).or_else(|_| sock.send(&frame)) {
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
    true
}

pub(super) fn is_tunnel_healthy(core: &AndroidCore) -> bool {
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

pub fn drain_once(core: &mut AndroidCore, buf: &mut [u8]) -> bool {
    super::handover::validate_candidate(core);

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
    super::handover::validate_candidate(core);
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
    if vantablack_core::ghost::net::stun::is_stun_packet(&buf[..n]) {
        return false;
    }
    if n > 5 && &buf[..5] == b"BLND!" {
        return false;
    }
    if n < MIN_FRAME_SIZE {
        return false;
    }
    let flags = parse_flags(&buf[..n]);
    let ctr = vantablack_core::ghost::net::parse_packet_counter_u64(&buf[..n]) as u32;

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
                        vantablack_core::ghost::net::vpn::relay_hop::parse_return_envelope(&wire)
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
                            if wire == GHOST_KP_MAGIC {
                                let sent = core.ka_sent_ms.load(Ordering::Relaxed);
                                if sent > 0 {
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis() as u64)
                                        .unwrap_or(0);
                                    let rtt = now_ms.saturating_sub(sent);
                                    if rtt < 60_000 {
                                        LAST_RTT_MS.store(rtt, Ordering::Relaxed);
                                    }
                                }
                            }
                            return false;
                        }
                        if wire.starts_with(vantablack_core::ghost::session::REKEY_MAGIC)
                            || wire
                                .starts_with(vantablack_core::ghost::session::REKEY_RESPONSE_MAGIC)
                        {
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
                                if (c as u64) % RX_LOG_EVERY == 1 || c <= 5 {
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
