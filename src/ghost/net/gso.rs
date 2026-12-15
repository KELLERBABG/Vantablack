//! B1 — Linux `UDP_SEGMENT` (GSO) and `UDP_GRO` for the mesh socket.
//!
//! One `send()` of a 64 KiB UDP datagram costs the kernel one segmentation pass
//! and the process one syscall per 64 frames, instead of one `sendto` per frame
//! with a 1472-byte payload. `UDP_SEGMENT` says "split this on 1472-byte
//! boundaries"; `UDP_GRO` is the receive-side mirror, where the kernel hands
//! back one large datagram for a run of same-sized frames.
//!
//! The send side is wired into the TUN batch sender in `src/daemon/ingress.rs`
//! (`send_tunnel_frames`) behind `GHOST_GSO=1`; without the gate, or when a
//! batch is refused, the path falls back to one `send_to` per frame.
//! `UDP_SEGMENT` is passed per send as a `sendmsg` control message, so a
//! concurrent plain send or a cancelled batch never inherits a socket option.
//! `UDP_GRO` is not enabled on the mesh socket: the receive loop reads one
//! frame per datagram and does not split GRO-coalesced datagrams yet, so
//! enabling it would truncate frames larger than its buffer.
//!
//! Two parts are testable without a socket:
//!
//! * [`gso_batch`] — the rule that decides whether a run of frames can go out
//!   as one large datagram. The kernel requires **equal-sized** segments; a
//!   short frame in the middle would corrupt the following ones.
//! * [`GsoRefusal`] — why a run cannot be aggregated, as a value.
//!
//! The syscall wrappers are Linux-only. Every other platform gets a stub that
//! returns [`std::io::ErrorKind::Unsupported`] and never touches a file
//! descriptor.
//!
//! Where the wiring lives:
//!
//! * `src/daemon/ingress.rs` / `src/daemon/vpn_pumps.rs` — the TUN batch
//!   sender seals up to 16 frames and calls [`send_udp_gso_batch`] for
//!   equal-sized segments on the direct, unshaped Linux path.

use std::io;

/// The handle type the platform passes to `setsockopt`.
#[cfg(not(windows))]
pub type GsoFd = std::os::fd::RawFd;
#[cfg(windows)]
pub type GsoFd = std::os::windows::io::RawSocket;

/// Largest number of segments one GSO datagram may carry. 64 frames of
/// 1472 bytes is 92 KiB, so the byte cap below is usually the binding one.
pub const MAX_GSO_SEGMENTS: usize = 64;

/// Largest aggregate the Linux stack accepts for one UDP send (64 KiB).
pub const MAX_GSO_BYTES: usize = 64 * 1024;

/// A run of equal-sized payloads that can be sent as one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GsoBatch {
    /// Bytes per segment, which is also the `UDP_SEGMENT` value to set.
    pub segment: usize,
    /// Number of segments in the aggregate.
    pub count: usize,
}

impl GsoBatch {
    /// Bytes the one `send` call must carry.
    pub fn total_bytes(&self) -> usize {
        self.segment.saturating_mul(self.count)
    }
}

/// Why a run cannot be aggregated. The caller falls back to per-frame sends;
/// this is never an error condition on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GsoRefusal {
    /// Nothing to send.
    Empty,
    /// The kernel splits on a fixed boundary, so all segments must be equal.
    UnequalPayloads,
    /// More than [`MAX_GSO_SEGMENTS`] frames.
    TooManySegments { count: usize },
    /// A segment larger than the caller's path budget.
    SegmentTooLarge { segment: usize },
    /// The aggregate is larger than [`MAX_GSO_BYTES`].
    AggregateTooLarge { total: usize },
}

impl std::fmt::Display for GsoRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GsoRefusal::Empty => f.write_str("no payloads to aggregate"),
            GsoRefusal::UnequalPayloads => {
                f.write_str("GSO needs equal-sized segments, and this run is not uniform")
            }
            GsoRefusal::TooManySegments { count } => {
                write!(f, "{count} segments exceeds the {MAX_GSO_SEGMENTS} limit")
            }
            GsoRefusal::SegmentTooLarge { segment } => {
                write!(f, "a {segment}-byte segment is over the path budget")
            }
            GsoRefusal::AggregateTooLarge { total } => {
                write!(f, "a {total}-byte aggregate exceeds {MAX_GSO_BYTES} bytes")
            }
        }
    }
}

impl std::error::Error for GsoRefusal {}

/// Decides whether `payloads` can be sent as one GSO datagram.
///
/// `max_segment` is the largest segment the path allows (for the mesh that is
/// the outer MTU minus the UDP/IP headers). A payload larger than it is refused
/// even though the kernel would accept the write, because it would be
/// fragmented on the path and defeat the point.
pub fn gso_batch(payloads: &[&[u8]], max_segment: usize) -> Result<GsoBatch, GsoRefusal> {
    let Some(first) = payloads.first() else {
        return Err(GsoRefusal::Empty);
    };
    let segment = first.len();
    if segment == 0 {
        return Err(GsoRefusal::Empty);
    }
    if segment > max_segment {
        return Err(GsoRefusal::SegmentTooLarge { segment });
    }
    if payloads.len() > MAX_GSO_SEGMENTS {
        return Err(GsoRefusal::TooManySegments {
            count: payloads.len(),
        });
    }
    if payloads.iter().any(|p| p.len() != segment) {
        return Err(GsoRefusal::UnequalPayloads);
    }
    let Some(total) = segment.checked_mul(payloads.len()) else {
        return Err(GsoRefusal::AggregateTooLarge { total: usize::MAX });
    };
    if total > MAX_GSO_BYTES {
        return Err(GsoRefusal::AggregateTooLarge { total });
    }
    Ok(GsoBatch {
        segment,
        count: payloads.len(),
    })
}

/// True when `GHOST_GSO=1` (or `true`/`yes`/`on`) is set in the environment.
pub fn gso_requested() -> bool {
    matches!(
        std::env::var("GHOST_GSO")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Validates `segments` with [`gso_batch`] and concatenates them into a single
/// contiguous buffer ready for one Linux `UDP_SEGMENT` `sendmsg` call.
pub fn prepare_gso_aggregate(
    segments: &[&[u8]],
    max_segment: usize,
) -> Result<(GsoBatch, Vec<u8>), GsoRefusal> {
    let batch = gso_batch(segments, max_segment)?;
    let mut out = Vec::with_capacity(batch.total_bytes());
    for seg in segments {
        out.extend_from_slice(seg);
    }
    Ok((batch, out))
}

/// Sends equal-sized `segments` in one `UDP_SEGMENT` message on Linux.
///
/// The segment size travels in a per-message `SOL_UDP`/`UDP_SEGMENT` control
/// message, not in a socket option: concurrent sends and a cancelled future
/// never see a changed socket state. Waits for writability through Tokio's
/// readiness tracking (`async_io`), so a full send buffer cannot block the
/// runtime.
#[cfg(target_os = "linux")]
pub async fn send_udp_gso_batch(
    sock: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    segments: &[&[u8]],
    max_segment: usize,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let (batch, aggregate) = prepare_gso_aggregate(segments, max_segment)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let segment = u16::try_from(batch.segment)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "GSO segment exceeds u16"))?;
    let fd = sock.as_raw_fd();
    sock.async_io(tokio::io::Interest::WRITABLE, || {
        sendmsg_gso(fd, target, &aggregate, segment)
    })
    .await
}

/// One non-blocking `sendmsg` carrying the `UDP_SEGMENT` control message.
#[cfg(target_os = "linux")]
fn sendmsg_gso(
    fd: std::os::fd::RawFd,
    target: std::net::SocketAddr,
    payload: &[u8],
    segment: u16,
) -> io::Result<usize> {
    let address = socket2::SockAddr::from(target);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // `CMSG_SPACE(sizeof(u16))` is 24 bytes on 64-bit glibc; eight u64 words
    // are 64 bytes and 8-byte aligned, enough for a cmsghdr on every Linux ABI.
    let mut control = [0u64; 8];
    let control_len = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
    if control_len > std::mem::size_of_val(&control) {
        return Err(io::Error::other("UDP_SEGMENT control buffer too small"));
    }
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = address.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = address.len();
    msg.msg_iov = &mut iov as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_len;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("UDP_SEGMENT control message did not fit"));
        }
        (*cmsg).cmsg_level = SOL_UDP;
        (*cmsg).cmsg_type = UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut u16, segment);
    }
    let sent = unsafe { libc::sendmsg(fd, &msg, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UDP_SEGMENT send was truncated",
        ));
    }
    Ok(sent as usize)
}

/// True when this build can call `UDP_SEGMENT`.
pub const fn gso_available() -> bool {
    cfg!(target_os = "linux")
}

/// `SOL_UDP` / `UDP_SEGMENT` / `UDP_GRO` from `<netinet/udp.h>`. Spelled out
/// because libc does not expose the last two on every version.
#[cfg(target_os = "linux")]
const SOL_UDP: libc::c_int = 17;
#[cfg(target_os = "linux")]
const UDP_SEGMENT: libc::c_int = 103;
#[cfg(target_os = "linux")]
const UDP_GRO: libc::c_int = 104;

#[cfg(target_os = "linux")]
fn setsockopt_int(fd: GsoFd, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: `fd` is a socket the caller owns and keeps open for the duration
    // of the call; the pointer and length describe `value`, which outlives it.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_UDP,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sets the segment size for the next `send()` on `fd`.
///
/// Set it from [`GsoBatch::segment`] immediately before the aggregated send.
/// A send whose length is not a multiple of the segment is refused by the
/// kernel (`EINVAL`), which is why [`gso_batch`] enforces uniformity.
#[cfg(target_os = "linux")]
pub fn set_udp_segment(fd: GsoFd, segment: u32) -> io::Result<()> {
    if segment == 0 || segment as usize > MAX_GSO_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP_SEGMENT must be between 1 and 65536 bytes",
        ));
    }
    setsockopt_int(fd, UDP_SEGMENT, segment as libc::c_int)
}

/// Asks the kernel to coalesce same-sized datagrams on receive.
#[cfg(target_os = "linux")]
pub fn set_udp_gro(fd: GsoFd, enable: bool) -> io::Result<()> {
    setsockopt_int(fd, UDP_GRO, libc::c_int::from(enable))
}

/// Non-Linux stub: the option does not exist, so the caller sends per frame.
#[cfg(not(target_os = "linux"))]
pub fn set_udp_segment(_fd: GsoFd, _segment: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP_SEGMENT is Linux-only; send one datagram per frame",
    ))
}

/// Non-Linux stub: GRO is Linux-only.
#[cfg(not(target_os = "linux"))]
pub fn set_udp_gro(_fd: GsoFd, _enable: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP_GRO is Linux-only; receive one datagram per frame",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(count: usize, len: usize) -> Vec<Vec<u8>> {
        (0..count).map(|_| vec![0u8; len]).collect()
    }

    fn slice_of(frames: &[Vec<u8>]) -> Vec<&[u8]> {
        frames.iter().map(|f| f.as_slice()).collect()
    }

    #[test]
    fn a_uniform_run_becomes_one_gso_datagram() {
        let f = frames(8, 1472);
        let batch = gso_batch(&slice_of(&f), 1472).expect("uniform fits");
        assert_eq!(batch.segment, 1472);
        assert_eq!(batch.count, 8);
        assert_eq!(batch.total_bytes(), 1472 * 8);
    }

    #[test]
    fn a_single_frame_is_a_valid_batch() {
        let f = frames(1, 576);
        let batch = gso_batch(&slice_of(&f), 1472).expect("one segment is legal");
        assert_eq!(
            batch,
            GsoBatch {
                segment: 576,
                count: 1
            }
        );
    }

    #[test]
    fn an_empty_run_is_refused() {
        assert_eq!(gso_batch(&[], 1472), Err(GsoRefusal::Empty));
        let empty = vec![0u8; 0];
        assert_eq!(gso_batch(&[empty.as_slice()], 1472), Err(GsoRefusal::Empty));
    }

    #[test]
    fn unequal_payloads_are_refused() {
        let a = vec![0u8; 576];
        let b = vec![0u8; 575];
        assert_eq!(
            gso_batch(&[a.as_slice(), b.as_slice()], 1472),
            Err(GsoRefusal::UnequalPayloads)
        );
    }

    #[test]
    fn more_than_the_segment_cap_is_refused() {
        let f = frames(MAX_GSO_SEGMENTS + 1, 32);
        assert_eq!(
            gso_batch(&slice_of(&f), 1472),
            Err(GsoRefusal::TooManySegments {
                count: MAX_GSO_SEGMENTS + 1
            })
        );
        let f = frames(MAX_GSO_SEGMENTS, 32);
        assert!(
            gso_batch(&slice_of(&f), 1472).is_ok(),
            "exactly the cap is fine"
        );
    }

    #[test]
    fn an_aggregate_over_64_kib_is_refused() {
        // 64 frames of 1472 bytes is 92 KiB, over the kernel's ceiling.
        let f = frames(MAX_GSO_SEGMENTS, 1472);
        assert_eq!(
            gso_batch(&slice_of(&f), 1472),
            Err(GsoRefusal::AggregateTooLarge {
                total: MAX_GSO_SEGMENTS * 1472
            })
        );
        let f = frames(44, 1472);
        assert!(gso_batch(&slice_of(&f), 1472).is_ok(), "44 * 1472 < 64 KiB");
    }

    #[test]
    fn a_segment_over_the_path_budget_is_refused() {
        let f = frames(2, 1500);
        assert_eq!(
            gso_batch(&slice_of(&f), 1472),
            Err(GsoRefusal::SegmentTooLarge { segment: 1500 })
        );
    }

    #[test]
    fn a_batch_never_claims_more_than_it_carries() {
        let f = frames(3, 1200);
        let batch = gso_batch(&slice_of(&f), 1200).expect("fits");
        assert_eq!(batch.total_bytes(), 3600);
        assert!(batch.total_bytes() <= MAX_GSO_BYTES);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_stub_refuses_without_touching_a_descriptor() {
        assert!(!gso_available());
        let bogus: GsoFd = GsoFd::MAX;
        assert_eq!(
            set_udp_segment(bogus, 1472).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            set_udp_gro(bogus, true).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_zero_or_oversized_segment_is_refused_before_the_syscall() {
        assert!(gso_available());
        let bogus: GsoFd = GsoFd::MAX;
        assert_eq!(
            set_udp_segment(bogus, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            set_udp_segment(bogus, (MAX_GSO_BYTES + 1) as u32)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn prepare_gso_aggregate_concatenates_equal_segments() {
        let a = [1u8; 576];
        let b = [2u8; 576];
        let (batch, agg) = prepare_gso_aggregate(&[&a, &b], 1472).expect("valid batch");
        assert_eq!(batch.segment, 576);
        assert_eq!(batch.count, 2);
        assert_eq!(agg.len(), 1152);
        assert_eq!(&agg[..576], &a);
        assert_eq!(&agg[576..], &b);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_gso_send_delivers_equal_segments_and_plain_sends_still_work() {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind rx");
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind tx");
        let target = rx.local_addr().expect("rx address");
        let first = [0x11u8; 576];
        let second = [0x22u8; 576];
        let segments = [first.as_slice(), second.as_slice()];
        let sent = send_udp_gso_batch(&tx, target, &segments, 1472)
            .await
            .expect("UDP_SEGMENT send");
        assert_eq!(sent, 1152);
        let mut buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("first segment arrives")
                .expect("recv first");
        assert_eq!(&buf[..n], &first);
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("second segment arrives")
                .expect("recv second");
        assert_eq!(&buf[..n], &second);

        tx.send_to(&first, target).await.expect("plain send");
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("plain datagram arrives")
                .expect("recv plain");
        assert_eq!(&buf[..n], &first);
    }
}
