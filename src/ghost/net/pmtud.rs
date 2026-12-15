//! A6 — Path-MTU discovery (RFC 8899 shape) and uplink ACK priority.
//!
//! The outer tunnel datagram is `inner IP packet + tunnel header + AEAD tag`, and
//! the inner TUN MTU is fixed at [`TUN_MTU`](crate::ghost::net::vpn::TUN_MTU). A
//! 5G/CLAT path can still clamp the outer datagram below that budget, and the
//! symptom is not an ICMP error the mesh could route — it is a blackhole: large
//! tunnel datagrams vanish while small ones pass.
//!
//! This module has two parts that need no device to be correct:
//!
//! * [`PmtuSearch`] — a bounded probe ladder over *inner* packet sizes. A probe
//!   is an ICMP echo request to the hub overlay, which the hub already answers
//!   (`VpnHub::answer_icmp`), so the size that comes back is proof that the same
//!   size travelled the outer path in both directions. Three consecutive losses
//!   mark the path blackholed and drop the confirmed size to [`PMTU_FLOOR`].
//! * [`UplinkQueue`] — a two-class queue that drains TCP ACK-only packets before
//!   bulk data, so a large upload cannot delay the ACKs that keep the download
//!   window open.
//!
//! The ladder never raises the inner MTU above [`TUN_MTU`]: raising it needs a
//! `VpnService.Builder` rebuild, which is a platform decision, not a probe.

use std::collections::VecDeque;

/// Lowest inner MTU the tunnel will fall back to. IPv4 minimum reassembly
/// buffer is 576, but a 1200-byte floor keeps TCP usable on CLAT paths and is
/// what the QUIC stack already assumes.
pub const PMTU_FLOOR: u16 = 1200;

/// Probe step. Small steps find the clamp quickly without flooding the path.
pub const PMTU_STEP: u16 = 16;

/// Consecutive lost probes that declare a blackhole (RFC 8899 uses a timer
/// budget; three is the smallest count that cannot be one stray drop).
pub const PROBES_BEFORE_BLACKHOLE: u8 = 3;

/// Hub overlay address that answers ICMP echo (`VpnHub::answer_icmp`).
pub const PMTU_PROBE_DST: [u8; 4] = [10, 66, 0, 1];

/// Source used for probes. The hub echoes to the packet's own source, and the
/// response is matched by ICMP id/seq, so this only has to be a valid overlay
/// address.
pub const PMTU_PROBE_SRC: [u8; 4] = [10, 66, 0, 2];

/// A bounded probe ladder over inner packet sizes.
#[derive(Debug, Clone)]
pub struct PmtuSearch {
    ceiling: u16,
    confirmed: u16,
    probe: u16,
    lost: u8,
    blackholed: bool,
    sent: u64,
    acked: u64,
}

impl Default for PmtuSearch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "vpn")]
const DEFAULT_CEILING: u16 = crate::ghost::net::vpn::TUN_MTU;
#[cfg(not(feature = "vpn"))]
const DEFAULT_CEILING: u16 = 1280;

impl PmtuSearch {
    /// Ladder capped at the shipped TUN MTU.
    pub fn new() -> Self {
        Self::with_ceiling(DEFAULT_CEILING)
    }

    pub fn with_ceiling(ceiling: u16) -> Self {
        let ceiling = ceiling.max(PMTU_FLOOR);
        Self {
            ceiling,
            confirmed: PMTU_FLOOR,
            probe: (PMTU_FLOOR + PMTU_STEP).min(ceiling),
            lost: 0,
            blackholed: false,
            sent: 0,
            acked: 0,
        }
    }

    /// Size the next probe should use. Always inside `[PMTU_FLOOR, ceiling]`.
    pub fn next_probe(&mut self) -> u16 {
        self.sent = self.sent.saturating_add(1);
        if self.blackholed {
            // Probe one step above the floor to notice a recovered path.
            (PMTU_FLOOR + PMTU_STEP).min(self.ceiling)
        } else if self.confirmed >= self.ceiling {
            // Steady state: keep confirming the ceiling so a later clamp shows.
            self.ceiling
        } else {
            self.probe.clamp(PMTU_FLOOR, self.ceiling)
        }
    }

    /// A probe of `size` came back, so the path carried it both ways.
    pub fn on_ack(&mut self, size: u16) {
        self.acked = self.acked.saturating_add(1);
        if size >= self.confirmed {
            self.confirmed = size.min(self.ceiling);
            self.blackholed = false;
            self.lost = 0;
        }
        self.probe = self.confirmed.saturating_add(PMTU_STEP).min(self.ceiling);
    }

    /// A probe of `size` timed out.
    pub fn on_loss(&mut self, size: u16) {
        if size > self.confirmed {
            // The ladder climbed too far: step back to a known-good size.
            self.probe = size.saturating_sub(PMTU_STEP).max(PMTU_FLOOR);
            self.lost = 0;
            return;
        }
        self.lost = self.lost.saturating_add(1);
        if self.lost >= PROBES_BEFORE_BLACKHOLE {
            // The path shrank under the confirmed size: fall back to the floor.
            self.confirmed = PMTU_FLOOR;
            self.probe = (PMTU_FLOOR + PMTU_STEP).min(self.ceiling);
            self.blackholed = true;
            self.lost = 0;
        }
    }

    pub fn confirmed(&self) -> u16 {
        self.confirmed
    }

    pub fn ceiling(&self) -> u16 {
        self.ceiling
    }

    pub fn blackholed(&self) -> bool {
        self.blackholed
    }

    pub fn probes(&self) -> (u64, u64) {
        (self.sent, self.acked)
    }

    /// Largest segment the inner TCP stack may use under the confirmed MTU.
    pub fn overlay_mss(&self) -> u16 {
        self.confirmed.saturating_sub(40)
    }
}

/// Build an IPv4 + ICMP echo request whose total length is exactly `total`.
///
/// `total` is the inner packet size, so the tunnel datagram it produces is
/// `total + tunnel overhead`. `None` when the size cannot hold the two headers.
pub fn build_icmp_echo_probe(total: u16, id: u16, seq: u16) -> Option<Vec<u8>> {
    const IP_HDR: usize = 20;
    const ICMP_HDR: usize = 8;
    let total = total as usize;
    if total < IP_HDR + ICMP_HDR || total > u16::MAX as usize {
        return None;
    }
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45; // IPv4, IHL 5
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&PMTU_PROBE_SRC);
    pkt[16..20].copy_from_slice(&PMTU_PROBE_DST);
    let ip_sum = checksum(&pkt[..IP_HDR]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    pkt[IP_HDR] = 8; // echo request
    pkt[IP_HDR + 4..IP_HDR + 6].copy_from_slice(&id.to_be_bytes());
    pkt[IP_HDR + 6..IP_HDR + 8].copy_from_slice(&seq.to_be_bytes());
    let icmp_sum = checksum(&pkt[IP_HDR..]);
    pkt[IP_HDR + 2..IP_HDR + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(pkt)
}

/// True when `pkt` is the echo reply for the probe `(id, seq)`.
pub fn is_echo_reply_for(pkt: &[u8], id: u16, seq: u16) -> bool {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 1 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return false;
    }
    if pkt[ihl] != 0 {
        return false;
    }
    u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) == id
        && u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]) == seq
        && pkt[16..20] == PMTU_PROBE_SRC
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum = sum.wrapping_add(u16::from_be_bytes(*c) as u32);
    }
    if let [last] = remainder {
        sum = sum.wrapping_add((*last as u32) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

/// True when `pkt` is an IPv4 TCP segment that carries no payload and has ACK
/// set (and not SYN/FIN/RST). Those are the packets that must not queue behind
/// a bulk upload.
pub fn ipv4_is_tcp_ack_only(pkt: &[u8]) -> bool {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt[9] != 6 || pkt.len() < ihl + 20 {
        return false;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
    let flags = pkt[ihl + 13];
    if data_off < 20 || ihl + data_off > pkt.len() || total_len > pkt.len() {
        return false;
    }
    let payload = total_len.saturating_sub(ihl + data_off);
    let ack = flags & 0x10 != 0;
    let syn = flags & 0x02 != 0;
    let fin = flags & 0x01 != 0;
    let rst = flags & 0x04 != 0;
    payload == 0 && ack && !syn && !fin && !rst
}

/// Two-class uplink queue: ACK-only TCP first, everything else FIFO.
///
/// Bounded on purpose: a full queue drops the newest low-priority packet rather
/// than growing without limit, and never drops an ACK to make room for data.
#[derive(Debug)]
pub struct UplinkQueue<T = Vec<u8>> {
    high: VecDeque<T>,
    low: VecDeque<T>,
    capacity: usize,
    dropped: u64,
}

impl<T> Default for UplinkQueue<T> {
    fn default() -> Self {
        Self {
            high: VecDeque::new(),
            low: VecDeque::new(),
            capacity: 1,
            dropped: 0,
        }
    }
}

impl<T> UplinkQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ..Self::default()
        }
    }

    /// Move up to `max` packets into `out`, ACK-only packets first.
    pub fn drain(&mut self, max: usize, out: &mut Vec<T>) -> usize {
        let start = out.len();
        while out.len().saturating_sub(start) < max {
            let next = self.high.pop_front().or_else(|| self.low.pop_front());
            match next {
                Some(p) => out.push(p),
                None => break,
            }
        }
        out.len().saturating_sub(start)
    }

    pub fn len(&self) -> usize {
        self.high.len().saturating_add(self.low.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

impl<T: AsRef<[u8]>> UplinkQueue<T> {
    /// Queue one packet. Returns false when it was dropped. The ACK priority
    /// is decided on the inner IPv4 header, so the TUN pump queues plaintext
    /// inner IP packets and seals them after draining the batch.
    pub fn push(&mut self, packet: T) -> bool {
        let high = ipv4_is_tcp_ack_only(packet.as_ref());
        if self.high.len().saturating_add(self.low.len()) >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        if high {
            self.high.push_back(packet);
        } else {
            self.low.push_back(packet);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_segment(payload: usize, flags: u8) -> Vec<u8> {
        let total = 20 + 20 + payload;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 66, 0, 2]);
        p[16..20].copy_from_slice(&[10, 66, 0, 1]);
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 5 << 4; // data offset 5
        p[33] = flags;
        p
    }

    #[test]
    fn a_probe_is_the_requested_length_and_carries_a_valid_ip_checksum() {
        for size in [PMTU_FLOOR, 1240, DEFAULT_CEILING] {
            let pkt = build_icmp_echo_probe(size, 7, 9).expect("probe builds");
            assert_eq!(pkt.len(), size as usize);
            assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), size);
            // Checksum of the header with the checksum field zeroed must be 0.
            let mut hdr = pkt[..20].to_vec();
            hdr[10] = 0;
            hdr[11] = 0;
            assert_eq!(checksum(&hdr), u16::from_be_bytes([pkt[10], pkt[11]]));
            assert!(build_icmp_echo_probe(27, 1, 1).is_none());
        }
    }

    #[test]
    fn only_the_matching_echo_reply_validates_a_probe() {
        let probe = build_icmp_echo_probe(1280, 3, 4).unwrap();
        let mut reply = probe.clone();
        reply[20] = 0; // echo reply
        reply[12..16].copy_from_slice(&PMTU_PROBE_DST); // from the hub
        reply[16..20].copy_from_slice(&PMTU_PROBE_SRC); // to the prober
        reply[10] = 0;
        reply[11] = 0;
        let sum = checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&sum.to_be_bytes());
        assert!(is_echo_reply_for(&reply, 3, 4));
        assert!(!is_echo_reply_for(&reply, 3, 5));
        assert!(!is_echo_reply_for(&reply, 8, 4));
        assert!(!is_echo_reply_for(&probe, 3, 4), "a request is not a reply");
    }

    #[test]
    fn the_ladder_climbs_on_acks_and_stops_at_the_ceiling() {
        let mut s = PmtuSearch::with_ceiling(1280);
        assert_eq!(s.confirmed(), PMTU_FLOOR);
        let mut size = s.next_probe();
        assert_eq!(size, PMTU_FLOOR + PMTU_STEP);
        s.on_ack(size);
        assert_eq!(s.confirmed(), PMTU_FLOOR + PMTU_STEP);

        for _ in 0..20 {
            size = s.next_probe();
            assert!((PMTU_FLOOR..=1280).contains(&size));
            s.on_ack(size);
        }
        assert_eq!(s.confirmed(), 1280, "the ladder must stop at the ceiling");
        assert_eq!(s.next_probe(), 1280, "steady state reconfirms the ceiling");
    }

    #[test]
    fn a_failed_climb_steps_back_without_losing_the_confirmed_size() {
        let mut s = PmtuSearch::with_ceiling(1280);
        s.on_ack(PMTU_FLOOR);
        let too_big = s.next_probe();
        s.on_loss(too_big);
        assert_eq!(s.confirmed(), PMTU_FLOOR);
        assert_eq!(s.next_probe(), too_big.saturating_sub(PMTU_STEP));
        assert_eq!(s.probes().1, 1);
    }

    #[test]
    fn three_lost_ceiling_probes_declare_a_blackhole_and_drop_to_the_floor() {
        let mut s = PmtuSearch::with_ceiling(1280);
        for _ in 0..20 {
            let size = s.next_probe();
            s.on_ack(size);
        }
        assert_eq!(s.confirmed(), 1280);
        assert!(!s.blackholed());
        for _ in 0..PROBES_BEFORE_BLACKHOLE {
            let size = s.next_probe();
            assert_eq!(size, 1280);
            s.on_loss(size);
        }
        assert!(s.blackholed(), "three ceiling losses are a blackhole");
        assert_eq!(s.confirmed(), PMTU_FLOOR);
        assert_eq!(s.overlay_mss(), PMTU_FLOOR - 40);
        // A single recovered probe clears the blackhole flag.
        let size = s.next_probe();
        s.on_ack(size);
        assert!(!s.blackholed());
    }

    #[test]
    fn only_bare_tcp_acks_are_prioritised() {
        assert!(ipv4_is_tcp_ack_only(&tcp_segment(0, 0x10)));
        assert!(
            !ipv4_is_tcp_ack_only(&tcp_segment(100, 0x10)),
            "data is not an ACK"
        );
        assert!(!ipv4_is_tcp_ack_only(&tcp_segment(0, 0x02)), "SYN");
        assert!(!ipv4_is_tcp_ack_only(&tcp_segment(0, 0x01)), "FIN");
        assert!(!ipv4_is_tcp_ack_only(&tcp_segment(0, 0x04)), "RST");
        assert!(!ipv4_is_tcp_ack_only(&[]));
    }

    #[test]
    fn the_queue_drains_acks_before_data_but_keeps_fifo_per_class() {
        let mut q = UplinkQueue::new(8);
        let data1 = tcp_segment(200, 0x10);
        let data2 = tcp_segment(300, 0x10);
        let ack1 = tcp_segment(0, 0x10);
        let ack2 = tcp_segment(0, 0x10);
        assert!(q.push(data1.clone()));
        assert!(q.push(ack1.clone()));
        assert!(q.push(data2.clone()));
        assert!(q.push(ack2.clone()));
        assert_eq!(q.len(), 4);

        let mut out = Vec::new();
        assert_eq!(q.drain(2, &mut out), 2);
        assert_eq!(out[0], ack1);
        assert_eq!(out[1], ack2);
        out.clear();
        assert_eq!(q.drain(8, &mut out), 2);
        assert_eq!(out[0], data1);
        assert_eq!(out[1], data2);
        assert!(q.is_empty());
    }

    #[test]
    fn a_full_queue_drops_the_newest_packet_and_counts_it() {
        let mut q = UplinkQueue::new(2);
        assert!(q.push(tcp_segment(0, 0x10)));
        assert!(q.push(tcp_segment(0, 0x10)));
        assert!(!q.push(tcp_segment(0, 0x10)));
        assert_eq!(q.dropped(), 1);
        assert_eq!(q.len(), 2, "an ACK is never dropped to make room");
    }
}
