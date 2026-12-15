//! VPN client pump: TUN ⇄ mesh with UNRELIABLE tunnel datagrams.
//!
//! Implements PROTOTYPE.md rule 1: packets from the TUN are sealed
//! (`seal_datagram`, own counter space + epoch) and handed to the caller's
//! mesh sender — never registered with AckEngine, never retransmitted, never
//! reordered. Inbound datagrams go through `VpnIngress` (auth + replay only)
//! and are written to the TUN immediately: no head-of-line blocking.
//!
//! The mesh transport itself is abstracted behind [`MeshSender`] /
//! [`MeshReceiver`] so tests run against in-memory queues (and the
//! LossyVirtualLink in `virtual_net.rs`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::dns_cache::{question_signature, DnsCache};
use super::{seal_datagram, OpenOutcome, VpnIngress};
use crate::ghost::net::pmtud::{self, PmtuSearch};

pub trait MeshSender: Send + Sync {
    fn send_datagram(&self, wire: Vec<u8>);
}

pub trait MeshReceiver: Send {
    fn recv_datagram(&mut self) -> Option<Vec<u8>>;
}

pub struct ClientState {
    pub fingerprint: String,
    pub epoch: AtomicU32,
    tx_counter: AtomicU64,
    key: Mutex<[u8; 32]>,
    ingress: VpnIngress,
    pub watchdog: Mutex<resilience::TunnelWatchdog>,
    last_inbound_ms: AtomicU64,
    /// Answers this node already holds, so a repeated lookup never enters the
    /// tunnel. Filled from the replies the tunnel delivers (`note_dns_reply`),
    /// which are exactly the packets the resolver actually sent.
    pub dns: DnsCache,
    /// First time an identical query was forwarded and not yet answered: the
    /// RFC 8767 serve-stale clock.
    pending_dns: Mutex<HashMap<(Vec<u8>, u16, u16), Instant>>,
    /// A6: path-MTU probe ladder over inner packet sizes.
    pmtud: Mutex<PmtuSearch>,
    /// `(id, seq, size)` of the one probe that is in flight.
    pmtu_inflight: Mutex<Option<(u16, u16, u16, Instant)>>,
    pmtu_seq: AtomicU16,
}

/// ICMP echo identifier used for path-MTU probes (byte-swapped port 0xBEEF,
/// so an unrelated ping owned by another process cannot match by accident).
const PMTU_PROBE_ID: u16 = 0xBEEF;

impl ClientState {
    pub fn new(fingerprint: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            fingerprint: fingerprint.into(),
            epoch: AtomicU32::new(1),
            tx_counter: AtomicU64::new(1),
            key: Mutex::new(key),
            ingress: VpnIngress::new(),
            watchdog: Mutex::new(resilience::TunnelWatchdog::new()),
            last_inbound_ms: AtomicU64::new(0),
            dns: DnsCache::new(),
            pending_dns: Mutex::new(HashMap::new()),
            pmtud: Mutex::new(PmtuSearch::new()),
            pmtu_inflight: Mutex::new(None),
            pmtu_seq: AtomicU16::new(1),
        }
    }

    pub fn set_key(&self, k: [u8; 32]) {
        *self.key.lock() = k;
    }

    pub fn key(&self) -> [u8; 32] {
        *self.key.lock()
    }

    pub fn rotate_epoch(&self) -> u32 {
        self.tx_counter.store(1, Ordering::Relaxed);
        let e = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        self.ingress.evict(&self.fingerprint);
        e
    }

    pub fn note_inbound(&self) {
        self.last_inbound_ms.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            Ordering::Relaxed,
        );
    }

    pub fn last_inbound_ms(&self) -> u64 {
        self.last_inbound_ms.load(Ordering::Relaxed)
    }

    pub fn current_epoch(&self) -> u32 {
        self.epoch.load(Ordering::Relaxed)
    }

    /// A6 — build and seal the next path-MTU probe, if one is due.
    ///
    /// A probe that has been in flight for `timeout` counts as lost, which is
    /// what feeds the ladder's blackhole detection. The returned datagram is
    /// sealed exactly like user traffic, so the probe measures the real path
    /// including the tunnel header, not a bare UDP ping.
    pub fn pmtu_probe_wire(&self, now: Instant, timeout: Duration) -> Option<Vec<u8>> {
        {
            let mut inflight = self.pmtu_inflight.lock();
            if let Some((_, _, size, at)) = *inflight {
                if now.saturating_duration_since(at) < timeout {
                    return None;
                }
                inflight.take();
                drop(inflight);
                self.pmtud.lock().on_loss(size);
            }
        }
        self.seal_pmtu_probe(now)
    }

    /// A5 — a probe for a staged handover candidate. Unlike [`pmtu_probe_wire`]
    /// this never returns `None` because another probe is in flight: the
    /// candidate needs its own datagram, and the older probe is simply retired
    /// (its reply would only have confirmed a size the ladder already knows).
    pub fn pmtu_validation_probe(&self, now: Instant) -> Option<Vec<u8>> {
        self.pmtu_inflight.lock().take();
        self.seal_pmtu_probe(now)
    }

    fn seal_pmtu_probe(&self, now: Instant) -> Option<Vec<u8>> {
        let size = self.pmtud.lock().next_probe();
        let seq = self.pmtu_seq.fetch_add(1, Ordering::Relaxed);
        let packet = pmtud::build_icmp_echo_probe(size, PMTU_PROBE_ID, seq)?;
        let wire = seal_from_tun(self, &packet)?;
        *self.pmtu_inflight.lock() = Some((PMTU_PROBE_ID, seq, size, now));
        Some(wire)
    }

    /// A6 — a tunnel-delivered packet matched the in-flight probe.
    ///
    /// Returns true only for the reply to the probe that is actually in flight,
    /// so late replies and unrelated pings cannot raise the confirmed size.
    pub fn note_pmtu_reply(&self, ip_packet: &[u8]) -> bool {
        let mut inflight = self.pmtu_inflight.lock();
        let Some((id, seq, size, _)) = *inflight else {
            return false;
        };
        if !pmtud::is_echo_reply_for(ip_packet, id, seq) {
            return false;
        }
        inflight.take();
        drop(inflight);
        self.pmtud.lock().on_ack(size);
        true
    }

    /// Confirmed inner MTU. Starts at the safe floor and only moves on proof.
    pub fn confirmed_inner_mtu(&self) -> u16 {
        self.pmtud.lock().confirmed()
    }

    pub fn pmtu_blackholed(&self) -> bool {
        self.pmtud.lock().blackholed()
    }

    /// `(probes_sent, probes_acked)`.
    pub fn pmtu_probes(&self) -> (u64, u64) {
        self.pmtud.lock().probes()
    }

    pub fn tx_counter(&self) -> u64 {
        self.tx_counter.load(Ordering::Relaxed)
    }

    /// Learns from a DNS reply the tunnel delivered: only a packet whose source
    /// port is 53 is stored, and the response's own question keys it.
    pub fn note_dns_reply(&self, ip_packet: &[u8]) {
        let Some((payload, (_, src_port), _)) = udp_parts(ip_packet) else {
            return;
        };
        if src_port != 53 {
            return;
        }
        self.dns.store(payload);
        if let Some(sig) = question_signature(payload) {
            self.pending_dns.lock().remove(&sig);
        }
    }

    /// Answers a DNS query from the client's own cache, as a complete inner IP
    /// packet addressed back to the sender. `None` means it must be tunnelled.
    pub fn local_dns_reply(&self, ip_packet: &[u8]) -> Option<Vec<u8>> {
        let (payload, (src, src_port), (dst, dst_port)) = udp_parts(ip_packet)?;
        if dst_port != 53 || payload.len() < 12 {
            return None;
        }
        let answer = self.dns.answer(payload)?;
        if let Some(sig) = question_signature(payload) {
            self.pending_dns.lock().remove(&sig);
        }
        super::hub::build_udp_packet(dst, dst_port, src, src_port, &answer)
    }

    /// Decides what to do with one inner packet on the client's send path.
    ///
    /// Order: a fresh cached answer goes straight back to the TUN; an identical
    /// query that has been outstanding for `stale_after` (a resolver that is
    /// not answering — RFC 8767 says 1.8 s is a reasonable floor) is answered
    /// from the expired entry with [`super::dns_cache::STALE_TTL`]; everything
    /// else is forwarded and the pending clock starts on first sight.
    pub fn dns_plan(&self, ip_packet: &[u8], now: Instant, stale_after: Duration) -> DnsAction {
        let Some((payload, (src, src_port), (dst, dst_port))) = udp_parts(ip_packet) else {
            return DnsAction::Forward;
        };
        if dst_port != 53 {
            return DnsAction::Forward;
        }
        // G13: the query reached the TUN, so the host did not resolve it.
        // Recorded before any cache branch, because a cached answer is still
        // proof that the name never left through the system resolver.
        crate::ghost::v2::xray::note_tunnelled_dns_query();
        if let Some(reply) = self.local_dns_reply(ip_packet) {
            return DnsAction::Answer(reply);
        }
        let Some(sig) = question_signature(payload) else {
            return DnsAction::Forward;
        };
        let mut pending = self.pending_dns.lock();
        let due = match pending.get(&sig) {
            Some(first) => now.saturating_duration_since(*first) >= stale_after,
            None => {
                pending.insert(sig.clone(), now);
                false
            }
        };
        if !due {
            return DnsAction::Forward;
        }
        let Some(stale) = self.dns.answer_stale(payload) else {
            return DnsAction::Forward;
        };
        pending.remove(&sig);
        match super::hub::build_udp_packet(dst, dst_port, src, src_port, &stale) {
            Some(reply) => DnsAction::Answer(reply),
            None => DnsAction::Forward,
        }
    }
}

/// What the client's send path must do with one inner packet.
pub enum DnsAction {
    /// Seal and send it through the tunnel as usual.
    Forward,
    /// Write this inner packet back to the TUN instead (cache or stale hit).
    Answer(Vec<u8>),
}

/// Splits an inner IPv4 or IPv6 UDP packet into
/// `(payload, (src, src_port), (dst, dst_port))`.
///
/// C3: IPv6 is accepted with a plain 40-byte header and next header 17. A
/// packet with any extension header, a fragment header or a non-UDP next
/// header returns `None`, so it keeps the ordinary tunnel path unchanged.
/// The IPv4 branch is byte-for-byte the same rule as before.
fn udp_parts(pkt: &[u8]) -> Option<(&[u8], (IpAddr, u16), (IpAddr, u16))> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            if pkt.len() < 28 || pkt[9] != 17 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 {
                return None;
            }
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            Some((
                pkt.get(ihl + 8..)?,
                (IpAddr::V4(src), src_port),
                (IpAddr::V4(dst), dst_port),
            ))
        }
        Some(6) => {
            // 40-byte fixed header + 8-byte UDP header.
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if payload_len < 8 || pkt.len() < 40 + payload_len {
                return None;
            }
            let mut s = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            Some((
                &pkt[48..40 + payload_len],
                (IpAddr::V6(Ipv6Addr::from(s)), src_port),
                (IpAddr::V6(Ipv6Addr::from(d)), dst_port),
            ))
        }
        _ => None,
    }
}

#[derive(Debug)]
pub enum PumpError {
    Tun(std::io::Error),
    PacketTooBig(usize),
}

// A TUN device never hands up more than one MTU-sized IP packet, so that is
// the limit — not `TUN_MTU - 20`, which silently dropped every full-size
// segment (MSS + 40 B headers > TUN_MTU - 20 for the clamped MSS) on the
// client's own send path. The framing budget is asserted in
// `tests::sealed_tunnel_datagram_fits_a_bulk_frame`.
pub const MAX_IP_PACKET: usize = super::TUN_MTU as usize;

pub fn seal_from_tun(state: &ClientState, ip_packet: &[u8]) -> Option<Vec<u8>> {
    if ip_packet.len() > MAX_IP_PACKET {
        return None;
    }
    let e = state.current_epoch();
    let ctr = state.tx_counter.fetch_add(1, Ordering::Relaxed);
    Some(seal_datagram(&state.key(), e, ctr, ip_packet))
}

/// B1 — seals one TUN packet into a pooled [`FrameBuf`] instead of allocating
/// a fresh `Vec<u8>` per packet. Returns `None` for an oversized packet or when
/// the slab pool is exhausted; the caller then falls back to [`seal_from_tun`]
/// or drops the packet.
pub fn seal_from_tun_slab(
    state: &ClientState,
    ip_packet: &[u8],
    pool: &crate::ghost::net::slab::SlabPool,
) -> Option<crate::ghost::net::slab::FrameBuf> {
    if ip_packet.len() > MAX_IP_PACKET {
        return None;
    }
    let mut buf = pool.acquire()?;
    let e = state.current_epoch();
    let ctr = state.tx_counter.fetch_add(1, Ordering::Relaxed);
    crate::ghost::net::vpn::seal_datagram_into(&mut buf, &state.key(), e, ctr, ip_packet).ok()?;
    Some(buf)
}

pub fn seal_v2_from_tun(state: &ClientState, ip_packet: &[u8]) -> Option<Vec<u8>> {
    if ip_packet.len() > MAX_IP_PACKET {
        return None;
    }
    let e = state.current_epoch();
    let ctr = state.tx_counter.fetch_add(1, Ordering::Relaxed);
    Some(crate::ghost::net::vpn::seal_datagram_v2(e, ctr, ip_packet))
}

fn deliver_outcome_to_tun(
    state: &ClientState,
    outcome: OpenOutcome,
    tun: &dyn crate::ghost::net::vpn::tun::TunDevice,
) -> (bool, bool) {
    match outcome {
        OpenOutcome::Accepted {
            ip_packet,
            advanced,
        } => {
            state.note_inbound();
            // Every client path (desktop pump, Android drain) delivers replies
            // through here, so the DNS cache is filled without a second call
            // site: a reply the resolver really sent is what gets learned.
            state.note_dns_reply(&ip_packet);
            // A6: the same single delivery point confirms a path-MTU probe.
            state.note_pmtu_reply(&ip_packet);
            match tun.write_packet(&ip_packet) {
                Ok(_) => (true, advanced),
                Err(_) => (false, advanced),
            }
        }
        _ => (false, false),
    }
}

pub fn open_to_tun(
    state: &ClientState,
    wire: &[u8],
    tun: &dyn crate::ghost::net::vpn::tun::TunDevice,
) -> (bool, bool) {
    let e = state.current_epoch();
    let outcome = state
        .ingress
        .open(&state.key(), &state.fingerprint, e, wire);
    deliver_outcome_to_tun(state, outcome, tun)
}

pub fn open_v2_to_tun(
    state: &ClientState,
    wire: &[u8],
    tun: &dyn crate::ghost::net::vpn::tun::TunDevice,
) -> (bool, bool) {
    let e = state.current_epoch();
    let outcome = state.ingress.open_v2(&state.fingerprint, e, wire);
    deliver_outcome_to_tun(state, outcome, tun)
}

#[cfg(test)]
mod tests {
    use super::super::TUNNEL_HDR_LEN;
    use super::*;

    /// A minimal DNS query for `example.com` inside a UDP packet of the given
    /// address family, built by the same helper the hub uses for replies.
    fn dns_query_to(dst: IpAddr, client: IpAddr, client_port: u16) -> Vec<u8> {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        crate::ghost::net::vpn::hub::build_udp_packet(client, client_port, dst, 53, &q)
            .expect("packet")
    }

    #[test]
    fn an_ipv6_dns_query_is_parsed_and_enters_the_same_dns_path() {
        let client = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2));
        let resolver = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
        let pkt = dns_query_to(resolver, client, 40000);
        let (payload, (src, sport), (dst, dport)) = udp_parts(&pkt).expect("v6 UDP parses");
        assert_eq!(src, client);
        assert_eq!(dst, resolver);
        assert_eq!(sport, 40000);
        assert_eq!(dport, 53);
        assert!(!payload.is_empty(), "the DNS payload is passed through");

        // The same decision path as IPv4: no cache entry yet, so the query is
        // forwarded into the tunnel rather than answered locally.
        let state = ClientState::new("peer", [0x42; 32]);
        assert!(matches!(
            state.dns_plan(&pkt, Instant::now(), Duration::from_millis(1800)),
            DnsAction::Forward
        ));
    }

    #[test]
    fn icmpv6_and_truncated_ipv6_packets_are_refused() {
        let client = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2));
        let hub = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 1));
        let mut icmp = dns_query_to(hub, client, 40000);
        icmp[6] = 58; // next header = ICMPv6
        assert!(udp_parts(&icmp).is_none(), "ICMPv6 is not UDP");

        let full = dns_query_to(hub, client, 40000);
        assert!(udp_parts(&full[..20]).is_none(), "short header");
        assert!(udp_parts(&full[..44]).is_none(), "UDP header cut in half");
    }

    #[test]
    fn ipv4_dns_parsing_is_unchanged() {
        let client = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 10));
        let resolver = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let pkt = dns_query_to(resolver, client, 40001);
        let (payload, (src, sport), (dst, dport)) = udp_parts(&pkt).expect("v4 UDP parses");
        assert_eq!((src, sport, dst, dport), (client, 40001, resolver, 53));
        assert!(!payload.is_empty());
    }
    use crate::ghost::net::vpn::tun::FakeTun;

    struct ChanSender(std::sync::mpsc::Sender<Vec<u8>>);
    struct ChanReceiver(std::sync::mpsc::Receiver<Vec<u8>>);

    impl MeshSender for ChanSender {
        fn send_datagram(&self, wire: Vec<u8>) {
            let _ = self.0.send(wire);
        }
    }
    impl MeshReceiver for ChanReceiver {
        fn recv_datagram(&mut self) -> Option<Vec<u8>> {
            self.0.recv().ok()
        }
    }

    #[test]
    fn client_roundtrip_perfect_link() {
        let key = [9u8; 32];
        let phone = Arc::new(ClientState::new("phone", key));
        let hub_ing = VpnIngress::new();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let sender = ChanSender(tx);
        let mut recv = ChanReceiver(rx);

        let mut tun = FakeTun::new();
        tun.push_inbound(vec![0x45u8; 40]);
        let mut rbuf = [0u8; 1400];
        let n = crate::ghost::net::vpn::tun::TunDevice::read_packet(&mut tun, &mut rbuf).unwrap();
        let wire = seal_from_tun(&phone, &rbuf[..n]).unwrap();
        sender.send_datagram(wire);
        let wire = recv.recv_datagram().unwrap();
        let hub_epoch = 1;
        match hub_ing.open(&key, "phone", hub_epoch, &wire) {
            OpenOutcome::Accepted {
                ip_packet,
                advanced,
            } => {
                assert_eq!(ip_packet, vec![0x45u8; 40]);
                assert!(advanced);
            }
            _ => panic!("hub must accept first packet"),
        }

        let reply = seal_datagram(&key, hub_epoch, 1, &[0x45u8; 60]);
        let (accepted, _adv) = open_to_tun(&phone, &reply, &tun);
        assert!(accepted);
        let out = tun.drain_outbound();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0x45u8; 60]);
    }

    #[test]
    fn epoch_rotation_resets_counters_and_windows() {
        let key = [5u8; 32];
        let c = ClientState::new("c", key);
        let w1 = seal_from_tun(&c, &[1u8; 20]).unwrap();
        let w2 = seal_from_tun(&c, &[2u8; 20]).unwrap();
        let new_epoch = c.rotate_epoch();
        assert_eq!(new_epoch, 2);
        let ing = VpnIngress::new();
        assert!(matches!(ing.open(&key, "c", 2, &w1), OpenOutcome::AuthFail));
        let w3 = seal_from_tun(&c, &[3u8; 20]).unwrap();
        assert!(matches!(
            ing.open(&key, "c", 2, &w3),
            OpenOutcome::Accepted { .. }
        ));
        assert!(matches!(ing.open(&key, "c", 2, &w2), OpenOutcome::AuthFail));
    }

    #[test]
    fn oversized_packets_are_refused() {
        let c = ClientState::new("c", [1u8; 32]);
        assert!(seal_from_tun(&c, &vec![0u8; MAX_IP_PACKET + 1]).is_none());
        assert!(seal_from_tun(&c, &vec![0u8; MAX_IP_PACKET]).is_some());
    }

    #[test]
    fn slab_sealed_tunnel_datagram_roundtrips_and_returns_to_the_pool() {
        let key = [0x5Bu8; 32];
        let c = ClientState::new("c", key);
        let pool = crate::ghost::net::slab::SlabPool::new(2);
        let packet = vec![0x45u8; 60];
        let wire = seal_from_tun_slab(&c, &packet, &pool).expect("slab seal");
        assert_eq!(
            wire.len(),
            crate::ghost::net::vpn::TUNNEL_HDR_LEN + packet.len() + 16,
            "header + ciphertext + tag, no second allocation"
        );
        let ingress = crate::ghost::net::vpn::VpnIngress::new();
        match ingress.open(&key, "c", c.current_epoch(), wire.as_slice()) {
            crate::ghost::net::vpn::OpenOutcome::Accepted { ip_packet, .. } => {
                assert_eq!(ip_packet, packet)
            }
            _ => panic!("the slab-sealed datagram must open like seal_datagram"),
        }
        drop(wire);
        assert_eq!(pool.outstanding(), 0);
        assert_eq!(pool.available(), 2);
        assert!(pool.hits() >= 1, "the block came from the free list");
    }

    #[test]
    fn slab_seal_refuses_an_oversized_packet_before_taking_a_block() {
        let c = ClientState::new("c", [1u8; 32]);
        let pool = crate::ghost::net::slab::SlabPool::new(1);
        assert!(seal_from_tun_slab(&c, &vec![0u8; MAX_IP_PACKET + 1], &pool).is_none());
        assert_eq!(pool.outstanding(), 0);
    }

    #[test]
    fn sealed_tunnel_datagram_fits_a_bulk_frame() {
        use crate::ghost::net::{GTF_BULK_SIZE, MAX_BULK_PAYLOAD_LEN, V2_MAX_BULK_PAYLOAD_LEN};

        // The TUN can never hand up more than one MTU-sized IP packet.
        assert!(crate::ghost::net::vpn::TUN_MTU as usize <= MAX_IP_PACKET);

        let worst = vec![0x45u8; MAX_IP_PACKET];
        let wire = seal_datagram(&[7u8; 32], 1, 1, &worst);
        let overhead = TUNNEL_HDR_LEN + 16;
        assert_eq!(wire.len(), MAX_IP_PACKET + overhead);
        assert!(
            wire.len() <= V2_MAX_BULK_PAYLOAD_LEN,
            "sealed datagram ({} B) must fit a GTF v2 bulk payload ({V2_MAX_BULK_PAYLOAD_LEN} B) — \
             anything larger would fragment the tunnel",
            wire.len()
        );
        assert!(
            wire.len() <= MAX_BULK_PAYLOAD_LEN,
            "sealed datagram ({} B) must fit a GTF v1 bulk payload ({MAX_BULK_PAYLOAD_LEN} B)",
            wire.len()
        );
        assert!(GTF_BULK_SIZE >= wire.len());
    }

    #[test]
    fn a_pmtu_probe_is_sealed_at_the_first_ladder_size() {
        let c = ClientState::new("c", [4u8; 32]);
        let now = Instant::now();
        let wire = c
            .pmtu_probe_wire(now, Duration::from_millis(500))
            .expect("a probe is due at start");
        let expected = crate::ghost::net::pmtud::PMTU_FLOOR + crate::ghost::net::pmtud::PMTU_STEP;
        assert_eq!(
            wire.len(),
            expected as usize + TUNNEL_HDR_LEN + 16,
            "the probe must be sealed like user traffic, at the ladder size"
        );
        assert!(
            c.pmtu_probe_wire(now, Duration::from_millis(500)).is_none(),
            "only one probe may be in flight"
        );
    }

    #[test]
    fn only_the_matching_echo_reply_raises_the_confirmed_mtu() {
        let c = ClientState::new("c", [4u8; 32]);
        let now = Instant::now();
        c.pmtu_probe_wire(now, Duration::from_millis(500)).unwrap();
        let seq = c.pmtu_seq.load(Ordering::Relaxed) - 1;
        let size = crate::ghost::net::pmtud::PMTU_FLOOR + crate::ghost::net::pmtud::PMTU_STEP;

        // A request, a wrong sequence, and an unrelated ping must not confirm.
        let request = crate::ghost::net::pmtud::build_icmp_echo_probe(size, PMTU_PROBE_ID, seq)
            .expect("probe");
        assert!(!c.note_pmtu_reply(&request), "a request is not a reply");

        let mut reply = request.clone();
        reply[20] = 0; // echo reply
        reply[12..16].copy_from_slice(&crate::ghost::net::pmtud::PMTU_PROBE_DST);
        reply[16..20].copy_from_slice(&crate::ghost::net::pmtud::PMTU_PROBE_SRC);
        // A reply to a different probe id must not confirm this one.
        reply[24..26].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
        reply[10] = 0;
        reply[11] = 0;
        let sum = crate::ghost::net::vpn::hub::internet_checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&sum.to_be_bytes());
        assert!(!c.note_pmtu_reply(&reply), "wrong seq must not confirm");

        let mut correct = crate::ghost::net::pmtud::build_icmp_echo_probe(size, PMTU_PROBE_ID, seq)
            .expect("probe");
        correct[20] = 0;
        correct[12..16].copy_from_slice(&crate::ghost::net::pmtud::PMTU_PROBE_DST);
        correct[16..20].copy_from_slice(&crate::ghost::net::pmtud::PMTU_PROBE_SRC);
        correct[10] = 0;
        correct[11] = 0;
        let sum = crate::ghost::net::vpn::hub::internet_checksum(&correct[..20]);
        correct[10..12].copy_from_slice(&sum.to_be_bytes());
        assert!(c.note_pmtu_reply(&correct), "the in-flight reply confirms");
        assert_eq!(c.confirmed_inner_mtu(), size);
        assert!(
            !c.note_pmtu_reply(&correct),
            "a replay cannot confirm twice"
        );
    }

    #[test]
    fn a_probe_that_times_out_does_not_raise_the_confirmed_mtu() {
        let c = ClientState::new("c", [4u8; 32]);
        let now = Instant::now();
        c.pmtu_probe_wire(now, Duration::from_millis(100)).unwrap();
        assert_eq!(
            c.confirmed_inner_mtu(),
            crate::ghost::net::pmtud::PMTU_FLOOR
        );
        let next = c.pmtu_probe_wire(now + Duration::from_millis(101), Duration::from_millis(100));
        assert!(
            next.is_some(),
            "a timed-out probe is retired and the ladder moves on"
        );
        assert_eq!(
            c.confirmed_inner_mtu(),
            crate::ghost::net::pmtud::PMTU_FLOOR,
            "no proof, no raise"
        );
    }

    fn dns_message(id: u16, name: &str, ttl: Option<u32>) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let mut qlen = 1;
        for label in name.split('.').filter(|l| !l.is_empty()) {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
            qlen += 1 + label.len();
        }
        m.push(0);
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        if let Some(ttl) = ttl {
            m[2] = 0x81;
            m[3] = 0x80;
            m[7] = 1; // ancount
            m.extend_from_slice(&[0xC0, 0x0C]);
            m.extend_from_slice(&1u16.to_be_bytes());
            m.extend_from_slice(&1u16.to_be_bytes());
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&4u16.to_be_bytes());
            m.extend_from_slice(&[93, 184, 216, 34]);
        }
        let _ = qlen;
        m
    }

    fn wrap_udp(payload: &[u8], src_port: u16, dst_port: u16) -> Vec<u8> {
        crate::ghost::net::vpn::hub::build_udp_packet(
            IpAddr::V4(if src_port == 53 {
                Ipv4Addr::new(1, 1, 1, 1)
            } else {
                Ipv4Addr::new(10, 66, 0, 10)
            }),
            src_port,
            IpAddr::V4(if src_port == 53 {
                Ipv4Addr::new(10, 66, 0, 10)
            } else {
                Ipv4Addr::new(1, 1, 1, 1)
            }),
            dst_port,
            payload,
        )
        .expect("udp packet")
    }

    #[test]
    fn a_repeated_lookup_is_answered_locally() {
        let c = ClientState::new("c", [3u8; 32]);
        c.dns.store(&dns_message(11, "cdn.example.com", Some(60)));

        let query = wrap_udp(&dns_message(99, "cdn.example.com", None), 51555, 53);
        let reply = c
            .local_dns_reply(&query)
            .expect("cache hit answers locally");
        let payload = &reply[28..];
        assert_eq!(&payload[0..2], &99u16.to_be_bytes(), "caller's ID");
        assert_eq!(&reply[12..16], &[1, 1, 1, 1], "reply claims the resolver");
        assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), 51555);
        assert_eq!(payload[6..8], 1u16.to_be_bytes(), "one answer");
    }

    #[test]
    fn tunnelled_replies_fill_the_client_cache() {
        let c = ClientState::new("c", [2u8; 32]);
        let reply = wrap_udp(&dns_message(5, "a.example.com", Some(60)), 53, 51555);
        c.note_dns_reply(&reply);
        assert_eq!(c.dns.len(), 1);

        // A non-DNS source port is not learned from.
        c.note_dns_reply(&wrap_udp(b"not dns", 443, 51555));
        assert_eq!(c.dns.len(), 1);

        // A truncated DNS-looking packet cannot panic or be stored.
        c.note_dns_reply(&wrap_udp(&[0x12, 0x34], 53, 51555));
        assert_eq!(c.dns.len(), 1);
    }

    #[test]
    fn serve_stale_needs_the_timeout_and_a_cached_answer() {
        let c = ClientState::new("c", [4u8; 32]);
        c.dns.store(&dns_message(1, "stale.example.com", Some(5)));
        c.dns.age_all(Duration::from_secs(60));
        let query = wrap_udp(&dns_message(7, "stale.example.com", None), 51555, 53);
        let t0 = Instant::now();
        let window = Duration::from_millis(1800);

        assert!(
            matches!(c.dns_plan(&query, t0, window), DnsAction::Forward),
            "first sight of the query is forwarded (and the clock starts)"
        );
        assert!(
            matches!(
                c.dns_plan(&query, t0 + Duration::from_millis(500), window),
                DnsAction::Forward
            ),
            "inside the window the resolver still gets its chance"
        );
        match c.dns_plan(&query, t0 + Duration::from_secs(2), window) {
            DnsAction::Answer(pkt) => {
                let payload = &pkt[28..];
                assert_eq!(&payload[0..2], &7u16.to_be_bytes());
                // 12 header + qname (labels + root) + qtype/qclass + answer
                // (2 name ptr + 2 type + 2 class) → the TTL field.
                let qname = 1 + "stale".len() + 1 + "example".len() + 1 + "com".len() + 1;
                let ttl_off = 12 + qname + 4 + 6;
                assert_eq!(
                    u32::from_be_bytes(payload[ttl_off..ttl_off + 4].try_into().unwrap()),
                    super::super::dns_cache::STALE_TTL
                );
            }
            DnsAction::Forward => panic!("an expired cached answer must be served stale"),
        }
        assert_eq!(c.dns.stale_served(), 1);
    }

    #[test]
    fn the_delivery_path_is_what_fills_the_client_cache() {
        let key = [8u8; 32];
        let phone = ClientState::new("phone", key);
        let tun = FakeTun::new();
        let reply_ip = wrap_udp(&dns_message(3, "nas.home", Some(60)), 53, 51555);
        let wire = seal_datagram(&key, 1, 1, &reply_ip);
        let (accepted, _) = open_to_tun(&phone, &wire, &tun);
        assert!(accepted);
        assert_eq!(phone.dns.len(), 1, "open_to_tun learns from the reply");
        assert_eq!(tun.drain_outbound().len(), 1, "and still writes the TUN");
    }

    #[test]
    fn an_error_is_never_served_from_the_client_cache() {
        let c = ClientState::new("c", [5u8; 32]);
        let mut err = dns_message(1, "gone.example.com", Some(60));
        err[3] = 0x83; // rcode 3 (NXDOMAIN)
        c.dns.store(&err);
        c.dns.age_all(Duration::from_secs(600));
        assert_eq!(c.dns.len(), 0, "errors are not cached at all");

        let query = wrap_udp(&dns_message(2, "gone.example.com", None), 51555, 53);
        let t0 = Instant::now();
        let _ = c.dns_plan(&query, t0, Duration::from_millis(1800));
        assert!(matches!(
            c.dns_plan(
                &query,
                t0 + Duration::from_secs(5),
                Duration::from_millis(1800)
            ),
            DnsAction::Forward
        ));
    }
}

pub mod resilience {
    //! Decides WHEN the tunnel looks dead and drives recovery: an ICMP echo
    //! keepalive to the hub's overlay IP (the hub already answers it —
    //! `answer_icmp`), then a fresh handshake with exponential backoff. Pure
    //! state machine: callers inject `Instant`s, so every transition is
    //! unit-testable without a runtime.
    //!
    //! Cadence: one 28-byte probe per ≥10 s of idle; dead after 30 s of total
    //! inbound silence; recovery via mesh-level handshake (gated 2→30 s).
    //! After `MAX_ATTEMPTS` the machine stops dialing but any inbound datagram
    //! (e.g. user traffic once the hub returns) still heals it instantly.

    use std::time::{Duration, Instant};

    pub const KEEPALIVE_AFTER: Duration = Duration::from_secs(10);
    pub const SILENCE_SECS: u64 = 30;
    pub const BACKOFF_BASE: Duration = Duration::from_secs(2);
    pub const BACKOFF_CAP: Duration = Duration::from_secs(30);
    pub const MAX_ATTEMPTS: u32 = 6;
    pub const RECYCLE_TUN_AFTER_ATTEMPT: u32 = 3;

    pub fn should_recycle_tun(attempt: u32) -> bool {
        attempt == RECYCLE_TUN_AFTER_ATTEMPT
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Action {
        Nothing,
        SendKeepalive,
        Rehandshake { attempt: u32 },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Phase {
        Healthy,
        Probing,
        Dead,
    }

    #[derive(Debug)]
    pub struct TunnelWatchdog {
        phase: Phase,
        last_inbound: Instant,
        attempts: u32,
        last_attempt: Option<Instant>,
    }

    impl Default for TunnelWatchdog {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TunnelWatchdog {
        pub fn new() -> Self {
            Self::new_at(Instant::now())
        }

        pub fn new_at(now: Instant) -> Self {
            Self {
                phase: Phase::Healthy,
                last_inbound: now,
                attempts: 0,
                last_attempt: None,
            }
        }

        pub fn on_inbound(&mut self, now: Instant) {
            self.phase = Phase::Healthy;
            self.last_inbound = now;
            self.attempts = 0;
            self.last_attempt = None;
        }

        pub fn poll(&mut self, now: Instant) -> Action {
            let idle = now.saturating_duration_since(self.last_inbound);
            match self.phase {
                Phase::Healthy => {
                    if idle >= KEEPALIVE_AFTER {
                        self.phase = Phase::Probing;
                        Action::SendKeepalive
                    } else {
                        Action::Nothing
                    }
                }
                Phase::Probing => {
                    if idle >= Duration::from_secs(SILENCE_SECS) {
                        self.phase = Phase::Dead;
                    }
                    Action::Nothing
                }
                Phase::Dead => {
                    if self.attempts >= MAX_ATTEMPTS {
                        return Action::Nothing;
                    }
                    let due = self.last_attempt.map(|t| t + self.backoff()).unwrap_or(now);
                    if now >= due {
                        self.attempts = self.attempts.saturating_add(1);
                        self.last_attempt = Some(now);
                        Action::Rehandshake {
                            attempt: self.attempts,
                        }
                    } else {
                        Action::Nothing
                    }
                }
            }
        }

        pub fn poll_with_counter(&mut self, now: Instant, tx_counter: u64) -> Action {
            const COUNTER_REKEY_AT: u64 = u64::MAX - 10_000_000;
            if tx_counter < COUNTER_REKEY_AT {
                return self.poll(now);
            }
            if self.attempts >= MAX_ATTEMPTS {
                return Action::Nothing;
            }
            let due = self.last_attempt.map(|t| t + self.backoff()).unwrap_or(now);
            if now < due {
                return Action::Nothing;
            }
            self.attempts = self.attempts.saturating_add(1);
            self.last_attempt = Some(now);
            Action::Rehandshake {
                attempt: self.attempts,
            }
        }

        fn backoff(&self) -> Duration {
            let exp = self.attempts.saturating_sub(1).min(5);
            BACKOFF_BASE.saturating_mul(1u32 << exp).min(BACKOFF_CAP)
        }

        pub fn is_dead(&self) -> bool {
            self.phase == Phase::Dead
        }
        pub fn attempts(&self) -> u32 {
            self.attempts
        }
    }

    pub fn build_keepalive(
        hub_overlay: std::net::Ipv4Addr,
        client_ip: std::net::Ipv4Addr,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&client_ip.octets());
        pkt[16..20].copy_from_slice(&hub_overlay.octets());
        pkt[20] = 8; // echo request
        pkt[22..24].copy_from_slice(&0x4B1Du16.to_be_bytes()); // marker id
        pkt[24..26].copy_from_slice(&1u16.to_be_bytes()); // seq
        let sum = super::super::hub::internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn at(secs: u64) -> Instant {
            Instant::now() + Duration::from_secs(secs)
        }

        #[test]
        fn watchdog_transitions_idle_probe_dead_rehandshake() {
            let t0 = at(0);
            let mut w = TunnelWatchdog::new_at(t0);
            assert_eq!(w.poll(at(5)), Action::Nothing);
            assert_eq!(w.poll(at(10)), Action::SendKeepalive, "idle → probe");
            w.on_inbound(at(11));
            assert_eq!(w.poll(at(25)), Action::SendKeepalive, "idle again → probe");
            w.on_inbound(at(26));
            assert_eq!(w.poll(at(50)), Action::SendKeepalive, "new window's probe");
            assert_eq!(w.poll(at(55)), Action::Nothing, "idle 29 < 30");
            assert_eq!(w.poll(at(56)), Action::Nothing, "dead transition poll");
            assert_eq!(w.poll(at(57)), Action::Rehandshake { attempt: 1 });
            assert_eq!(w.poll(at(58)), Action::Nothing, "inside 2 s backoff");
            assert_eq!(w.poll(at(59)), Action::Rehandshake { attempt: 2 });
            assert_eq!(w.poll(at(61)), Action::Nothing, "inside 4 s backoff");
            assert_eq!(w.poll(at(63)), Action::Rehandshake { attempt: 3 });
            w.on_inbound(at(64));
            assert!(!w.is_dead());
            assert_eq!(w.attempts(), 0);
        }

        #[test]
        fn watchdog_backoff_caps_and_gives_up() {
            let t0 = at(0);
            let mut w = TunnelWatchdog::new_at(t0);
            let _ = w.poll(at(10)); // probe
            let _ = w.poll(at(30)); // dead transition
            let mut last = 30u64;
            for n in 1..=MAX_ATTEMPTS {
                let mut s = last;
                loop {
                    s += 1;
                    if let Action::Rehandshake { attempt } = w.poll(at(s)) {
                        assert_eq!(attempt, n);
                        break;
                    }
                }
                last = s;
            }
            assert_eq!(w.poll(at(last + 3600)), Action::Nothing);
            w.on_inbound(at(last + 3601));
            assert_eq!(w.poll(at(last + 3611)), Action::SendKeepalive);
        }

        #[test]
        fn counter_exhaustion_triggers_rehandshake_before_wrap() {
            const BELOW: u64 = u64::MAX - 20_000_000; // under the re-key margin
            const ABOVE: u64 = u64::MAX - 100_000; // past the re-key margin

            let t0 = at(0);
            let mut w = TunnelWatchdog::new_at(t0);
            assert_eq!(w.poll_with_counter(at(1), BELOW), Action::Nothing);
            assert_eq!(
                w.poll_with_counter(at(10), BELOW),
                Action::SendKeepalive,
                "counter headroom must not mask the normal idle probe"
            );

            let mut w = TunnelWatchdog::new_at(t0);
            assert_eq!(
                w.poll_with_counter(at(1), ABOVE),
                Action::Rehandshake { attempt: 1 }
            );
            assert_eq!(
                w.poll_with_counter(at(2), ABOVE),
                Action::Nothing,
                "inside backoff"
            );
            assert_eq!(
                w.poll_with_counter(at(3), ABOVE),
                Action::Rehandshake { attempt: 2 }
            );

            w.on_inbound(at(4));
            assert_eq!(w.poll_with_counter(at(5), 7), Action::Nothing);
            assert_eq!(w.attempts(), 0);
            assert!(!w.is_dead());
        }

        #[test]
        fn keepalive_packet_is_a_valid_echo_request() {
            use super::super::super::hub::internet_checksum;
            let pkt = build_keepalive(
                std::net::Ipv4Addr::new(10, 66, 0, 1),
                std::net::Ipv4Addr::new(10, 66, 0, 10),
            );
            assert_eq!(pkt.len(), 28);
            assert_eq!(pkt[9], 1, "ICMP");
            assert_eq!(&pkt[16..20], &[10, 66, 0, 1], "dst = hub overlay");
            assert_eq!(&pkt[12..16], &[10, 66, 0, 10], "src = client overlay");
            assert_eq!(pkt[20], 8, "echo request");
            assert_eq!(internet_checksum(&pkt[..20]), 0, "IP checksum valid");
        }

        #[test]
        fn watchdog_flags_tun_recycle_at_attempt_three() {
            assert!(!should_recycle_tun(1));
            assert!(!should_recycle_tun(2));
            assert!(should_recycle_tun(RECYCLE_TUN_AFTER_ATTEMPT));
            assert!(!should_recycle_tun(4));
        }
    }
}

pub use resilience::{build_keepalive, Action, TunnelWatchdog};
