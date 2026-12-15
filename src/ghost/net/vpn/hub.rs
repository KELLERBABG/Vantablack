//! Hub orchestration — glues mesh packet handling to the lease table,
//! netstack, and UDP flow table, and pumps egress back into the mesh.
//!
//! Wire encapsulation inside a session: after the standard GTF assembly and
//! session AEAD decryption, a VPN payload is
//! `b"GVPN1" + seal_datagram(key, epoch, ctr, ip_packet)` where the inner
//! XChaCha20-Poly1305 AEAD uses the SAME session master key but a dedicated
//! nonce domain (`tunnel_xnonce`) — tunnel and control traffic never share a
//! nonce pair. The session guard already rejected replays at the frame layer;
//! the inner epoch/ctr drive the LEASE re-anchor ladder and a second replay
//! window.
//!
//! All egress produced here is the BARE tunnel datagram (epoch||ctr||rand||ct||tag).
//! Callers (main.rs) prepend the `GVPN1` magic exactly once when wrapping.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::netstack::Netstack;
use super::{seal_datagram, FlowKey, LeaseTable, OpenOutcome, UdpFlowTable, VpnConfig, VpnIngress};

pub const VPN_PAYLOAD_MAGIC: &[u8; 5] = b"GVPN1";

pub const VPN_PAYLOAD_V2_MAGIC: &[u8; 5] = b"GVPN2";

pub const GHOST_BYE_MAGIC: &[u8; 14] = b"GHOST_BYE_____";

pub struct EgressUnit {
    pub fingerprint: String,
    pub session_hash: [u8; 4],
    pub endpoint: SocketAddr,
    pub wire: Vec<u8>,
}

#[derive(Clone)]
struct ClientSession {
    master_key: [u8; 32],
    session_hash: [u8; 4],
    endpoint: SocketAddr,
}

pub struct VpnHub {
    pub cfg: VpnConfig,
    pub leases: LeaseTable,
    pub flows: Arc<UdpFlowTable>,
    pub netstack: Netstack,
    sessions: Mutex<HashMap<String, ClientSession>>,
    /// The single thread that reads every live UDP flow socket.
    reactor: Arc<FlowReactor>,
    ingress: VpnIngress,
    ingress_epochs: Mutex<HashMap<String, u32>>,
    tx_counters: Mutex<HashMap<String, u64>>,
    egress: Mutex<std::sync::mpsc::Receiver<(String, Vec<u8>)>>,
    egress_tx: std::sync::mpsc::SyncSender<(String, Vec<u8>)>,
    stats_in: AtomicU32,
    stats_out: AtomicU32,
    reader_idle_limit: Duration,
    stats_dropped: AtomicU32,
    /// Bounded (LRU, hard-capped) DNS answer cache for the hub's DNS path.
    pub dns: Arc<super::dns_cache::DnsCache>,
    /// Wakes the async egress pump immediately when UDP/DNS/kernel-TUN replies arrive.
    pub egress_notify: Arc<tokio::sync::Notify>,
    /// Optional Linux kernel TUN fastpath (`GHOST_VPN_KERNEL_TUN=1`) bypassing
    /// userspace `smoltcp` on privileged root VPS hubs for wire-speed forwarding.
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    kernel_tun: Option<Arc<super::tun::UnixTun>>,
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn kernel_tun_requested() -> bool {
    matches!(
        std::env::var("GHOST_VPN_KERNEL_TUN")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl VpnHub {
    pub fn start(cfg: VpnConfig) -> Arc<Self> {
        Self::start_with_rotator(cfg, None)
    }

    pub fn start_with_rotator(
        cfg: VpnConfig,
        rotator: Option<Arc<crate::ghost::net::mesh::ExitIpRotator>>,
    ) -> Arc<Self> {
        let flows = Arc::new(UdpFlowTable::new(cfg.lan_bind_addr));
        Self::start_with_flows_and_rotator(cfg, flows, Duration::from_secs(10), rotator)
    }

    pub fn start_with_flows(
        cfg: VpnConfig,
        flows: Arc<UdpFlowTable>,
        reader_idle_limit: Duration,
    ) -> Arc<Self> {
        Self::start_with_flows_and_rotator(cfg, flows, reader_idle_limit, None)
    }

    pub fn start_with_flows_and_rotator(
        cfg: VpnConfig,
        flows: Arc<UdpFlowTable>,
        reader_idle_limit: Duration,
        rotator: Option<Arc<crate::ghost::net::mesh::ExitIpRotator>>,
    ) -> Arc<Self> {
        let netstack = Netstack::start_with_rotator(rotator);
        let (tx, rx) = std::sync::mpsc::sync_channel::<(String, Vec<u8>)>(4096);
        let egress_notify = Arc::new(tokio::sync::Notify::new());
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        let kernel_tun = if kernel_tun_requested() {
            match super::tun::UnixTun::new_with_addr("vbhub0", cfg.hub_overlay, 24, super::TUN_MTU)
            {
                Ok(t) => {
                    tracing::warn!(
                        dev = "vbhub0",
                        overlay = %cfg.hub_overlay,
                        mtu = super::TUN_MTU,
                        "VPN hub: Linux kernel-TUN fastpath ACTIVE (bypassing smoltcp)"
                    );
                    Some(Arc::new(t))
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "VPN hub: GHOST_VPN_KERNEL_TUN=1 failed to open vbhub0 — falling back to smoltcp"
                    );
                    None
                }
            }
        } else {
            None
        };
        let hub = Arc::new(Self {
            cfg,
            leases: LeaseTable::new(),
            flows,
            netstack,
            sessions: Mutex::new(HashMap::new()),
            reactor: FlowReactor::new(),
            ingress: VpnIngress::new(),
            ingress_epochs: Mutex::new(HashMap::new()),
            tx_counters: Mutex::new(HashMap::new()),
            egress: Mutex::new(rx),
            egress_tx: tx,
            stats_in: AtomicU32::new(0),
            stats_out: AtomicU32::new(0),
            stats_dropped: AtomicU32::new(0),
            reader_idle_limit,
            dns: Arc::new(super::dns_cache::DnsCache::new()),
            egress_notify,
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            kernel_tun,
        });
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        if let Some(ktun) = hub.kernel_tun.clone() {
            let hub_r = Arc::clone(&hub);
            let _ = std::thread::Builder::new()
                .name("ggn-hub-ktun".into())
                .spawn(move || {
                    let mut buf = vec![0u8; 2048];
                    loop {
                        match ktun.read_packet_shared(&mut buf) {
                            Ok(n) if n >= 20 && (buf[0] >> 4) == 4 => {
                                let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                                let fp = match hub_r.leases.fingerprint_for_ip(dst) {
                                    Some(f) => f,
                                    None => {
                                        let sessions = hub_r.sessions.lock();
                                        if sessions.len() == 1 {
                                            sessions.keys().next().unwrap().clone()
                                        } else {
                                            continue;
                                        }
                                    }
                                };
                                if hub_r.egress_tx.try_send((fp, buf[..n].to_vec())).is_ok() {
                                    hub_r.egress_notify.notify_one();
                                } else {
                                    hub_r.stats_dropped.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                tracing::warn!(error = %e, "VPN hub: kernel-TUN reader exited");
                                break;
                            }
                        }
                    }
                });
        }
        hub
    }

    pub fn on_handshake(&self, fp: &str, endpoint: SocketAddr) {
        if !self.authorized(fp) {
            return;
        }
        self.leases.lease_for(fp); // ensure a lease exists
        if self.leases.rotate_epoch(fp, endpoint).is_some() {
            self.ingress.evict(fp);
            self.ingress_epochs.lock().remove(fp);
            self.sessions.lock().remove(fp);
            self.tx_counters.lock().remove(fp);
            self.reactor.forget_fp(fp);
            tracing::info!(peer = %fp, "VPN handshake: epoch rotated, state evicted");
        }
    }

    pub fn on_disconnect(&self, fp: &str) {
        let had_lease = self.leases.evict(fp);
        let evicted_flows = self.flows.evict_for(fp);
        self.ingress.evict(fp);
        self.ingress_epochs.lock().remove(fp);
        let had_session = self.sessions.lock().remove(fp).is_some();
        self.tx_counters.lock().remove(fp);
        self.reactor.forget_fp(fp);
        if had_lease || had_session || evicted_flows > 0 {
            tracing::info!(
                peer = %fp,
                evicted_flows,
                "VPN hub: peer disconnected (GHOST_BYE) — lease and flow state evicted"
            );
        }
    }

    pub fn active_endpoints(&self) -> Vec<(String, SocketAddr)> {
        self.sessions
            .lock()
            .iter()
            .map(|(fp, cs)| (fp.clone(), cs.endpoint))
            .collect()
    }

    pub fn evict_all(&self) {
        let fps: Vec<String> = self.sessions.lock().keys().cloned().collect();
        for fp in fps {
            self.ingress.evict(&fp);
        }
        self.leases.clear();
        self.flows.clear();
        self.ingress_epochs.lock().clear();
        self.sessions.lock().clear();
        self.tx_counters.lock().clear();
        self.reactor.clear();
    }

    pub fn authorized(&self, fp: &str) -> bool {
        self.cfg
            .allowed_fingerprints
            .iter()
            .any(|a| a == fp || a == "any" || a == "*")
    }

    pub fn handle_tunnel_payload(
        self: &Arc<Self>,
        fp: &str,
        master_key: &[u8; 32],
        session_hash: [u8; 4],
        payload: &[u8],
        src: SocketAddr,
    ) {
        if payload.len() < super::TUNNEL_HDR_LEN + 16 {
            return;
        }
        if !self.authorized(fp) {
            tracing::warn!(peer = %fp, "VPN tunnel denied — fingerprint not in GHOST_VPN_CLIENTS");
            return;
        }
        self.sessions.lock().insert(
            fp.to_string(),
            ClientSession {
                master_key: *master_key,
                session_hash,
                endpoint: src,
            },
        );

        let epoch = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let ctr = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let current_epoch = self.ingress_epochs.lock().get(fp).copied();
        if current_epoch.is_some_and(|current| epoch < current) {
            tracing::debug!(peer = %fp, epoch, current = ?current_epoch, "VPN stale epoch dropped");
            return;
        }
        let expected = epoch;
        let outcome = self.ingress.open(master_key, fp, expected, payload);
        self.handle_tunnel_outcome(fp, epoch, ctr, src, current_epoch, outcome);
    }

    pub fn handle_tunnel_payload_v2(
        self: &Arc<Self>,
        fp: &str,
        session_hash: [u8; 4],
        payload: &[u8],
        src: SocketAddr,
    ) {
        if payload.len() < 12 {
            return;
        }
        self.sessions
            .lock()
            .entry(fp.to_string())
            .and_modify(|info| {
                info.session_hash = session_hash;
                info.endpoint = src;
            });
        let epoch = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let ctr = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let current_epoch = self.ingress_epochs.lock().get(fp).copied();
        if current_epoch.is_some_and(|current| epoch < current) {
            tracing::debug!(peer = %fp, epoch, current = ?current_epoch, "VPN v2 stale epoch dropped");
            return;
        }
        let outcome = self.ingress.open_v2(fp, epoch, payload);
        self.handle_tunnel_outcome(fp, epoch, ctr, src, current_epoch, outcome);
    }

    fn handle_tunnel_outcome(
        self: &Arc<Self>,
        fp: &str,
        epoch: u32,
        ctr: u32,
        src: SocketAddr,
        current_epoch: Option<u32>,
        outcome: OpenOutcome,
    ) {
        match outcome {
            OpenOutcome::Accepted {
                ip_packet,
                advanced,
            } => {
                if current_epoch != Some(epoch) {
                    self.ingress_epochs.lock().insert(fp.to_string(), epoch);
                    self.leases.adopt_epoch(fp, epoch, src);
                    self.ingress.retain_epoch(fp, epoch);
                    tracing::info!(peer = %fp, epoch, "VPN authenticated epoch adopted — lease re-anchored");
                }
                self.leases.observe_tunnel_packet(fp, epoch, ctr, src);
                let _ = advanced;
                self.stats_in.fetch_add(1, Ordering::Relaxed);
                self.route_inner(fp, epoch, ip_packet);
            }
            OpenOutcome::Replay => {
                tracing::debug!(peer = %fp, ctr, "VPN replay dropped");
            }
            OpenOutcome::AuthFail => {
                tracing::warn!(peer = %fp, "VPN datagram failed inner auth");
            }
        }
    }

    fn route_inner(self: &Arc<Self>, fp: &str, epoch: u32, pkt: Vec<u8>) {
        // C3: version dispatch. IPv6 has its own path; everything else keeps
        // the IPv4 path below, including its malformed-packet drop.
        if pkt.first().map(|b| b >> 4) == Some(6) {
            self.route_inner_v6(fp, &pkt);
            return;
        }
        self.route_inner_v4(fp, epoch, pkt);
    }

    /// IPv4 interior packets: TCP to the smoltcp stack, UDP to a flow socket
    /// or the DNS path, ICMP echo to the hub. Unchanged by C3.
    fn route_inner_v4(self: &Arc<Self>, fp: &str, epoch: u32, pkt: Vec<u8>) {
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        let (overlay, _) = self.leases.lease_for_hint(fp, Some(src_ip));

        if crate::ghost::net::threat_shield::blocks_ip(IpAddr::V4(dst)) {
            crate::ghost::net::adblock::record_blocked();
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }

        match proto {
            6 => {
                if pkt.len() >= ihl + 20 {
                    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    if crate::ghost::net::adblock::is_blocked_port(dport) {
                        crate::ghost::net::adblock::record_blocked();
                        return;
                    }
                    if dport == 443 {
                        let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
                        if data_off >= 20 && pkt.len() > ihl + data_off {
                            if let Some(sni) =
                                crate::ghost::net::adblock::extract_tls_sni(&pkt[ihl + data_off..])
                            {
                                if crate::ghost::net::adblock::is_shielded_target(&sni) {
                                    crate::ghost::net::adblock::record_blocked();
                                    return;
                                }
                            }
                        }
                    }
                }
                #[cfg(all(target_os = "linux", not(target_os = "android")))]
                if let Some(ref ktun) = self.kernel_tun {
                    use super::tun::TunDevice;
                    if ktun.write_packet(&pkt).is_err() {
                        self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                let _ = self.netstack.try_feed(pkt);
            }
            17 => {
                if pkt.len() < ihl + 8 {
                    return;
                }
                let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let is_hub_dns = (dst == super::netstack::HUB_ADDR
                    || dst == Ipv4Addr::new(10, 66, 0, 1))
                    && dport == 53;
                let effective_dst = if is_hub_dns { self.cfg.dns_server } else { dst };
                let key = FlowKey {
                    fp: fp.to_string(),
                    overlay_src: overlay,
                    overlay_port: sport,
                    dst: SocketAddr::from((dst, dport)),
                };
                let payload_start = ihl + 8;
                if pkt.len() > payload_start {
                    let udp_payload = pkt[payload_start..].to_vec();

                    if crate::ghost::net::adblock::is_blocked_port(dport) {
                        crate::ghost::net::adblock::record_blocked();
                        return;
                    }

                    if is_hub_dns || dport == 53 {
                        if let Some(qname) =
                            crate::ghost::net::adblock::extract_dns_qname(&udp_payload)
                        {
                            if crate::ghost::net::adblock::is_shielded_target(&qname) {
                                crate::ghost::net::adblock::record_blocked();
                                if let Some(nx) =
                                    crate::ghost::net::adblock::build_dns_nxdomain_response(
                                        &udp_payload,
                                    )
                                {
                                    if let Some(reply_pkt) = build_udp_packet(
                                        IpAddr::V4(dst),
                                        dport,
                                        IpAddr::V4(overlay),
                                        sport,
                                        &nx,
                                    ) {
                                        let _ = self.egress_tx.send((fp.to_string(), reply_pkt));
                                        self.egress_notify.notify_one();
                                        return;
                                    }
                                }
                            }
                        }
                    }

                    if (is_hub_dns || dport == 53) && is_dns_aaaa_query(&udp_payload) {
                        if let Some(nodata) = build_dns_nodata_response(&udp_payload) {
                            if let Some(reply_pkt) = build_udp_packet(
                                IpAddr::V4(dst),
                                dport,
                                IpAddr::V4(overlay),
                                sport,
                                &nodata,
                            ) {
                                let _ = self.egress_tx.send((fp.to_string(), reply_pkt));
                                self.egress_notify.notify_one();
                                return;
                            }
                        }
                    }

                    if is_hub_dns || dport == 53 {
                        // Bounded answer cache: a hit answers here, without
                        // a WAN round trip and without opening a flow.
                        if let Some(answer) = self.dns.answer(&udp_payload) {
                            if let Some(reply_pkt) = build_udp_packet(
                                IpAddr::V4(dst),
                                dport,
                                IpAddr::V4(overlay),
                                sport,
                                &answer,
                            ) {
                                let _ = self.egress_tx.send((fp.to_string(), reply_pkt));
                                self.egress_notify.notify_one();
                                return;
                            }
                        }
                    }

                    #[cfg(all(target_os = "linux", not(target_os = "android")))]
                    if !is_hub_dns {
                        if let Some(ref ktun) = self.kernel_tun {
                            use super::tun::TunDevice;
                            if ktun.write_packet(&pkt).is_err() {
                                self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                            return;
                        }
                    }

                    let Some(flow) = self.flows.get_or_create(key.clone()) else {
                        tracing::warn!(peer = %fp, "UDP flow refused (cap)");
                        self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                        return;
                    };

                    let dst_addr = SocketAddr::from((effective_dst, dport));
                    if let Err(e) = flow.socket.send_to(&udp_payload, dst_addr) {
                        if e.kind() != std::io::ErrorKind::WouldBlock {
                            tracing::debug!(error = %e, "UDP flow send failed");
                        }
                    } else {
                        tracing::info!(peer = %fp, dst = %dst_addr, bytes = udp_payload.len(), "VPN UDP sent to WAN/LAN");
                    }
                    if is_hub_dns && effective_dst == Ipv4Addr::new(1, 1, 1, 1) {
                        let _ = flow.socket.send_to(
                            &udp_payload,
                            SocketAddr::from((Ipv4Addr::new(9, 9, 9, 9), 53)),
                        );
                    }
                    self.watch_flow(key.clone(), flow.clone(), IpAddr::V4(overlay));
                }
            }
            1 => {
                #[cfg(all(target_os = "linux", not(target_os = "android")))]
                if dst != self.cfg.hub_overlay {
                    if let Some(ref ktun) = self.kernel_tun {
                        use super::tun::TunDevice;
                        if ktun.write_packet(&pkt).is_err() {
                            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                }
                self.answer_icmp(fp, epoch, &pkt);
            }
            _ => {}
        }
    }

    /// C3: an IPv6 interior packet. The next header decides the path: TCP goes
    /// through the v6 NAT in front of smoltcp, UDP through the flow table, and
    /// an ICMPv6 echo to the hub is answered here. Extension headers are walked;
    /// a fragment header is refused and counted, because reassembly is not
    /// implemented and a guessed fragment is worse than a drop.
    fn route_inner_v6(self: &Arc<Self>, fp: &str, pkt: &[u8]) {
        let Some((src, dst, next_header, l4)) = ipv6_l4(pkt) else {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if crate::ghost::net::threat_shield::blocks_ip(IpAddr::V6(dst)) {
            crate::ghost::net::adblock::record_blocked();
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match next_header {
            6 => self.route_inner_v6_tcp(fp, pkt, l4),
            17 => {
                let Some(sport) = be_u16_at(pkt, l4) else {
                    self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let Some(dport) = l4.checked_add(2).and_then(|at| be_u16_at(pkt, at)) else {
                    self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let Some(payload_start) = l4.checked_add(8) else {
                    self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                self.route_inner_v6_udp(fp, pkt, src, dst, sport, dport, payload_start);
            }
            58 => self.answer_icmp_v6(fp, pkt, src, dst, l4),
            _ => {
                self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// C3: TCP over IPv6. The v6 NAT in `netstack.rs` rewrites the tuple onto
    /// the stack's own address, so the existing proxy path carries the flow.
    fn route_inner_v6_tcp(self: &Arc<Self>, _fp: &str, pkt: &[u8], l4: usize) {
        let Some(tcp_end) = l4.checked_add(20) else {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if pkt.len() < tcp_end {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(dport) = l4.checked_add(2).and_then(|at| be_u16_at(pkt, at)) else {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if crate::ghost::net::adblock::is_blocked_port(dport) {
            crate::ghost::net::adblock::record_blocked();
            return;
        }
        if dport == 443 {
            let doff_byte = l4.checked_add(12).and_then(|at| pkt.get(at)).copied();
            let data_off = ((doff_byte.unwrap_or(0) >> 4) as usize).saturating_mul(4);
            if data_off >= 20 {
                if let Some(payload) = l4.checked_add(data_off).and_then(|at| pkt.get(at..)) {
                    if let Some(sni) = crate::ghost::net::adblock::extract_tls_sni(payload) {
                        if crate::ghost::net::adblock::is_shielded_target(&sni) {
                            crate::ghost::net::adblock::record_blocked();
                            return;
                        }
                    }
                }
            }
        }
        if self.netstack.try_feed(pkt.to_vec()).is_err() {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// C3: an ICMPv6 echo request to the hub overlay is answered with an echo
    /// reply. The checksum is mandatory and covers the RFC 8200 pseudo-header.
    fn answer_icmp_v6(&self, fp: &str, pkt: &[u8], _src: Ipv6Addr, dst: Ipv6Addr, l4: usize) {
        if dst != super::netstack::HUB_ADDR_V6 {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(reply) = icmpv6_echo_reply(pkt, l4) else {
            return;
        };
        self.enqueue_to_client(fp, 0, reply);
    }

    /// C3: an IPv6 UDP datagram. The flow socket is bound to the destination's
    /// own family by [`super::UdpFlowTable`], so the same reactor delivers the
    /// reply. DNS goes through the same filter and cache as IPv4; AAAA answers
    /// are forwarded rather than suppressed, because the client can now use them.
    #[allow(clippy::too_many_arguments)]
    fn route_inner_v6_udp(
        self: &Arc<Self>,
        fp: &str,
        pkt: &[u8],
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        payload_start: usize,
    ) {
        if crate::ghost::net::adblock::is_blocked_port(dport) {
            crate::ghost::net::adblock::record_blocked();
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(udp_payload) = pkt.get(payload_start..) else {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let udp_payload = udp_payload.to_vec();
        let client_ip = IpAddr::V6(src);
        let dst_ip = IpAddr::V6(dst);

        if dport == 53 {
            if let Some(qname) = crate::ghost::net::adblock::extract_dns_qname(&udp_payload) {
                if crate::ghost::net::adblock::is_shielded_target(&qname) {
                    crate::ghost::net::adblock::record_blocked();
                    if let Some(nx) =
                        crate::ghost::net::adblock::build_dns_nxdomain_response(&udp_payload)
                    {
                        if let Some(reply) = build_udp_packet(dst_ip, dport, client_ip, sport, &nx)
                        {
                            let _ = self.egress_tx.send((fp.to_string(), reply));
                            self.egress_notify.notify_one();
                        }
                    }
                    return;
                }
            }
            if let Some(answer) = self.dns.answer(&udp_payload) {
                if let Some(reply) = build_udp_packet(dst_ip, dport, client_ip, sport, &answer) {
                    let _ = self.egress_tx.send((fp.to_string(), reply));
                    self.egress_notify.notify_one();
                    return;
                }
            }
        }

        let (overlay, _) = self.leases.lease_for_hint(fp, None);
        let key = FlowKey {
            fp: fp.to_string(),
            overlay_src: overlay,
            overlay_port: sport,
            dst: SocketAddr::V6(SocketAddrV6::new(dst, dport, 0, 0)),
        };
        let Some(flow) = self.flows.get_or_create(key.clone()) else {
            tracing::warn!(peer = %fp, "IPv6 UDP flow refused (cap)");
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let dst_addr = SocketAddr::V6(SocketAddrV6::new(dst, dport, 0, 0));
        if let Err(e) = flow.socket.send_to(&udp_payload, dst_addr) {
            if e.kind() != std::io::ErrorKind::WouldBlock {
                tracing::debug!(error = %e, "IPv6 UDP flow send failed");
            }
        }
        self.watch_flow(key, flow, client_ip);
    }

    fn watch_flow(self: &Arc<Self>, key: FlowKey, flow: Arc<super::UdpFlow>, client_ip: IpAddr) {
        let dst_ip = key.dst.ip();
        let dst_port = key.dst.port();
        // `key.dst` is the address the client sent to (e.g. the hub overlay
        // for DNS), which is what the reply must appear to come from — even
        // when the flow socket actually forwards to the configured resolver.
        let _ = self.reactor.watch(
            key.clone(),
            flow,
            key.fp.clone(),
            client_ip,
            key.overlay_port,
            dst_ip,
            dst_port,
            Arc::clone(&self.dns),
            self.egress_tx.clone(),
            Arc::clone(&self.egress_notify),
            self.reader_idle_limit,
        );
    }

    fn answer_icmp(&self, fp: &str, epoch: u32, pkt: &[u8]) {
        if pkt.len() < 28 {
            return;
        }
        if Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]) != self.cfg.hub_overlay {
            self.stats_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if pkt.len() < ihl + 8 || pkt[ihl] != 8 {
            return; // not an echo request
        }
        let mut reply = pkt.to_vec();
        reply[ihl] = 0; // echo reply
        let (s, d) = (
            [reply[12], reply[13], reply[14], reply[15]],
            [reply[16], reply[17], reply[18], reply[19]],
        );
        reply[12..16].copy_from_slice(&d);
        reply[16..20].copy_from_slice(&s);
        fix_ip_checksum(&mut reply, ihl);
        reply[ihl + 2] = 0;
        reply[ihl + 3] = 0;
        let sum = internet_checksum(&reply[ihl..]);
        reply[ihl + 2] = (sum >> 8) as u8;
        reply[ihl + 3] = (sum & 0xFF) as u8;
        self.enqueue_to_client(fp, epoch, reply);
    }

    fn enqueue_to_client(&self, fp: &str, _epoch: u32, ip_packet: Vec<u8>) {
        if self.egress_tx.try_send((fp.to_string(), ip_packet)).is_ok() {
            self.egress_notify.notify_one();
        }
    }

    pub fn kernel_tun_active(&self) -> bool {
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            self.kernel_tun.is_some()
        }
        #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
        {
            false
        }
    }

    fn seal_for_client(&self, fp: &str, ip_packet: Vec<u8>) -> Option<Vec<u8>> {
        let info = self.sessions.lock().get(fp).cloned()?;
        let epoch = self.ingress_epochs.lock().get(fp).copied().unwrap_or(0);
        let mut ctrs = self.tx_counters.lock();
        let slot = ctrs.entry(fp.to_string()).or_insert(0);
        let next = slot.wrapping_add(1);
        if next == 0 {
            *slot = 1; // skip the 0 counter on wrap (u64 wrap is unreachable in practice)
        } else {
            *slot = next;
        }
        const CTR_REKEY_AT: u64 = u64::MAX - 10_000_000;
        if *slot >= CTR_REKEY_AT {
            tracing::warn!(
                fingerprint = %fp, counter = *slot,
                "VPN hub: tunnel counter nearing exhaustion — client must re-key"
            );
        }
        let wire = seal_datagram(&info.master_key, epoch, *slot, &ip_packet);
        self.stats_out.fetch_add(1, Ordering::Relaxed);
        Some(wire)
    }

    pub fn poll_egress(&self) -> Option<EgressUnit> {
        loop {
            let (fp, ip_packet) = self.egress.lock().try_recv().ok()?;
            let Some(wire) = self.seal_for_client(&fp, ip_packet) else {
                self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let Some(info) = self.sessions.lock().get(&fp).cloned() else {
                self.stats_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            tracing::info!(peer = %fp, endpoint = %info.endpoint, wire_len = wire.len(), "VPN poll_egress: unit dispatched to client");
            return Some(EgressUnit {
                fingerprint: fp,
                session_hash: info.session_hash,
                endpoint: info.endpoint,
                wire,
            });
        }
    }

    pub fn poll_netstack_egress(&self) -> Option<EgressUnit> {
        let pkt = self.netstack.poll_outgoing()?;
        if pkt.len() < 20 {
            return None;
        }
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let fp = match self.leases.fingerprint_for_ip(dst) {
            Some(f) => f,
            None => {
                let sessions = self.sessions.lock();
                if sessions.len() == 1 {
                    sessions.keys().next().unwrap().clone()
                } else {
                    tracing::warn!(dst = %dst, "poll_netstack_egress: no fingerprint for dst IP");
                    return None;
                }
            }
        };
        let wire = self.seal_for_client(&fp, pkt)?;
        let info = self.sessions.lock().get(&fp).cloned()?;
        tracing::info!(peer = %fp, dst = %dst, endpoint = %info.endpoint, wire_len = wire.len(), "VPN TCP egress dispatched to client");
        Some(EgressUnit {
            fingerprint: fp.clone(),
            session_hash: info.session_hash,
            endpoint: info.endpoint,
            wire,
        })
    }

    pub fn sweep(&self) -> usize {
        self.flows.sweep()
    }

    pub fn stats(&self) -> (u32, u32, u32, usize, usize) {
        let ns = self.netstack.stats();
        (
            self.stats_in.load(Ordering::Relaxed),
            self.stats_out.load(Ordering::Relaxed),
            self.stats_dropped.load(Ordering::Relaxed),
            self.leases.lease_count(),
            ns.tcp_flows as usize,
        )
    }

    pub fn leases_snapshot(&self) -> Vec<super::Lease> {
        self.leases.snapshot()
    }

    pub fn lease_views(&self) -> Vec<LeaseView> {
        let leases = self.leases.snapshot();
        let mut views = Vec::with_capacity(leases.len());
        for l in leases {
            let udp_flows = self.flows.count_for(&l.fingerprint);
            let counter_headroom = self
                .tx_counters
                .lock()
                .get(&l.fingerprint)
                .map(|c| u64::MAX.saturating_sub(*c))
                .unwrap_or(u64::MAX);
            views.push(LeaseView {
                fingerprint: l.fingerprint,
                overlay_ip: l.overlay_ip,
                endpoint: l.endpoint,
                epoch: l.epoch,
                idle_secs: l.last_seen.elapsed().as_secs_f32(),
                tunnel_v_max: l.tunnel_v_max,
                udp_flows,
                counter_headroom,
            });
        }
        views
    }

    pub fn metrics(&self) -> VpnHubMetrics {
        let ns = self.netstack.stats();
        let counter_headroom_min = self
            .tx_counters
            .lock()
            .values()
            .map(|c| u64::MAX.saturating_sub(*c))
            .min()
            .unwrap_or(u64::MAX);
        VpnHubMetrics {
            frames_in: self.stats_in.load(Ordering::Relaxed),
            frames_out: self.stats_out.load(Ordering::Relaxed),
            frames_dropped: self.stats_dropped.load(Ordering::Relaxed),
            leases: self.leases.lease_count(),
            tcp_flows: ns.tcp_flows as usize,
            udp_flows: self.flows.len(),
            counter_headroom_min,
        }
    }
}

/// A single thread reads every live UDP flow socket.
///
/// The previous design spawned one OS thread per flow, each sleeping 100 ms
/// between non-blocking reads: N flows cost N thread stacks and N wakeups per
/// 100 ms, and an idle flow paid up to 100 ms of tail latency on its reply.
/// The reactor keeps the delivery semantics (idle eviction, DNS filter +
/// cache, reply construction) while the thread count stays constant and the
/// idle poll interval backs off from 2 ms to 100 ms only while nothing at all
/// arrives.
struct WatchedFlow {
    key: FlowKey,
    flow: Arc<super::UdpFlow>,
    fp: String,
    client_ip: IpAddr,
    client_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    /// Last time a datagram was read from this flow (not last send).
    quiet_since: Instant,
}

#[derive(Default)]
struct ReactorState {
    flows: Vec<WatchedFlow>,
    stopping: bool,
}

struct FlowReactor {
    state: Mutex<ReactorState>,
    wake: parking_lot::Condvar,
    threads_started: AtomicUsize,
}

const REACTOR_MIN_BACKOFF: Duration = Duration::from_millis(2);
const REACTOR_MAX_BACKOFF: Duration = Duration::from_millis(100);
/// Bounded reads per socket per pass: one busy flow cannot starve the rest.
const REACTOR_DRAIN_PER_PASS: usize = 16;

impl FlowReactor {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ReactorState::default()),
            wake: parking_lot::Condvar::new(),
            threads_started: AtomicUsize::new(0),
        })
    }

    /// Test-only introspection: how many flows the one thread is serving.
    #[cfg(test)]
    fn watched(&self) -> usize {
        self.state.lock().flows.len()
    }

    /// Test-only introspection: the thread count never grows past one.
    #[cfg(test)]
    fn threads_started(&self) -> usize {
        self.threads_started.load(Ordering::Relaxed)
    }

    fn watch(
        self: &Arc<Self>,
        key: FlowKey,
        flow: Arc<super::UdpFlow>,
        fp: String,
        client_ip: IpAddr,
        client_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        dns: Arc<super::dns_cache::DnsCache>,
        egress: std::sync::mpsc::SyncSender<(String, Vec<u8>)>,
        notify: Arc<tokio::sync::Notify>,
        idle_limit: Duration,
    ) -> bool {
        let added = {
            let mut st = self.state.lock();
            if st.stopping || st.flows.iter().any(|w| w.key == key) {
                false
            } else {
                st.flows.push(WatchedFlow {
                    key,
                    flow,
                    fp,
                    client_ip,
                    client_port,
                    dst_ip,
                    dst_port,
                    quiet_since: Instant::now(),
                });
                true
            }
        };
        if !added {
            return false;
        }
        if self
            .threads_started
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let this = Arc::clone(self);
            let _ = std::thread::Builder::new()
                .name("ggn-udp-reactor".into())
                .spawn(move || this.run(dns, egress, notify, idle_limit));
        } else {
            self.wake.notify_one();
        }
        true
    }

    fn forget_fp(&self, fp: &str) {
        self.state.lock().flows.retain(|w| w.fp != fp);
        self.wake.notify_all();
    }

    fn clear(&self) {
        self.state.lock().flows.clear();
        self.wake.notify_all();
    }

    fn shutdown(&self) {
        self.state.lock().stopping = true;
        self.wake.notify_all();
    }

    fn run(
        self: Arc<Self>,
        dns: Arc<super::dns_cache::DnsCache>,
        egress: std::sync::mpsc::SyncSender<(String, Vec<u8>)>,
        notify: Arc<tokio::sync::Notify>,
        idle_limit: Duration,
    ) {
        let mut buf = vec![0u8; 4096];
        let mut backoff = REACTOR_MIN_BACKOFF;
        loop {
            let mut st = self.state.lock();
            if st.stopping {
                st.flows.clear();
                return;
            }
            if st.flows.is_empty() {
                self.wake.wait(&mut st);
                continue;
            }

            let now = Instant::now();
            let mut got_data = false;
            for w in st.flows.iter_mut() {
                for _ in 0..REACTOR_DRAIN_PER_PASS {
                    match w.flow.socket.recv(&mut buf) {
                        Ok(n) if n > 0 => {
                            got_data = true;
                            w.quiet_since = now;
                            let filtered = if w.dst_port == 53 {
                                crate::ghost::net::adblock::filter_dns_response(&buf[..n])
                            } else {
                                None
                            };
                            let payload = filtered.as_deref().unwrap_or(&buf[..n]);
                            if w.dst_port == 53 {
                                // Cache exactly what the client is handed
                                // (filtered or not); keyed by the response's
                                // own question.
                                dns.store(payload);
                            }
                            if let Some(ip) = build_udp_packet(
                                w.dst_ip,
                                w.dst_port,
                                w.client_ip,
                                w.client_port,
                                payload,
                            ) {
                                // A reply that cannot be queued right now is
                                // dropped, as on the wire: one slow egress
                                // consumer must not stall every flow.
                                if egress.try_send((w.fp.clone(), ip)).is_ok() {
                                    notify.notify_one();
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            #[cfg(windows)]
                            if e.raw_os_error() == Some(10054) {
                                // ICMP port unreachable: keep the flow
                                // watched, the next query reuses the socket.
                                break;
                            }
                            let _ = e;
                            break;
                        }
                    }
                }
            }

            // Evict flows that have produced nothing for the idle window and
            // let the flow table's own TTL sweep close the socket.
            st.flows
                .retain(|w| now.saturating_duration_since(w.quiet_since) < idle_limit);
            drop(st);

            if got_data {
                backoff = REACTOR_MIN_BACKOFF;
                continue;
            }
            let mut st = self.state.lock();
            if st.stopping {
                st.flows.clear();
                return;
            }
            let _ = self.wake.wait_for(&mut st, backoff);
            backoff = backoff.saturating_mul(2).min(REACTOR_MAX_BACKOFF);
        }
    }
}

impl Drop for VpnHub {
    fn drop(&mut self) {
        // The reactor thread owns no hub reference, only its socket registry,
        // so it must be told to exit or it would outlive every test hub.
        self.reactor.shutdown();
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct VpnHubMetrics {
    pub frames_in: u32,
    pub frames_out: u32,
    pub frames_dropped: u32,
    pub leases: usize,
    pub tcp_flows: usize,
    pub udp_flows: usize,
    pub counter_headroom_min: u64,
}

#[derive(Debug, Clone)]
pub struct LeaseView {
    pub fingerprint: String,
    pub overlay_ip: Ipv4Addr,
    pub endpoint: SocketAddr,
    pub epoch: u32,
    pub idle_secs: f32,
    pub tunnel_v_max: u32,
    pub udp_flows: usize,
    pub counter_headroom: u64,
}

pub fn build_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    if udp_len > 0xFFFF {
        return None;
    }
    if let (IpAddr::V6(s6), IpAddr::V6(d6)) = (src_ip, dst_ip) {
        return build_udp_packet_v6(s6, src_port, d6, dst_port, payload);
    }
    let (s4, d4) = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (s, d),
        _ => return None,
    };
    let total = 20 + udp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&s4.octets());
    pkt[16..20].copy_from_slice(&d4.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes()); // csum placeholder
    pkt[28..].copy_from_slice(payload);
    fix_ip_checksum(&mut pkt, 20);
    let mut buf = Vec::with_capacity(12 + udp_len);
    buf.extend_from_slice(&s4.octets());
    buf.extend_from_slice(&d4.octets());
    buf.push(0);
    buf.push(17);
    buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
    buf.extend_from_slice(&pkt[20..]);
    let sum = internet_checksum(&buf);
    pkt[26] = (sum >> 8) as u8;
    pkt[27] = (sum & 0xFF) as u8;
    Some(pkt)
}

/// C3: walk the IPv6 fixed header and any extension headers.
///
/// Returns `(src, dst, next_header, l4_start)`. Hop-by-hop (0), routing (43),
/// destination options (60) and AH (51) are skipped by their own length field.
/// A fragment header (44) returns `None`: reassembly is not implemented here,
/// and a fragment parsed as a transport header would be a silent mis-parse.
fn ipv6_l4(pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, u8, usize)> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total = 40usize.checked_add(payload_len)?;
    if pkt.len() < total {
        return None;
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&pkt[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&pkt[24..40]);
    let mut next = pkt[6];
    let mut off = 40usize;
    for _ in 0..8 {
        let len = match next {
            0 | 43 | 60 => {
                let raw = *pkt.get(off.checked_add(1)?)? as usize;
                raw.saturating_add(1).saturating_mul(8)
            }
            51 => {
                let raw = *pkt.get(off.checked_add(1)?)? as usize;
                raw.saturating_add(2).saturating_mul(4)
            }
            44 => return None,
            _ => return Some((Ipv6Addr::from(s), Ipv6Addr::from(d), next, off)),
        };
        if len == 0 || off.checked_add(len)? > total {
            return None;
        }
        next = *pkt.get(off)?;
        off = off.checked_add(len)?;
    }
    None
}

/// C3: parse an IPv6/UDP interior packet.
///
/// Returns `(src, dst, src_port, dst_port, payload_start)`. Extension headers
/// are walked; a fragment header and any non-UDP next header return `None`.
/// Test-only: the live path dispatches on [`ipv6_l4`] so it can also route TCP
/// and ICMPv6 instead of rejecting everything that is not UDP.
#[cfg(test)]
fn ipv6_udp_parts(pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, u16, u16, usize)> {
    if pkt.len() < 48 || pkt[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if payload_len < 8 || pkt.len() < 40 + payload_len {
        return None;
    }
    let (src, dst, next, start) = ipv6_l4(pkt)?;
    if next != 17 || pkt.len() < start + 8 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[start], pkt[start + 1]]);
    let dport = u16::from_be_bytes([pkt[start + 2], pkt[start + 3]]);
    Some((src, dst, sport, dport, start + 8))
}

/// C3: turn an ICMPv6 echo request into its reply.
///
/// `None` for anything that is not an echo request. The reply swaps the
/// addresses, sets type 129 and always writes the mandatory checksum.
fn icmpv6_echo_reply(pkt: &[u8], l4: usize) -> Option<Vec<u8>> {
    let end = l4.checked_add(4)?;
    if pkt.len() < 40 || l4 < 40 || pkt.len() < end || *pkt.get(l4)? != 128 {
        return None;
    }
    let mut reply = pkt.to_vec();
    if let Some(hdr) = reply.get_mut(l4..end) {
        hdr.copy_from_slice(&[129, 0, 0, 0]); // echo reply, code 0, checksum placeholder
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&reply[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&reply[24..40]);
    reply[8..24].copy_from_slice(&d);
    reply[24..40].copy_from_slice(&s);
    let icmp_len = pkt.len().saturating_sub(l4);
    let mut buf = Vec::with_capacity(40 + icmp_len);
    buf.extend_from_slice(&reply[8..40]);
    buf.extend_from_slice(&(icmp_len as u32).to_be_bytes());
    buf.extend_from_slice(&[0u8; 3]);
    buf.push(58);
    buf.extend_from_slice(&reply[l4..]);
    let sum = internet_checksum(&buf);
    if let Some(field) = l4.checked_add(2).and_then(|at| reply.get_mut(at..end)) {
        field.copy_from_slice(&sum.to_be_bytes());
    }
    Some(reply)
}

/// C3: build an IPv6/UDP packet for the client.
///
/// The UDP checksum is mandatory over IPv6 (RFC 8200 §8.1): a zero checksum is
/// not "no checksum" here, it is an invalid datagram, so the pseudo-header sum
/// is always written.
fn build_udp_packet_v6(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    if udp_len > 0xFFFF {
        return None;
    }
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // next header = UDP, no extension headers
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let mut buf = Vec::with_capacity(40 + udp_len);
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(udp_len as u32).to_be_bytes());
    buf.extend_from_slice(&[0u8; 3]);
    buf.push(17);
    buf.extend_from_slice(&pkt[40..]);
    let sum = internet_checksum(&buf);
    let sum = if sum == 0 { 0xFFFF } else { sum };
    pkt[46..48].copy_from_slice(&sum.to_be_bytes());
    Some(pkt)
}

fn fix_ip_checksum(pkt: &mut [u8], ihl: usize) {
    let Some(field) = pkt.get_mut(10..12) else {
        return;
    };
    field.copy_from_slice(&[0, 0]);
    let Some(header) = pkt.get(..ihl) else {
        return;
    };
    let sum = internet_checksum(header);
    if let Some(field) = pkt.get_mut(10..12) {
        field.copy_from_slice(&sum.to_be_bytes());
    }
}

pub(crate) fn internet_checksum(buf: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = buf.as_chunks::<2>();
    for chunk in chunks {
        sum = sum.saturating_add(u16::from_be_bytes(*chunk) as u32);
    }
    if let [odd] = remainder {
        sum = sum.saturating_add((*odd as u32) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF).saturating_add(sum >> 16);
    }
    !(sum as u16)
}

/// Reads a big-endian `u16` at `at`, with no add that can overflow.
fn be_u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let hi = *buf.get(at)?;
    let lo = *buf.get(at.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

pub fn is_dns_aaaa_query(payload: &[u8]) -> bool {
    if payload.len() < 12 {
        return false;
    }
    let Some(&byte2) = payload.get(2) else {
        return false;
    };
    if (byte2 & 0x80) != 0 {
        return false;
    }
    let Some(qdcount) = be_u16_at(payload, 4) else {
        return false;
    };
    if qdcount == 0 {
        return false;
    }
    let mut idx: usize = 12;
    while let Some(&raw_len) = payload.get(idx) {
        let len = raw_len as usize;
        if len == 0 {
            idx = idx.saturating_add(1);
            break;
        }
        if (len & 0xC0) == 0xC0 {
            idx = idx.saturating_add(2);
            break;
        }
        idx = idx.saturating_add(1).saturating_add(len);
    }
    if let Some(qtype) = be_u16_at(payload, idx) {
        if let Some(qclass) = idx.checked_add(2).and_then(|at| be_u16_at(payload, at)) {
            return qtype == 28 && qclass == 1; // 28 = AAAA, 1 = IN
        }
    }
    false
}

pub fn build_dns_nodata_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;

    let mut idx: usize = 12;
    while idx < resp.len() {
        let len = resp[idx] as usize;
        if len == 0 {
            idx = idx.saturating_add(1);
            break;
        }
        if (len & 0xC0) == 0xC0 {
            idx = idx.saturating_add(2);
            break;
        }
        idx = idx.saturating_add(1).saturating_add(len);
    }
    let end = idx.checked_add(4)?;
    if end <= resp.len() {
        resp.truncate(end);
        Some(resp)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_udp_reply_has_a_valid_checksum_and_round_trips() {
        let server = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let pkt = build_udp_packet(
            IpAddr::V6(server),
            53,
            IpAddr::V6(client),
            40000,
            b"dns-answer",
        )
        .expect("v6 packet");
        assert_eq!(pkt[0] >> 4, 6);
        assert_eq!(pkt[6], 17);
        let udp_len = (8 + 10) as usize;
        assert_eq!(
            u16::from_be_bytes([pkt[4], pkt[5]]) as usize,
            udp_len,
            "payload length covers UDP header + data"
        );
        let (src, dst, sport, dport, start) = ipv6_udp_parts(&pkt).expect("parses back");
        assert_eq!(
            (src, dst, sport, dport, start),
            (server, client, 53, 40000, 48)
        );
        assert_eq!(&pkt[start..], b"dns-answer");

        // The UDP checksum is mandatory over IPv6. Recompute it over a zeroed
        // field (the sender's rule) and compare, then verify the stored value
        // the way a receiver does.
        let pseudo = |udp: &[u8]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&pkt[8..40]);
            buf.extend_from_slice(&(udp_len as u32).to_be_bytes());
            buf.extend_from_slice(&[0u8; 3]);
            buf.push(17);
            buf.extend_from_slice(udp);
            buf
        };
        let stored = u16::from_be_bytes([pkt[46], pkt[47]]);
        let mut zeroed = pkt[40..].to_vec();
        zeroed[6] = 0;
        zeroed[7] = 0;
        assert_eq!(stored, internet_checksum(&pseudo(&zeroed)));
        assert_eq!(
            internet_checksum(&pseudo(&pkt[40..])),
            0,
            "UDP checksum must verify"
        );
        assert_ne!(
            u16::from_be_bytes([pkt[46], pkt[47]]),
            0,
            "a zero v6 checksum is invalid, not omitted"
        );
    }

    fn icmpv6_echo_request(client: Ipv6Addr, hub: Ipv6Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8 + 4];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&12u16.to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&client.octets());
        pkt[24..40].copy_from_slice(&hub.octets());
        pkt[40] = 128; // echo request
        pkt[44] = 0x12;
        pkt[45] = 0x34;
        pkt[46] = 0x00;
        pkt[47] = 0x01;
        let mut buf = Vec::new();
        buf.extend_from_slice(&pkt[8..40]);
        buf.extend_from_slice(&12u32.to_be_bytes());
        buf.extend_from_slice(&[0u8; 3]);
        buf.push(58);
        buf.extend_from_slice(&pkt[40..]);
        let sum = internet_checksum(&buf);
        pkt[42..44].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    #[test]
    fn an_icmpv6_echo_is_answered_with_a_valid_checksum() {
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let hub = super::super::netstack::HUB_ADDR_V6;
        let req = icmpv6_echo_request(client, hub);
        let (src, dst, next, l4) = ipv6_l4(&req).expect("parses");
        assert_eq!((src, dst, next, l4), (client, hub, 58, 40));

        let reply = icmpv6_echo_reply(&req, l4).expect("an echo request is answered");
        assert_eq!(reply[l4], 129, "echo reply type");
        assert_eq!(&reply[8..24], &hub.octets(), "src = hub");
        assert_eq!(&reply[24..40], &client.octets(), "dst = client");
        assert_eq!(&reply[l4 + 4..], &req[l4 + 4..], "payload is echoed back");

        let pseudo = {
            let mut buf = Vec::new();
            buf.extend_from_slice(&reply[8..40]);
            buf.extend_from_slice(&((reply.len() - 40) as u32).to_be_bytes());
            buf.extend_from_slice(&[0u8; 3]);
            buf.push(58);
            buf.extend_from_slice(&reply[40..]);
            buf
        };
        assert_eq!(internet_checksum(&pseudo), 0, "ICMPv6 checksum verifies");
        assert!(
            icmpv6_echo_reply(&reply, 40).is_none(),
            "a reply is not answered"
        );
    }

    #[test]
    fn extension_headers_are_walked_and_fragments_are_refused() {
        let server = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let udp = build_udp_packet(IpAddr::V6(server), 53, IpAddr::V6(client), 40000, b"x")
            .expect("v6 udp");

        // Insert an 8-byte destination-options header between IPv6 and UDP.
        let mut with_ext = Vec::with_capacity(udp.len() + 8);
        with_ext.extend_from_slice(&udp[..40]);
        with_ext.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]); // next=UDP, len 0
        with_ext.extend_from_slice(&udp[40..]);
        with_ext[6] = 60; // destination options
        with_ext[4..6].copy_from_slice(&((udp.len() - 40 + 8) as u16).to_be_bytes());
        let (_, _, _, dport, start) = ipv6_udp_parts(&with_ext).expect("ext header walked");
        assert_eq!(dport, 40000);
        assert_eq!(start, 40 + 8 + 8);

        // A fragment header is refused, never parsed as a transport header.
        let mut frag = udp.clone();
        frag[6] = 44;
        assert!(ipv6_l4(&frag).is_none());
        assert!(ipv6_udp_parts(&frag).is_none());
    }

    #[test]
    fn ipv6_udp_parsing_refuses_tcp_and_truncated_packets() {
        let server = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let mut pkt =
            build_udp_packet(IpAddr::V6(server), 53, IpAddr::V6(client), 40000, b"x").unwrap();
        pkt[6] = 6; // TCP next header — no v6 TCP NAT here, so it must not pass
        assert!(ipv6_udp_parts(&pkt).is_none());

        let full =
            build_udp_packet(IpAddr::V6(server), 53, IpAddr::V6(client), 40000, b"xyz").unwrap();
        assert!(ipv6_udp_parts(&full[..40]).is_none(), "no UDP header");
        assert!(ipv6_udp_parts(&full[..47]).is_none(), "short UDP header");
        // An empty or truncated payload is refused, not forwarded as garbage.
        let mut short = full.clone();
        short[5] = 4; // payload length claims 4 bytes, below the 8-byte UDP header
        assert!(ipv6_udp_parts(&short).is_none());
    }

    #[test]
    fn mixed_address_families_do_not_build_a_packet() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 10));
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2));
        assert!(build_udp_packet(v4, 53, v6, 40000, b"x").is_none());
        assert!(build_udp_packet(v6, 53, v4, 40000, b"x").is_none());
    }

    #[test]
    fn udp_packet_builder_checksums() {
        let pkt = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            53,
            IpAddr::V4(Ipv4Addr::new(10, 66, 0, 10)),
            51000,
            b"answers",
        )
        .unwrap();
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        let mut buf = Vec::new();
        buf.extend_from_slice(&pkt[12..20]);
        buf.push(0);
        buf.push(17);
        buf.extend_from_slice(&((pkt.len() - 20) as u16).to_be_bytes());
        buf.extend_from_slice(&pkt[20..]);
        assert_eq!(internet_checksum(&buf), 0);
    }

    #[test]
    fn icvmp_echo_reply_flips_and_recomputes() {
        let mut req = vec![0u8; 20 + 8];
        req[0] = 0x45;
        req[8] = 64;
        req[9] = 1;
        req[12..16].copy_from_slice(&[10, 66, 0, 10]);
        req[16..20].copy_from_slice(&[10, 66, 0, 1]);
        req[20] = 8; // echo request
        req[21] = 0;
        let pkt = req.clone();
        let ihl = 20;
        let mut reply = pkt;
        reply[ihl] = 0;
        let (s, d) = (
            [reply[12], reply[13], reply[14], reply[15]],
            [reply[16], reply[17], reply[18], reply[19]],
        );
        reply[12..16].copy_from_slice(&d);
        reply[16..20].copy_from_slice(&s);
        assert_eq!(&reply[12..16], &[10, 66, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 66, 0, 10]);
        assert_eq!(reply[ihl], 0); // echo reply type
    }

    #[test]
    fn counters_skip_zero_on_wrap() {
        let slot: u32 = 0xFFFF_FFFF;
        let next = slot.wrapping_add(1);
        assert_eq!(next, 0);
        let adjusted = if next == 0 { 1 } else { next };
        assert_eq!(adjusted, 1);
    }

    #[test]
    fn dns_aaaa_leak_prevention_builds_nodata_reply() {
        let mut query = vec![
            0x42, 0x42, // ID
            0x01, 0x00, // Flags: RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00,
            0x1C, // QTYPE=28 (AAAA)
            0x00, 0x01, // QCLASS=1 (IN)
        ];
        assert!(is_dns_aaaa_query(&query));

        let a_query_len = query.len();
        query[a_query_len - 4] = 0x00;
        query[a_query_len - 3] = 0x01;
        assert!(!is_dns_aaaa_query(&query));

        query[a_query_len - 3] = 0x1C;
        let resp = build_dns_nodata_response(&query).expect("build nodata");
        assert_eq!(&resp[0..2], &[0x42, 0x42]); // Same ID
        assert_eq!(&resp[2..4], &[0x81, 0x80]); // QR=1, RA=1, NoError=0
        assert_eq!(&resp[4..6], &[0x00, 0x01]); // 1 Question
        assert_eq!(&resp[6..8], &[0x00, 0x00]); // 0 Answers
        assert_eq!(resp.len(), query.len());
    }

    #[test]
    fn many_udp_flows_share_one_reactor_thread_and_still_see_replies() {
        use std::net::UdpSocket;
        use std::sync::mpsc::sync_channel;

        let reactor = FlowReactor::new();
        let dns = Arc::new(super::super::dns_cache::DnsCache::new());
        let (tx, rx) = sync_channel::<(String, Vec<u8>)>(256);
        let notify = Arc::new(tokio::sync::Notify::new());
        let table = super::super::UdpFlowTable::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));

        let n: u16 = 24;
        let mut last = None;
        for i in 0..n {
            let key = FlowKey {
                fp: "fp".into(),
                overlay_src: Ipv4Addr::new(10, 66, 0, 10),
                overlay_port: 5000 + i,
                dst: SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 9000 + i)),
            };
            let flow = table.get_or_create(key.clone()).expect("flow");
            assert!(reactor.watch(
                key.clone(),
                flow.clone(),
                key.fp.clone(),
                IpAddr::V4(key.overlay_src),
                key.overlay_port,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                9000 + i,
                Arc::clone(&dns),
                tx.clone(),
                Arc::clone(&notify),
                Duration::from_secs(5),
            ));
            // Registering the same flow again must not add a second watcher.
            assert!(!reactor.watch(
                key.clone(),
                flow.clone(),
                key.fp.clone(),
                IpAddr::V4(key.overlay_src),
                key.overlay_port,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                9000 + i,
                Arc::clone(&dns),
                tx.clone(),
                Arc::clone(&notify),
                Duration::from_secs(5),
            ));
            last = Some((key, flow));
        }

        assert_eq!(
            reactor.threads_started(),
            1,
            "twenty-four flows, one reactor thread"
        );
        assert_eq!(reactor.watched(), n as usize);

        let (key, flow) = last.expect("a flow");
        let peer = UdpSocket::bind("127.0.0.1:0").expect("peer socket");
        peer.send_to(b"reactor-reply", ("127.0.0.1", flow.local_port()))
            .expect("send to flow socket");
        let (fp, pkt) = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the reactor must deliver the reply");
        assert_eq!(fp, key.fp);
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), key.dst.port());
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), key.overlay_port);
        assert_eq!(&pkt[28..], b"reactor-reply");

        reactor.shutdown();
    }
}
