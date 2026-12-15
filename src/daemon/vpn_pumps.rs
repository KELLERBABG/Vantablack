//! VPN hub/client background pumps (daemon::vpn_pumps).
//!
//! Extracted from daemon::node::run_node to keep the main node orchestrator concise.

#[cfg(feature = "vpn")]
use crate::*;

#[cfg(feature = "vpn")]
use vantablack::ghost::net::slab::{FrameBuf, SlabPool};

/// One sealed tunnel datagram on its way from the TUN pump to the sender.
/// The slab variant owns a pooled block (no heap allocation); the owned variant
/// covers the pool-exhausted fallback and the PMTU probe, which seals itself.
#[cfg(feature = "vpn")]
enum TunnelWire {
    Slab(FrameBuf),
    Owned(Vec<u8>),
}

#[cfg(feature = "vpn")]
impl AsRef<[u8]> for TunnelWire {
    fn as_ref(&self) -> &[u8] {
        match self {
            TunnelWire::Slab(buf) => buf.as_slice(),
            TunnelWire::Owned(wire) => wire.as_slice(),
        }
    }
}

#[cfg(feature = "vpn")]
pub(crate) fn spawn_vpn_pumps(
    nc: &Arc<GhostNode>,
    addrs: &Arc<DashMap<String, SocketAddr>>,
    fallback_routes: &Arc<Fallback>,
    pending_hs: &PendingHandshakes,
    vpn_mode: Option<&VpnMode>,
) {
    #[cfg(feature = "vpn")]
    match vpn_mode.as_ref() {
        Some(VpnMode::Hub(hub)) => {
            let nc = Arc::clone(nc);
            let hub = Arc::clone(hub);
            let fb = Arc::clone(fallback_routes);
            tokio::spawn(async move {
                let mut last_sweep = std::time::Instant::now();
                loop {
                    let mut sent: usize = 0;
                    let relay_tbl = vantablack::ghost::net::vpn::relay_hop::global_relay_table();
                    while let Some(u) = hub.poll_netstack_egress() {
                        if let Some((cid, rfp, raddr)) =
                            relay_tbl.lookup_exit_client(&u.fingerprint)
                        {
                            let mut inner = Vec::with_capacity(
                                VPN_PAYLOAD_MAGIC.len().saturating_add(u.wire.len()),
                            );
                            inner.extend_from_slice(VPN_PAYLOAD_MAGIC);
                            inner.extend_from_slice(&u.wire);
                            let ret = vantablack::ghost::net::vpn::relay_hop::build_return_envelope(
                                cid, &inner,
                            );
                            send_raw_tunnel_envelope(&nc, &rfp, raddr, &ret, Some(&fb)).await;
                        } else {
                            send_tunnel_frame(&nc, &u.fingerprint, u.endpoint, &u.wire, Some(&fb))
                                .await;
                        }
                        sent = sent.saturating_add(1);
                        if sent >= 256 {
                            break;
                        } // yield; stay responsive
                    }
                    while let Some(u) = hub.poll_egress() {
                        if let Some((cid, rfp, raddr)) =
                            relay_tbl.lookup_exit_client(&u.fingerprint)
                        {
                            let mut inner = Vec::with_capacity(
                                VPN_PAYLOAD_MAGIC.len().saturating_add(u.wire.len()),
                            );
                            inner.extend_from_slice(VPN_PAYLOAD_MAGIC);
                            inner.extend_from_slice(&u.wire);
                            let ret = vantablack::ghost::net::vpn::relay_hop::build_return_envelope(
                                cid, &inner,
                            );
                            send_raw_tunnel_envelope(&nc, &rfp, raddr, &ret, Some(&fb)).await;
                        } else {
                            send_tunnel_frame(&nc, &u.fingerprint, u.endpoint, &u.wire, Some(&fb))
                                .await;
                        }
                        sent = sent.saturating_add(1);
                        if sent >= 256 {
                            break;
                        }
                    }
                    if last_sweep.elapsed() >= Duration::from_secs(1) {
                        let expired = hub.sweep();
                        if expired > 0 {
                            tracing::debug!(expired, "VPN UDP flows expired");
                        }
                        last_sweep = std::time::Instant::now();
                    }
                    if sent == 0 {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(2),
                            hub.egress_notify.notified(),
                        )
                        .await;
                    } else if sent >= 256 {
                        tokio::task::yield_now().await;
                    }
                }
            });
        }
        Some(VpnMode::Client(client, tun)) => {
            let nc = Arc::clone(nc);
            let client = Arc::clone(client);
            let tun = Arc::clone(tun);
            let client2 = Arc::clone(&client);
            let (tx, mut rx) = mpsc::channel::<TunnelWire>(1024); // bounded (rule 3)
            {
                let client_ip: std::net::Ipv4Addr = std::env::var("GHOST_VPN_LOCAL_IP")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(std::net::Ipv4Addr::new(10, 66, 0, 10));
                let hub_overlay = std::net::Ipv4Addr::new(
                    vpn::OVERLAY_PREFIX,
                    vpn::OVERLAY_SECOND_OCTET,
                    0,
                    vpn::OVERLAY_HUB_HOST,
                );
                let keep_tx = tx.clone();
                let w_nc = Arc::clone(&nc);
                let w_client = Arc::clone(&client2);
                let w_tun = Arc::clone(&tun);
                let w_addrs = Arc::clone(addrs);
                let w_phs = Arc::clone(pending_hs);
                tokio::spawn(async move {
                    let mut seen = w_client.last_inbound_ms();
                    loop {
                        sleep(Duration::from_millis(500)).await;
                        let action = {
                            let mut wd = w_client.watchdog.lock();
                            let cur = w_client.last_inbound_ms();
                            if cur != seen {
                                wd.on_inbound(std::time::Instant::now());
                                seen = cur;
                            }
                            wd.poll_with_counter(std::time::Instant::now(), w_client.tx_counter())
                        };
                        match action {
                            vpn::client::Action::Nothing => {}
                            vpn::client::Action::SendKeepalive => {
                                let pkt = vpn::client::build_keepalive(hub_overlay, client_ip);
                                if let Some(w) = vpn::client::seal_from_tun(&w_client, &pkt) {
                                    let _ = keep_tx.try_send(TunnelWire::Owned(w));
                                }
                            }
                            vpn::client::Action::Rehandshake { attempt } => {
                                if vpn::client::resilience::should_recycle_tun(attempt) {
                                    if let Ok(mut g) = w_tun.lock() {
                                        if g.name() != "fake" {
                                            let iface = g.name().to_string();
                                            g.shutdown();
                                            match vpn::tun::open_tun(
                                                &iface,
                                                client_ip,
                                                std::net::Ipv4Addr::new(255, 255, 255, 0),
                                            ) {
                                                Ok(new_tun) => {
                                                    *g = new_tun;
                                                    tracing::info!(
                                                        attempt,
                                                        iface = %iface,
                                                        "VPN tunnel interface recycled after stall"
                                                    );
                                                }
                                                Err(e) => {
                                                    tracing::warn!(
                                                        attempt,
                                                        iface = %iface,
                                                        error = %e,
                                                        "VPN tunnel interface recycle failed"
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                match w_addrs.get(&w_client.fingerprint).map(|v| *v.value()) {
                                    Some(tgt) => {
                                        tracing::warn!(
                                            attempt,
                                            "VPN tunnel needs a fresh epoch (dead link or counter exhaustion) — re-handshaking to hub"
                                        );
                                        initiate_handshake(&w_nc, &w_nc.socket, tgt, &w_phs).await;
                                    }
                                    None => {
                                        tracing::debug!("VPN tunnel needs a fresh epoch — hub address unknown, cannot re-handshake");
                                    }
                                }
                            }
                        }
                    }
                });
            }
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                // B1: pooled 64 KiB blocks hold the sealed tunnel datagrams;
                // a block returns to the pool when the sender finishes with it.
                let pool = SlabPool::default_sized();
                // A6: ACK-only TCP goes first, and a full queue drops data, not
                // the ACKs that keep the download window open.
                let mut queue = vantablack::ghost::net::pmtud::UplinkQueue::new(64);
                let mut batch: Vec<Vec<u8>> = Vec::with_capacity(16);
                let mut out: Vec<TunnelWire> = Vec::with_capacity(17);
                let mut pmtu_at = std::time::Instant::now();
                loop {
                    let mut read_any = false;
                    // One wakeup, up to eight packets: the TUN is level-triggered,
                    // so draining a burst here is what lets the queue reorder it.
                    for _ in 0..8 {
                        let read: Option<usize> = tun.try_lock().ok().and_then(|mut g| {
                            match TunDevice::read_packet(&mut *g, &mut buf) {
                                Ok(n) if n > 0 => Some(n),
                                _ => None, // WouldBlock / empty / dying device
                            }
                        });
                        let Some(n) = read else { break };
                        read_any = true;
                        match vantablack::ghost::net::adblock::inspect_outbound_ipv4_packet(
                            &buf[..n],
                        ) {
                            vantablack::ghost::net::adblock::PacketShieldVerdict::Allow => {}
                            vantablack::ghost::net::adblock::PacketShieldVerdict::Block(reply) => {
                                if let Some(ref nx_pkt) = reply {
                                    if let Ok(g) = tun.try_lock() {
                                        let _ = TunDevice::write_packet(&*g, nx_pkt);
                                    }
                                }
                                continue;
                            }
                        }
                        // A fresh cache hit, or a stale answer once the
                        // resolver has been silent for 1.8 s (RFC 8767),
                        // is answered locally instead of costing a tunnel
                        // round trip.
                        if let vpn::client::DnsAction::Answer(reply) = client.dns_plan(
                            &buf[..n],
                            std::time::Instant::now(),
                            Duration::from_millis(1800),
                        ) {
                            if let Ok(g) = tun.try_lock() {
                                let _ = TunDevice::write_packet(&*g, &reply);
                            }
                            continue;
                        }
                        if n <= vpn::client::MAX_IP_PACKET {
                            queue.push(buf[..n].to_vec());
                        }
                    }
                    // A6: one path-MTU probe per second. The reply comes back
                    // through the normal delivery path and confirms the size.
                    let probe_wire = if pmtu_at.elapsed() >= Duration::from_secs(1) {
                        pmtu_at = std::time::Instant::now();
                        let now = std::time::Instant::now();
                        client.pmtu_probe_wire(now, Duration::from_millis(900))
                    } else {
                        None
                    };
                    // B1: drain up to 16 packets, then seal each into a pooled
                    // FrameBuf instead of allocating a `Vec<u8>` per packet.
                    // A full pool falls back to the owned seal path.
                    queue.drain(16, &mut batch);
                    out.clear();
                    for packet in batch.drain(..) {
                        if let Some(wire) = vpn::client::seal_from_tun_slab(&client, &packet, &pool)
                        {
                            out.push(TunnelWire::Slab(wire));
                        } else if let Some(wire) = vpn::client::seal_from_tun(&client, &packet) {
                            out.push(TunnelWire::Owned(wire));
                        }
                    }
                    if let Some(wire) = probe_wire {
                        out.push(TunnelWire::Owned(wire));
                    }
                    for wire in out.drain(..) {
                        if tx.send(wire).await.is_err() {
                            return; // sender half gone
                        }
                    }
                    if !read_any {
                        sleep(Duration::from_millis(2)).await;
                    }
                }
            });
            let nc2 = Arc::clone(&nc);
            let addrs2 = Arc::clone(addrs);
            let fb = Arc::clone(fallback_routes);
            tokio::spawn(async move {
                let mut batch: Vec<TunnelWire> = Vec::with_capacity(16);
                loop {
                    let Some(first) = rx.recv().await else {
                        break;
                    };
                    batch.clear();
                    batch.push(first);
                    while batch.len() < 16 {
                        match rx.try_recv() {
                            Ok(wire) => batch.push(wire),
                            Err(_) => break,
                        }
                    }
                    let wires: Vec<&[u8]> = batch.iter().map(|wire| wire.as_ref()).collect();
                    let dest = client2.fingerprint.clone();
                    if let Some(tgt) = addrs2.get(&dest).map(|v| *v.value()) {
                        send_tunnel_frames(&nc2, &dest, tgt, &wires, Some(&fb)).await;
                    } else if let Some((alt_fp, alt_tgt)) =
                        addrs2.iter().next().map(|e| (e.key().clone(), *e.value()))
                    {
                        if let Some(sess) = nc2.sessions.get(&alt_fp) {
                            client2.set_key(sess.master_key);
                        }
                        send_tunnel_frames(&nc2, &alt_fp, alt_tgt, &wires, Some(&fb)).await;
                    } else {
                        tracing::debug!("VPN client: hub address unknown — PEER first");
                    }
                }
            });
        }
        None => {}
    }
}
