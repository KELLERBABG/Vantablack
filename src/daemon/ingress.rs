//! daemon::ingress — extracted from `src/main.rs` (Phase 1 modularization).
//!
//! Moved verbatim: same functions, same behaviour. Crate visibility is widened
//! to `pub(crate)` so the daemon orchestrator and sibling modules can call it.

use crate::*;

#[derive(Default)]
pub(crate) struct RxState {
    pub(crate) next: Option<u64>,
    pub(crate) buf: BTreeMap<u64, Vec<u8>>,
}

pub(crate) struct ExitTunnel {
    pub(crate) out_tx: mpsc::UnboundedSender<Vec<u8>>,
    pub(crate) rx: RxState,
    pub(crate) session_hash: [u8; 4],
}

pub(crate) type ExitTunnels = Arc<DashMap<String, ExitTunnel>>;
pub(crate) type SessionChannels = Arc<DashMap<([u8; 4], u32), mpsc::UnboundedSender<Vec<u8>>>>;
pub(crate) type ConnectAcks = Arc<DashMap<([u8; 4], u32), bool>>;
pub(crate) type ConnectOkCtrs = Arc<DashMap<([u8; 4], u32), u64>>;
pub(crate) type RxStateMap = Arc<DashMap<([u8; 4], u32), RxState>>;

pub(crate) fn exit_tunnel_key(_src: &SocketAddr, sh: &[u8; 4], stream_id: u32) -> String {
    format!("{}|{}", hex::encode(sh), stream_id)
}

pub(crate) fn dir_for(role: SessionRole) -> NonceDirection {
    match role {
        SessionRole::Initiator => NonceDirection::InitiatorToResponder,
        SessionRole::Responder => NonceDirection::ResponderToInitiator,
    }
}

pub(crate) fn looks_like_dest(p: &[u8]) -> bool {
    let s = String::from_utf8_lossy(p);
    let target = if let Some(rest) = s.strip_prefix("STREAM!") {
        match rest.split_once('!') {
            Some((_sid, tgt)) => tgt,
            None => return false,
        }
    } else {
        &s
    };
    let target = if let Some(rest) = target.strip_prefix("EXITAUTH!") {
        match rest.split_once('!') {
            Some((_voucher, tgt)) => tgt,
            None => return false,
        }
    } else {
        target
    };
    match target.rsplit_once(':') {
        Some((h, port)) => !h.is_empty() && port.parse::<u16>().is_ok(),
        None => false,
    }
}

#[cfg(feature = "vpn")]
use vantablack::ghost::layers::l2_aead::encrypt_in_place_with_context;

#[cfg(feature = "vpn")]
pub(crate) async fn send_tunnel_frame(
    nc: &Arc<GhostNode>,
    peer_fp: &str,
    endpoint: SocketAddr,
    tunnel_wire: &[u8],
    fallback: Option<&Fallback>,
) {
    let mut payload = Vec::with_capacity(VPN_PAYLOAD_MAGIC.len() + tunnel_wire.len());
    payload.extend_from_slice(VPN_PAYLOAD_MAGIC);
    payload.extend_from_slice(tunnel_wire);
    send_raw_tunnel_envelope(nc, peer_fp, endpoint, &payload, fallback).await;
}

/// Builds the sealed GTFv2 tunnel frame for one payload. Returns `None` when
/// the session is missing or on the legacy v1 wire (which has its own builder).
#[cfg(feature = "vpn")]
fn build_tunnel_gtf_frame(nc: &Arc<GhostNode>, peer_fp: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let sess = super::session_cache::cached_session(nc, peer_fp)?;
    if sess.is_v1_wire() {
        return None;
    }
    let ctx = SealCtx::from_session(&sess);
    drop(sess);
    if ctx.ratchet_due {
        tracing::debug!(
            peer = %peer_fp, epoch = ctx.epoch,
            "VPN egress: epoch full — ratchet step due"
        );
    }
    let mut framed = Vec::with_capacity(payload.len().saturating_add(19));
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(payload);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }
    xchacha_seal_in_place(&ctx.key, &ctx.nonce, ctx.epoch, ctx.direction, &mut framed)
        .expect("sealing an owned buffer cannot fail");
    let tag_slice = framed.get(framed.len().saturating_sub(16)..)?;
    let Ok(tag): Result<[u8; 16], _> = tag_slice.try_into() else {
        return None;
    };
    let framed = frame_shard(&framed);
    let compact = std::env::var(vantablack::ghost::v2::regime::REGIME_ENV)
        .ok()
        .and_then(|r| vantablack::ghost::v2::regime::Regime::parse(&r))
        .map(|r| !r.timing_hardened())
        .unwrap_or(true);
    Some(if compact {
        net::try_build_gtf_v2_compact_frame(&ctx.header(0, true, net::FLAG_TUNNEL), &framed, &tag)
            .unwrap_or_else(|_| {
                net::build_gtf_v2_frame(&ctx.header(0, true, net::FLAG_TUNNEL), &framed, &tag)
            })
    } else {
        net::build_gtf_v2_frame(&ctx.header(0, true, net::FLAG_TUNNEL), &framed, &tag)
    })
}

#[cfg(feature = "vpn")]
fn record_tunnel_frame_sent(nc: &Arc<GhostNode>, frame: &[u8]) {
    nc.stats.packets_sent.fetch_add(1, Ordering::Relaxed);
    nc.stats
        .bytes_sent
        .fetch_add(frame.len() as u64, Ordering::Relaxed);
}

/// B1 — sends a batch of tunnel wires. On Linux with `GHOST_GSO=1`, a direct
/// route and no carrier shaping, equal-sized sealed GTF segments go out in one
/// `UDP_SEGMENT` datagram; unequal sizes (`GsoRefusal`) or a refused syscall
/// fall back to the per-frame `send_to` path without losing a packet.
#[cfg(feature = "vpn")]
pub(crate) async fn send_tunnel_frames(
    nc: &Arc<GhostNode>,
    peer_fp: &str,
    endpoint: SocketAddr,
    tunnel_wires: &[&[u8]],
    fallback: Option<&Fallback>,
) {
    let gso_enabled = net::gso::gso_requested();
    send_tunnel_frames_with(nc, peer_fp, endpoint, tunnel_wires, fallback, gso_enabled).await;
}

#[cfg(feature = "vpn")]
async fn send_tunnel_frames_with(
    nc: &Arc<GhostNode>,
    peer_fp: &str,
    endpoint: SocketAddr,
    tunnel_wires: &[&[u8]],
    fallback: Option<&Fallback>,
    gso_enabled: bool,
) {
    if tunnel_wires.is_empty() {
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = gso_enabled;
    #[cfg(target_os = "linux")]
    {
        let direct = matches!(
            fallback.and_then(|f| f.path(peer_fp)),
            Some(FallbackPath::Direct) | None
        );
        // Carrier carriers rewrite or split the datagram, so GSO only runs on
        // the plain direct path. With quic or reality-front compiled in the
        // send_raw path may intercept the datagram; leave those builds on the
        // per-frame path.
        let plain_socket = !cfg!(feature = "quic") && !cfg!(feature = "reality-front");
        if gso_enabled
            && tunnel_wires.len() >= 2
            && direct
            && plain_socket
            && !super::srtp::enabled()
        {
            let mut frames: Vec<Vec<u8>> = Vec::with_capacity(tunnel_wires.len());
            let mut all_built = true;
            for wire in tunnel_wires {
                let mut payload =
                    Vec::with_capacity(VPN_PAYLOAD_MAGIC.len().saturating_add(wire.len()));
                payload.extend_from_slice(VPN_PAYLOAD_MAGIC);
                payload.extend_from_slice(wire);
                match build_tunnel_gtf_frame(nc, peer_fp, &payload) {
                    Some(frame) => frames.push(frame),
                    None => {
                        all_built = false;
                        break;
                    }
                }
            }
            if all_built && frames.len() == tunnel_wires.len() {
                let slices: Vec<&[u8]> = frames.iter().map(|frame| frame.as_slice()).collect();
                match net::gso::send_udp_gso_batch(
                    &nc.socket,
                    endpoint,
                    &slices,
                    net::GTF_BULK_SIZE,
                )
                .await
                {
                    Ok(_) => {
                        for frame in &frames {
                            record_tunnel_frame_sent(nc, frame);
                        }
                        return;
                    }
                    Err(e) => {
                        tracing::debug!(
                            peer = %peer_fp,
                            error = %e,
                            "VPN egress: GSO batch refused — falling back to per-frame sends"
                        );
                    }
                }
            }
        }
    }
    for wire in tunnel_wires {
        send_tunnel_frame(nc, peer_fp, endpoint, wire, fallback).await;
    }
}

#[cfg(feature = "vpn")]
pub(crate) async fn send_raw_tunnel_envelope(
    nc: &Arc<GhostNode>,
    peer_fp: &str,
    endpoint: SocketAddr,
    payload: &[u8],
    fallback: Option<&Fallback>,
) {
    let Some(sess) = super::session_cache::cached_session(nc, peer_fp) else {
        tracing::debug!(peer = %peer_fp, "VPN egress: no session yet — dropped");
        return;
    };
    if sess.is_v1_wire() {
        let ctr = sess.tx_counter.fetch_add(1, Ordering::Relaxed) as u32;
        let sh = sess.session_hash;
        let key = sess.master_key;
        let dir = sess.role.seal_direction();
        drop(sess);

        let mut framed = Vec::with_capacity(payload.len().saturating_add(19));
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);
        if framed.len() % 2 != 0 {
            framed.push(0);
        }
        encrypt_in_place_with_context(&key, ctr, &sh, dir, &mut framed);
        let Some(tag_slice) = framed.get(framed.len().saturating_sub(16)..) else {
            return;
        };
        let Ok(tag): Result<[u8; 16], _> = tag_slice.try_into() else {
            return;
        };
        let framed = frame_shard(&framed);
        let mut frame = net::build_gtf_frame(sh, ctr, 0, &framed, &tag, true);
        frame[net::OFFSET_FLAGS] |= 0x02; // FLAG_TUNNEL
        tracing::info!(peer = %peer_fp, %endpoint, len = frame.len(), ctr, "VPN egress GTF frame sent to client");
        record_tunnel_frame_sent(nc, &frame);
        let _ = nc.socket.send_to(&frame, endpoint).await;
        return;
    }
    drop(sess);
    let Some(frame) = build_tunnel_gtf_frame(nc, peer_fp, payload) else {
        return;
    };
    record_tunnel_frame_sent(nc, &frame);
    match fallback.and_then(|f| f.path(peer_fp)) {
        Some(FallbackPath::MeshRelay {
            relay_fp,
            relay_addr,
        }) => {
            let _ =
                send_datagram_via_relay(nc, &nc.socket, &relay_fp, &relay_addr, peer_fp, &frame)
                    .await;
        }
        Some(FallbackPath::Turn { peer_relayed }) => match fallback.and_then(|f| f.turn()) {
            Some(t) => t.send_sealed(peer_relayed, frame),
            None => tracing::warn!(
                peer = %peer_fp,
                "VPN egress: TURN route with no allocation — frame dropped"
            ),
        },
        Some(FallbackPath::Skywave { nvis_freq_khz }) => {
            tracing::debug!(
                peer = %peer_fp,
                freq_khz = nvis_freq_khz,
                "VPN egress: routing tunnel packet across Skywave NVIS carrier"
            );
            if let Some(bridge) = net::sdr_bridge::SkywaveBridge::global() {
                if let Err(e) = bridge.transmit(&frame).await {
                    tracing::warn!(
                        peer = %peer_fp,
                        error = %e,
                        "VPN egress: skywave transmit failed — frame dropped"
                    );
                }
            } else {
                tracing::warn!(peer = %peer_fp, "VPN egress: skywave route with no bridge — frame dropped");
            }
        }
        Some(FallbackPath::Masque { peer }) => {
            if !super::try_send_masque(&peer, &frame) {
                let _ = super::srtp::send_raw(&nc.socket, &endpoint, &frame).await;
            }
        }
        Some(FallbackPath::Direct) | None => {
            let _ = super::srtp::send_raw(&nc.socket, &endpoint, &frame).await;
        }
    }
}

pub(crate) fn frame_payload(pt: &[u8]) -> Option<&[u8]> {
    if pt.len() < 2 {
        return None;
    }
    let n = u16::from_be_bytes([pt[0], pt[1]]) as usize;
    if 2 + n == pt.len() || 2 + n + 1 == pt.len() {
        Some(&pt[2..2 + n])
    } else {
        None
    }
}

pub(crate) struct RxContext {
    pub(crate) node: Arc<GhostNode>,
    pub(crate) peers: Arc<DashMap<String, SocketAddr>>,
    pub(crate) spool: Arc<SpoolPool>,
    pub(crate) pending_hs: PendingHandshakes,
    pub(crate) revocation_list: Arc<RevocationList>,
    pub(crate) reputation: Arc<PoissonReputationMatrix>,
    pub(crate) vpn: Option<VpnMode>,
    pub(crate) exit_tunnels: ExitTunnels,
    pub(crate) sessions_rx: SessionChannels,
    pub(crate) rx_state_map: RxStateMap,
    pub(crate) connect_acks: ConnectAcks,
    pub(crate) connect_ok_ctrs: ConnectOkCtrs,
    pub(crate) trusted_exits: Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
    pub(crate) psk: Option<[u8; 32]>,
    pub(crate) tft: Arc<TitForTatEnforcer>,
    pub(crate) rotator: Option<Arc<ExitIpRotator>>,
    pub(crate) relay_role: Option<Arc<DerpRelay>>,
    pub(crate) fallback: Option<Arc<Fallback>>,
    pub(crate) dispatcher: Arc<net::dispatcher::LocklessDispatcher>,
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) connected: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) nat_puncher: Option<Arc<vantablack::ghost::net::mesh::NatHolePuncher>>,
    pub(crate) known_descriptors:
        Option<Arc<DashMap<String, vantablack::ghost::net::discovery::PeerDescriptorV2>>>,
}

impl RxContext {
    /// Open a sealed carrier under the session that owns it, **without** committing
    /// ratchet state.
    ///
    /// UTUN and DIFF envelopes travel *inside* the AEAD, so they are only visible
    /// once a frame has been opened — and handing them to their handlers before
    /// that meant parsing bytes no key had ever covered. This decides whether a
    /// handler may see the frame; the frame itself is still delivered unchanged, so
    /// `handle_pkt` performs the single authoritative open, and the replay
    /// bookkeeping that goes with it.
    pub(crate) fn verified_payload(
        &self,
        datagram: &[u8],
        sealed: &[u8],
        v2: Option<V2FrameMeta>,
        ctr: u64,
    ) -> Option<Vec<u8>> {
        let meta = v2?;
        let hash = net::parse_session_hash(datagram);
        for candidate in OpenCtx::snapshot_of(&self.node.sessions)
            .into_iter()
            .filter(|candidate| candidate.session_hash == hash)
        {
            let Some(sess) = super::session_cache::cached_session(&self.node, &candidate.peer_fp)
            else {
                continue;
            };
            let ours = candidate.role.seal_direction();
            for direction in [ours.peer_direction(), ours] {
                let key = match sess.plan_open(meta.epoch, direction, ctr) {
                    vantablack::ghost::session::ratchet::OpenPlan::Forward { key, .. } => key,
                    vantablack::ghost::session::ratchet::OpenPlan::Cached { key, .. } => key,
                    vantablack::ghost::session::ratchet::OpenPlan::Refused => continue,
                };
                let mut buf = sealed.to_vec();
                let aad: &[u8] = if meta.bulk { &[] } else { &meta.tail };
                if xchacha_open_with_aad(&key, &meta.nonce, meta.epoch, direction, &mut buf, aad)
                    .is_ok()
                {
                    return Some(buf);
                }
            }
        }
        None
    }

    pub(crate) async fn ingest(&self, datagram: &[u8], src: SocketAddr) {
        if !self.connected.load(Ordering::Relaxed) {
            return;
        }
        let datagram = super::srtp::unshape_if_shaped(datagram).unwrap_or(datagram);
        let amt = datagram.len();
        if amt < net::MIN_FRAME_SIZE {
            return;
        }
        let _ = self.node.stats.packets_recv.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .node
            .stats
            .bytes_recv
            .fetch_add(amt as u64, Ordering::Relaxed);
        let _ = self.dispatcher.dispatch(datagram, src);
        let ctr = net::parse_packet_counter_u64(datagram);
        let v2 = V2FrameMeta::of(datagram);
        if net::parse_flags(datagram) & net::FLAG_TUNNEL != 0 {
            if let Some(sd) = unframe(net::extract_payload(datagram)) {
                // `sd` is still sealed, so a UTUN/DIFF envelope inside it is not
                // even visible without a key. The handlers used to be given these
                // bytes directly, so anyone able to set this flag and write
                // `UTUN`/`DIFF` at offset 0 was parsed as an authenticated peer.
                // They now run only on a payload that has been opened, and only
                // when the feature in question is actually on.
                if super::tunnel::enabled() || super::diffusion::enabled() {
                    if let Some(plain) = self.verified_payload(datagram, &sd, v2, ctr) {
                        if let Some(payload) = frame_payload(&plain) {
                            if super::tunnel::handle(self, payload, src).await {
                                return;
                            }
                            if super::diffusion::handle(self, payload, src).await {
                                return;
                            }
                        }
                    }
                }
                self.deliver(ctr, v2, sd, src, None).await;
            }
            return;
        }
        #[cfg(not(feature = "vpn"))]
        let _ = &self.vpn;
        let si = datagram[net::OFFSET_SHARD_INDEX] as usize;
        if si > 2 {
            return;
        }
        let Some(sd) = unframe(net::extract_payload(datagram)) else {
            return;
        };
        if let Some(meta) = v2.filter(|meta| meta.shardsec) {
            let index = si as u8;
            let sealed = if sd.len() < 16 {
                return;
            } else {
                let split_at = sd.len().saturating_sub(16);
                let (ct, tag_slice) = sd.split_at(split_at);
                vantablack::ghost::net::shardsec::SealedShard {
                    index,
                    ciphertext: ct.to_vec(),
                    tag: tag_slice.try_into().unwrap_or([0u8; 16]),
                    is_honey: false,
                }
            };
            let mut opened = None;
            for candidate in OpenCtx::snapshot_of(&self.node.sessions)
                .into_iter()
                .filter(|candidate| candidate.session_hash == net::parse_session_hash(datagram))
            {
                let Some(sess) =
                    super::session_cache::cached_session(&self.node, &candidate.peer_fp)
                else {
                    continue;
                };
                let ours = candidate.role.seal_direction();
                for direction in [ours.peer_direction(), ours] {
                    let plan = sess.plan_open(meta.epoch, direction, ctr);
                    let key = match &plan {
                        vantablack::ghost::session::ratchet::OpenPlan::Forward { key, .. } => *key,
                        vantablack::ghost::session::ratchet::OpenPlan::Cached { key, .. } => *key,
                        vantablack::ghost::session::ratchet::OpenPlan::Refused => {
                            if sess.gap_exceeds_max_skip(meta.epoch, direction, ctr) {
                                sess.trigger_forced_ratchet_step();
                            }
                            continue;
                        }
                    };
                    if let Ok(plain) = vantablack::ghost::net::shardsec::open_shard(
                        &key,
                        meta.epoch,
                        &meta.nonce,
                        direction,
                        &sealed,
                        &meta.tail,
                    ) {
                        opened = Some(plain);
                        break;
                    }
                }
                if opened.is_some() {
                    break;
                }
            }
            let Some(plain_shard) = opened else {
                return;
            };
            if let Some(r) = assemble(
                &self.spool,
                SpoolKey::of(src, datagram, v2),
                si,
                plain_shard,
            )
            .await
            {
                // Every shard here was opened under its own key before it was
                // reconstructed, so this plaintext has been authenticated and the
                // handlers may see it. `frame_payload` is what carries the magic:
                // the reconstructed message is still length-prefixed.
                if let Some(payload) = frame_payload(&r) {
                    if super::tunnel::handle(self, payload, src).await {
                        return;
                    }
                    if super::diffusion::handle(self, payload, src).await {
                        return;
                    }
                }
                self.deliver(ctr, v2, r, src, Some(net::parse_session_hash(datagram)))
                    .await;
            }
            return;
        }
        if let Some(r) = assemble(&self.spool, SpoolKey::of(src, datagram, v2), si, sd).await {
            if std::env::var("GGN_DEBUG_RX").is_ok() {
                tracing::info!("assembled frame ctr={ctr} si={si} len={}", r.len());
            }
            // `r` is ciphertext here, so any UTUN/DIFF dispatch must be gated on
            // an actual open — and skipped entirely when neither feature is on.
            if super::tunnel::enabled() || super::diffusion::enabled() {
                if let Some(plain) = self.verified_payload(datagram, &r, v2, ctr) {
                    if let Some(payload) = frame_payload(&plain) {
                        if super::tunnel::handle(self, payload, src).await {
                            return;
                        }
                        if super::diffusion::handle(self, payload, src).await {
                            return;
                        }
                    }
                }
            }
            self.deliver(ctr, v2, r, src, Some(net::parse_session_hash(datagram)))
                .await;
        } else if std::env::var("GGN_DEBUG_RX").is_ok() {
            tracing::info!("assemble dropped ctr={ctr} si={si}");
        }
    }

    pub(crate) async fn deliver(
        &self,
        ctr: u64,
        v2: Option<V2FrameMeta>,
        payload: Vec<u8>,
        src: SocketAddr,
        wire_session_hash: Option<[u8; 4]>,
    ) {
        let node = Arc::clone(&self.node);
        let peers = Arc::clone(&self.peers);
        let pending_hs = Arc::clone(&self.pending_hs);
        let sock = Arc::clone(&self.socket);
        let rl = Arc::clone(&self.revocation_list);
        let rep = Arc::clone(&self.reputation);
        let et = Arc::clone(&self.exit_tunnels);
        let sc = Arc::clone(&self.sessions_rx);
        let rsm = Arc::clone(&self.rx_state_map);
        let ca = Arc::clone(&self.connect_acks);
        let coc = Arc::clone(&self.connect_ok_ctrs);
        let te = Arc::clone(&self.trusted_exits);
        let tft = Arc::clone(&self.tft);
        let rot = self.rotator.clone();
        let relay_role = self.relay_role.clone();
        let fallback_state = self.fallback.clone();
        let nat_puncher = self.nat_puncher.clone();
        let known_descriptors = self.known_descriptors.clone();
        let vpn = self.vpn.clone();
        let psk = self.psk;
        tokio::spawn(async move {
            handle_pkt(
                node,
                &peers,
                &pending_hs,
                &sock,
                ctr,
                &payload,
                v2,
                wire_session_hash,
                &src,
                Some(&rl),
                Some(&*rep),
                &et,
                &sc,
                &rsm,
                &ca,
                &coc,
                &te,
                psk,
                vpn.as_ref(),
                Some(&*tft),
                rot.as_deref(),
                relay_role.as_deref(),
                fallback_state.as_deref(),
                nat_puncher.as_ref(),
                known_descriptors.as_ref(),
            )
            .await;
        });
    }
}

pub(crate) const MAX_REORDER_BUF: usize = 32;
pub(crate) const MAX_REORDER_GAP: u64 = 64;

pub(crate) fn rx_push(state: &mut RxState, ctr: u64, payload: Vec<u8>) -> Vec<Vec<u8>> {
    let Some(next) = state.next else {
        state.next = Some(ctr.saturating_add(1));
        return vec![payload];
    };
    if ctr < next {
        return Vec::new();
    }
    state.buf.insert(ctr, payload);
    if state.buf.len() >= MAX_REORDER_BUF || ctr.saturating_sub(next) >= MAX_REORDER_GAP {
        if let Some(&first_available) = state.buf.keys().next() {
            if first_available > next {
                state.next = Some(first_available);
            }
        }
    }
    let mut out = Vec::new();
    loop {
        let n = state.next.unwrap();
        match state.buf.remove(&n) {
            Some(d) => {
                out.push(d);
                state.next = Some(n.saturating_add(1));
            }
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::test_support;

    fn peer() -> SocketAddr {
        "10.0.0.7:41000".parse().expect("test peer address")
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    // ── frame_payload: the gate that decides whether a UTUN/DIFF envelope
    //    exists at all. It runs only on opened plaintext, so its own framing
    //    check has to be exact: anything sloppy here is a parser for
    //    attacker-chosen bytes.

    #[test]
    fn a_length_prefixed_payload_is_recovered() {
        assert_eq!(
            frame_payload(&framed(b"UTUN\x00\x01body")),
            Some(&b"UTUN\x00\x01body"[..])
        );
    }

    #[test]
    fn a_single_alignment_pad_byte_is_tolerated() {
        let mut v = framed(b"DIFF");
        assert_eq!(
            v.len() % 2,
            0,
            "4-byte payload plus a 2-byte prefix is even"
        );
        v.push(0);
        assert_eq!(
            frame_payload(&v),
            Some(&b"DIFF"[..]),
            "one trailing pad byte is legal"
        );
    }

    #[test]
    fn two_extra_bytes_are_not_tolerated() {
        let mut v = framed(b"DIFF");
        v.extend_from_slice(&[0, 0]);
        assert_eq!(
            frame_payload(&v),
            None,
            "only zero or one pad byte may follow a payload"
        );
    }

    #[test]
    fn an_empty_payload_is_framed_and_recovered() {
        assert_eq!(frame_payload(&[0, 0]), Some(&[][..]));
    }

    #[test]
    fn a_buffer_that_cannot_hold_the_prefix_is_refused() {
        assert_eq!(frame_payload(&[]), None);
        assert_eq!(frame_payload(&[0]), None);
    }

    #[test]
    fn a_declared_length_longer_than_the_buffer_is_refused() {
        assert_eq!(frame_payload(&[0, 9, b'a', b'b', b'c']), None);
        assert_eq!(frame_payload(&[0, 9, b'a', b'b', b'c', 0]), None);
    }

    #[test]
    fn a_declared_length_shorter_than_the_buffer_is_refused() {
        assert_eq!(frame_payload(&[0, 1, b'a', b'b', b'c', b'd']), None);
    }

    #[test]
    fn raw_magic_at_offset_zero_is_not_a_valid_frame() {
        // This is what the pre-AEAD dispatch used to look at: the frame body
        // verbatim. `UTUN` reads as a 0x5554 length prefix, which never matches
        // the buffer, so a bare magic is not a dispatchable payload.
        assert_eq!(frame_payload(b"UTUN\x00\x00payload"), None);
        assert_eq!(frame_payload(b"DIFF"), None);
    }

    #[test]
    fn a_sealed_carriers_magic_is_unreachable_without_the_key() {
        // The §3.2 regression: UTUN/DIFF travel *inside* the AEAD. A sender who
        // seals a tunnel envelope must produce a wire body in which the magic
        // does not appear, and from which `frame_payload` cannot recover the
        // framed plaintext -- that is why dispatch has to happen after an open.
        let session = Session::new([0x5Au8; 32], "peer-under-test".to_string());
        let ctx = SealCtx::from_session(&session);

        let inner: &[u8] = b"UTUN\x00\x2aforged-tunnel-header";
        let mut plain = framed(inner);
        if !plain.len().is_multiple_of(2) {
            plain.push(0);
        }
        assert_eq!(
            frame_payload(&plain),
            Some(inner),
            "the plaintext is a well-formed tunnel envelope"
        );

        let mut sealed = plain.clone();
        xchacha_seal_in_place(&ctx.key, &ctx.nonce, ctx.epoch, ctx.direction, &mut sealed)
            .expect("sealing an owned buffer cannot fail");
        assert!(sealed.len() >= plain.len() + 16, "the AEAD tag is appended");

        let wire = &sealed[..sealed.len() - 16];
        assert!(
            !wire.windows(4).any(|w| w == b"UTUN"),
            "the tunnel magic must not survive into the wire body"
        );
        assert_ne!(
            frame_payload(&sealed).map(<[u8]>::to_vec),
            Some(inner.to_vec()),
            "the framed plaintext must not be recoverable from the sealed body"
        );
    }

    // ── rx_push: the reorder window in front of the exit tunnel.

    fn payloads(v: &[Vec<u8>]) -> Vec<&[u8]> {
        v.iter().map(|p| p.as_slice()).collect()
    }

    #[test]
    fn the_first_datagram_establishes_the_cursor() {
        let mut st = RxState::default();
        assert_eq!(
            payloads(&rx_push(&mut st, 0, b"a".to_vec())),
            vec![&b"a"[..]]
        );
        assert_eq!(st.next, Some(1));
    }

    #[test]
    fn a_replayed_counter_is_dropped() {
        let mut st = RxState::default();
        assert_eq!(rx_push(&mut st, 4, b"a".to_vec()).len(), 1);
        assert!(rx_push(&mut st, 4, b"a".to_vec()).is_empty());
        assert!(rx_push(&mut st, 3, b"old".to_vec()).is_empty());
    }

    #[test]
    fn a_late_datagram_releases_the_run_behind_it() {
        let mut st = RxState::default();
        rx_push(&mut st, 0, b"a".to_vec());
        assert!(
            rx_push(&mut st, 2, b"c".to_vec()).is_empty(),
            "2 waits for 1"
        );
        assert_eq!(
            payloads(&rx_push(&mut st, 1, b"b".to_vec())),
            vec![&b"b"[..], &b"c"[..]]
        );
        assert_eq!(st.next, Some(3));
    }

    #[test]
    fn a_hole_beyond_the_limit_abandons_the_missing_span() {
        let mut st = RxState::default();
        rx_push(&mut st, 0, b"a".to_vec());
        let far = 1 + MAX_REORDER_GAP;
        assert_eq!(
            payloads(&rx_push(&mut st, far, b"far".to_vec())),
            vec![&b"far"[..]],
            "a gap past the limit must not stall the stream"
        );
        assert!(rx_push(&mut st, 1, b"abandoned".to_vec()).is_empty());
        assert_eq!(st.next, Some(far + 1));
    }

    #[test]
    fn a_full_reorder_buffer_releases_everything_it_holds() {
        let mut st = RxState::default();
        rx_push(&mut st, 0, b"a".to_vec());
        let mut released: Vec<Vec<u8>> = Vec::new();
        for ctr in 2..=(1 + MAX_REORDER_BUF as u64) {
            released.extend(rx_push(&mut st, ctr, ctr.to_be_bytes().to_vec()));
        }
        assert_eq!(
            released.len(),
            MAX_REORDER_BUF,
            "filling the buffer must flush it rather than block"
        );
        let expected: Vec<Vec<u8>> = (2..=(1 + MAX_REORDER_BUF as u64))
            .map(|c| c.to_be_bytes().to_vec())
            .collect();
        assert_eq!(
            released, expected,
            "the flush preserves ascending counter order"
        );
        assert_eq!(st.next, Some(2 + MAX_REORDER_BUF as u64));
    }

    #[test]
    fn a_scrambled_arrival_order_still_delivers_in_order() {
        let mut st = RxState::default();
        let mut released: Vec<Vec<u8>> = Vec::new();
        released.extend(rx_push(&mut st, 0, 0u64.to_be_bytes().to_vec()));
        for ctr in [5u64, 3, 4, 2, 1] {
            released.extend(rx_push(&mut st, ctr, ctr.to_be_bytes().to_vec()));
        }
        let order: Vec<u64> = released
            .iter()
            .map(|b| u64::from_be_bytes(b[..8].try_into().expect("8-byte counter")))
            .collect();
        assert_eq!(order, vec![0, 1, 2, 3, 4, 5]);
    }

    // ── small pure helpers shared with the tunnel and session paths.

    #[test]
    fn the_exit_tunnel_key_pairs_the_session_with_the_stream() {
        let sh = [0xab, 0xcd, 0x00, 0x01];
        assert_eq!(exit_tunnel_key(&peer(), &sh, 42), "abcd0001|42");
        assert_ne!(
            exit_tunnel_key(&peer(), &sh, 42),
            exit_tunnel_key(&peer(), &sh, 43),
            "streams on one session must not share a mailbox"
        );
    }

    #[test]
    fn the_seal_direction_is_the_offered_roles_direction() {
        assert_eq!(
            dir_for(SessionRole::Initiator),
            NonceDirection::InitiatorToResponder
        );
        assert_eq!(
            dir_for(SessionRole::Responder),
            NonceDirection::ResponderToInitiator
        );
    }

    #[test]
    fn a_destination_is_host_and_port() {
        for good in ["10.0.0.1:80", "example.com:443", "h:65535", "[::1]:8080"] {
            assert!(
                looks_like_dest(good.as_bytes()),
                "{good} should look like a destination"
            );
        }
        for bad in ["", "host", ":80", "h:65536", "h: 80", "h:"] {
            assert!(
                !looks_like_dest(bad.as_bytes()),
                "{bad:?} should not look like a destination"
            );
        }
    }

    #[test]
    fn a_destination_hidden_inside_a_stream_or_exitauth_envelope_is_found() {
        assert!(looks_like_dest(b"STREAM!3!10.0.0.1:80"));
        assert!(looks_like_dest(b"EXITAUTH!voucher!10.0.0.1:80"));
        assert!(looks_like_dest(b"STREAM!3!EXITAUTH!voucher!10.0.0.1:80"));
        assert!(!looks_like_dest(b"STREAM!3"));
        assert!(!looks_like_dest(b"EXITAUTH!voucher"));
        assert!(!looks_like_dest(b"STREAM!3!nohostport"));
    }

    // ── dispatch ordering, end to end through `ingest`.
    //
    // The tunnel handler answers a peer it will not serve with a KIND_FAIL
    // frame, which is sent to the address in the peer table. That makes "was
    // this frame dispatched?" observable from a socket instead of inferable
    // from logs, which is what the §3.2 fix actually has to guarantee.

    fn utun_open(stream: u32, target: &str) -> Vec<u8> {
        let mut v = Vec::with_capacity(10 + target.len());
        v.extend_from_slice(b"UTUN");
        v.push(1); // KIND_OPEN
        v.push(1); // ROLE_REMOTE, which the receiver flips to Local
        v.extend_from_slice(&stream.to_be_bytes());
        v.extend_from_slice(target.as_bytes());
        v
    }

    /// The tunnel toggle is process-global, so the two tests that flip it must
    /// not run at the same time — otherwise one clears it while the other is
    /// mid-ingest and the pair stops proving anything.
    static TUNNEL_TOGGLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn next_datagram(sock: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        let wait = std::time::Duration::from_millis(300);
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    async fn dispatch_fixture() -> (
        Arc<GhostNode>,
        Arc<RxContext>,
        SealCtx,
        UdpSocket,
        SocketAddr,
    ) {
        let node = test_support::ghost_node().await;
        let observer = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind an observer socket");
        let peer_addr = observer.local_addr().expect("observer address");

        // Two mirror sessions over one master key, because that is what a real
        // peer pair holds: the sealer advances its own send chain, so a session
        // that sealed a frame can no longer *open* that same counter.
        let master = [0x7Bu8; 32];
        let sender = Session::new_with_role(master, "peer-1".to_string(), SessionRole::Initiator);
        let ctx = SealCtx::from_session(&sender);
        let receiver = Session::new_with_role(master, "peer-1".to_string(), SessionRole::Responder);
        node.sessions.insert("peer-1".to_string(), receiver);

        let peers = Arc::new(DashMap::new());
        peers.insert("peer-1".to_string(), peer_addr);
        let rx = test_support::rx_ctx(&node, peers);
        (node, rx, ctx, observer, peer_addr)
    }

    #[tokio::test]
    async fn a_sealed_tunnel_envelope_is_dispatched_once_it_opens() {
        let _serial = TUNNEL_TOGGLE.lock().await;
        let (_node, rx, ctx, observer, peer_addr) = dispatch_fixture().await;
        let frame = seal_single(&ctx, &utun_open(7, "10.0.0.1:80"));

        vantablack::ghost::net::universal_tunnel::set_enabled(true);
        rx.ingest(&frame, peer_addr).await;
        let reply = next_datagram(&observer).await;
        vantablack::ghost::net::universal_tunnel::set_enabled(false);

        assert!(
            reply.is_some(),
            "a sealed UTUN OPEN must reach the tunnel handler, which answers an \
             unauthorised peer with a KIND_FAIL frame"
        );
    }

    #[tokio::test]
    async fn a_plaintext_tunnel_envelope_is_never_dispatched() {
        let _serial = TUNNEL_TOGGLE.lock().await;
        let (_node, rx, ctx, observer, peer_addr) = dispatch_fixture().await;
        // The pre-fix attack exactly: set FLAG_TUNNEL, put the magic at offset 0
        // of the frame body, and let a key that never existed vouch for it.
        let pdu = utun_open(8, "10.0.0.1:80");
        let frame = net::build_gtf_v2_frame(
            &ctx.header(0, true, net::FLAG_TUNNEL),
            &net::frame_shard(&pdu),
            &[0u8; 16],
        );
        assert_eq!(
            unframe(net::extract_payload(&frame)).as_deref(),
            Some(&pdu[..]),
            "the forged frame has to reach the dispatch site, or this proves nothing"
        );

        vantablack::ghost::net::universal_tunnel::set_enabled(true);
        rx.ingest(&frame, peer_addr).await;
        let reply = next_datagram(&observer).await;
        vantablack::ghost::net::universal_tunnel::set_enabled(false);

        assert!(
            reply.is_none(),
            "bytes that no key has covered must never reach the tunnel handler"
        );
    }

    #[cfg(all(target_os = "linux", feature = "vpn"))]
    mod b1_gso {
        use super::*;

        async fn tunnel_fixture() -> (Arc<GhostNode>, UdpSocket) {
            let node = test_support::ghost_node().await;
            node.sessions.insert(
                "peer-gso".to_string(),
                Session::new([0x7B; 32], "peer-gso".to_string()),
            );
            let rx = UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind a loopback receiver");
            (node, rx)
        }

        async fn recv_frame(rx: &UdpSocket) -> Vec<u8> {
            let mut buf = vec![0u8; 4096];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("a tunnel frame arrives")
                .expect("recv tunnel frame");
            buf.truncate(n);
            buf
        }

        #[tokio::test]
        async fn gso_sends_equal_tunnel_frames_once_without_double_counting() {
            let (node, rx) = tunnel_fixture().await;
            let endpoint = rx.local_addr().expect("receiver address");
            let wires = [vec![0xA1u8; 96], vec![0xA2u8; 96]];
            let refs: Vec<&[u8]> = wires.iter().map(Vec::as_slice).collect();
            let packets_before = node.stats.packets_sent.load(Ordering::Relaxed);
            let bytes_before = node.stats.bytes_sent.load(Ordering::Relaxed);

            send_tunnel_frames_with(&node, "peer-gso", endpoint, &refs, None, true).await;

            let first = recv_frame(&rx).await;
            let second = recv_frame(&rx).await;
            assert_eq!(first.len(), second.len(), "equal wires make equal segments");
            assert!(net::is_v2_frame(&first) && net::is_v2_frame(&second));
            assert_eq!(
                net::parse_flags(&first) & net::FLAG_TUNNEL,
                net::FLAG_TUNNEL
            );
            let h1 = net::parse_gtf_v2_header(&first).expect("first v2 header");
            let h2 = net::parse_gtf_v2_header(&second).expect("second v2 header");
            assert_eq!(
                (h1.counter, h2.counter),
                (0, 1),
                "each frame was sealed once: a refused GSO batch would re-seal in fallback"
            );
            assert_eq!(
                node.stats.packets_sent.load(Ordering::Relaxed),
                packets_before + 2
            );
            assert_eq!(
                node.stats.bytes_sent.load(Ordering::Relaxed),
                bytes_before + (first.len() + second.len()) as u64
            );
            let extra =
                tokio::time::timeout(Duration::from_millis(100), rx.recv_from(&mut [0u8; 64]))
                    .await;
            assert!(extra.is_err(), "the batch must not also be sent per frame");
        }

        #[tokio::test]
        async fn unequal_wires_fall_back_to_single_sends_once() {
            let (node, rx) = tunnel_fixture().await;
            let endpoint = rx.local_addr().expect("receiver address");
            let wires = [vec![0xB1u8; 64], vec![0xB2u8; 80]];
            let refs: Vec<&[u8]> = wires.iter().map(Vec::as_slice).collect();
            let packets_before = node.stats.packets_sent.load(Ordering::Relaxed);
            let bytes_before = node.stats.bytes_sent.load(Ordering::Relaxed);

            send_tunnel_frames_with(&node, "peer-gso", endpoint, &refs, None, true).await;

            let first = recv_frame(&rx).await;
            let second = recv_frame(&rx).await;
            assert_ne!(
                first.len(),
                second.len(),
                "unequal wires cannot be GSO segments"
            );
            assert!(net::is_v2_frame(&first) && net::is_v2_frame(&second));
            assert_eq!(
                node.stats.packets_sent.load(Ordering::Relaxed),
                packets_before + 2
            );
            assert_eq!(
                node.stats.bytes_sent.load(Ordering::Relaxed),
                bytes_before + (first.len() + second.len()) as u64
            );
            let extra =
                tokio::time::timeout(Duration::from_millis(100), rx.recv_from(&mut [0u8; 64]))
                    .await;
            assert!(extra.is_err(), "the fallback must send exactly one copy");
        }
    }
}
