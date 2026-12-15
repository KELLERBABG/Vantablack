use super::*;

pub(crate) async fn handle_pkt(
    node: Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    pending_hs: &PendingHandshakes,
    sock: &UdpSocket,
    ctr: u64,
    data: &[u8],
    v2: Option<V2FrameMeta>,
    wire_session_hash: Option<[u8; 4]>,
    src: &SocketAddr,
    revocation_list: Option<&RevocationList>,
    reputation_matrix: Option<&PoissonReputationMatrix>,
    exit_tunnels: &ExitTunnels,
    sessions_rx: &SessionChannels,
    rx_state_map: &RxStateMap,
    connect_acks: &ConnectAcks,
    connect_ok_ctrs: &ConnectOkCtrs,
    trusted_exits: &Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
    psk: Option<[u8; 32]>,
    vpn_mode: Option<&VpnMode>,
    tft: Option<&TitForTatEnforcer>,
    exit_rotator: Option<&ExitIpRotator>,
    relay_role: Option<&DerpRelay>,
    fallback_state: Option<&Fallback>,
    nat_puncher: Option<&Arc<vantablack::ghost::net::mesh::NatHolePuncher>>,
    known_descriptors: Option<
        &Arc<DashMap<String, vantablack::ghost::net::discovery::PeerDescriptorV2>>,
    >,
) {
    #[cfg(not(feature = "vpn"))]
    let _ = vpn_mode;
    if ctr == 0
        && (data.starts_with(HANDSHAKE_NEGOTIATION_MAGIC)
            || data.starts_with(HANDSHAKE_V3_MAGIC)
            || data.starts_with(b"GHOST_HANDSHAKE_")
            || data.starts_with(b"BEACON"))
        && !wan_rate_limiter().allow(src.ip(), pending_hs.len(), MAX_PENDING_HANDSHAKES)
    {
        tracing::debug!(peer = %src, "C4: rate-limited ctr==0 handshake/beacon");
        return;
    }
    if ctr == 0 && data.starts_with(super::super::experimental::POW_TOKEN_MAGIC) {
        let our_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        super::super::experimental::pow_redeem(
            data,
            *src,
            our_port,
            super::super::beacon::unix_now_secs() as u64,
        );
        return;
    }
    if super::handshake::handle_handshake(
        &node,
        peers,
        pending_hs,
        sock,
        ctr,
        data,
        src,
        revocation_list,
        reputation_matrix,
        psk,
        vpn_mode,
        relay_role,
        fallback_state,
    )
    .await
    {
        return;
    }

    let candidates = OpenCtx::snapshot_of(&node.sessions);
    for cand in &candidates {
        let peer_fp = cand.peer_fp.clone();
        let key = cand.master_key;
        let sh = cand.session_hash;
        let role = cand.role;
        // Replay refusal happens per candidate and before the AEAD: a replayed
        // or out-of-window counter must not cost a decryption, but one
        // candidate's window must never decide the frame for the others.
        let is_retired = v2.is_some_and(|meta| {
            super::super::session_cache::cached_session(&node, &peer_fp)
                .is_some_and(|s| meta.epoch < s.epoch())
        });

        let plain = if v2.is_some_and(|meta| meta.shardsec) {
            let wire_matches = wire_session_hash.is_some_and(|wire| wire == cand.session_hash);
            if wire_matches {
                if let Some(sess) =
                    super::super::session_cache::cached_session(&node, &cand.peer_fp)
                {
                    if !is_retired && !sess.peek_inbound(v2.map(|m| m.epoch).unwrap_or(0), ctr) {
                        tracing::debug!(peer = %peer_fp, counter = ctr, "replay refused before AEAD");
                        continue;
                    }
                    let epoch = v2.map(|m| m.epoch).unwrap_or(0);
                    let ours = cand.role.seal_direction();
                    for direction in [ours.peer_direction(), ours] {
                        let plan = sess.plan_open(epoch, direction, ctr);
                        if !matches!(plan, vantablack::ghost::session::ratchet::OpenPlan::Refused) {
                            sess.commit_open(epoch, direction, plan);
                            break;
                        }
                    }
                }
                data.to_vec()
            } else {
                continue;
            }
        } else {
            let Some(sess) = super::super::session_cache::cached_session(&node, &cand.peer_fp)
            else {
                continue;
            };
            if !is_retired && !sess.peek_inbound(v2.map(|m| m.epoch).unwrap_or(0), ctr) {
                tracing::debug!(peer = %peer_fp, counter = ctr, "replay refused before AEAD");
                continue;
            }
            let Some(plain) = open_received_frame(cand, &sess, data, ctr, v2) else {
                continue;
            };
            plain
        };
        let pt: &[u8] = &plain;

        if frame_payload(pt).is_some_and(net::is_dummy_payload) {
            node.stats
                .cover_recv
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::trace!(peer = %peer_fp, "cover-traffic frame dropped by design");
            return;
        }

        if let Some(meta) = v2 {
            if let Some(s) = super::super::session_cache::cached_session(&node, &peer_fp) {
                if meta.epoch > s.epoch() {
                    s.activate_epoch(meta.epoch);
                }
            }
        }

        if !is_retired {
            let accepted = super::super::session_cache::cached_session(&node, &peer_fp)
                .map(|s| s.commit_inbound(v2.map(|m| m.epoch).unwrap_or(0), ctr))
                .unwrap_or(false);
            if !accepted {
                tracing::debug!(peer = %peer_fp, counter = ctr, "Replay/out-of-window frame dropped");
                return;
            }
        }

        #[cfg(feature = "research")]
        if super::super::research_hooks::braid::peer_revoked(&peer_fp) {
            tracing::warn!(peer = %peer_fp, "braid: payload from a revoked identity dropped");
            return;
        }

        if let Some(payload) = frame_payload(pt) {
            if handle_ratchet_pdu(&node, sock, src, fallback_state, &peer_fp, payload).await {
                return;
            }
        }

        if let Some(payload) = frame_payload(pt) {
            if handle_qel_mix_pdu(&node, sock, src, fallback_state, &peer_fp, payload).await {
                return;
            }
        }

        if let Some(payload) = frame_payload(pt) {
            if handle_pq_auth_pdu(&node, sock, src, fallback_state, &peer_fp, payload).await {
                return;
            }
        }

        #[cfg(feature = "research")]
        if let Some(payload) = frame_payload(pt) {
            if let Some(replies) = super::super::research_hooks::handle_control(&peer_fp, payload) {
                for reply in replies {
                    super::super::research_hooks::deliver(
                        &node,
                        sock,
                        src,
                        fallback_state,
                        &peer_fp,
                        &reply,
                    )
                    .await;
                }
                return;
            }
        }

        if let Some(np) = nat_puncher {
            np.touch_peer(&peer_fp);
        }

        if let Some(framed) = frame_payload(pt) {
            let is_bye = framed.starts_with(GHOST_BYE_MAGIC)
                || (framed.len() > 5
                    && &framed[..5] == b"GVPN1"
                    && framed[5..].starts_with(GHOST_BYE_MAGIC));
            if is_bye {
                node.sessions.remove(&peer_fp);
                peers.remove(&peer_fp);
                // G13: a disconnect prunes the peer from the relay population
                // and its observed endpoint, not after the 7-day TTL.
                vantablack::ghost::v2::boomerang::forget_peer(&peer_fp);
                #[cfg(feature = "vpn")]
                if let Some(VpnMode::Hub(hub)) = vpn_mode {
                    hub.on_disconnect(&peer_fp);
                }
                exit_tunnels.retain(|_, t| t.session_hash != sh);
                sessions_rx.retain(|(s_sh, _), _| *s_sh != sh);
                connect_acks.retain(|(s_sh, _), _| *s_sh != sh);
                connect_ok_ctrs.retain(|(s_sh, _), _| *s_sh != sh);
                rx_state_map.retain(|(s_sh, _), _| *s_sh != sh);
                if let Some(fb) = fallback_state {
                    fb.clear(&peer_fp);
                }
                tracing::info!(
                    peer = %peer_fp,
                    addr = %src,
                    "Peer sent GHOST_BYE disconnect notification — session evicted and routes updated"
                );
                return;
            }
        }

        #[cfg(feature = "vpn")]
        if let Some(framed) = frame_payload(pt) {
            let is_v1 = framed.len() > VPN_PAYLOAD_MAGIC.len()
                && &framed[..VPN_PAYLOAD_MAGIC.len()] == VPN_PAYLOAD_MAGIC.as_slice();
            let is_v2 = framed.len() > vpn::hub::VPN_PAYLOAD_V2_MAGIC.len()
                && &framed[..vpn::hub::VPN_PAYLOAD_V2_MAGIC.len()]
                    == vpn::hub::VPN_PAYLOAD_V2_MAGIC.as_slice();
            if is_v1 || is_v2 {
                let body = if is_v2 {
                    &framed[vpn::hub::VPN_PAYLOAD_V2_MAGIC.len()..]
                } else {
                    &framed[VPN_PAYLOAD_MAGIC.len()..]
                };
                match vpn_mode {
                    Some(VpnMode::Hub(hub)) => {
                        if is_v2 {
                            hub.handle_tunnel_payload_v2(&peer_fp, sh, body, *src);
                        } else {
                            hub.handle_tunnel_payload(&peer_fp, &key, sh, body, *src);
                        }
                    }
                    Some(VpnMode::Client(client, tun)) => {
                        let guard = tun.lock().unwrap_or_else(|e| e.into_inner());
                        if is_v2 {
                            let (_ok, _adv) = vpn::client::open_v2_to_tun(client, body, &*guard);
                        } else {
                            let (_ok, _adv) = vpn::client::open_to_tun(client, body, &*guard);
                        }
                    }
                    None => {}
                }
                return;
            }

            let relay_table = vantablack::ghost::net::vpn::relay_hop::global_relay_table();

            if framed.starts_with(vantablack::ghost::net::vpn::relay_hop::VPN_HOP_MAGIC) {
                if let Some(action) =
                    vantablack::ghost::net::vpn::relay_hop::peel_hop_envelope(framed)
                {
                    match action {
                        vantablack::ghost::net::vpn::relay_hop::HopAction::Forward {
                            circuit_id,
                            next_hop,
                            remaining_hops,
                            next_envelope,
                        } => {
                            let is_new =
                                relay_table.record_forward(circuit_id, peer_fp.clone(), *src);
                            if is_new {
                                tracing::info!(
                                    circuit_id,
                                    prev = %src,
                                    next = %next_hop,
                                    remaining_hops,
                                    "VPN multi-hop relay: circuit established"
                                );
                            }
                            let next_fp = peers
                                .iter()
                                .find(|e| *e.value() == next_hop || e.value().ip() == next_hop.ip())
                                .map(|e| e.key().clone());
                            if let Some(nfp) = next_fp {
                                send_raw_tunnel_envelope(
                                    &node,
                                    &nfp,
                                    next_hop,
                                    &next_envelope,
                                    fallback_state,
                                )
                                .await;
                            } else {
                                tracing::debug!(
                                    circuit_id,
                                    next = %next_hop,
                                    "VPN multi-hop relay: no session for next hop — dropped"
                                );
                            }
                        }
                        vantablack::ghost::net::vpn::relay_hop::HopAction::DeliverExit {
                            circuit_id,
                            inner_payload,
                        } => {
                            let _ = relay_table.record_forward(circuit_id, peer_fp.clone(), *src);
                            if let Some(VpnMode::Hub(hub)) = vpn_mode {
                                let (eff_fp, eff_key, eff_sh, gvpn_payload) =
                                    if let Some((client_sh, rest)) =
                                        vantablack::ghost::net::vpn::relay_hop::split_e2e_inner(
                                            inner_payload,
                                        )
                                    {
                                        if let Some(entry) = node
                                            .sessions
                                            .iter()
                                            .find(|s| s.value().session_hash == client_sh)
                                        {
                                            (
                                                entry.key().clone(),
                                                entry.value().master_key,
                                                client_sh,
                                                rest,
                                            )
                                        } else {
                                            return;
                                        }
                                    } else {
                                        (peer_fp.clone(), key, sh, inner_payload)
                                    };
                                relay_table.record_exit_client(
                                    &eff_fp,
                                    circuit_id,
                                    peer_fp.clone(),
                                    *src,
                                );
                                if let Some(body) =
                                    gvpn_payload.strip_prefix(vpn::hub::VPN_PAYLOAD_V2_MAGIC)
                                {
                                    hub.handle_tunnel_payload_v2(&eff_fp, eff_sh, body, *src);
                                } else if let Some(body) =
                                    gvpn_payload.strip_prefix(VPN_PAYLOAD_MAGIC)
                                {
                                    hub.handle_tunnel_payload(
                                        &eff_fp, &eff_key, eff_sh, body, *src,
                                    );
                                }
                            }
                        }
                    }
                }
                return;
            }

            if framed.starts_with(vantablack::ghost::net::vpn::relay_hop::VPN_RET_MAGIC) {
                if let Some((circuit_id, inner_payload)) =
                    vantablack::ghost::net::vpn::relay_hop::parse_return_envelope(framed)
                {
                    if let Some((prev_fp, prev_addr)) = relay_table.lookup_return(circuit_id) {
                        send_raw_tunnel_envelope(
                            &node,
                            &prev_fp,
                            prev_addr,
                            framed,
                            fallback_state,
                        )
                        .await;
                    } else if let Some(VpnMode::Client(client, tun)) = vpn_mode {
                        let guard = tun.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(body) =
                            inner_payload.strip_prefix(vpn::hub::VPN_PAYLOAD_V2_MAGIC)
                        {
                            let (_ok, _adv) = vpn::client::open_v2_to_tun(client, body, &*guard);
                        } else if let Some(body) = inner_payload.strip_prefix(VPN_PAYLOAD_MAGIC) {
                            let (_ok, _adv) = vpn::client::open_to_tun(client, body, &*guard);
                        }
                    }
                }
                return;
            }
        }

        let session_pq = super::super::session_cache::cached_session(&node, &peer_fp);
        let is_pq_auth = session_pq
            .as_ref()
            .map(|s| s.is_pq_authenticated())
            .unwrap_or(false);
        if !is_pq_auth
            && !session_pq
                .as_ref()
                .is_some_and(|s| s.is_legacy_unverified_allowed())
        {
            tracing::debug!(
                peer = %peer_fp,
                "Application traffic dropped: no verified post-quantum authentication"
            );
            return;
        }
        if !is_pq_auth {
            tracing::warn!(
                peer = %peer_fp,
                "Application traffic allowed on a legacy v1 session with no PQ proof (GHOST_ALLOW_LEGACY_V1=1)"
            );
        }

        let text = String::from_utf8_lossy(pt).into_owned();
        let trimmed = text.trim_end_matches('\0').to_string();
        tracing::info!(peer = %peer_fp, counter = ctr, "Decrypted: {trimmed}");

        if let Some(payload) = frame_payload(pt) {
            if let Some(body) = payload.strip_prefix(GHOST_BTCR_GOSSIP_MAGIC) {
                let merged = vantablack::ghost::v2::btcr::ingest_gossip_batch(body);
                if merged > 0 {
                    tracing::debug!(peer = %peer_fp, merged, "BTCr gossip: merged bearer tickets");
                }
                return;
            }
            if let Some(body) = payload.strip_prefix(GHOST_FLEET_REVOKE_MAGIC) {
                let merged = vantablack::ghost::v2::fleet::ingest_gossip_revocation_batch(body);
                if merged > 0 {
                    tracing::info!(peer = %peer_fp, merged, "Fleet gossip: merged signed revocations");
                }
                return;
            }
            if let Some(body) = payload.strip_prefix(GHOST_CENSUS_MAGIC) {
                let endpoint = peers.get(&peer_fp).map(|v| *v);
                let cells = super::super::discovery::ingest_census_gossip(body, &peer_fp, endpoint);
                if cells > 0 {
                    tracing::debug!(
                        peer = %peer_fp,
                        cells,
                        "Census: recorded a live epoch announcement"
                    );
                }
                return;
            }
            if let Some(body) = payload.strip_prefix(GHOST_PEX_V2_MAGIC) {
                if let Some(&count_byte) = body.first() {
                    let count = count_byte as usize;
                    let mut pos = 1usize;
                    let mut learned_any = false;
                    for _ in 0..count {
                        let Some(next) = pos.checked_add(2) else {
                            break;
                        };
                        let Some(hdr) = body.get(pos..next) else {
                            break;
                        };
                        let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                        let Some(end) = next.checked_add(len) else {
                            break;
                        };
                        let Some(entry_bytes) = body.get(next..end) else {
                            break;
                        };
                        if let Some(desc) =
                            vantablack::ghost::net::discovery::PeerDescriptorV2::from_bytes(
                                entry_bytes,
                            )
                        {
                            if desc.verify(86400 * 7) && desc.fingerprint() != node.fingerprint() {
                                install_peer_descriptor_v2(
                                    &node,
                                    sock,
                                    peers,
                                    pending_hs,
                                    nat_puncher.map(|np| np.as_ref()),
                                    fallback_state,
                                    None,
                                    known_descriptors.map(|kd| kd.as_ref()),
                                    desc,
                                )
                                .await;
                                learned_any = true;
                            }
                        }
                        pos = end;
                    }
                    if learned_any {
                        if let Some(kd) = known_descriptors {
                            persist_peer_cache_v2(kd);
                        }
                    }
                }
                return;
            }
            if payload.starts_with(GHOST_PEX_MAGIC) {
                let body = &payload[GHOST_PEX_MAGIC.len()..];
                if let Some(&count_byte) = body.first() {
                    let count = count_byte as usize;
                    let mut pos = 1usize;
                    for _ in 0..count {
                        let Some(fp_end) = pos.checked_add(16) else {
                            break;
                        };
                        let Some(fp_bytes) = body.get(pos..fp_end) else {
                            break;
                        };
                        let fp = String::from_utf8_lossy(fp_bytes)
                            .trim_end_matches('\0')
                            .to_string();
                        pos = fp_end;
                        let rest = body.get(pos..).unwrap_or(&[]);
                        let nul = rest.iter().position(|&b| b == 0);
                        let addr_slice = match nul {
                            Some(n) => rest.get(..n).unwrap_or(&[]),
                            None => rest,
                        };
                        let addr_str = String::from_utf8_lossy(addr_slice).to_string();
                        pos = match nul {
                            Some(n) => pos.saturating_add(n).saturating_add(1),
                            None => body.len(),
                        };
                        if fp == node.fingerprint() {
                            continue;
                        }
                        if peers.contains_key(&fp) {
                            continue;
                        }
                        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                            tracing::info!(
                                via = %peer_fp,
                                peer = %fp,
                                addr = %addr,
                                "PEX: learned new peer — initiating handshake"
                            );
                            initiate_handshake(&node, sock, addr, pending_hs).await;
                        }
                    }
                }
                return;
            }
        }

        if let Some(payload) = frame_payload(pt) {
            if payload == b"KA" {
                if let Some(sess) = super::super::session_cache::cached_session(&node, &peer_fp) {
                    let rctx = SealCtx::from_session(&sess);
                    drop(sess);
                    let frame = seal_single(&rctx, b"KP");
                    let _ = sock.send_to(&frame, *src).await;
                }
                return;
            }
            if payload == b"KP" {
                return;
            }
            if let Some(rest) = payload.strip_prefix(b"CHAT!") {
                let msg = String::from_utf8_lossy(rest)
                    .trim_end_matches('\0')
                    .to_string();
                println!("\n[Chat from {}] {msg}", &peer_fp[..8.min(peer_fp.len())]);
                tracing::info!(peer = %peer_fp, "Chat message delivered");
                return;
            }
            if let Some(rest) = payload.strip_prefix(b"NECHO") {
                if rest.len() >= 17 {
                    let mut nonce = [0u8; 16];
                    nonce.copy_from_slice(&rest[..16]);
                    let hops = rest[16].max(1);
                    let input = vantablack::ghost::v2::xray::nonce_echo_signing_input(&nonce, hops);
                    let sig = node.identity.sign(&input).to_bytes();
                    let mut reply = Vec::with_capacity(5 + 16 + 1 + 64);
                    reply.extend_from_slice(b"NECH2");
                    reply.extend_from_slice(&nonce);
                    reply.push(hops);
                    reply.extend_from_slice(&sig);
                    if let Some(sess) = super::super::session_cache::cached_session(&node, &peer_fp)
                    {
                        let rctx = SealCtx::from_session(&sess);
                        drop(sess);
                        let frame = seal_single(&rctx, &reply);
                        let _ = super::super::srtp::send_v2(
                            sock,
                            src,
                            &rctx.data_header(0, false, 0),
                            &frame,
                            &[0u8; 16],
                        )
                        .await;
                    }
                }
                return;
            }
            if let Some(rest) = payload.strip_prefix(b"NECH2") {
                if rest.len() >= 16 + 1 + 64 {
                    let mut nonce = [0u8; 16];
                    nonce.copy_from_slice(&rest[..16]);
                    let hops = rest[16];
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&rest[17..81]);
                    if let Some(pk) = node
                        .sessions
                        .get(&peer_fp)
                        .and_then(|s| s.peer_identity_pk())
                    {
                        if vantablack::ghost::v2::xray::verify_nonce_echo(&nonce, &pk, &sig, hops) {
                            tracing::debug!(peer = %peer_fp, hops, "X-Ray: verified signed nonce-echo witness");
                        }
                    }
                }
                return;
            }
        }

        if let Some(payload) = frame_payload(pt) {
            if let Some(blind) = relay::parse_blind_frame(payload) {
                let Some(relay) = relay_role else {
                    tracing::debug!(
                        from = %peer_fp,
                        target = %blind.target_fingerprint,
                        "Relay: blind envelope received but relaying is not enabled (GHOST_RELAY)"
                    );
                    return;
                };
                #[cfg(feature = "research")]
                if !super::super::research_hooks::voucher::admit_transit(&peer_fp, payload.len()) {
                    return;
                }
                match fallback::relay_hop(relay, &peer_fp, payload) {
                    Ok(hop) => {
                        tracing::debug!(
                            from = %peer_fp,
                            target = %blind.target_fingerprint,
                            dest = %hop.dest,
                            opaque_len = hop.bytes.len(),
                            "Relay: forwarding a sealed frame blindly"
                        );
                        if let Err(e) = sock.send_to(&hop.bytes, hop.dest).await {
                            tracing::debug!(dest = %hop.dest, "Relay: forward failed: {e}");
                        }
                        if let Some(enforcer) = tft {
                            enforcer.forwarded_for(&peer_fp, hop.bytes.len() as u64);
                        }
                    }
                    Err(reason) => tracing::debug!(
                        from = %peer_fp,
                        target = %blind.target_fingerprint,
                        ?reason,
                        "Relay: blind forward refused"
                    ),
                }
                return;
            }
        }

        if let Some(payload) = frame_payload(pt) {
            let mut unsealed: Option<Vec<u8>> = None;
            if payload.starts_with(vantablack::ghost::net::relay::ONION_SEAL_MAGIC) {
                for entry in node.sessions.iter() {
                    if let Some(inner) = vantablack::ghost::net::relay::peel_encrypted_relay_layer(
                        &entry.value().master_key,
                        payload,
                    ) {
                        unsealed = Some(inner);
                        break;
                    }
                }
                if unsealed.is_none() {
                    tracing::debug!(from = %peer_fp, "Relay: sealed layer not addressed to this node");
                    return;
                }
            }
            let payload = unsealed.as_deref().unwrap_or(payload);
            if let Some(relay) = parse_relay_header(payload) {
                if relay.remaining_hops > 0 {
                    #[cfg(feature = "research")]
                    if !super::super::research_hooks::voucher::admit_transit_onion(
                        &peer_fp,
                        payload.len(),
                    ) {
                        return;
                    }
                    if let Some(enforcer) = tft {
                        if enforcer.is_evicted(&peer_fp) {
                            tracing::warn!(peer = %peer_fp, "TFT: relay request dropped — peer evicted for leeching");
                            return;
                        }
                    }

                    let next = &relay.next_hop_fingerprint;
                    if let Some(rep) = reputation_matrix {
                        if rep.is_byzantine(&node.fingerprint(), next) {
                            tracing::warn!(hop = %next, "Relay: next hop flagged Byzantine — dropping packet");
                            return;
                        }
                    }
                    let tgt = match peers.get(next).map(|v| *v.value()) {
                        Some(addr) => addr,
                        None => {
                            tracing::warn!(hop = %next, "Relay: next hop address unknown");
                            return;
                        }
                    };
                    let Some(sess) = super::super::session_cache::cached_session(&node, next)
                    else {
                        tracing::warn!(hop = %next, "Relay: no session with next hop");
                        return;
                    };
                    let key = sess.master_key;
                    let sh = sess.session_hash;
                    let role = sess.role;
                    drop(sess);
                    let hop_ctr = node
                        .sessions
                        .get(next)
                        .map(|s| s.next_tx_counter())
                        .unwrap_or(2);
                    let rewrap = if relay.remaining_hops > 1 {
                        relay.inner_payload.clone()
                    } else {
                        build_relay_packet(next, 0, &relay.inner_payload)
                    };
                    let hop_ctx = node
                        .sessions
                        .get(next)
                        .map(|s| SealCtx::from_session(&s))
                        .unwrap_or_else(|| SealCtx {
                            key,
                            epoch: 0,
                            counter: hop_ctr,
                            nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                            direction: dir_for(role),
                            session_hash: sh,
                            ratchet_due: false,
                            tail: vantablack::ghost::net::random_tail(),
                        });
                    let (f, tag) = enc_split(&hop_ctx, &rewrap);
                    send3(sock, &tgt, &hop_ctx, &f, &tag).await;

                    if let Some(enforcer) = tft {
                        enforcer.forwarded_for(&peer_fp, relay.inner_payload.len() as u64);
                    }

                    tracing::info!(via = %src, hop = %next, "Relay packet forwarded");
                    return;
                }
                let inner = &relay.inner_payload;
                if inner.len() >= 20 + 16 {
                    if let Some(enforcer) = tft {
                        enforcer.forwarded_by(&peer_fp, inner.len() as u64);
                    }

                    let ic = u64::from_be_bytes([
                        inner[0], inner[1], inner[2], inner[3], inner[4], inner[5], inner[6],
                        inner[7],
                    ]);
                    let mut wire_nonce = [0u8; 12];
                    wire_nonce.copy_from_slice(&inner[8..20]);
                    let blob = inner[20..].to_vec();
                    let candidates: Vec<(String, [u8; 32], [u8; 4], SessionRole)> = node
                        .sessions
                        .iter()
                        .map(|e| {
                            (
                                e.peer_fingerprint.clone(),
                                e.master_key,
                                e.session_hash,
                                e.role,
                            )
                        })
                        .collect();
                    for (fp2, key, sh, role) in candidates {
                        let pt2 = {
                            let mut first = blob.clone();
                            match xchacha_open(
                                &key,
                                &wire_nonce,
                                0,
                                NonceDirection::InitiatorToResponder,
                                &mut first,
                            ) {
                                Ok(plain) => Some(plain.to_vec()),
                                Err(_) => {
                                    let mut second = blob.clone();
                                    xchacha_open(
                                        &key,
                                        &wire_nonce,
                                        0,
                                        NonceDirection::ResponderToInitiator,
                                        &mut second,
                                    )
                                    .ok()
                                    .map(|plain| plain.to_vec())
                                }
                            }
                        };
                        if let Some(pt2) = pt2 {
                            tracing::info!(peer = %fp2, "Relay payload delivered (final hop)");
                            let payload = pt2.to_vec();
                            if let Some(payload) = frame_payload(&payload) {
                                let initiator_addr =
                                    peers.get(&fp2).map(|v| *v.value()).unwrap_or(*src);
                                if (role == SessionRole::Responder
                                    || payload.starts_with(b"STREAM!"))
                                    && looks_like_dest(payload)
                                {
                                    let allowed = trusted_exits
                                        .read()
                                        .map(|s| s.contains("any") || s.contains(&fp2))
                                        .unwrap_or(false);
                                    if !allowed {
                                        tracing::warn!(peer = %fp2, "Relay Exit CONNECT denied — fingerprint not allowlisted (EXITAUTH)");
                                        return;
                                    }
                                    handle_exit_connect(
                                        Arc::clone(&node),
                                        peers,
                                        sock,
                                        &initiator_addr,
                                        &key,
                                        &sh,
                                        &fp2,
                                        Some(peer_fp.to_string()),
                                        payload,
                                        exit_tunnels,
                                        ic,
                                        exit_rotator,
                                        fallback_state,
                                    )
                                    .await;
                                    return;
                                }
                                if payload == b"OK" || payload.starts_with(b"OK!") {
                                    let stream_id = if payload.starts_with(b"OK!") {
                                        let s = String::from_utf8_lossy(payload);
                                        s.strip_prefix("OK!")
                                            .and_then(|r| r.strip_suffix('!'))
                                            .and_then(|id_str| id_str.parse::<u32>().ok())
                                            .unwrap_or(0)
                                    } else {
                                        0
                                    };
                                    connect_acks.insert((sh, stream_id), true);
                                    connect_ok_ctrs.insert((sh, stream_id), ic);
                                    rx_state_map.remove(&(sh, stream_id));
                                    return;
                                }
                                if payload.starts_with(b"CLOSE!") {
                                    let s = String::from_utf8_lossy(payload);
                                    if let Some(id_str) =
                                        s.strip_prefix("CLOSE!").and_then(|r| r.strip_suffix('!'))
                                    {
                                        if let Ok(sid) = id_str.parse::<u32>() {
                                            exit_tunnels.remove(&exit_tunnel_key(
                                                &initiator_addr,
                                                &sh,
                                                sid,
                                            ));
                                            sessions_rx.remove(&(sh, sid));
                                            connect_acks.remove(&(sh, sid));
                                            rx_state_map.remove(&(sh, sid));
                                        }
                                    }
                                    return;
                                }
                                let (stream_id, inner_data) =
                                    match (payload.get(..4), payload.get(4..)) {
                                        (Some(hdr), Some(rest)) if !looks_like_dest(payload) => {
                                            let sid = u32::from_be_bytes(
                                                hdr.try_into().unwrap_or([0u8; 4]),
                                            );
                                            (sid, rest)
                                        }
                                        _ => (0u32, payload),
                                    };
                                let tkey = exit_tunnel_key(&initiator_addr, &sh, stream_id);
                                if let Some(mut t_guard) = exit_tunnels.get_mut(&tkey) {
                                    let flush = rx_push(&mut t_guard.rx, ic, inner_data.to_vec());
                                    let out_tx = t_guard.out_tx.clone();
                                    drop(t_guard);
                                    for chunk in flush {
                                        let _ = out_tx.send(chunk);
                                    }
                                    return;
                                }
                                if let Some(tx) =
                                    sessions_rx.get(&(sh, stream_id)).map(|v| v.value().clone())
                                {
                                    let mut st = rx_state_map.entry((sh, stream_id)).or_default();
                                    if st.next.is_none() {
                                        if let Some(ok) = connect_ok_ctrs.get(&(sh, stream_id)) {
                                            st.next = Some(ok.value().saturating_add(1));
                                        }
                                    }
                                    let flush = rx_push(&mut st, ic, inner_data.to_vec());
                                    drop(st);
                                    for chunk in flush {
                                        let _ = tx.send(chunk);
                                    }
                                    return;
                                }
                                tracing::info!("Relay data: {}", String::from_utf8_lossy(payload));
                            }
                            return;
                        }
                    }
                    tracing::warn!("Relay final hop: could not unwrap inner payload");
                }
                return;
            }
        }

        if let Some(rep) = reputation_matrix {
            rep.record_interaction(&node.fingerprint(), &peer_fp, true);
        }

        if let Some(payload) = frame_payload(pt) {
            if payload == b"OK" || payload.starts_with(b"OK!") {
                let stream_id = if payload.starts_with(b"OK!") {
                    let s = String::from_utf8_lossy(payload);
                    s.strip_prefix("OK!")
                        .and_then(|r| r.strip_suffix('!'))
                        .and_then(|id_str| id_str.parse::<u32>().ok())
                        .unwrap_or(0)
                } else {
                    0
                };
                connect_acks.insert((sh, stream_id), true);
                connect_ok_ctrs.insert((sh, stream_id), ctr);
                rx_state_map.remove(&(sh, stream_id)); // clear stale reorder state
                return;
            }

            if payload.starts_with(b"CLOSE!") {
                let s = String::from_utf8_lossy(payload);
                if let Some(id_str) = s.strip_prefix("CLOSE!").and_then(|r| r.strip_suffix('!')) {
                    if let Ok(sid) = id_str.parse::<u32>() {
                        exit_tunnels.remove(&exit_tunnel_key(src, &sh, sid));
                        sessions_rx.remove(&(sh, sid));
                        connect_acks.remove(&(sh, sid));
                        rx_state_map.remove(&(sh, sid));
                    }
                }
                return;
            }

            let (stream_id, inner_data) = match (payload.get(..4), payload.get(4..)) {
                (Some(hdr), Some(rest)) if !looks_like_dest(payload) => {
                    let sid = u32::from_be_bytes(hdr.try_into().unwrap_or([0u8; 4]));
                    (sid, rest)
                }
                _ => (0u32, payload),
            };

            let tkey = exit_tunnel_key(src, &sh, stream_id);
            if let Some(mut t_guard) = exit_tunnels.get_mut(&tkey) {
                let flush = rx_push(&mut t_guard.rx, ctr, inner_data.to_vec());
                let out_tx = t_guard.out_tx.clone();
                drop(t_guard);
                for chunk in flush {
                    let _ = out_tx.send(chunk);
                }
                return;
            }
            let is_connect_request = looks_like_dest(payload)
                && (role == SessionRole::Responder || payload.starts_with(b"STREAM!"));
            if is_connect_request {
                let allowed = trusted_exits
                    .read()
                    .map(|s| s.contains("any") || s.contains(&peer_fp))
                    .unwrap_or(false);
                if !allowed {
                    tracing::warn!(peer = %peer_fp, "Exit CONNECT denied — fingerprint not allowlisted (EXITAUTH)");
                    return;
                }
                handle_exit_connect(
                    Arc::clone(&node),
                    peers,
                    sock,
                    src,
                    &key,
                    &sh,
                    &peer_fp,
                    None,
                    payload,
                    exit_tunnels,
                    ctr,
                    exit_rotator,
                    fallback_state,
                )
                .await;
                return;
            }
            if ctr >= 3 {
                if let Some(tx) = sessions_rx.get(&(sh, stream_id)).map(|v| v.value().clone()) {
                    let mut st = rx_state_map.entry((sh, stream_id)).or_default();
                    if st.next.is_none() {
                        if let Some(ok) = connect_ok_ctrs.get(&(sh, stream_id)) {
                            st.next = Some(ok.value() + 1);
                        }
                    }
                    let flush = rx_push(&mut st, ctr, inner_data.to_vec());
                    drop(st);
                    for chunk in flush {
                        let _ = tx.send(chunk);
                    }
                    return;
                }
            }
            return;
        }
        return;
    }
}
