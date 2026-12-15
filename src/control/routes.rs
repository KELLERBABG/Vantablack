use super::telemetry::{
    handle_get_metrics, handle_get_status, handle_get_telemetry, handle_get_wan_telemetry,
};
use super::update::{apply_github_update, check_github_update, download_github_update};
use super::*;

pub(super) async fn dispatch_control_request(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let (vpn_role, vpn_prom, vpn_json) = vpn_export(&ctx.vpn_mode);
    let vpn_available = ctx.vpn_mode.is_some();
    let configured_pin = ctx.consumer_pin.read().clone();
    let pin_ok = match configured_pin.as_deref() {
        None => true,
        Some(expected) => pin_matches(expected, header_pin(req)),
    };
    let is_mutation = req.starts_with("POST ");

    if (is_mutation && !pin_ok)
        || (!pin_ok
            && (req.starts_with("GET /api/peers")
                || req.starts_with("GET /api/wan_telemetry")
                || req.starts_with("GET /api/telemetry")
                || req.starts_with("GET /api/topology")
                || req.starts_with("GET /api/invite")))
    {
        return (
            "HTTP/1.1 401 Unauthorized",
            serde_json::json!({
                "success": false,
                "error": "PIN required",
                "pin_required": true
            })
            .to_string(),
            "application/json",
        );
    }

    if let Some(resp) = handle_v2_routes(ctx, req).await {
        return resp;
    }
    if req.starts_with("GET /api/topology") {
        return handle_get_topology(ctx, vpn_role, vpn_available);
    }
    if req.starts_with("GET /api/invite") {
        return handle_get_invite(ctx, vpn_role);
    }
    if req.starts_with("GET /proxy.pac ") || req.starts_with("GET /proxy.pac?") {
        let pac_port = pac_port_from_request(req, ctx.socks_port);
        return (
            "HTTP/1.1 200 OK",
            build_proxy_pac(pac_port),
            "application/x-ns-proxy-autoconfig",
        );
    }
    if req.starts_with("GET /api/status") {
        return handle_get_status(ctx, pin_ok, vpn_role, vpn_available, &vpn_json);
    }
    if req.starts_with("POST /api/peers/add") {
        return handle_post_peers_add(ctx, req).await;
    }
    if req.starts_with("POST /api/peers/disconnect") {
        return handle_post_peers_disconnect(ctx, req);
    }
    if req.starts_with("GET /api/peers") {
        let settings_now = ctx.consumer_settings.read().clone();
        let peer_entries: Vec<serde_json::Value> = ctx
            .addrs
            .iter()
            .map(|entry| peer_entry(&ctx.nc, &settings_now, entry.key(), entry.value()))
            .collect();
        return json_ok(serde_json::json!({
            "peers": peer_entries,
            "count": peer_entries.len()
        }));
    }
    if req.starts_with("POST /api/connect") {
        return handle_post_connect(ctx, req);
    }
    if req.starts_with("POST /api/mode") {
        let val = json_body(req);
        if let Some(m) = val.get("mode").and_then(|v| v.as_str()) {
            *ctx.consumer_mode.write() = m.to_string();
        }
        let current_mode = ctx.consumer_mode.read().clone();
        return json_ok(serde_json::json!({ "success": true, "mode": current_mode }));
    }
    if req.starts_with("POST /api/exit/voucher") {
        return handle_post_exit_voucher(ctx, req);
    }
    if req.starts_with("POST /api/scan") || req.starts_with("POST /api/mesh/scan") {
        ctx.scan_notify.notify_waiters();
        return json_ok(serde_json::json!({
            "success": true,
            "message": "LAN discovery sweep triggered immediately"
        }));
    }
    if req.starts_with("POST /api/pipeline_probe") {
        let val = json_body(req);
        let total_bytes = val
            .get("total_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(2_000_000) as usize;
        return json_ok(run_pipeline_probe(total_bytes));
    }
    if req.starts_with("GET /api/settings") {
        return handle_get_settings(&ctx.consumer_settings, &ctx.scan_interval_secs);
    }
    if req.starts_with("POST /api/settings") || req.starts_with("POST /api/mesh/config") {
        return handle_post_settings(
            req,
            &ctx.consumer_settings,
            &ctx.scan_interval_secs,
            &ctx.consumer_config,
        );
    }
    if req.starts_with("GET /healthz") {
        return json_ok(serde_json::json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "fingerprint": if pin_ok {
                serde_json::json!(ctx.nc.fingerprint())
            } else {
                serde_json::Value::Null
            },
            "uptime_seconds": ctx.nc.created_at.elapsed().as_secs(),
            "active_sessions": ctx.nc.sessions.len(),
            "pin_required": ctx.consumer_pin.read().is_some() && !pin_ok,
        }));
    }
    if req.starts_with("GET /api/telemetry") {
        return handle_get_telemetry(ctx);
    }
    if req.starts_with("POST /api/speedtest") {
        return handle_post_speedtest(ctx, req).await;
    }
    if req.starts_with("POST /api/peers/rename") {
        return handle_post_peers_rename(ctx, req);
    }
    if req.starts_with("GET /api/wan_telemetry") {
        return handle_get_wan_telemetry(ctx, vpn_role, &vpn_json);
    }
    if let Some(resp) = handle_anchors_routes(ctx, req).await {
        return resp;
    }
    if req.starts_with("GET /api/threat_shield") {
        return handle_get_threat_shield(&ctx.consumer_settings);
    }
    if let Some(resp) = handle_update_routes(req).await {
        return resp;
    }
    if req.starts_with("GET /dashboard") || req.starts_with("GET / ") || req.starts_with("GET /?") {
        let html = include_str!("../../assets/wan_dashboard.html")
            .replace("v0.7.5", &format!("v{}", env!("CARGO_PKG_VERSION")))
            .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));
        return ("HTTP/1.1 200 OK", html, "text/html; charset=utf-8");
    }
    if req.starts_with("GET /metrics") {
        return handle_get_metrics(ctx, &vpn_prom);
    }
    (
        "HTTP/1.1 404 Not Found",
        "Not Found".to_string(),
        "text/plain",
    )
}

async fn handle_v2_routes(ctx: &ControlCtx, req: &str) -> Option<HttpResponse> {
    if req.starts_with("POST /api/v2/btcr/issue") {
        let body = json_body(req);
        return Some(
            match v2api::btcr_issue(&body, &ctx.nc.identity.long_term_signing.to_bytes()) {
                Ok(value) => json_ok(value),
                Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
            },
        );
    }
    if req.starts_with("POST /api/v2/btcr/spend") {
        let body = json_body(req);
        return Some(
            match v2api::btcr_spend(&body, &ctx.nc.identity.long_term_signing.to_bytes()) {
                Ok(value) => json_ok(value),
                Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
            },
        );
    }
    if req.starts_with("POST /api/v2/home-exit/select") {
        let body = json_body(req);
        let fp = body
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        return Some(match v2::boomerang::select(&fp) {
            Ok(peer) => {
                let connected = ctx.nc.sessions.contains_key(&fp);
                json_ok(serde_json::json!({
                    "success": true,
                    "selected": peer.fingerprint,
                    "endpoint": peer.endpoint,
                    "connected": connected,
                    "note": if connected {
                        "SOCKS5 exit traffic is pinned to this home exit."
                    } else {
                        "Selected, but no session is live yet; SOCKS5 refuses until it is."
                    }
                }))
            }
            Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
        });
    }
    if req.starts_with("POST /api/v2/home-exit/clear") {
        let previous = v2::boomerang::clear_selection();
        return Some(json_ok(serde_json::json!({
            "success": true,
            "cleared": previous
        })));
    }
    if req.starts_with("POST /api/v2/regime") {
        let body = json_body(req);
        return Some(match v2api::apply_regime(&body) {
            Ok(value) => json_ok(value),
            Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
        });
    }
    if req.starts_with("POST /api/v2/fleet/invite") {
        let body = json_body(req);
        return Some(match v2api::fleet_invite_qr(&body) {
            Ok(value) => json_ok(value),
            Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
        });
    }
    if req.starts_with("POST /api/v2/fleet/revoke") {
        let body = json_body(req);
        return Some(match v2api::fleet_revoke(&body) {
            Ok(value) => json_ok(value),
            Err(e) => json_err("HTTP/1.1 400 Bad Request", e),
        });
    }
    if req.starts_with("GET /api/v2/adopt/") || req.starts_with("POST /api/v2/adopt/") {
        return Some(v2::adopt::handle_http(req).await);
    }
    if req.starts_with("GET /api/v2/") {
        let peers = ctx.nc.sessions.len();
        let regime_active = v2regime::active().ok();
        let api_socks_base = if regime_active.is_some() {
            1080
        } else {
            ctx.socks_port
        };
        let (relay_population, relay_domains) = v2::xray::relay_population();
        // G13: the PQ row reads the sessions' own gate, and the transport row
        // reads the per-peer telemetry the mesh recorded.
        let pq_hybrid = (peers > 0).then(|| {
            ctx.nc
                .sessions
                .iter()
                .all(|s| s.value().is_pq_authenticated())
        });
        let transport = (peers > 0)
            .then(|| {
                let mut counts: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                for t in peer_telemetry_snapshot()
                    .into_values()
                    .filter_map(|t| t.transport)
                {
                    *counts.entry(t).or_default() += 1;
                }
                counts
                    .into_iter()
                    .max_by_key(|(_, n)| *n)
                    .map(|(name, _)| name)
            })
            .flatten();
        let state = v2api::ApiState {
            peers,
            regime: regime_active.unwrap_or(v2regime::Regime::Ghost),
            socks_port: api_socks_base,
            transport,
            // G13: the address of the exit the operator bound, and only while
            // that peer still advertises a home exit. Never a guess.
            exit_ip: v2::boomerang::selected_exit_ip(),
            node_fingerprint: ctx.nc.fingerprint(),
            witnesses: v2api::Witnesses {
                relay_population: Some(relay_population),
                relay_domains: Some(relay_domains),
                cap_relay_verified: Some(relay_population),
                circuit_hops: v2::xray::circuit_hops_witness(),
                circuit_asns: v2::xray::circuit_network_witness(),
                dns_leak: v2::xray::dns_leak_witness(),
                pq_hybrid,
                cover_tx: v2::xray::cover_tx_witness(),
                nonce_echo_hops: v2::xray::nonce_echo_witness(),
                ..Default::default()
            },
            identity_seed: Some(v2api::NodeSecret::new(
                ctx.nc.identity.long_term_signing.to_bytes(),
            )),
        };
        return Some(match v2api::handle(&state, req) {
            Some(value) => json_ok(value),
            None => json_err("HTTP/1.1 404 Not Found", "unknown v2 endpoint"),
        });
    }
    None
}

fn handle_get_topology(ctx: &ControlCtx, vpn_role: &str, vpn_available: bool) -> HttpResponse {
    let current_mode = ctx.consumer_mode.read().clone();
    let settings_now = ctx.consumer_settings.read().clone();
    let lan_discovery_ok = ctx.nc.beacon_enabled.load(Ordering::Relaxed);
    let wan_snap = wan_telemetry_snapshot();
    let self_hint = TopologySelfHint {
        public_addr: wan_snap.public_addr.map(|a| a.to_string()),
        nat_type: Some(nat_type_label(wan_snap.nat_type).to_string()),
        ..TopologySelfHint::default()
    };
    let peer_hints: std::collections::HashMap<String, TopologyPeerHint> = peer_telemetry_snapshot()
        .into_iter()
        .map(|(fp, t)| {
            (
                fp,
                TopologyPeerHint {
                    rtt_ms: t.rtt_ms,
                    via_relay_fp: t.via_relay_fp,
                    transport: t.transport,
                    is_exit: t.is_exit,
                },
            )
        })
        .collect();
    let body = build_topology_json(
        &ctx.nc,
        &ctx.addrs,
        &settings_now,
        &ctx.lan_host,
        &current_mode,
        ctx.socks_listening,
        ctx.socks_port,
        vpn_role,
        vpn_available,
        &ctx.carrier,
        lan_discovery_ok,
        &self_hint,
        &peer_hints,
    )
    .to_string();
    ("HTTP/1.1 200 OK", body, "application/json")
}

fn handle_get_invite(ctx: &ControlCtx, vpn_role: &str) -> HttpResponse {
    let wan_snap = wan_telemetry_snapshot();
    let (offer_port, ice_offer) = local_node_offer();
    let mesh_port = if offer_port != 0 {
        offer_port
    } else {
        ctx.nc
            .socket
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(55225)
    };
    let lan_sa = ctx.lan_host.parse::<SocketAddr>().ok();
    let advertised_override = std::env::var("GHOST_ADVERTISE_ADDR")
        .ok()
        .and_then(|raw| raw.trim().parse::<SocketAddr>().ok());
    let endpoint = advertised_override
        .or(wan_snap.public_addr)
        .or(lan_sa)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], mesh_port)));
    let lan_endpoints: Vec<SocketAddr> = if advertised_override.is_some() {
        vec![endpoint]
    } else {
        lan_sa.into_iter().collect()
    };
    let caps = local_capability_flags(vpn_role);
    let nat_code = nat_type_to_code(wan_snap.nat_type);
    let desc = PeerDescriptorV2::sign_new(
        &ctx.nc.identity,
        &ctx.nc.identity.pq_public_key_bytes(),
        endpoint,
        lan_endpoints.clone(),
        mesh_port,
        nat_code,
        caps,
        ice_offer,
    );
    let vb_uri = desc.to_uri();
    let qr_svg = vantablack::ghost::v2::fleet::render_qr_svg(&vb_uri)
        .or_else(|_| {
            let compact = PeerDescriptorV2::sign_new(
                &ctx.nc.identity,
                &ctx.nc.identity.pq_public_key_bytes(),
                endpoint,
                lan_endpoints.clone(),
                mesh_port,
                nat_code,
                caps,
                None,
            );
            vantablack::ghost::v2::fleet::render_qr_svg(&compact.to_uri())
        })
        .ok();
    json_ok(serde_json::json!({
        "success": true,
        "vb_uri": vb_uri,
        "qr_svg": qr_svg,
        "fingerprint": desc.fingerprint(),
        "endpoint": desc.endpoint.to_string(),
        "mesh_port": desc.mesh_port,
        "nat_type": nat_type_label(wan_snap.nat_type),
        "capabilities": desc.capabilities,
        "has_ice_offer": desc.ice_offer.is_some(),
    }))
}

async fn handle_post_peers_add(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let addr_str = val
        .get("address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if addr_str.starts_with(VB_V2_URI_PREFIX) {
        return match PeerDescriptorV2::from_uri(addr_str) {
            Some(desc) if desc.verify(86400 * 7) => {
                let target_addr = desc.endpoint;
                let fp = desc.fingerprint();
                let is_exit = (desc.capabilities & CAP_EXIT) != 0;
                initiate_handshake(&ctx.nc, &ctx.nc.socket, target_addr, &ctx.pending_hs).await;
                for lan_ep in &desc.lan_endpoints {
                    if *lan_ep != target_addr {
                        initiate_handshake(&ctx.nc, &ctx.nc.socket, *lan_ep, &ctx.pending_hs).await;
                    }
                }
                let endpoint_str = target_addr.to_string();
                record_peer_cache_entry(&endpoint_str);
                let caps = desc.capabilities;
                record_peer_cache_v2_entry(desc);
                update_peer_telemetry(&fp, |t| {
                    t.is_exit = is_exit;
                });
                v2::boomerang::note_peer(&fp, caps, &endpoint_str);
                json_ok(serde_json::json!({
                    "success": true,
                    "address": endpoint_str,
                    "fingerprint": fp,
                    "uri_parsed": true,
                    "version": 2,
                    "message": format!("Handshake initiated with {} (verified vb://2. descriptor)", target_addr)
                }))
            }
            Some(_) => json_err(
                "HTTP/1.1 400 Bad Request",
                "Peer descriptor v2 signature or timestamp verification failed",
            ),
            None => json_err(
                "HTTP/1.1 400 Bad Request",
                "Invalid vb://2. peer descriptor URI",
            ),
        };
    }
    if addr_str.starts_with(VB_NET_URI_PREFIX) {
        return match NetworkInvite::from_uri(addr_str) {
            Some(invite) if !invite.verify_bootstrap(86400 * 7) => json_err(
                "HTTP/1.1 400 Bad Request",
                "Network invite bootstrap descriptor verification failed",
            ),
            Some(invite) => {
                let mut target_ep: Option<String> = None;
                let mut peer_fp: Option<String> = None;
                if let Some(bp) = invite.bootstrap_peer {
                    let ep = bp.endpoint;
                    let fp = bp.fingerprint();
                    let is_exit = (bp.capabilities & CAP_EXIT) != 0;
                    initiate_handshake(&ctx.nc, &ctx.nc.socket, ep, &ctx.pending_hs).await;
                    let ep_str = ep.to_string();
                    record_peer_cache_entry(&ep_str);
                    let caps = bp.capabilities;
                    record_peer_cache_v2_entry(bp);
                    update_peer_telemetry(&fp, |t| {
                        t.is_exit = is_exit;
                    });
                    v2::boomerang::note_peer(&fp, caps, &ep_str);
                    target_ep = Some(ep_str);
                    peer_fp = Some(fp);
                }
                json_ok(serde_json::json!({
                    "success": true,
                    "uri_parsed": true,
                    "invite": true,
                    "network_name": invite.network_name,
                    "rendezvous_url": invite.rendezvous_url,
                    "address": target_ep,
                    "fingerprint": peer_fp,
                    "message": "Network invite accepted"
                }))
            }
            None => json_err(
                "HTTP/1.1 400 Bad Request",
                "Invalid vb-net:// network invite URI",
            ),
        };
    }
    if addr_str.starts_with(VB_URI_PREFIX) {
        return match PeerDescriptor::from_uri(addr_str) {
            Some(desc) if desc.verify(86400 * 7) => {
                let target_addr = desc.endpoint;
                initiate_handshake(&ctx.nc, &ctx.nc.socket, target_addr, &ctx.pending_hs).await;
                let endpoint_str = target_addr.to_string();
                record_peer_cache_entry(&endpoint_str);
                json_ok(serde_json::json!({
                    "success": true,
                    "address": endpoint_str,
                    "uri_parsed": true,
                    "message": format!("Handshake initiated with {} (verified vb:// descriptor)", target_addr)
                }))
            }
            Some(_) => json_err(
                "HTTP/1.1 400 Bad Request",
                "Peer descriptor signature or timestamp verification failed",
            ),
            None => json_err(
                "HTTP/1.1 400 Bad Request",
                "Invalid vb:// peer descriptor URI",
            ),
        };
    }
    match addr_str.parse::<SocketAddr>() {
        Ok(target_addr) => {
            initiate_handshake(&ctx.nc, &ctx.nc.socket, target_addr, &ctx.pending_hs).await;
            record_peer_cache_entry(addr_str);
            json_ok(serde_json::json!({
                "success": true,
                "address": addr_str,
                "message": format!("Handshake initiated with {}", target_addr)
            }))
        }
        Err(e) => json_err(
            "HTTP/1.1 400 Bad Request",
            format!("Invalid address format '{}': {}", addr_str, e),
        ),
    }
}

fn handle_post_peers_disconnect(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let fp = val
        .get("fingerprint")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if fp.is_empty() {
        return json_err("HTTP/1.1 400 Bad Request", "Missing 'fingerprint'");
    }
    let endpoint = ctx.addrs.get(fp).map(|e| *e.value());
    let mut bye_sent = false;
    if let Some(sess) = ctx.nc.sessions.get(fp) {
        if !sess.is_v1_wire() {
            if let Some(ep) = endpoint {
                let seal_ctx = SealCtx::from_session(&sess);
                let frame = seal_single(&seal_ctx, GHOST_BYE_MAGIC);
                let _ = ctx.nc.socket.try_send_to(&frame, ep);
                bye_sent = true;
            }
        }
    }
    let had_session = ctx.nc.sessions.remove(fp).is_some();
    let had_addr = ctx.addrs.remove(fp).is_some();
    ctx.carrier.forget(fp);
    remove_peer_telemetry(fp);
    if let Some(ep) = endpoint {
        ctx.pending_hs.remove(&ep.to_string());
    }
    json_ok(serde_json::json!({
        "success": true,
        "fingerprint": fp,
        "evicted": had_session || had_addr,
        "bye_sent": bye_sent,
    }))
}

fn handle_post_connect(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let prev = ctx.consumer_connected.load(Ordering::Relaxed);
    let next = val
        .get("connected")
        .and_then(|v| v.as_bool())
        .unwrap_or(!prev);
    ctx.consumer_connected.store(next, Ordering::Relaxed);
    ctx.nc.beacon_enabled.store(next, Ordering::Relaxed);
    if !next {
        ctx.pending_hs.clear();
        broadcast_goodbye(&ctx.nc, &ctx.addrs);
        tracing::info!("Mesh deactivated via control center — broadcasted GHOST_BYE to all peers");
    } else if !prev {
        ctx.scan_notify.notify_waiters();
        tracing::info!("Mesh reactivated via control center — triggering immediate LAN discovery");
    }
    json_ok(serde_json::json!({ "success": true, "connected": next }))
}

fn handle_post_exit_voucher(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let Some(peer_fp) = val
        .get("peer_fingerprint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_err("HTTP/1.1 400 Bad Request", "peer_fingerprint is required");
    };
    let allowed_host = val
        .get("allowed_host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("*");
    let ttl_secs = val
        .get("ttl_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(86400)
        .clamp(60, 30 * 86400);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires_at = now.saturating_add(ttl_secs);
    match vantablack::ghost::net::relay::ExitCapability::issue(
        &ctx.nc.identity,
        peer_fp,
        allowed_host,
        expires_at,
    )
    .and_then(|cap| cap.encode())
    {
        Some(raw) => json_ok(serde_json::json!({
            "success": true,
            "voucher_hex": hex::encode(raw),
            "expires_at": expires_at,
            "allowed_host": allowed_host,
            "peer_fingerprint": peer_fp,
        })),
        None => json_err(
            "HTTP/1.1 400 Bad Request",
            "Invalid peer_fingerprint or allowed_host",
        ),
    }
}

async fn handle_post_speedtest(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let total_bytes = val
        .get("total_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(1_000_000)
        .clamp(900, 64 * 1024 * 1024) as usize;
    let isp_probe = val
        .get("isp_probe")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tx0 = ctx.nc.stats.bytes_sent.load(Ordering::Relaxed);
    let rx0 = ctx.nc.stats.bytes_recv.load(Ordering::Relaxed);
    let mut out = run_speedtest(total_bytes);
    let started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let tx1 = ctx.nc.stats.bytes_sent.load(Ordering::Relaxed);
    let rx1 = ctx.nc.stats.bytes_recv.load(Ordering::Relaxed);
    let window = started.elapsed().as_secs_f64().max(0.001);
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "live".to_string(),
            serde_json::json!({
                "window_ms": round(window * 1000.0, 1),
                "tx_mbps": round((tx1.saturating_sub(tx0) as f64 * 8.0) / window / 1_000_000.0, 4),
                "rx_mbps": round((rx1.saturating_sub(rx0) as f64 * 8.0) / window / 1_000_000.0, 4),
                "tx_bytes": tx1.saturating_sub(tx0),
                "rx_bytes": rx1.saturating_sub(rx0),
            }),
        );
        if isp_probe {
            match isp_rtt_ms().await {
                Some(ms) => {
                    obj.insert("isp_rtt_ms".to_string(), serde_json::json!(ms));
                }
                None => {
                    obj.insert("isp_rtt_ms".to_string(), serde_json::Value::Null);
                    obj.insert(
                        "isp_rtt_error".to_string(),
                        serde_json::json!(
                            "no TCP handshake to 1.1.1.1:443 completed within 700 ms per attempt"
                        ),
                    );
                }
            }
        }
    }
    json_ok(out)
}

fn handle_post_peers_rename(ctx: &ControlCtx, req: &str) -> HttpResponse {
    let val = json_body(req);
    let fp = val
        .get("fingerprint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let has_name = val.get("name").map(|v| v.is_string()).unwrap_or(false);
    let requested_name = val.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let requested_os = val.get("os").and_then(|v| v.as_str());
    if fp.is_empty() {
        return json_err("HTTP/1.1 400 Bad Request", "fingerprint is required");
    }
    if !has_name && requested_os.is_none() {
        return json_err(
            "HTTP/1.1 400 Bad Request",
            "send \"name\" (a string, empty to clear) and/or \"os\"",
        );
    }
    if !ctx.addrs.contains_key(&fp) && fp != ctx.nc.fingerprint() {
        return (
            "HTTP/1.1 404 Not Found",
            serde_json::json!({
                "success": false,
                "error": "unknown peer fingerprint",
                "known": ctx.addrs.len(),
            })
            .to_string(),
            "application/json",
        );
    }
    let mut s = ctx.consumer_settings.read().clone();
    let name_now = if has_name {
        s.set_device_name(&fp, requested_name).unwrap_or_default()
    } else {
        s.device_name(&fp)
    };
    let os_now = match requested_os {
        Some(os) => s.set_device_os(&fp, Some(os)),
        None => s.device_os(&fp),
    };
    if !ctx.consumer_config.is_empty() {
        save_consumer_settings(&ctx.consumer_config, &s);
    }
    *ctx.consumer_settings.write() = s;
    json_ok(serde_json::json!({
        "success": true,
        "fingerprint": fp,
        "name": name_now,
        "os": os_now,
        "custom_name": has_name && !requested_name.trim().is_empty(),
        "default_name": consumer::derive_default_name(&fp),
    }))
}

async fn handle_anchors_routes(ctx: &ControlCtx, req: &str) -> Option<HttpResponse> {
    if req.starts_with("GET /api/v1/anchors/status") {
        let sky = net::sdr_bridge::SkywaveBridge::global().map(|b| b.telemetry());
        let qel_state = *ctx.qel_state.read();
        return Some(json_ok(serde_json::json!({
            "abos_skywave": match sky {
                Some(t) => serde_json::json!({
                    "status": if t.sdr_active { "online" } else { "standby" },
                    "synthetic": true,
                    "carrier_freq_hz": t.carrier_freq_hz,
                    "estimated_f0f2_hz": t.estimated_f0f2_hz,
                    "dsss_processing_gain_db": t.dsss_processing_gain_db,
                    "tx_packets": t.tx_packet_count,
                    "rx_packets": t.rx_packet_count,
                    "tx_dsp_bytes": t.tx_dsp_bytes,
                    "meteor_burst_window_open": t.meteor_burst_window_open,
                    "virtual_carrier": t.virtual_carrier,
                    "virtual_carrier_peer": t.virtual_carrier_peer,
                }),
                None => serde_json::json!({ "status": "offline" }),
            },
            "qel_quantum": {
                "status": qel_state.as_str(),
                "last_route": ctx.qel_last_route.read().clone().map(|r| serde_json::json!({
                    "path": r.path,
                    "end_to_end_fidelity": r.end_to_end_fidelity,
                    "key_fidelity": r.key_fidelity,
                    "distillation_rounds": r.distillation_rounds,
                    "swap_nodes": r.swap_nodes,
                    "key_derived": r.qkd_key_hex.is_some(),
                })),
                "backend": l10_qel::shared_controller().backend_report(),
                "routes_over_topology": l10_qel::shared_controller().routes_over_topology(),
                "note": "experimental — see docs/ANCHORS_CODEBASE_INTEGRATION.md §8 for what is and is not claimed",
            },
        })));
    }
    if req.starts_with("POST /api/v1/anchors/qel/route") {
        tracing::debug!("control: qel route endpoint entered");
        let parsed: Option<(String, String)> = req
            .split_once("\r\n\r\n")
            .and_then(|(_, body)| serde_json::from_str(body.trim()).ok())
            .and_then(|v: serde_json::Value| {
                let from = v.get("from")?.as_str()?.to_string();
                let to = v.get("to")?.as_str()?.to_string();
                Some((from, to))
            });
        let Some((from_fp, to_fp)) = parsed else {
            return Some(json_err(
                "HTTP/1.1 400 Bad Request",
                "body must be JSON: {\"from\": \"<fingerprint>\", \"to\": \"<fingerprint>\"}",
            ));
        };
        let topo_path = std::env::var("GHOST_QEL_TOPOLOGY")
            .unwrap_or_else(|_| vantablack::ghost::paths::data_file_string("ghost-topology.json"));
        let ctrl = vantablack::ghost::layers::l10_qel::shared_controller();
        let outcome = ctrl
            .establish_quantum_link(Path::new(&topo_path), &from_fp, &to_fp)
            .await;
        if let Some(route) = &outcome.route {
            if route.success {
                *ctx.qel_last_route.write() = Some(route.clone());
            }
        }
        *ctx.qel_state.write() = outcome.anchor_state;
        return Some(json_ok(serde_json::json!({
            "anchor_state": outcome.anchor_state.as_str(),
            "success": outcome.route.as_ref().map(|r| r.success).unwrap_or(false),
            "route": outcome.route,
            "key_derived": outcome.key.is_some(),
            "error": outcome.error,
        })));
    }
    None
}

async fn handle_update_routes(req: &str) -> Option<HttpResponse> {
    if req.starts_with("GET /api/update/check") {
        let body = match check_github_update().await {
            Ok(val) => val.to_string(),
            Err(e) => serde_json::json!({
                "error": e,
                "update_available": false,
                "current_version": env!("CARGO_PKG_VERSION")
            })
            .to_string(),
        };
        return Some(("HTTP/1.1 200 OK", body, "application/json"));
    }
    if req.starts_with("POST /api/update/download") {
        return Some(match download_github_update().await {
            Ok(msg) => json_ok(serde_json::json!({ "success": true, "message": msg })),
            Err(e) => json_err("HTTP/1.1 500 Internal Server Error", e),
        });
    }
    if req.starts_with("POST /api/update/apply") {
        return Some(match apply_github_update().await {
            Ok(msg) => json_ok(serde_json::json!({ "success": true, "message": msg })),
            Err(e) => json_err("HTTP/1.1 500 Internal Server Error", e),
        });
    }
    None
}

fn handle_get_settings(
    cs_ref: &Arc<parking_lot::RwLock<ConsumerSettings>>,
    scan_interval_ref: &Arc<AtomicU32>,
) -> (&'static str, String, &'static str) {
    let s = cs_ref.read().clone();
    let body = serde_json::json!({
        "success": true,
        "route_mode": s.route_mode,
        "device_names": s.device_names,
        "device_os": s.device_os,
        "bypass": s.bypass,
        "bypass_count": s.bypass.len(),
        "private_mesh_scan_interval_secs": scan_interval_ref.load(Ordering::Relaxed),
        "low_latency": vantablack::ghost::net::is_low_latency(),
        "mix_batch_ms": vantablack::ghost::net::mix_batch_delay_ms(),
        "zero_admin": vantablack::ghost::net::is_zero_admin(),
        "stego_carrier_mode": s.stego_carrier_mode,
        "energy_ledger_enabled": s.energy_ledger_enabled,
        "blind_relay_enabled": s.blind_relay_enabled,
        "blind_relay_ac_only": s.blind_relay_ac_only,
        "relay": relay_status(&s),
        "jurisdiction_tag": s.jurisdiction_tag,
        "abos_skywave_enabled": s.abos_skywave_enabled,
        "qel_enabled": s.qel_enabled,
        "exp_pow_shield": s.exp_pow_shield,
        "exp_dtn_reconcile": s.exp_dtn_reconcile,
        "exp_universal_tunnel": s.exp_universal_tunnel,
        "exp_collective_defense": s.exp_collective_defense,
        "exp_rendezvous": s.exp_rendezvous,
        "exp_diffusion": s.exp_diffusion,
        "adblock_enabled": vantablack::ghost::net::adblock::is_enabled(),
        "ads_blocked": vantablack::ghost::net::adblock::blocked_count(),
        "threat_shield_enabled": s.threat_shield_enabled,
        "threat_shield_blocked": vantablack::ghost::net::threat_shield::blocked_total(),
        "threat_shield_allowlist": s.threat_shield_allowlist,
    })
    .to_string();
    ("HTTP/1.1 200 OK", body, "application/json")
}

fn handle_post_settings(
    req: &str,
    cs_ref: &Arc<parking_lot::RwLock<ConsumerSettings>>,
    scan_interval_ref: &Arc<AtomicU32>,
    cp_ref: &str,
) -> (&'static str, String, &'static str) {
    let val = json_body(req);
    let mut s = cs_ref.write();
    if let Some(r) = val.get("route_mode").and_then(|v| v.as_str()) {
        s.set_route_mode(r);
    }
    if let Some(ll) = val.get("low_latency").and_then(|v| v.as_bool()) {
        vantablack::ghost::net::set_low_latency(ll);
    }
    if let Some(ab) = val.get("adblock_enabled").and_then(|v| v.as_bool()) {
        vantablack::ghost::net::adblock::set_enabled(ab);
    }
    if let Some(ms) = val.get("mix_batch_ms").and_then(|v| v.as_u64()) {
        vantablack::ghost::net::set_mix_batch_delay_ms(ms);
    }
    if let Some(za) = val.get("zero_admin").and_then(|v| v.as_bool()) {
        vantablack::ghost::net::set_zero_admin(za);
    }
    let mut bypass_err: Option<String> = None;
    if let Some(add) = val.get("bypass_add").and_then(|v| v.as_str()) {
        if let Err(e) = s.add_bypass(add) {
            bypass_err = Some(e);
        }
    }
    if let Some(rem) = val.get("bypass_remove").and_then(|v| v.as_str()) {
        s.remove_bypass(rem);
    }
    if let Some(secs) = val
        .get("private_mesh_scan_interval_secs")
        .or_else(|| val.get("scan_interval_secs"))
        .and_then(|v| v.as_u64())
    {
        scan_interval_ref.store(secs as u32, Ordering::Relaxed);
    }
    if let Some(names) = val
        .get("set_device_name")
        .or_else(|| val.get("set_peer_name"))
        .and_then(|v| v.as_object())
    {
        for (k, v) in names {
            if let Some(name_str) = v.as_str() {
                let _ = s.set_device_name(k, name_str);
            }
        }
    }
    if let Some(stego) = val.get("stego_carrier_mode").and_then(|v| v.as_bool()) {
        s.stego_carrier_mode = stego;
    }
    if let Some(energy) = val.get("energy_ledger_enabled").and_then(|v| v.as_bool()) {
        s.energy_ledger_enabled = energy;
    }
    let mut relay_err: Option<String> = None;
    if let Some(ac_only) = val.get("blind_relay_ac_only").and_then(|v| v.as_bool()) {
        s.blind_relay_ac_only = ac_only;
    }
    if let Some(enabled) = val.get("blind_relay_enabled").and_then(|v| v.as_bool()) {
        if enabled {
            let policy = v2::adopt::RelayPolicy {
                enabled: true,
                ac_only: s.blind_relay_ac_only,
            };
            let power = v2::adopt::probe_power_evidence();
            let (decision, reason) = v2::adopt::relay_decision(policy, Some(power), v2::now_secs());
            if decision == v2::adopt::RelayDecision::Withheld {
                relay_err = reason.map(str::to_string);
            } else {
                s.blind_relay_enabled = true;
            }
        } else {
            s.blind_relay_enabled = false;
        }
    }
    if let Some(juris) = val.get("jurisdiction_tag").and_then(|v| v.as_str()) {
        s.set_jurisdiction_tag(juris);
    }
    if let Some(abos) = val.get("abos_skywave_enabled").and_then(|v| v.as_bool()) {
        s.abos_skywave_enabled = abos;
    }
    if let Some(qel) = val.get("qel_enabled").and_then(|v| v.as_bool()) {
        s.qel_enabled = qel;
    }
    if let Some(v) = val.get("exp_pow_shield").and_then(|v| v.as_bool()) {
        s.exp_pow_shield = v;
        vantablack::ghost::net::pow::set_enabled(v);
    }
    if let Some(v) = val.get("exp_dtn_reconcile").and_then(|v| v.as_bool()) {
        s.exp_dtn_reconcile = v;
        vantablack::ghost::net::dtn_reconcile::set_enabled(v);
    }
    if let Some(v) = val.get("exp_universal_tunnel").and_then(|v| v.as_bool()) {
        s.exp_universal_tunnel = v;
        vantablack::ghost::net::universal_tunnel::set_enabled(v);
    }
    if let Some(v) = val.get("exp_collective_defense").and_then(|v| v.as_bool()) {
        s.exp_collective_defense = v;
        vantablack::ghost::net::collective_defense::set_enabled(v);
    }
    if let Some(v) = val.get("exp_rendezvous").and_then(|v| v.as_bool()) {
        s.exp_rendezvous = v;
        vantablack::ghost::net::rendezvous::set_enabled(v);
    }
    if let Some(v) = val.get("exp_diffusion").and_then(|v| v.as_bool()) {
        s.exp_diffusion = v;
        vantablack::ghost::net::diffusion::set_enabled(v);
    }
    if let Some(v) = val.get("threat_shield_enabled").and_then(|v| v.as_bool()) {
        s.threat_shield_enabled = v;
        vantablack::ghost::net::threat_shield::set_enabled(v);
    }
    if let Some(add) = val.get("threat_shield_allow_add").and_then(|v| v.as_str()) {
        let clean = add.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() && !s.threat_shield_allowlist.iter().any(|d| d == &clean) {
            s.threat_shield_allowlist.push(clean);
            s.sync_threat_shield();
        }
    }
    if let Some(rem) = val
        .get("threat_shield_allow_remove")
        .and_then(|v| v.as_str())
    {
        let clean = rem.trim().trim_end_matches('.').to_ascii_lowercase();
        s.threat_shield_allowlist.retain(|d| d != &clean);
        s.sync_threat_shield();
    }
    if !cp_ref.is_empty() && bypass_err.is_none() && relay_err.is_none() {
        save_consumer_settings(cp_ref, &s);
    }
    if let Some(err_msg) = bypass_err.or(relay_err) {
        let body = serde_json::json!({
            "success": false,
            "error": err_msg,
            "bypass": s.bypass,
            "bypass_count": s.bypass.len(),
        })
        .to_string();
        ("HTTP/1.1 400 Bad Request", body, "application/json")
    } else {
        let body = serde_json::json!({
            "success": true,
            "route_mode": s.route_mode,
            "bypass": s.bypass,
            "bypass_count": s.bypass.len(),
            "private_mesh_scan_interval_secs": scan_interval_ref.load(Ordering::Relaxed),
            "stego_carrier_mode": s.stego_carrier_mode,
            "energy_ledger_enabled": s.energy_ledger_enabled,
            "blind_relay_enabled": s.blind_relay_enabled,
            "blind_relay_ac_only": s.blind_relay_ac_only,
            "relay": relay_status(&s),
            "jurisdiction_tag": s.jurisdiction_tag,
            "abos_skywave_enabled": s.abos_skywave_enabled,
            "qel_enabled": s.qel_enabled,
            "exp_pow_shield": s.exp_pow_shield,
            "exp_dtn_reconcile": s.exp_dtn_reconcile,
            "exp_universal_tunnel": s.exp_universal_tunnel,
            "exp_collective_defense": s.exp_collective_defense,
            "exp_rendezvous": s.exp_rendezvous,
            "exp_diffusion": s.exp_diffusion,
            "threat_shield_enabled": s.threat_shield_enabled,
            "threat_shield_blocked": vantablack::ghost::net::threat_shield::blocked_total(),
            "threat_shield_allowlist": s.threat_shield_allowlist,
        })
        .to_string();
        ("HTTP/1.1 200 OK", body, "application/json")
    }
}

fn relay_status(s: &ConsumerSettings) -> serde_json::Value {
    let power = v2::adopt::read_power_evidence();
    let policy = v2::adopt::RelayPolicy {
        enabled: s.blind_relay_enabled,
        ac_only: s.blind_relay_ac_only,
    };
    let (decision, reason) = v2::adopt::relay_decision(policy, Some(power), v2::now_secs());
    serde_json::json!({
        "state": decision.as_str(),
        "reason": reason,
        "power": power,
        "applies": "next daemon restart (the relay role is created at boot)",
    })
}

fn handle_get_threat_shield(
    cs_ref: &Arc<parking_lot::RwLock<ConsumerSettings>>,
) -> (&'static str, String, &'static str) {
    let allowlist = cs_ref.read().threat_shield_allowlist.clone();
    let (domains, cidrs, allowlist_len) = vantablack::ghost::net::threat_shield::with_shield(|s| {
        (s.domain_count(), s.cidr_count(), s.allowlist_len())
    });
    let recent: Vec<serde_json::Value> = vantablack::ghost::net::threat_shield::recent_blocks(32)
        .into_iter()
        .map(|ev| {
            serde_json::json!({
                "value": ev.value,
                "kind": ev.kind.as_str(),
                "at": ev.at,
            })
        })
        .collect();
    let body = serde_json::json!({
        "enabled": vantablack::ghost::net::threat_shield::is_enabled(),
        "blocked_total": vantablack::ghost::net::threat_shield::blocked_total(),
        "domains": domains,
        "cidrs": cidrs,
        "allowlist_len": allowlist_len,
        "allowlist": allowlist,
        "last_install_at": vantablack::ghost::net::threat_feed::last_install_at(),
        "recent_blocks": recent,
    })
    .to_string();
    ("HTTP/1.1 200 OK", body, "application/json")
}
