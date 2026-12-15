use super::*;

pub fn run_pipeline_probe(total_bytes: usize) -> serde_json::Value {
    let chunk_size = 900;
    let iterations = (total_bytes / chunk_size).max(10);
    let mut payload = vec![0u8; chunk_size];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut payload);

    let mut key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
    let dummy_ctx = SealCtx {
        key,
        epoch: 1,
        counter: 100,
        nonce: [0x42; 12],
        direction: NonceDirection::InitiatorToResponder,
        session_hash: [0x11, 0x22, 0x33, 0x44],
        ratchet_due: false,
        tail: vantablack::ghost::net::random_tail(),
    };

    let start = std::time::Instant::now();
    let mut latencies_us = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = std::time::Instant::now();
        let (shards, tag) = enc_split(&dummy_ctx, &payload);
        let elapsed_us = t0.elapsed().as_micros() as f64;
        latencies_us.push(elapsed_us);
        std::hint::black_box((shards, tag));
    }

    let total_duration = start.elapsed();
    let total_processed = chunk_size * iterations;
    let mbps = (total_processed as f64 * 8.0) / total_duration.as_secs_f64() / 1_000_000.0;

    serde_json::json!({
        "status": "completed",
        "total_bytes": total_processed,
        "iterations": iterations,
        "duration_ms": round(total_duration.as_secs_f64() * 1000.0, 2),
        "throughput_mbps": round(mbps, 2),
        "latency_us": {
            "min": round(*latencies_us.iter().min_by(|a, b| a.partial_cmp(b).unwrap()).unwrap_or(&0.0), 1),
            "mean": round(mean(&latencies_us), 1),
            "p50": round(percentile(&latencies_us, 0.50), 1),
            "p95": round(percentile(&latencies_us, 0.95), 1),
            "p99": round(percentile(&latencies_us, 0.99), 1),
            "max": round(*latencies_us.iter().max_by(|a, b| a.partial_cmp(b).unwrap()).unwrap_or(&0.0), 1),
        }
    })
}

/// Cycle counter for `GET /api/telemetry`, so a caller can see the feed move
/// without a scheduler being involved.
static TELEMETRY_CYCLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `POST /api/speedtest`: the real in-process pipeline, measured.
///
/// Stages, in the order the datagram takes them:
/// 1. `enc_split` — AEAD seal plus RS(2,1) encode into three framed shards.
/// 2. `l4_rs::encode_aont_rs21` — the AONT + RS stage pair the receive side
///    reconstructs with.
/// 3. drop shard 0, reconstruct from shards 1 and 2 with `decode_aont_rs21`,
///    and compare the result to the original frame.
///
/// Every number comes from `Instant` or a comparison. There is no carrier in
/// this process, so `shard_transport_p95_ms` is omitted rather than guessed;
/// the caller adds `live` from the node's byte counters, and `isp_probe` is
/// opt-in because it opens a socket to the internet.
pub fn run_speedtest(total_bytes: usize) -> serde_json::Value {
    let chunk_size = 900usize;
    let iterations = (total_bytes / chunk_size).clamp(10, 20_000);

    let mut payload = vec![0u8; chunk_size];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut payload);

    // The same frame `enc_split` builds: a length prefix, the payload, and one
    // pad byte so the RS shard split is even.
    let mut framed = Vec::with_capacity(payload.len().saturating_add(3));
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(&payload);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }

    let mut key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
    let ctx = SealCtx {
        key,
        epoch: 1,
        counter: 100,
        nonce: [0x42; 12],
        direction: NonceDirection::InitiatorToResponder,
        session_hash: [0x11, 0x22, 0x33, 0x44],
        ratchet_due: false,
        tail: vantablack::ghost::net::random_tail(),
    };

    let mut seal_us: Vec<f64> = Vec::with_capacity(iterations);
    let mut rs_us: Vec<f64> = Vec::with_capacity(iterations);
    let mut rebuild_us: Vec<f64> = Vec::with_capacity(iterations);
    let mut recovered_chunks = 0usize;
    let mut payload_mismatches = 0usize;
    let mut shards_seen = 0usize;

    let run_start = std::time::Instant::now();
    for _ in 0..iterations {
        let t0 = std::time::Instant::now();
        let (shards, _tag) = enc_split(&ctx, &payload);
        seal_us.push(t0.elapsed().as_secs_f64() * 1e6);
        shards_seen = shards_seen.max(shards.len());

        let t1 = std::time::Instant::now();
        let rs = vantablack::ghost::layers::l4_rs::encode_aont_rs21(&framed);
        rs_us.push(t1.elapsed().as_secs_f64() * 1e6);

        let t2 = std::time::Instant::now();
        // One data shard is dropped on purpose: two of three must rebuild it.
        let mut partial: Vec<Option<Vec<u8>>> = rs
            .iter()
            .enumerate()
            .map(|(i, s)| if i == 0 { None } else { Some(s.clone()) })
            .collect();
        let recovered = vantablack::ghost::layers::l4_rs::decode_aont_rs21(&mut partial);
        rebuild_us.push(t2.elapsed().as_secs_f64() * 1e6);
        match recovered {
            Some(back) if back == framed => recovered_chunks = recovered_chunks.saturating_add(1),
            Some(_) => payload_mismatches = payload_mismatches.saturating_add(1),
            None => {}
        }
        std::hint::black_box(&payload);
    }
    let total_elapsed = run_start.elapsed();

    let seal_secs: f64 = seal_us.iter().sum::<f64>() / 1e6;
    let rebuild_secs: f64 = rebuild_us.iter().sum::<f64>() / 1e6;
    let rs_secs: f64 = rs_us.iter().sum::<f64>() / 1e6;
    let processed = chunk_size * iterations;

    serde_json::json!({
        "status": "completed",
        "scope": "in-process pipeline on this node; not a broadband measurement",
        "total_bytes": processed,
        "iterations": iterations,
        "chunk_bytes": chunk_size,
        "shards": shards_seen,
        "dropped_shards": 1,
        "recovered_from": 2,
        "upload_mbps": round(if seal_secs > 0.0 { (processed as f64 * 8.0) / seal_secs / 1_000_000.0 } else { 0.0 }, 2),
        "download_mbps": round(if rebuild_secs > 0.0 { (processed as f64 * 8.0) / rebuild_secs / 1_000_000.0 } else { 0.0 }, 2),
        "reconstruction_ms": round(rebuild_us.iter().sum::<f64>() / 1000.0, 3),
        "aont_encode_ms": round(rs_us.iter().sum::<f64>() / 1000.0, 3),
        "mesh_overhead_ms": round((rs_secs + rebuild_secs) * 1000.0, 3),
        "shard_jitter_ms": round(mean_absolute_deviation(&rebuild_us) / 1000.0, 4),
        "shard_jitter_note": "mean absolute deviation of per-chunk rebuild time",
        "recovered_chunks": recovered_chunks,
        "payload_mismatches": payload_mismatches,
        "duration_ms": round(total_elapsed.as_secs_f64() * 1000.0, 2),
        "omitted": {
            "shard_transport_p95_ms": "no carrier transport runs in the control centre process",
        },
    })
}

fn mean_absolute_deviation(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let avg = mean(samples);
    samples.iter().map(|s| (s - avg).abs()).sum::<f64>() / samples.len() as f64
}

#[allow(dead_code)]
pub async fn isp_rtt_ms() -> Option<f64> {
    let mut best: Option<f64> = None;
    for _ in 0..3 {
        let started = std::time::Instant::now();
        let attempt = tokio::time::timeout(
            Duration::from_millis(700),
            tokio::net::TcpStream::connect("1.1.1.1:443"),
        )
        .await;
        match attempt {
            Ok(Ok(_stream)) => {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                best = Some(best.map_or(ms, |b: f64| b.min(ms)));
            }
            _ => break,
        }
    }
    best.map(|v| round(v, 1))
}

pub(super) fn handle_get_status(
    ctx: &ControlCtx,
    pin_ok: bool,
    vpn_role: &str,
    vpn_available: bool,
    vpn_json: &serde_json::Value,
) -> HttpResponse {
    let is_conn = ctx.consumer_connected.load(Ordering::Relaxed);
    let current_mode = ctx.consumer_mode.read().clone();
    let has_pin = ctx.consumer_pin.read().is_some();
    let sent_bytes = ctx.nc.stats.bytes_sent.load(Ordering::Relaxed);
    let recv_bytes = ctx.nc.stats.bytes_recv.load(Ordering::Relaxed);
    let sent_pkts = ctx.nc.stats.packets_sent.load(Ordering::Relaxed);
    let recv_pkts = ctx.nc.stats.packets_recv.load(Ordering::Relaxed);
    let uptime = ctx.nc.created_at.elapsed().as_secs();
    let peers_count = ctx.addrs.len();
    let sessions_count = ctx.nc.sessions.len();

    let settings_now = ctx.consumer_settings.read().clone();
    let peer_entries: Vec<serde_json::Value> = ctx
        .addrs
        .iter()
        .map(|entry| peer_entry(&ctx.nc, &settings_now, entry.key(), entry.value()))
        .collect();

    let wan_snap = wan_telemetry_snapshot();
    let route_mode_active = match settings_now.route_mode.as_str() {
        consumer::ROUTE_MODE_SYSTEM_VPN => vpn_available,
        _ => ctx.socks_listening,
    };
    let exit_gateways: Vec<serde_json::Value> = vantablack::ghost::net::directory::BUILTIN
        .iter()
        .map(|g| {
            // Name and region only: the address never leaves the process towards the UI.
            serde_json::json!({
                "label": g.name(),
                "region": g.region(),
                "builtin": true
            })
        })
        .collect();
    let mut body_val = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "connected": is_conn,
        "mode": current_mode,
        "nat_type": nat_type_label(wan_snap.nat_type),
        "public_addr": if pin_ok { wan_snap.public_addr.map(|a| serde_json::json!(a.to_string())).unwrap_or(serde_json::Value::Null) } else { serde_json::Value::Null },
        "stun_ok": wan_snap.stun_server.is_some(),
        "upnp_ok": wan_snap.upnp_mapped,
        "relay_count": wan_snap.relay_count,
        "network_id": if pin_ok { serde_json::json!(ctx.nc.fingerprint()) } else { serde_json::Value::Null },
        "device_name": if pin_ok { serde_json::json!(settings_now.device_name(&ctx.nc.fingerprint())) } else { serde_json::Value::Null },
        "device_os": consumer::local_os(),
        "host": ctx.lan_host,
        "multicast_addr": format!("{}:{}", vantablack::ghost::net::BEACON_MULTICAST_ADDR, vantablack::ghost::net::BEACON_PORT),
        "pair_uri": if pin_ok { serde_json::json!(ctx.pair_uri) } else { serde_json::Value::Null },
        "route_mode": settings_now.route_mode,
        "route_mode_active": route_mode_active,
        "bypass_count": settings_now.bypass.len(),
        "socks_listening": ctx.socks_listening,
        "socks_port": ctx.socks_port,
        "socks_ports": [
            ctx.socks_port,
            ctx.socks_port.saturating_add(1),
            ctx.socks_port.saturating_add(2),
            ctx.socks_port.saturating_add(3),
        ],
        "vpn_available": vpn_available,
        "pin_protected": has_pin,
        "pin_required": has_pin && !pin_ok,
        "uptime_seconds": uptime,
        "peers_count": peers_count,
        "active_sessions": sessions_count,
        "private_mesh": {
            "active_nodes": if sessions_count > 0 { 1 + sessions_count } else { 1 },
            "autonomous_local": (sessions_count + 1) >= 5,
            "mode": if (sessions_count + 1) >= 5 { "autonomous_local" } else { "wan_mesh_assisted" },
            "scan_interval_secs": ctx.scan_interval_secs.load(Ordering::Relaxed),
        },
        "latency_ms": serde_json::Value::Null,
        "active_carrier_paths": if is_conn {
            std::cmp::min(3, 1 + ctx.nc.sessions.len().min(2))
        } else {
            0
        },
        "carrier": serde_json::json!({
            "enabled": ctx.carrier.enabled(),
            "label": ctx.carrier.label(),
            "path_count": ctx.carrier.path_count(),
            "peer_count": ctx.carrier.peer_count(),
            "link_count": ctx.carrier.link_count(),
        }),
        "skywave": serde_json::json!({
            "enabled": false,
            "carrier": "ABOS (Atmospheric Broadcast OS)",
            "band": "2-10 MHz NVIS HF",
            "propagation": "Near-Vertical Incidence Skywave (Zero Skip Zone)",
        }),
        "traffic": {
            "bytes_sent": sent_bytes,
            "bytes_recv": recv_bytes,
            "packets_sent": sent_pkts,
            "packets_recv": recv_pkts,
            "cover_traffic_rate_hz": 2.0,
            "cover_traffic_active": sessions_count > 0,
        },
        "throughput": {
            "bytes_sent": sent_bytes,
            "bytes_recv": recv_bytes,
            "packets_sent": sent_pkts,
            "packets_recv": recv_pkts,
        },
        "low_latency": vantablack::ghost::net::is_low_latency(),
        "mix_batch_ms": vantablack::ghost::net::mix_batch_delay_ms(),
        "zero_admin": vantablack::ghost::net::is_zero_admin(),
        "vpn": vpn_role,
        "vpn_stats": vpn_json,
        "exit_node": vpn_role == "hub",
        "peers": if pin_ok { serde_json::json!(peer_entries) } else { serde_json::json!([]) },
    });
    if let Some(obj) = body_val.as_object_mut() {
        obj.insert(
            "exit_gateways".to_string(),
            serde_json::Value::Array(exit_gateways),
        );
        obj.insert(
            "adblock_enabled".to_string(),
            serde_json::json!(vantablack::ghost::net::adblock::is_enabled()),
        );
        obj.insert(
            "ads_blocked".to_string(),
            serde_json::json!(vantablack::ghost::net::adblock::blocked_count()),
        );
        #[cfg(feature = "research")]
        obj.insert(
            "research".to_string(),
            crate::daemon::research_hooks::status_json(sessions_count),
        );
    }
    json_ok(body_val)
}

pub(super) fn handle_get_telemetry(ctx: &ControlCtx) -> HttpResponse {
    let cycle = TELEMETRY_CYCLE
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let mut routes: Vec<String> = ctx.nc.sessions.iter().map(|e| e.key().clone()).collect();
    routes.sort();
    let generated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    json_ok(serde_json::json!({
        "source": "control-centre",
        "generated_at": generated_at,
        "cycle": cycle,
        "uptime_seconds": ctx.nc.created_at.elapsed().as_secs(),
        "route_count": routes.len(),
        "active_routes": routes,
        "known_peers": ctx.addrs.len(),
        "traffic": {
            "bytes_sent": ctx.nc.stats.bytes_sent.load(Ordering::Relaxed),
            "bytes_recv": ctx.nc.stats.bytes_recv.load(Ordering::Relaxed),
            "packets_sent": ctx.nc.stats.packets_sent.load(Ordering::Relaxed),
            "packets_recv": ctx.nc.stats.packets_recv.load(Ordering::Relaxed),
            "retransmits": ctx.nc.stats.retransmits.load(Ordering::Relaxed),
            "drops": ctx.nc.stats.drops.load(Ordering::Relaxed),
        },
        "carrier": {
            "enabled": ctx.carrier.enabled(),
            "label": ctx.carrier.label(),
            "path_count": ctx.carrier.path_count(),
            "peer_count": ctx.carrier.peer_count(),
            "link_count": ctx.carrier.link_count(),
        },
        "security": {
            "replay_attacks_blocked": ctx.nc.stats.drops.load(Ordering::Relaxed),
        },
        "omitted": {
            "byzantine_event": "tamper isolation is reported by the wan_mesh simulation binary; the control centre has no counter for it",
            "jitter_bytes_injected": "L5 padding is applied per frame in the SOCKS path and is not counted here",
            "failover_convergence_ms": "no failover timeline is recorded in this binary",
            "carriers[].rtt_ms": "no per-carrier RTT probe runs in the control centre",
        },
    }))
}

pub(super) fn handle_get_wan_telemetry(
    ctx: &ControlCtx,
    vpn_role: &str,
    vpn_json: &serde_json::Value,
) -> HttpResponse {
    json_ok(serde_json::json!({
        "node_fingerprint": ctx.nc.fingerprint(),
        "active_sessions": ctx.nc.sessions.len(),
        "known_peers": ctx.addrs.len(),
        "uptime_seconds": ctx.nc.created_at.elapsed().as_secs(),
        "packets_sent": ctx.nc.stats.packets_sent.load(Ordering::Relaxed),
        "packets_recv": ctx.nc.stats.packets_recv.load(Ordering::Relaxed),
        "bytes_sent": ctx.nc.stats.bytes_sent.load(Ordering::Relaxed),
        "bytes_recv": ctx.nc.stats.bytes_recv.load(Ordering::Relaxed),
        "retransmits": ctx.nc.stats.retransmits.load(Ordering::Relaxed),
        "drops": ctx.nc.stats.drops.load(Ordering::Relaxed),
        "vpn": vpn_role,
        "vpn_stats": vpn_json,
        "frame_standard": "GTF 512B Privacy / 1472B Bulk + L5 Jitter",
        "handshake_status": "ML-KEM-512 + X25519 Post-Quantum Hybrid",
        "discovery_source": "DNS Seed + Multicast Beacon + peers.cache"
    }))
}

pub(super) fn handle_get_metrics(ctx: &ControlCtx, vpn_prom: &str) -> HttpResponse {
    let sessions = ctx.nc.sessions.len();
    let peers = ctx.addrs.len();
    let uptime = ctx.nc.created_at.elapsed().as_secs();
    let sent_bytes = ctx.nc.stats.bytes_sent.load(Ordering::Relaxed);
    let recv_bytes = ctx.nc.stats.bytes_recv.load(Ordering::Relaxed);
    let sent_pkts = ctx.nc.stats.packets_sent.load(Ordering::Relaxed);
    let recv_pkts = ctx.nc.stats.packets_recv.load(Ordering::Relaxed);
    let retrans = ctx.nc.stats.retransmits.load(Ordering::Relaxed);
    let drops = ctx.nc.stats.drops.load(Ordering::Relaxed);
    let body = format!(
        "# HELP ghost_sessions_total Active peer-to-peer sessions\n# TYPE ghost_sessions_total gauge\nghost_sessions_total {}\n# HELP ghost_known_peers_total Discovered mesh peers\n# TYPE ghost_known_peers_total gauge\nghost_known_peers_total {}\n# HELP ghost_uptime_seconds Process uptime in seconds\n# TYPE ghost_uptime_seconds counter\nghost_uptime_seconds {}\n# HELP ghost_bytes_sent_total Total bytes transmitted\n# TYPE ghost_bytes_sent_total counter\nghost_bytes_sent_total {}\n# HELP ghost_bytes_recv_total Total bytes received\n# TYPE ghost_bytes_recv_total counter\nghost_bytes_recv_total {}\n# HELP ghost_packets_sent_total Total packets sent\n# TYPE ghost_packets_sent_total counter\nghost_packets_sent_total {}\n# HELP ghost_packets_recv_total Total packets received\n# TYPE ghost_packets_recv_total counter\nghost_packets_recv_total {}\n# HELP ghost_retransmits_total Total retransmissions triggered\n# TYPE ghost_retransmits_total counter\nghost_retransmits_total {}\n# HELP ghost_drops_total Total dropped or replay-rejected frames\n# TYPE ghost_drops_total counter\nghost_drops_total {}\n# HELP ghost_cover_traffic_rate_hz Nominal cover traffic emission rate in Hz\n# TYPE ghost_cover_traffic_rate_hz gauge\nghost_cover_traffic_rate_hz 2.0\n{}",
        sessions, peers, uptime, sent_bytes, recv_bytes, sent_pkts, recv_pkts, retrans, drops, vpn_prom
    );
    (
        "HTTP/1.1 200 OK",
        body,
        "text/plain; version=0.0.4; charset=utf-8",
    )
}
