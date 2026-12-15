//! Control center and telemetry HTTP server for Vantablack.
//!
//! Provides the REST API (/api/status, /api/peers, /api/peers/add,
//! /api/peers/disconnect, /api/topology, /api/mode, /api/connect,
//! /api/settings, /api/scan, /api/pipeline_probe), /proxy.pac, Prometheus
//! /metrics, and the embedded HTML dashboard.

use super::*;
use crate::vpn::daemon::{vpn_export, VpnMode};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vantablack::ghost::layers::l10_qel::{self, QelAnchorState, QuantumRouteResult};
use vantablack::ghost::net::consumer::{self, ConsumerSettings};
use vantablack::ghost::net::discovery::{
    LocalPeerCache, NetworkInvite, PeerDescriptor, PeerDescriptorV2, CAP_EXIT, CAP_HOME_EXIT,
    CAP_QUIC, CAP_RELAY, CAP_VPN_HUB, NAT_CONE, NAT_DIRECT, NAT_RESTRICTED, NAT_SYMMETRIC,
    NAT_UNKNOWN, VB_NET_URI_PREFIX, VB_URI_PREFIX, VB_V2_URI_PREFIX,
};
use vantablack::ghost::net::mesh::{
    local_node_offer, peer_telemetry_snapshot, remove_peer_telemetry, update_peer_telemetry,
    wan_telemetry_snapshot, NatType,
};
use vantablack::ghost::v2;
use vantablack::ghost::v2::{api as v2api, regime as v2regime};
use vantablack::ghost::GhostNode;

/// Opens a URL in the platform browser.
///
/// A separate function so `url` is always used: building the string inline and
/// spawning inside per-OS `#[cfg]` blocks left `url` unused on Android, which
/// clippy turned into a warning failure for the `vpn`-only build.
fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let _ = url; // no browser on a headless/Android node
}

pub fn control_port_from_env() -> u16 {
    std::env::var("GHOST_WEB_PORT")
        .or_else(|_| std::env::var("GHOST_METRICS_PORT"))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2270)
}

pub fn json_body(req: &str) -> serde_json::Value {
    let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    serde_json::from_str(body_str.trim()).unwrap_or(serde_json::Value::Null)
}

pub fn is_origin_allowed(req: &str, port: u16) -> bool {
    let origin = req.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("origin") {
            Some(value.trim())
        } else {
            None
        }
    });

    match origin {
        None => true, // direct curl, desktop webview, or native process
        Some(o) => {
            o == format!("http://127.0.0.1:{}", port) || o == format!("http://localhost:{}", port)
        }
    }
}

pub fn header_pin(req: &str) -> Option<&str> {
    req.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("x-pin") {
            Some(value.trim())
        } else {
            None
        }
    })
}

pub fn pin_matches(expected: &str, supplied: Option<&str>) -> bool {
    use subtle::ConstantTimeEq;
    let supplied = supplied.unwrap_or("");
    let n = expected.len().max(supplied.len());
    let mut a = vec![0u8; n];
    let mut b = vec![0u8; n];
    a[..expected.len()].copy_from_slice(expected.as_bytes());
    b[..supplied.len()].copy_from_slice(supplied.as_bytes());
    let same_len = (expected.len() as u64).ct_eq(&(supplied.len() as u64));
    bool::from(a.as_slice().ct_eq(b.as_slice()) & same_len)
}

pub fn round(value: f64, places: i32) -> f64 {
    let factor = 10f64.powi(places);
    (value * factor).round() / factor
}

pub fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn mean(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        0.0
    } else {
        samples.iter().sum::<f64>() / samples.len() as f64
    }
}

pub fn peer_entry(
    nc: &GhostNode,
    settings: &ConsumerSettings,
    fingerprint: &str,
    addr: &SocketAddr,
) -> serde_json::Value {
    let has_session = nc.sessions.contains_key(fingerprint);
    let gw = vantablack::ghost::net::directory::for_addr(&addr.to_string());
    let is_exit = gw.is_some();
    let role = if is_exit {
        "Exit Gateway"
    } else if has_session {
        "Active Mesh Peer"
    } else {
        "Discovered Peer"
    };
    serde_json::json!({
        "fingerprint": fingerprint,
        "name": settings.device_name(fingerprint),
        "custom_name": settings.has_custom_name(fingerprint),
        "os": settings.device_os(fingerprint),
        "address": addr.to_string(),
        "scope": classify_addr_scope(addr),
        "connected": has_session,
        "status": consumer::peer_status(has_session, true),
        "is_exit": is_exit,
        "exit_label": gw.map(|g| g.label),
        "role": role,
        "latency_ms": serde_json::Value::Null,
    })
}

#[derive(Debug, Clone, Default)]
pub struct TopologySelfHint {
    pub public_addr: Option<String>,
    pub nat_type: Option<String>,
    pub rtt_ms: Option<f64>,
    pub via_relay_fp: Option<String>,
    pub transport: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TopologyPeerHint {
    pub rtt_ms: Option<f64>,
    pub via_relay_fp: Option<String>,
    pub transport: Option<String>,
    pub is_exit: bool,
}

pub fn classify_addr_scope(addr: &SocketAddr) -> &'static str {
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                "lan"
            } else {
                "wan"
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_ll = (first & 0xffc0) == 0xfe80;
            if v6.is_loopback() || v6.is_unspecified() || is_ula || is_ll {
                "lan"
            } else {
                "wan"
            }
        }
    }
}

pub fn local_node_roles(socks_listening: bool, vpn_role: &str) -> Vec<&'static str> {
    let mut roles = vec!["mesh"];
    if socks_listening {
        roles.push("socks5");
    }
    let env_true = |key: &str| {
        std::env::var(key)
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    };
    if vpn_role == "hub" || env_true("GHOST_EXIT") {
        roles.push("exit");
    }
    if env_true("GHOST_RELAY") {
        roles.push("relay");
    }
    match vpn_role {
        "hub" => roles.push("vpn_hub"),
        "client" => roles.push("vpn_client"),
        _ => {}
    }
    roles
}

pub fn build_topology_json(
    nc: &GhostNode,
    addrs: &DashMap<String, SocketAddr>,
    settings: &ConsumerSettings,
    lan_host: &str,
    mode: &str,
    socks_listening: bool,
    socks_port: u16,
    vpn_role: &str,
    vpn_available: bool,
    carrier: &net::carrier::Carrier,
    lan_discovery_ok: bool,
    self_hint: &TopologySelfHint,
    peer_hints: &std::collections::HashMap<String, TopologyPeerHint>,
) -> serde_json::Value {
    let self_fp = nc.fingerprint();
    let sessions_count = nc.sessions.len();
    let socks_ports = [
        socks_port,
        socks_port.saturating_add(1),
        socks_port.saturating_add(2),
        socks_port.saturating_add(3),
    ];

    let peers: Vec<serde_json::Value> = addrs
        .iter()
        .map(|entry| {
            let fp = entry.key();
            let addr = entry.value();
            let scope = classify_addr_scope(addr);
            let has_session = nc.sessions.contains_key(fp);
            let hint = peer_hints.get(fp);
            let transport = hint
                .and_then(|h| h.transport.as_deref())
                .unwrap_or_else(|| {
                    if hint.and_then(|h| h.via_relay_fp.as_ref()).is_some() {
                        "relayed"
                    } else if carrier.covered(fp) {
                        "carrier_quic"
                    } else if scope == "lan" {
                        "direct_lan"
                    } else {
                        "direct_wan"
                    }
                });
            let gw = vantablack::ghost::net::directory::for_addr(&addr.to_string());
            let is_exit = hint.map(|h| h.is_exit).unwrap_or(false) || gw.is_some();
            let role = if is_exit {
                "Exit Gateway"
            } else if has_session {
                "Active Mesh Peer"
            } else {
                "Discovered Peer"
            };
            serde_json::json!({
                "fingerprint": fp,
                "name": settings.device_name(fp),
                "os": settings.device_os(fp),
                "address": addr.to_string(),
                "scope": scope,
                "transport": transport,
                "connected": has_session,
                "role": role,
                "rtt_ms": hint.and_then(|h| h.rtt_ms),
                "is_exit": is_exit,
                "exit_label": gw.map(|g| g.label),
                "via_relay_fp": hint.and_then(|h| h.via_relay_fp.clone()),
            })
        })
        .collect();

    let swarm_hops_available = sessions_count.min(3);
    let wan_snap = wan_telemetry_snapshot();
    let self_transport = self_hint
        .transport
        .as_deref()
        .unwrap_or(if carrier.enabled() {
            "carrier_quic"
        } else {
            "udp"
        });

    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "self": {
            "fingerprint": self_fp,
            "name": settings.device_name(&self_fp),
            "os": consumer::local_os(),
            "host": lan_host,
            "mode": mode,
            "roles": local_node_roles(socks_listening, vpn_role),
            "socks_listening": socks_listening,
            "socks_port": socks_port,
            "socks_ports": socks_ports,
            "vpn_role": vpn_role,
            "carrier_enabled": carrier.enabled(),
            "nat_type": self_hint.nat_type.as_deref().unwrap_or("Detecting"),
            "public_addr": self_hint.public_addr,
            "rtt_ms": self_hint.rtt_ms,
            "via_relay_fp": self_hint.via_relay_fp,
            "transport": self_transport,
        },
        "peers": peers,
        "wan_readiness": {
            "socket_ok": nc.running.load(Ordering::Relaxed),
            "lan_discovery_ok": lan_discovery_ok,
            "socks_ok": socks_listening,
            "vpn_available": vpn_available,
            "carrier_enabled": carrier.enabled(),
            "stun_ok": wan_snap.stun_server.is_some(),
            "upnp_ok": wan_snap.upnp_mapped,
            "relay_count": wan_snap.relay_count,
            "relayed_peer_count": wan_snap.relayed_peer_count,
            "peer_count": addrs.len(),
            "active_sessions": sessions_count,
            "swarm_hops_available": swarm_hops_available,
        },
    })
}

pub fn build_proxy_pac(socks_port: u16) -> String {
    format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (isPlainHostName(host) ||\n\
         \x20     dnsDomainIs(host, \".local\") ||\n\
         \x20     localHostOrDomainIs(host, \"localhost\") ||\n\
         \x20     host === \"::1\" ||\n\
         \x20     isInNet(host, \"127.0.0.0\", \"255.0.0.0\") ||\n\
         \x20     isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n\
         \x20     isInNet(host, \"172.16.0.0\", \"255.240.0.0\") ||\n\
         \x20     isInNet(host, \"192.168.0.0\", \"255.255.0.0\") ||\n\
         \x20     isInNet(host, \"169.254.0.0\", \"255.255.0.0\")) {{\n\
         \x20   return \"DIRECT\";\n\
         \x20 }}\n\
         \x20 return \"SOCKS5 127.0.0.1:{socks_port}; DIRECT\";\n\
         }}\n"
    )
}

fn nat_type_to_code(nt: NatType) -> u8 {
    match nt {
        NatType::Direct => NAT_DIRECT,
        NatType::Cone => NAT_CONE,
        NatType::Restricted => NAT_RESTRICTED,
        NatType::Symmetric => NAT_SYMMETRIC,
        NatType::Unknown => NAT_UNKNOWN,
    }
}

fn nat_type_label(nt: NatType) -> &'static str {
    match nt {
        NatType::Unknown => "Detecting",
        other => other.as_str(),
    }
}

fn local_capability_flags(vpn_role: &str) -> u8 {
    let env_true = |key: &str| {
        std::env::var(key)
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    };
    let mut caps = 0u8;
    if env_true("GHOST_RELAY") {
        caps |= CAP_RELAY;
    }
    if vpn_role == "hub" || env_true("GHOST_EXIT") {
        caps |= CAP_EXIT;
        if env_true("GHOST_HOME_EXIT") {
            caps |= CAP_HOME_EXIT;
        }
    }
    if vpn_role == "hub" {
        caps |= CAP_VPN_HUB;
    }
    if cfg!(feature = "quic") {
        caps |= CAP_QUIC;
    }
    caps
}

fn record_peer_cache_v2_entry(desc: PeerDescriptorV2) {
    let peers_bin = vantablack::ghost::paths::data_file("peers.bin");
    let mut list = LocalPeerCache::load_v2(&peers_bin).unwrap_or_default();
    if let Some(existing) = list.iter_mut().find(|d| d.ed25519_pk == desc.ed25519_pk) {
        if desc.timestamp >= existing.timestamp {
            *existing = desc;
        }
    } else {
        list.push(desc);
    }
    let _ = LocalPeerCache::save_v2(&peers_bin, &list);
}

fn record_peer_cache_entry(addr_str: &str) {
    let peers_cache = vantablack::ghost::paths::data_file("peers.cache");
    if let Ok(mut current) = std::fs::read_to_string(&peers_cache) {
        if !current.contains(addr_str) {
            if !current.ends_with('\n') && !current.is_empty() {
                current.push('\n');
            }
            current.push_str(addr_str);
            current.push('\n');
            let _ = std::fs::write(&peers_cache, current);
        }
    } else {
        let _ = std::fs::write(&peers_cache, format!("{}\n", addr_str));
    }
}

fn pac_port_from_request(req: &str, socks_port: u16) -> u16 {
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("");
    if let Some((_, query)) = path.split_once('?') {
        for pair in query.split('&') {
            if let Some(("port", val)) = pair.split_once('=') {
                if let Ok(p) = val.parse::<u16>() {
                    if p >= socks_port && p <= socks_port.saturating_add(3) {
                        return p;
                    }
                }
            }
        }
    }
    socks_port
}

type HttpResponse = (&'static str, String, &'static str);

#[derive(Clone)]
struct ControlCtx {
    metrics_port: u16,
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    consumer_connected: Arc<AtomicBool>,
    consumer_mode: Arc<parking_lot::RwLock<String>>,
    consumer_pin: Arc<parking_lot::RwLock<Option<String>>>,
    consumer_settings: Arc<parking_lot::RwLock<ConsumerSettings>>,
    consumer_config: String,
    lan_host: String,
    pair_uri: String,
    socks_listening: bool,
    socks_port: u16,
    vpn_mode: Option<VpnMode>,
    carrier: Arc<net::carrier::Carrier>,
    pending_hs: PendingHandshakes,
    scan_notify: Arc<tokio::sync::Notify>,
    scan_interval_secs: Arc<AtomicU32>,
    qel_state: Arc<parking_lot::RwLock<QelAnchorState>>,
    qel_last_route: Arc<parking_lot::RwLock<Option<QuantumRouteResult>>>,
}

fn json_ok(value: serde_json::Value) -> HttpResponse {
    ("HTTP/1.1 200 OK", value.to_string(), "application/json")
}

fn json_err(status: &'static str, msg: impl Into<String>) -> HttpResponse {
    (
        status,
        serde_json::json!({ "success": false, "error": msg.into() }).to_string(),
        "application/json",
    )
}

pub fn spawn_control_center(
    metrics_port: u16,
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    consumer_connected: Arc<AtomicBool>,
    consumer_mode: Arc<parking_lot::RwLock<String>>,
    consumer_pin: Arc<parking_lot::RwLock<Option<String>>>,
    consumer_settings: Arc<parking_lot::RwLock<ConsumerSettings>>,
    consumer_config: String,
    lan_host: String,
    pair_uri: String,
    socks_listening: bool,
    socks_port: u16,
    vpn_mode: Option<VpnMode>,
    carrier: Arc<net::carrier::Carrier>,
    pending_hs: PendingHandshakes,
    scan_notify: Arc<tokio::sync::Notify>,
    scan_interval_secs: Arc<AtomicU32>,
    qel_state_ref: Arc<parking_lot::RwLock<QelAnchorState>>,
    qel_last_route: Arc<parking_lot::RwLock<Option<QuantumRouteResult>>>,
) {
    consumer_settings.read().sync_experimental_flags();
    let ctx = ControlCtx {
        metrics_port,
        nc,
        addrs,
        consumer_connected,
        consumer_mode,
        consumer_pin,
        consumer_settings,
        consumer_config,
        lan_host,
        pair_uri,
        socks_listening,
        socks_port,
        vpn_mode,
        carrier,
        pending_hs,
        scan_notify,
        scan_interval_secs,
        qel_state: qel_state_ref,
        qel_last_route,
    };

    // B4: isolate HTTP/control-plane work from the UDP/TUN packet-path runtime.
    let spawn_res = std::thread::Builder::new()
        .name("ggn-control".to_string())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("ggn-control-worker")
                .enable_all()
                .build()
            else {
                tracing::warn!("Failed to build dedicated control center runtime");
                return;
            };
            rt.block_on(run_control_center(ctx));
        });
    if let Err(e) = spawn_res {
        tracing::warn!("Failed to spawn dedicated control center thread: {e}");
    }
}

async fn run_control_center(ctx: ControlCtx) {
    let bind_host = std::env::var("GHOST_CONTROL_BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    let bind_addr = format!("{}:{}", bind_host, ctx.metrics_port);
    match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(listener) => {
            tracing::info!(
                "Ghost Web Control Center & Telemetry listening on http://{}:{}",
                bind_host,
                ctx.metrics_port
            );
            if std::env::var("GHOST_OPEN_BROWSER")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            {
                let mp = ctx.metrics_port;
                tokio::spawn(async move {
                    tokio::time::sleep(tokio::time::Duration::from_millis(600)).await;
                    open_url_in_browser(&format!("http://127.0.0.1:{}", mp));
                });
            }
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let conn_ctx = ctx.clone();
                        tokio::spawn(async move {
                            handle_control_connection(conn_ctx, stream).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("Control center accept error: {e}");
                        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "Failed to bind metrics HTTP endpoint on port {}: {}",
                ctx.metrics_port,
                e
            );
        }
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let _guard = tokio::time::timeout(tokio::time::Duration::from_secs(10), async {
        loop {
            let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
            let need_body = match header_end {
                Some(h) => {
                    let headers = String::from_utf8_lossy(&buf[..h]);
                    headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0)
                }
                None => usize::MAX,
            };
            let have = buf
                .len()
                .saturating_sub(header_end.map(|h| h.saturating_add(4)).unwrap_or(0));
            if header_end.is_some() && have >= need_body {
                break;
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 1_048_576 {
                        break;
                    }
                }
            }
        }
    })
    .await;
    buf
}

async fn handle_control_connection(ctx: ControlCtx, mut stream: tokio::net::TcpStream) {
    let buf = read_http_request(&mut stream).await;
    if buf.is_empty() {
        return;
    }

    let req = String::from_utf8_lossy(&buf);
    tracing::debug!(
        first = %req.lines().next().unwrap_or(""),
        bytes = buf.len(),
        "control: request received"
    );

    let is_mutation = req.starts_with("POST ");
    let origin_allowed = is_origin_allowed(&req, ctx.metrics_port);
    if is_mutation && !origin_allowed {
        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nCross-Origin Forbidden\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let cors_header = if origin_allowed {
        format!(
            "Access-Control-Allow-Origin: http://127.0.0.1:{}\r\n",
            ctx.metrics_port
        )
    } else {
        String::new()
    };

    if req.starts_with("OPTIONS ") {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n{}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Pin\r\nConnection: close\r\n\r\n",
            cors_header
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return;
    }

    let (status_line, body, content_type) = routes::dispatch_control_request(&ctx, &req).await;
    let resp = format!(
        "{}\r\n{}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Pin\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_line, cors_header, content_type, body.len(), body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

pub fn consumer_config_path() -> String {
    std::env::var("GHOST_CONSUMER_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| vantablack::ghost::paths::data_file_string("ghost-consumer.json"))
}

pub fn load_consumer_settings(path: &str) -> Option<ConsumerSettings> {
    let data = std::fs::read_to_string(path).ok()?;
    match serde_json::from_str::<ConsumerSettings>(&data) {
        Ok(settings) => Some(settings),
        Err(e) => {
            tracing::warn!("Ignoring unreadable consumer config {path}: {e}");
            None
        }
    }
}

pub fn save_consumer_settings(path: &str, settings: &ConsumerSettings) {
    let Ok(json) = serde_json::to_string_pretty(settings) else {
        return;
    };
    let raw_path = std::path::Path::new(path);
    let Some(file_name) = raw_path.file_name().and_then(|n| n.to_str()) else {
        tracing::warn!("Refusing invalid consumer settings path: {path}");
        return;
    };
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\'])
    {
        tracing::warn!("Refusing unsafe consumer settings filename: {file_name}");
        return;
    }
    let parent = raw_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let _ = std::fs::create_dir_all(parent);
    let Ok(canon_parent) = std::fs::canonicalize(parent) else {
        tracing::warn!("Could not resolve directory for {path}");
        return;
    };
    let target = canon_parent.join(file_name);
    let tmp = canon_parent.join(format!("{file_name}.tmp"));
    if !target.starts_with(&canon_parent) || !tmp.starts_with(&canon_parent) {
        tracing::warn!("Refusing path outside settings directory: {path}");
        return;
    }
    if std::fs::write(&tmp, json).is_err() {
        tracing::warn!("Could not write {}", tmp.display());
        return;
    }
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        tracing::warn!("Could not replace {}", target.display());
    }
}

#[path = "../update_verify.rs"]
mod update_verify;

pub use update_verify::verify_update_signature;

mod routes;
mod telemetry;
mod update;

pub use telemetry::{isp_rtt_ms, run_pipeline_probe, run_speedtest};
// Re-exported so the original `control::*` API paths stay available.
#[allow(unused_imports)]
pub use update::{
    apply_github_update, check_github_update, download_github_update, is_newer_version,
    UPDATE_PUBKEY,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &[&str]) -> String {
        let mut s = String::from("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        for h in headers {
            s.push_str(h);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s
    }

    // ── pin_matches: the PIN comparison the control center leans on.

    #[test]
    fn the_exact_pin_matches() {
        assert!(pin_matches("4821", Some("4821")));
        assert!(pin_matches("0", Some("0")));
    }

    #[test]
    fn wrong_pins_do_not_match() {
        assert!(!pin_matches("4821", Some("4822")));
        assert!(!pin_matches("4821", Some("1234")));
        assert!(!pin_matches("4821", Some("")));
    }

    #[test]
    fn a_pin_that_is_only_a_prefix_or_an_extension_does_not_match() {
        assert!(
            !pin_matches("12345", Some("1234")),
            "a prefix must not pass"
        );
        assert!(
            !pin_matches("1234", Some("12345")),
            "an extension must not pass"
        );
    }

    #[test]
    fn a_missing_pin_header_never_matches_a_configured_pin() {
        assert!(!pin_matches("4821", None));
    }

    // ── header_pin / is_origin_allowed: the request parsers in front of it.

    #[test]
    fn the_pin_header_is_read_case_insensitively() {
        let r = req(&["X-Pin: 4821"]);
        assert_eq!(header_pin(&r).map(str::trim), Some("4821"));
        let r = req(&["x-pin:4821"]);
        assert_eq!(header_pin(&r).map(str::trim), Some("4821"));
        let r = req(&["X-PIN:   4821   "]);
        assert_eq!(
            header_pin(&r),
            Some("4821"),
            "surrounding whitespace is trimmed"
        );
    }

    #[test]
    fn a_similarly_named_header_is_not_the_pin() {
        let r = req(&["X-Pinned: 4821", "X-Pin-Code: 4821"]);
        assert_eq!(header_pin(&r), None);
    }

    #[test]
    fn a_request_without_a_pin_header_returns_none() {
        assert_eq!(header_pin(&req(&[])), None);
    }

    #[test]
    fn a_request_with_no_origin_is_allowed() {
        // curl, the desktop webview and native callers send no Origin at all.
        assert!(is_origin_allowed(&req(&[]), 2270));
    }

    #[test]
    fn the_loopback_origins_for_this_port_are_allowed() {
        assert!(is_origin_allowed(
            &req(&["Origin: http://127.0.0.1:2270"]),
            2270
        ));
        assert!(is_origin_allowed(
            &req(&["Origin: http://localhost:2270"]),
            2270
        ));
        assert!(is_origin_allowed(
            &req(&["origin: http://127.0.0.1:2270"]),
            2270
        ));
    }

    #[test]
    fn a_foreign_origin_is_refused() {
        // The CSRF gate: a page on another site must not drive this API.
        assert!(!is_origin_allowed(
            &req(&["Origin: https://evil.example"]),
            2270
        ));
        assert!(!is_origin_allowed(
            &req(&["Origin: http://evil.example:2270"]),
            2270
        ));
        assert!(!is_origin_allowed(&req(&["Origin: null"]), 2270));
    }

    #[test]
    fn the_right_host_on_the_wrong_port_or_scheme_is_refused() {
        assert!(!is_origin_allowed(
            &req(&["Origin: http://127.0.0.1:2271"]),
            2270
        ));
        assert!(!is_origin_allowed(
            &req(&["Origin: https://127.0.0.1:2270"]),
            2270
        ));
    }

    #[test]
    fn the_json_body_is_parsed_out_of_the_request() {
        let raw =
            "POST /api/mode HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"mode\":\"ghost\"}";
        assert_eq!(json_body(raw)["mode"], "ghost");
    }

    #[test]
    fn a_missing_or_malformed_body_is_null() {
        assert!(json_body("GET / HTTP/1.1\r\n\r\n").is_null());
        assert!(json_body("POST / HTTP/1.1\r\n\r\n{not json").is_null());
    }

    #[test]
    fn the_pac_port_defaults_to_the_socks_port() {
        assert_eq!(
            pac_port_from_request("GET /proxy.pac HTTP/1.1\r\n", 1080),
            1080
        );
        assert_eq!(pac_port_from_request("", 9050), 9050);
    }

    #[test]
    fn the_pac_port_is_taken_from_the_query_when_it_is_in_range() {
        assert_eq!(
            pac_port_from_request("GET /p.pac?port=1082 HTTP/1.1\r\n", 1080),
            1082
        );
        assert_eq!(
            pac_port_from_request("GET /p.pac?a=1&port=1083 HTTP/1.1\r\n", 1080),
            1083
        );
    }

    #[test]
    fn a_pac_port_outside_the_window_falls_back_to_the_default() {
        assert_eq!(
            pac_port_from_request("GET /p.pac?port=1084 HTTP/1.1\r\n", 1080),
            1080
        );
        assert_eq!(
            pac_port_from_request("GET /p.pac?port=1079 HTTP/1.1\r\n", 1080),
            1080
        );
        assert_eq!(
            pac_port_from_request("GET /p.pac?port=abc HTTP/1.1\r\n", 1080),
            1080
        );
    }

    #[test]
    fn the_pac_port_comes_from_the_request_line_not_a_header() {
        let raw = "GET /p.pac?port=1081 HTTP/1.1\r\nX-Echo: ?port=1083\r\n\r\n";
        assert_eq!(pac_port_from_request(raw, 1080), 1081);
    }

    // ── small statistics helpers used by the telemetry endpoints.

    #[test]
    fn rounding_is_half_away_from_zero_at_the_cut() {
        assert_eq!(round(1.2349, 2), 1.23);
        assert_eq!(round(1.236, 2), 1.24);
        assert_eq!(round(2.6, 0), 3.0);
        assert_eq!(round(-1.236, 2), -1.24);
    }

    #[test]
    fn the_percentile_covers_its_endpoints_and_median() {
        let s = [5.0, 1.0, 3.0, 2.0, 4.0];
        assert_eq!(percentile(&s, 0.0), 1.0);
        assert_eq!(percentile(&s, 0.5), 3.0);
        assert_eq!(percentile(&s, 1.0), 5.0);
        assert_eq!(percentile(&s, 0.25), 2.0);
    }

    #[test]
    fn the_percentile_of_nothing_is_zero() {
        assert_eq!(percentile(&[], 0.5), 0.0);
        assert_eq!(mean(&[]), 0.0);
    }

    #[test]
    fn the_mean_averages_the_samples() {
        assert_eq!(mean(&[1.0, 2.0, 3.0, 4.0]), 2.5);
        assert_eq!(mean(&[7.0]), 7.0);
    }

    // ── NAT classification reported to peers.

    #[test]
    fn every_nat_type_has_a_distinct_wire_code() {
        let codes = [
            nat_type_to_code(NatType::Direct),
            nat_type_to_code(NatType::Cone),
            nat_type_to_code(NatType::Restricted),
            nat_type_to_code(NatType::Symmetric),
            nat_type_to_code(NatType::Unknown),
        ];
        assert_eq!(codes[0], NAT_DIRECT);
        assert_eq!(codes[1], NAT_CONE);
        assert_eq!(codes[2], NAT_RESTRICTED);
        assert_eq!(codes[3], NAT_SYMMETRIC);
        assert_eq!(codes[4], NAT_UNKNOWN);
        let unique: std::collections::HashSet<u8> = codes.iter().copied().collect();
        assert_eq!(unique.len(), codes.len(), "wire codes must not collide");
    }

    #[test]
    fn an_undetected_nat_type_is_labeled_for_the_ui() {
        assert_eq!(nat_type_label(NatType::Unknown), "Detecting");
        assert_ne!(nat_type_label(NatType::Direct), "Detecting");
    }

    #[test]
    fn a_vpn_hub_advertises_the_hub_capability() {
        let caps = local_capability_flags("hub");
        assert_ne!(caps & CAP_VPN_HUB, 0, "a hub must advertise CAP_VPN_HUB");
        assert_ne!(caps & CAP_EXIT, 0, "a hub relays as an exit by default");
    }
}
