//! VPN Daemon Lifecycle and Subsystem Management.
//!
//! Orchestrates VPN tunnel interface creation, telemetry export, and role transitions
//! between client and hub overlay networking.

use std::sync::Arc;

#[cfg(feature = "vpn")]
use vantablack::ghost::net::vpn::{
    self,
    hub::VpnHub,
    tun::{open_fake_tun, open_tun, PlatformTun},
    VpnConfig, VpnRole, OVERLAY_HUB_HOST, OVERLAY_PREFIX, OVERLAY_SECOND_OCTET,
};

#[cfg(feature = "vpn")]
#[derive(Clone)]
pub enum VpnMode {
    Hub(Arc<VpnHub>),
    Client(
        Arc<vpn::client::ClientState>,
        Arc<std::sync::Mutex<PlatformTun>>,
    ),
}

#[cfg(not(feature = "vpn"))]
#[derive(Clone)]
pub enum VpnMode {}

#[cfg(feature = "vpn")]
pub fn vpn_export(mode: &Option<VpnMode>) -> (&'static str, String, serde_json::Value) {
    match mode {
        Some(VpnMode::Hub(h)) => {
            let m = h.metrics();
            let prom = format!(
                "# HELP ghost_vpn_active_leases VPN hub: active overlay leases\n\
                 # TYPE ghost_vpn_active_leases gauge\nghost_vpn_active_leases {}\n\
                 # HELP ghost_vpn_tunnel_frames_in_total VPN hub: tunnel frames received\n\
                 # TYPE ghost_vpn_tunnel_frames_in_total counter\nghost_vpn_tunnel_frames_in_total {}\n\
                 # HELP ghost_vpn_tunnel_frames_out_total VPN hub: tunnel frames sent\n\
                 # TYPE ghost_vpn_tunnel_frames_out_total counter\nghost_vpn_tunnel_frames_out_total {}\n\
                 # HELP ghost_vpn_frames_dropped_total VPN hub: tunnel frames dropped\n\
                 # TYPE ghost_vpn_frames_dropped_total counter\nghost_vpn_frames_dropped_total {}\n\
                 # HELP ghost_vpn_tcp_flows VPN hub: live netstack TCP flows\n\
                 # TYPE ghost_vpn_tcp_flows gauge\nghost_vpn_tcp_flows {}\n\
                 # HELP ghost_vpn_udp_flows VPN hub: live UDP flow bindings\n\
                 # TYPE ghost_vpn_udp_flows gauge\nghost_vpn_udp_flows {}\n\
                 # HELP ghost_vpn_counter_headroom_min VPN hub: smallest remaining per-epoch tunnel-counter headroom across leases\n\
                 # TYPE ghost_vpn_counter_headroom_min gauge\nghost_vpn_counter_headroom_min {}\n",
                m.leases,
                m.frames_in,
                m.frames_out,
                m.frames_dropped,
                m.tcp_flows,
                m.udp_flows,
                m.counter_headroom_min,
            );
            let datapath = if h.kernel_tun_active() {
                "kernel_tun"
            } else {
                "smoltcp"
            };
            (
                "hub",
                prom,
                serde_json::json!({
                    "datapath": datapath,
                    "leases": m.leases,
                    "tcp_flows": m.tcp_flows,
                    "udp_flows": m.udp_flows,
                    "tunnel_frames_in": m.frames_in,
                    "tunnel_frames_out": m.frames_out,
                    "frames_dropped": m.frames_dropped,
                    "counter_headroom_min": m.counter_headroom_min,
                }),
            )
        }
        Some(VpnMode::Client(c, _)) => {
            let ctr = c.tx_counter();
            let headroom = u64::MAX.saturating_sub(ctr);
            let dead = c.watchdog.lock().is_dead();
            let prom = format!(
                "# HELP ghost_vpn_tx_counter VPN client: per-epoch tunnel TX counter\n\
                 # TYPE ghost_vpn_tx_counter gauge\nghost_vpn_tx_counter {ctr}\n\
                 # HELP ghost_vpn_counter_headroom VPN client: remaining tunnel-counter headroom\n\
                 # TYPE ghost_vpn_counter_headroom gauge\nghost_vpn_counter_headroom {headroom}\n\
                 # HELP ghost_vpn_epoch VPN client: current session epoch\n\
                 # TYPE ghost_vpn_epoch gauge\nghost_vpn_epoch {}\n\
                 # HELP ghost_vpn_watchdog_dead VPN client: 1 once the watchdog declares the tunnel dead\n\
                 # TYPE ghost_vpn_watchdog_dead gauge\nghost_vpn_watchdog_dead {}\n",
                c.current_epoch(),
                u8::from(dead),
            );
            (
                "client",
                prom,
                serde_json::json!({
                    "tx_counter": ctr,
                    "counter_headroom": headroom,
                    "epoch": c.current_epoch(),
                    "watchdog_dead": dead,
                }),
            )
        }
        None => ("disabled", String::new(), serde_json::json!({})),
    }
}

#[cfg(not(feature = "vpn"))]
pub fn vpn_export(_mode: &Option<VpnMode>) -> (&'static str, String, serde_json::Value) {
    ("disabled", String::new(), serde_json::json!({}))
}

pub fn init_vpn_mode_with_rotator(
    rotator: Option<Arc<vantablack::ghost::net::mesh::ExitIpRotator>>,
) -> anyhow::Result<Option<VpnMode>> {
    #[cfg(feature = "vpn")]
    {
        use std::time::Duration;
        use tokio::time::sleep;

        let is_exit = std::env::var("GHOST_EXIT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
            || std::env::var("GHOST_EXIT_NODE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            || std::env::args().any(|arg| arg == "--exit" || arg == "--exit-node" || arg == "-e");

        let vpn_env = std::env::var("GHOST_VPN")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let vpn_disabled = matches!(
            vpn_env.as_str(),
            "0" | "false" | "off" | "none" | "disabled"
        );

        match vpn_env.as_str() {
            "client" if !is_exit => {
                let hub_fp = std::env::var("GHOST_VPN_HUB_FP").unwrap_or_default();
                if hub_fp.is_empty() {
                    anyhow::bail!("VPN client requires GHOST_VPN_HUB_FP (hub fingerprint)");
                }
                let key: [u8; 32] = std::env::var("GHOST_VPN_KEY")
                    .ok()
                    .filter(|h| h.len() == 64)
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| b.try_into().ok())
                    .unwrap_or([0u8; 32]);
                let local_ip: std::net::Ipv4Addr = std::env::var("GHOST_VPN_LOCAL_IP")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(std::net::Ipv4Addr::new(10, 66, 0, 10));
                let fake_tun = std::env::var("GHOST_VPN_FAKE_TUN")
                    .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(false);
                let zero_admin = std::env::var("GHOST_ZERO_ADMIN")
                    .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(false);
                let tun = if fake_tun || zero_admin {
                    if zero_admin {
                        let zt = crate::vpn::userspace::ZeroAdminTunnel::new(
                            crate::vpn::userspace::DEFAULT_ZERO_ADMIN_SOCKS_PORT,
                            crate::vpn::userspace::DEFAULT_ZERO_ADMIN_DNS_PORT,
                        );
                        zt.start();
                    } else {
                        tracing::warn!(
                            "VPN client: GHOST_VPN_FAKE_TUN is set — in-memory TUN, no OS interface \
                             is created and no traffic can leave this machine. Self-test mode only."
                        );
                    }
                    let (dev, handle) = open_fake_tun();
                    let hub_overlay = std::net::Ipv4Addr::new(
                        OVERLAY_PREFIX,
                        OVERLAY_SECOND_OCTET,
                        0,
                        OVERLAY_HUB_HOST,
                    );
                    tokio::spawn(async move {
                        let probe = vpn::client::build_keepalive(hub_overlay, local_ip);
                        let mut sent: u32 = 0;
                        let mut replies_total: u32 = 0;
                        loop {
                            sleep(Duration::from_millis(1000)).await;
                            handle.push_inbound(probe.clone());
                            sent = sent.saturating_add(1);
                            let mut replies = 0u32;
                            for pkt in handle.drain_outbound() {
                                if pkt.len() >= 21
                                    && (pkt[0] >> 4) == 4
                                    && pkt[9] == 1
                                    && pkt[20] == 0
                                {
                                    replies = replies.saturating_add(1);
                                }
                            }
                            if replies > 0 {
                                replies_total = replies_total.saturating_add(replies);
                                tracing::info!(
                                    sent, replies, replies_total,
                                    "FAKE-TUN self-test: PASS — ICMP echo reply returned through the mesh"
                                );
                            } else {
                                tracing::info!(
                                    sent,
                                    "FAKE-TUN self-test: probe sent, no reply yet"
                                );
                            }
                        }
                    });
                    Arc::new(std::sync::Mutex::new(dev))
                } else {
                    match open_tun("ggn0", local_ip, std::net::Ipv4Addr::new(255, 255, 255, 0)) {
                        Ok(t) => Arc::new(std::sync::Mutex::new(t)),
                        Err(e) => {
                            tracing::warn!(
                                "VPN client: OS TUN adapter unavailable ({e}). Automatically activating \
                                 Zero-Admin Userspace Mode (no Administrator or root elevation required). \
                                 Traffic is routed via local SOCKS5 proxy on 127.0.0.1:1080."
                            );
                            let zt = crate::vpn::userspace::ZeroAdminTunnel::new(
                                crate::vpn::userspace::DEFAULT_ZERO_ADMIN_SOCKS_PORT,
                                crate::vpn::userspace::DEFAULT_ZERO_ADMIN_DNS_PORT,
                            );
                            zt.start();
                            let (dev, _) = open_fake_tun();
                            Arc::new(std::sync::Mutex::new(dev))
                        }
                    }
                };
                tracing::info!("VPN: client mode — hub {hub_fp}, TUN {local_ip}");
                Ok(Some(VpnMode::Client(
                    Arc::new(vpn::client::ClientState::new(hub_fp, key)),
                    tun,
                )))
            }
            _ if vpn_disabled && !is_exit => Ok(None),
            _ => {
                let (subnet, prefix) = std::env::var("GHOST_VPN_LAN_SUBNET")
                    .ok()
                    .and_then(|s| {
                        let (a, pr) = s.split_once('/')?;
                        Some((
                            a.parse::<std::net::Ipv4Addr>().ok()?,
                            pr.parse::<u8>().ok()?,
                        ))
                    })
                    .unwrap_or_else(|| {
                        for target in &["1.1.1.1:80", "8.8.8.8:80", "9.9.9.9:53"] {
                            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                                if sock.connect(target).is_ok() {
                                    if let Ok(la) = sock.local_addr() {
                                        if let std::net::IpAddr::V4(v4) = la.ip() {
                                            let o = v4.octets();
                                            if o[0] != 127
                                                && o[0] != 0
                                                && !(o[0] == 10 && o[1] == 66 && o[2] == 0)
                                            {
                                                return (
                                                    std::net::Ipv4Addr::new(o[0], o[1], o[2], 0),
                                                    24,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        (std::net::Ipv4Addr::new(0, 0, 0, 0), 0)
                    });
                let cfg = VpnConfig {
                    role: VpnRole::Hub,
                    lan_subnet: (subnet, prefix),
                    dns_server: std::env::var("GHOST_VPN_DNS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                    search_domain: std::env::var("GHOST_VPN_SEARCH")
                        .ok()
                        .filter(|x| !x.is_empty()),
                    allowed_fingerprints: std::env::var("GHOST_VPN_CLIENTS")
                        .ok()
                        .map(|v| {
                            v.split(',')
                                .map(|x| x.trim().to_string())
                                .filter(|x| !x.is_empty())
                                .collect()
                        })
                        .unwrap_or_else(|| vec!["any".to_string()]),
                    lan_bind_addr: std::env::var("GHOST_VPN_BIND")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    ..VpnConfig::default()
                };
                tracing::info!(
                    "VPN Hub: active as Exit Node (privacy DNS: {}, allowlisted clients: {:?})",
                    cfg.dns_server,
                    cfg.allowed_fingerprints
                );
                Ok(Some(VpnMode::Hub(VpnHub::start_with_rotator(cfg, rotator))))
            }
        }
    }
    #[cfg(not(feature = "vpn"))]
    {
        let _ = rotator;
        Ok(None)
    }
}

#[allow(dead_code)]
pub fn init_vpn_mode() -> anyhow::Result<Option<VpnMode>> {
    init_vpn_mode_with_rotator(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disabled_vpn_reports_no_metrics_and_no_telemetry_body() {
        // The control center and the Prometheus scrape both consume this trio;
        // a disabled VPN has to say so explicitly rather than export zeros that
        // look like a live tunnel sitting at counter 0.
        let mode: Option<VpnMode> = None;
        let (role, prom, json) = vpn_export(&mode);
        assert_eq!(role, "disabled");
        assert!(
            prom.is_empty(),
            "a disabled VPN must not emit a Prometheus body"
        );
        assert_eq!(
            json,
            serde_json::json!({}),
            "and an empty telemetry object, not zeroed counters"
        );
    }
}
