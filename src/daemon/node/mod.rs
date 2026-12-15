//! daemon::node — extracted from `src/main.rs` (Phase 1 modularization).
//!
//! Moved verbatim: same functions, same behaviour. Crate visibility is widened
//! to `pub(crate)` so the daemon orchestrator and sibling modules can call it.

mod bootstrap;
mod maintenance;

use crate::*;

pub(crate) fn resolve_trusted_exits(
    ghost_mode: &str,
    exit_explicitly_on: bool,
    exit_explicitly_off: bool,
    allowlist_raw: Option<&str>,
) -> (bool, std::collections::HashSet<String>) {
    let mut set: std::collections::HashSet<String> = allowlist_raw
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let is_public_mode = ghost_mode.trim().eq_ignore_ascii_case("public");
    let is_exit_node = if exit_explicitly_off {
        false
    } else if exit_explicitly_on {
        true
    } else {
        !is_public_mode
    };

    if is_exit_node && set.is_empty() {
        set.insert("any".to_string());
    }
    (is_exit_node, set)
}

pub(crate) fn run_daemon(
    suppress_browser: bool,
    node_tx: Option<std::sync::mpsc::Sender<Arc<GhostNode>>>,
) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?
        .block_on(run_node(suppress_browser, node_tx))
}

pub(crate) async fn run_node(
    suppress_browser: bool,
    node_tx: Option<std::sync::mpsc::Sender<Arc<GhostNode>>>,
) -> anyhow::Result<()> {
    init_logging();

    let revocation_list = Arc::new(RevocationList::new());
    let reputation_matrix = Arc::new(PoissonReputationMatrix::new());
    let bundle_buffer = Arc::new(BundleBuffer::new());
    let shard_router = Arc::new(vantablack::ghost::net::mesh::AdaptiveShardRouter::new());

    let verified_ring = Arc::new(VerifiedRingBuffer::<Vec<u8>>::new(1024));

    let ba = std::env::var("GHOST_BIND").unwrap_or_else(|_| "0.0.0.0:55225".to_string());
    let regime = match vantablack::ghost::v2::regime::from_env() {
        Ok(Some(r)) => Some(r),
        Ok(None) => vantablack::ghost::v2::regime::load_persisted(
            &vantablack::ghost::v2::regime::config_path(),
        )
        .unwrap_or_else(|e| {
            tracing::warn!("Regime file ignored: {e}");
            None
        }),
        Err(e) => {
            tracing::warn!("Ignoring regime setting: {e}");
            None
        }
    };
    let regime_policy = regime.inspect(|r| {
        if r.cover_traffic() && std::env::var("GHOST_RACS").is_err() {
            std::env::set_var("GHOST_RACS", "1");
        }
    });
    // The shard router owns the adaptive-RS decision, so it has to be told the
    // regime before any traffic is sent: `ghost`/`vantablack` keep full
    // RS(2,1), only single-path `fast`/`shielded` may drop the parity shard.
    if let Some(r) = regime_policy {
        shard_router.set_regime(r);
    }
    let socks = std::env::var("GHOST_SOCKS5").is_ok() || regime_policy.is_some();
    let socks_port: u16 = regime_policy
        .map(|r| vantablack::ghost::v2::regime::effective_policy(r, 0, 1080).socks_port)
        .unwrap_or_else(|| {
            std::env::var("GHOST_SOCKS5_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1080)
        });
    let single_hop_policy = regime_policy.map(|r| match r.hops() {
        vantablack::ghost::v2::regime::HopClass::Direct => socks::HopPolicy::OneHop,
        vantablack::ghost::v2::regime::HopClass::TwoHop => socks::HopPolicy::TwoHop,
        vantablack::ghost::v2::regime::HopClass::ThreeHopStrict => socks::HopPolicy::StrictThreeHop,
    });
    let tm: u64 = std::env::var("GHOST_TRANSIT_MBPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let psk_hex = std::env::var("GHOST_PSK").ok().filter(|s| !s.is_empty());
    let psk: Option<[u8; 32]> = psk_hex
        .as_ref()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| b.try_into().ok());
    let vpn_env_mode = std::env::var("GHOST_VPN")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let ghost_mode = std::env::var("GHOST_MODE").unwrap_or_else(|_| "public".to_string());
    let exit_explicitly_off = std::env::var("GHOST_EXIT")
        .map(|v| v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off"))
        .unwrap_or(false)
        || matches!(
            vpn_env_mode.as_str(),
            "client" | "0" | "false" | "off" | "none" | "disabled"
        );
    let exit_explicitly_on = std::env::var("GHOST_EXIT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        || std::env::var("GHOST_EXIT_NODE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        || vpn_env_mode == "hub"
        || std::env::args().any(|arg| arg == "--exit" || arg == "--exit-node" || arg == "-e");
    let allowlist_env = std::env::var("GHOST_EXIT_ALLOWLIST").ok();
    let (is_exit_node, initial_trusted_exits) = resolve_trusted_exits(
        &ghost_mode,
        exit_explicitly_on,
        exit_explicitly_off,
        allowlist_env.as_deref(),
    );

    let mut exit_ips: Vec<std::net::IpAddr> = std::env::var("GHOST_EXIT_IPS")
        .ok()
        .map(|ips_str| {
            ips_str
                .split(',')
                .filter_map(|s| s.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default();

    if exit_ips.is_empty() && is_exit_node {
        for target in &["1.1.1.1:80", "8.8.8.8:80", "9.9.9.9:80"] {
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(target).is_ok() {
                    if let Ok(la) = sock.local_addr() {
                        let ip = la.ip();
                        let is_valid = match ip {
                            std::net::IpAddr::V4(v4) => !is_virtual_or_link_local(v4),
                            std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
                        };
                        if is_valid && !exit_ips.contains(&ip) {
                            exit_ips.push(ip);
                        }
                    }
                }
            }
        }
        if exit_ips.is_empty() {
            exit_ips.push(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
    }

    let exit_rotator: Option<Arc<ExitIpRotator>> = if !exit_ips.is_empty() {
        let rotator = Arc::new(ExitIpRotator::new(exit_ips.clone()));
        tracing::info!(
            "Exit IP Rotator initialized with {} egress IP(s): {:?}",
            rotator.pool_size(),
            exit_ips
        );
        Some(rotator)
    } else {
        None
    };

    let trusted_exits: Arc<std::sync::RwLock<std::collections::HashSet<String>>> =
        Arc::new(std::sync::RwLock::new(initial_trusted_exits));

    let vpn_mode = init_vpn_mode_with_rotator(exit_rotator.clone())?;

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "Vantablack v{} starting — L0-L9 stack fully wired",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(r) = regime_policy {
        tracing::info!(
            regime = %r,
            plane = r.plane().as_str(),
            hops = r.hops().hops(),
            port = socks_port,
            "Regime active: one SOCKS5 listener replaces the four fixed ports"
        );
    } else if socks {
        tracing::info!("Mode: SOCKS5 proxy on 127.0.0.1:{socks_port}");
    }
    if revocation_list.prune_expired() > 0 {
        tracing::info!("Revocation list initialized");
    }

    let node = match GhostNode::new(&ba).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("Failed to bind {ba} ({e}), falling back to ephemeral port 0.0.0.0:0");
            GhostNode::new("0.0.0.0:0").await?
        }
    };

    #[cfg(feature = "research")]
    {
        super::research_hooks::braid::init(&node.fingerprint());
        super::research_hooks::vault::bind_sessions(Arc::clone(&node.sessions));
    }
    let claims_home_exit = std::env::var("GHOST_HOME_EXIT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let home_exit_live = claims_home_exit && is_exit_node;
    if claims_home_exit && !is_exit_node {
        tracing::warn!(
            "GHOST_HOME_EXIT=1 ignored: this node does not run exit service (set GHOST_EXIT=1 and GHOST_EXIT_ALLOWLIST)"
        );
    }
    vantablack::ghost::v2::boomerang::set_local_advertisement(&node.local_addr, home_exit_live);
    if home_exit_live {
        tracing::info!(
            endpoint = %node.local_addr,
            "Boomerang: advertising home-exit capability"
        );
    }
    node.flow_controller.set_transit_rate_mbps(tm);
    let transit_governor = Arc::new(vantablack::ghost::net::cc::TransitGovernor::new(
        tm.saturating_mul(125_000),
    ));
    tracing::info!(fingerprint = %node.fingerprint(), address = %node.local_addr, "Node ready");

    let addrs: Arc<DashMap<String, SocketAddr>> = Arc::new(DashMap::new());
    let spool: Arc<SpoolPool> = Arc::new(DashMap::new());
    let pending_hs: PendingHandshakes = Arc::new(DashMap::new());

    let exit_tunnels: ExitTunnels = Arc::new(DashMap::new());
    let sess_chan: SessionChannels = Arc::new(DashMap::new());
    let rx_state_map: RxStateMap = Arc::new(DashMap::new());
    let connect_acks: ConnectAcks = Arc::new(DashMap::new());
    let connect_ok_ctrs: ConnectOkCtrs = Arc::new(DashMap::new());
    let default_exit: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let nc = Arc::new(node);
    if let Some(tx) = node_tx {
        let _ = tx.send(Arc::clone(&nc));
    }

    let tft = Arc::new(TitForTatEnforcer::new(
        nc.fingerprint(),
        Arc::clone(&reputation_matrix),
    ));

    let (stun_tx, _) = tokio::sync::broadcast::channel::<(Vec<u8>, SocketAddr)>(256);
    let stun_server = std::env::var("GHOST_STUN_SERVER")
        .ok()
        .and_then(|v| v.parse::<SocketAddr>().ok());
    let mut nat_puncher =
        vantablack::ghost::net::mesh::NatHolePuncher::new().with_stun_mux(stun_tx.clone());
    if let Some(server) = stun_server {
        tracing::info!(server = %server, "STUN: configured explicit server for NAT traversal");
        nat_puncher = nat_puncher.with_stun_server(server);
    } else if vantablack::ghost::net::mesh::stun_disabled_from_env() {
        tracing::info!("STUN: disabled via GHOST_STUN=off");
    } else {
        tracing::info!("STUN: using async default STUN server pool for NAT discovery");
    }
    nat_puncher.set_local_fingerprint(nc.fingerprint());

    let mesh_local = nc.socket.local_addr()?;
    let probe_target = stun_server.unwrap_or_else(|| {
        format!("{}:{}", BEACON_MULTICAST_ADDR, BEACON_PORT)
            .parse()
            .expect("the beacon address is a valid socket address")
    });
    let host_candidate = match vantablack::ghost::net::ice::probe_local_addr(probe_target) {
        Ok(a) => SocketAddr::new(a.ip(), mesh_local.port()),
        Err(e) => {
            tracing::debug!(
                "NAT traversal: route probe failed ({e}); advertising the bound address"
            );
            mesh_local
        }
    };

    let mut offer_agent = vantablack::ghost::net::ice::IceAgent::new(
        vantablack::ghost::net::ice::IceRole::Controlling,
    );
    offer_agent.set_local_credentials(nat_puncher.local_credentials().clone());
    offer_agent.add_host_candidate(host_candidate, host_candidate);

    let upnp_public: Option<SocketAddr> = if let std::net::IpAddr::V4(local_v4) =
        host_candidate.ip()
    {
        match upnp::opportunistic_public_addr(local_v4, mesh_local.port()).await {
            Some(public) => {
                tracing::info!(
                    public = %public,
                    "UPnP/NAT-PMP: gateway mapping granted on mesh socket — advertising it as a candidate"
                );
                offer_agent.add_server_reflexive_candidate(host_candidate, public, None);
                nat_puncher.set_public_addr(public);
                let port = mesh_local.port();
                tokio::spawn(async move {
                    upnp::renew_udp_mapping(local_v4, port).await;
                });
                Some(public)
            }
            None => {
                tracing::debug!("UPnP/NAT-PMP: {}", upnp::describe_attempt(None));
                None
            }
        }
    } else {
        None
    };
    let turn_configured = std::env::var("GHOST_TURN_SERVER")
        .ok()
        .and_then(|v| v.parse::<SocketAddr>().ok());
    let (turn_path, mut turn_rx): (
        Option<Arc<TurnPath>>,
        Option<tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
    ) = match (
        turn_configured,
        std::env::var("GHOST_TURN_USER").ok(),
        std::env::var("GHOST_TURN_PASS").ok(),
    ) {
        (Some(server), Some(user), Some(pass)) => {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            match TurnPath::establish(server, user, pass, Duration::from_secs(5), tx).await {
                Ok(path) => {
                    tracing::info!(
                        server = %server,
                        relayed = %path.relayed_addr(),
                        lifetime_secs = path.granted_lifetime().as_secs(),
                        "TURN: allocation established — advertising it as a relay candidate"
                    );
                    offer_agent.add_relay_candidate(host_candidate, path.relayed_addr());
                    (Some(path), Some(rx))
                }
                Err(e) => {
                    tracing::warn!(server = %server, "TURN: allocation failed: {e}");
                    (None, None)
                }
            }
        }
        (Some(_), _, _) => {
            tracing::warn!(
                "TURN: GHOST_TURN_SERVER set but GHOST_TURN_USER/GHOST_TURN_PASS are missing \
                 — skipping the allocation"
            );
            (None, None)
        }
        _ => (None, None),
    };

    let our_offer = vantablack::ghost::net::ice::IceOffer::new(
        nat_puncher.local_credentials().clone(),
        offer_agent.local_candidates().to_vec(),
        true,
    );
    tracing::info!(
        candidates = offer_agent.local_candidates().len(),
        "NAT traversal: advertising an ICE offer in beacons"
    );
    let our_offer_text = Arc::new(std::sync::RwLock::new(our_offer.encode()));

    let nat_puncher = Arc::new(nat_puncher);

    let relay_env = std::env::var("GHOST_RELAY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let persisted_relay = std::fs::read_to_string(crate::control::consumer_config_path())
        .ok()
        .and_then(|raw| {
            serde_json::from_str::<vantablack::ghost::net::consumer::ConsumerSettings>(&raw).ok()
        })
        .map(|s| {
            let policy = vantablack::ghost::v2::adopt::RelayPolicy {
                enabled: s.blind_relay_enabled,
                ac_only: s.blind_relay_ac_only,
            };
            let power = vantablack::ghost::v2::adopt::read_power_evidence();
            vantablack::ghost::v2::adopt::relay_decision(
                policy,
                Some(power),
                vantablack::ghost::v2::now_secs(),
            )
            .0 == vantablack::ghost::v2::adopt::RelayDecision::Serving
        })
        .unwrap_or(false);
    let relay_enabled = relay_env || persisted_relay;
    let skywave_enabled = std::env::var("GHOST_SKYWAVE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let quantum_enabled = std::env::var("GHOST_QUANTUM")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let relay_role: Option<Arc<DerpRelay>> = if relay_enabled {
        tracing::info!(
            "DERP: relay role enabled — forwarding sealed frames for beacon-verified peers"
        );
        Some(Arc::new(DerpRelay::new(Arc::clone(&nc.flow_controller))))
    } else {
        None
    };
    let fallback_routes = Arc::new(Fallback::new(turn_path.clone()));
    let known_relays: Arc<DashMap<String, SocketAddr>> = Arc::new(DashMap::new());
    #[cfg(feature = "reality-front")]
    let front_inbound: Option<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>> = {
        let (tx, inbound) = mpsc::unbounded_channel();
        super::reality_front::install_ingress(tx);
        Some(inbound)
    };
    let known_descriptors: Arc<
        DashMap<String, vantablack::ghost::net::discovery::PeerDescriptorV2>,
    > = Arc::new(DashMap::new());
    #[cfg(feature = "vpn")]
    let vpn_hub_active = matches!(vpn_mode.as_ref(), Some(VpnMode::Hub(_)));
    #[cfg(not(feature = "vpn"))]
    let vpn_hub_active = false;
    let skywave_only: Arc<DashSet<String>> = Arc::new(DashSet::new());

    let skywave_bridge =
        match net::sdr_bridge::SkywaveBridge::with_virtual_carrier(skywave_enabled).await {
            Ok(b) => Arc::new(b),
            Err(e) => {
                tracing::warn!(error = %e, "skywave: bridge init failed — carrier disabled");
                Arc::new(
                    net::sdr_bridge::SkywaveBridge::with_virtual_carrier(false)
                        .await
                        .expect("synthetic bridge construction cannot fail"),
                )
            }
        };

    let _ = skywave_bridge.install_global();
    if skywave_enabled {
        skywave_bridge.activate_synthetic(5_350_000);
        tracing::info!(
            "skywave: ABOS carrier enabled (--skywave / GHOST_SKYWAVE=1) — synthetic carrier active, fallback ladder rung 4 armed"
        );
    }

    {
        let declared = std::env::var(SKYWAVE_ONLY_ENV).unwrap_or_default();
        let applied = install_skywave_only(
            &skywave_only,
            &fallback_routes,
            &nc.fingerprint(),
            &declared,
            net::sdr_bridge::SkywaveBridge::global().and_then(|b| b.nvis_freq_khz()),
        );
        if applied > 0 {
            tracing::info!(
                peers = applied,
                "skywave: {applied} peer(s) declared radio-only — their frames ride the carrier \
                 and no direct check may move them back"
            );
        }
    }

    let carrier = build_carrier(&nc);

    let ldpc_enabled = std::env::var("GHOST_LDPC_FEC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let _ldpc_codec = Arc::new(LdpcCodec::new());
    if ldpc_enabled {
        tracing::info!(
            "LDPC Forward Error Correction (1024-bit IRA) active for long-stream encoding"
        );
    }

    bootstrap::spawn_seed_bootstrap_task(
        Arc::clone(&nc),
        Arc::clone(&pending_hs),
        Arc::clone(&addrs),
    );

    let sf_socket = Arc::clone(&nc.socket);
    let sf_sessions = Arc::clone(&nc.sessions);
    let sf_addrs = Arc::clone(&addrs);
    let sf_buffer = Arc::clone(&bundle_buffer);
    let _sf_handle = spawn_store_forward_task(sf_socket, sf_sessions, sf_addrs, sf_buffer);

    let tle_distributor = Arc::new(net::security::TleDistributor::new());
    let tle_dist_task = Arc::clone(&tle_distributor);
    let tle_addrs = Arc::clone(&addrs);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if tle_dist_task.should_gossip() {
                let gossip_tles = tle_dist_task.build_gossip_message(5);
                if !gossip_tles.is_empty() {
                    tracing::info!(
                        "Gossiping {} orbital TLE records across {} known peers",
                        gossip_tles.len(),
                        tle_addrs.len()
                    );
                }
                tle_dist_task.mark_gossiped();
            }
        }
    });

    let metrics_port: u16 = control_port_from_env();
    let metrics_enabled = std::env::var("GHOST_METRICS_ENABLED")
        .map(|v| v != "0" && v.to_lowercase() != "false")
        .unwrap_or(true);

    let consumer_connected = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let consumer_mode = Arc::new(parking_lot::RwLock::new(
        std::env::var("GHOST_MODE").unwrap_or_else(|_| "public".to_string()),
    ));
    let consumer_pin = Arc::new(parking_lot::RwLock::new(
        std::env::var("GHOST_PIN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
    ));
    let consumer_config = consumer_config_path();
    let consumer_settings = Arc::new(parking_lot::RwLock::new(
        load_consumer_settings(&consumer_config).unwrap_or_else(|| {
            ConsumerSettings::with_mode(std::env::var("GHOST_EGRESS_MODE").ok().as_deref())
        }),
    ));
    let _gui_active = suppress_browser;

    let mesh_port = nc
        .socket
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(metrics_port);
    let lan_host = format!("{}:{}", detect_lan_ip(), mesh_port);
    let pair_uri = format!(
        "ggn://pair?nid={fp}&fp={fp}&host={host}",
        fp = nc.fingerprint(),
        host = lan_host
    );
    vantablack::ghost::net::mesh::set_local_node_offer(
        mesh_port,
        our_offer_text.read().ok().map(|s| s.clone()),
    );

    let scan_interval_secs = Arc::new(AtomicU32::new(60)); // Periodic LAN discovery sweep every 60s
    let scan_notify = Arc::new(tokio::sync::Notify::new());

    bootstrap::spawn_tier1_bootstrap_task(
        Arc::clone(&nc),
        Arc::clone(&addrs),
        Arc::clone(&pending_hs),
        Arc::clone(&nat_puncher),
        Arc::clone(&fallback_routes),
        Arc::clone(&known_relays),
        Arc::clone(&known_descriptors),
        Arc::clone(&our_offer_text),
        mesh_port,
        relay_enabled,
        is_exit_node,
        vpn_hub_active,
    );

    bootstrap::spawn_lan_sweep_task(
        Arc::clone(&nc),
        Arc::clone(&pending_hs),
        Arc::clone(&addrs),
        Arc::clone(&scan_notify),
        Arc::clone(&scan_interval_secs),
        mesh_port,
    );

    let qel_state = Arc::new(parking_lot::RwLock::new(
        vantablack::ghost::layers::l10_qel::QelAnchorState::Unprobed,
    ));
    let qel_last_route: Arc<
        parking_lot::RwLock<Option<vantablack::ghost::layers::l10_qel::QuantumRouteResult>>,
    > = Arc::new(parking_lot::RwLock::new(None));
    let qel_ctrl = Arc::new(QuantumAnchorController::from_env());
    if quantum_enabled {
        tracing::info!(
            backend = qel_ctrl.backend_name(),
            "qel: quantum entropy anchor enabled"
        );
        let st = qel_ctrl.probe().await;
        *qel_state.write() = st;
        let _ = l10_qel::install_global_controller(Arc::clone(&qel_ctrl));
    }

    if metrics_enabled {
        control::spawn_control_center(
            metrics_port,
            Arc::clone(&nc),
            Arc::clone(&addrs),
            Arc::clone(&consumer_connected),
            Arc::clone(&consumer_mode),
            Arc::clone(&consumer_pin),
            Arc::clone(&consumer_settings),
            consumer_config.clone(),
            lan_host.clone(),
            pair_uri.clone(),
            socks,
            socks_port,
            vpn_mode.clone(),
            Arc::clone(&carrier),
            Arc::clone(&pending_hs),
            Arc::clone(&scan_notify),
            Arc::clone(&scan_interval_secs),
            Arc::clone(&qel_state),
            Arc::clone(&qel_last_route),
        );
    }
    #[cfg(all(feature = "tray", not(feature = "webview")))]
    tray::run_tray(Arc::clone(&nc));

    if socks {
        socks::spawn_socks5_server(
            socks_port,
            Arc::clone(&nc),
            Arc::clone(&addrs),
            Arc::clone(&sess_chan),
            Arc::clone(&rx_state_map),
            Arc::clone(&connect_acks),
            Arc::clone(&default_exit),
            Arc::clone(&shard_router),
            Arc::clone(&consumer_settings),
            Arc::clone(&fallback_routes),
            Arc::clone(&carrier),
            turn_path.clone(),
            single_hop_policy,
        );
    }

    {
        let nc = Arc::clone(&nc);
        let offers = Arc::clone(&our_offer_text);
        let router = Arc::clone(&shard_router);
        let nat_p = Arc::clone(&nat_puncher);
        let ledger = Arc::clone(&tft);
        let governor = Arc::clone(&transit_governor);
        let relay_role = relay_role.clone();
        let advertises_relay = relay_role.is_some();
        let addrs = Arc::clone(&addrs);
        let pending_hs = Arc::clone(&pending_hs);
        let known_relays_tx = Arc::clone(&known_relays);
        let known_descriptors_tx = Arc::clone(&known_descriptors);
        let fb_tx = Arc::clone(&fallback_routes);
        let exits_tx = Arc::clone(&trusted_exits);
        tokio::spawn(async move {
            let beacon_sock = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Beacon socket: {e}");
                    return;
                }
            };
            let mc_addr: SocketAddr = format!("{}:{}", BEACON_MULTICAST_ADDR, BEACON_PORT)
                .parse()
                .expect("Invalid beacon address");
            let zk_enabled = std::env::var("GHOST_ZK_DISCOVERY")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let mut last_forwarded: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();
            let mut bootstrap_counter: u32 = 0;
            loop {
                bootstrap_counter = bootstrap_counter.wrapping_add(1);
                if bootstrap_counter.is_multiple_of(3) {
                    let nc2 = Arc::clone(&nc);
                    let addrs2 = Arc::clone(&addrs);
                    let pending2 = Arc::clone(&pending_hs);
                    let np2 = Arc::clone(&nat_p);
                    let fb2 = Arc::clone(&fb_tx);
                    let kr2 = Arc::clone(&known_relays_tx);
                    let kd2 = Arc::clone(&known_descriptors_tx);
                    let offers2 = Arc::clone(&offers);
                    let port2 = mesh_port;
                    tokio::spawn(async move {
                        if let Ok(rz_url) = std::env::var("GHOST_RENDEZVOUS_URL") {
                            let rz_url = rz_url.trim().to_string();
                            if !rz_url.is_empty() {
                                blind_rendezvous_sync(
                                    &rz_url,
                                    &nc2,
                                    &addrs2,
                                    &pending2,
                                    &np2,
                                    &fb2,
                                    &kr2,
                                    &kd2,
                                    port2,
                                    advertises_relay,
                                    is_exit_node,
                                    vpn_hub_active,
                                    &offers2,
                                )
                                .await;
                                return;
                            }
                        }
                        let peers = http_bootstrap(port2, Some(&nc2.fingerprint())).await;
                        for addr in peers {
                            let already_connected = addrs2
                                .iter()
                                .any(|e| *e.value() == addr || e.value().ip() == addr.ip());
                            if already_connected {
                                continue;
                            }
                            initiate_handshake(&nc2, &nc2.socket, addr, &pending2).await;
                        }
                    });
                }
                sync_peer_topology_telemetry(
                    &addrs,
                    &nat_p,
                    &fb_tx,
                    &known_descriptors_tx,
                    &exits_tx,
                );
                if bootstrap_counter.is_multiple_of(6) {
                    persist_peer_cache_v2(&known_descriptors_tx);
                }
                let secs = nc.keepalive_interval_secs.load(Ordering::Relaxed);
                let interval = Duration::from_secs(secs.clamp(1, 300));

                let connected = nat_p.local_cache();
                for (fp, _addr) in &connected {
                    if let Some(rtt) = nat_p.selected_rtt(fp) {
                        router.record_success(fp, rtt.as_micros() as f64);
                    }
                    let (forwarded_for_them, _, _, _) = ledger.peer_stats(fp);
                    let previous = last_forwarded
                        .insert(fp.clone(), forwarded_for_them)
                        .unwrap_or(forwarded_for_them);
                    let delta = forwarded_for_them.saturating_sub(previous);
                    if delta > 0 {
                        router.record_delivery(fp, delta, interval);
                    }
                }
                let relay_addrs: Vec<SocketAddr> =
                    known_relays_tx.iter().map(|e| *e.value()).collect();
                if !relay_addrs.is_empty() {
                    let n = nat_p.send_relay_keepalives(&nc.socket, &relay_addrs).await;
                    tracing::debug!(relays = n, "NAT: relay pinholes refreshed on mesh socket");
                }

                // Per-peer shaping: every peer is shaped from its own measured
                // path, so one slow link cannot throttle the whole node.
                let mut samples: Vec<(String, Vec<f64>)> = Vec::with_capacity(connected.len());
                for (fp, _addr) in &connected {
                    let rate = router.path_rate_bps(fp);
                    if rate > 0.0 {
                        samples.push((fp.clone(), vec![rate]));
                    }
                }
                let refs: Vec<(&str, &[f64])> = samples
                    .iter()
                    .map(|(fp, rates)| (fp.as_str(), rates.as_slice()))
                    .collect();
                let shaped = governor.apply_peers(&refs);
                // Hand each peer its own share to the enforcement side, so the
                // relay's `try_consume_transit_for` limits the peer that is
                // actually over its rate instead of the whole node.
                for (fp, rate_bps) in &shaped {
                    nc.flow_controller.set_peer_rate_bps(fp, *rate_bps);
                }
                // The node-wide bucket is the operator ceiling, never the
                // weakest path: it caps the aggregate, it does not shape a peer.
                nc.flow_controller
                    .set_transit_rate_bps(governor.ceiling_bps());
                tracing::debug!(
                    ceiling_bps = governor.ceiling_bps(),
                    shaped_peers = shaped.len(),
                    connected_peers = connected.len(),
                    "Transit shaper retuned per peer from measured path capacity"
                );

                {
                    let me = nc.fingerprint();
                    let now = unix_now_secs();
                    let mut plan = nc.contact_plan.write().await;
                    for (fp, _addr) in &connected {
                        let Some(rtt) = nat_p.selected_rtt(fp) else {
                            continue;
                        };
                        plan.observe_link(
                            &me,
                            fp,
                            rtt,
                            now,
                            ICE_CONTACT_WINDOW_SECS,
                            router.path_rate_bps(fp),
                        );
                    }
                }

                if nc.beacon_enabled.load(Ordering::Relaxed) {
                    let offer_text = offers.read().ok().map(|g| g.clone());
                    let pq_commitment = nc.identity.pq_commitment();
                    let zk_proof = if zk_enabled {
                        match psk.as_ref() {
                            Some(psk) => Some(ZkAuthenticator::create_proof(
                                &nc.identity.public_key_bytes(),
                                psk,
                            )),
                            None => {
                                static WARNED: std::sync::Once = std::sync::Once::new();
                                WARNED.call_once(|| {
                                    tracing::warn!(
                                        "GHOST_ZK_DISCOVERY=1 without GHOST_PSK: no membership proof can be attached, and peers that require one will drop this node"
                                    );
                                });
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let mut beacon = build_beacon_packet(
                        &nc.identity.public_key_bytes(),
                        |d| nc.identity.sign(d).to_bytes(),
                        zk_proof,
                        offer_text.as_deref(),
                        advertises_relay,
                        Some(&pq_commitment),
                        Some(mesh_port),
                    );
                    let our_ip = nc
                        .socket
                        .local_addr()
                        .ok()
                        .map(|a| a.ip())
                        .filter(|ip| !ip.is_unspecified());
                    if let Some(ip) = our_ip {
                        if let Some((section, _region, _epoch)) =
                            super::experimental::local_observation(
                                addrs.len(),
                                nc.sessions.len(),
                                super::beacon::unix_now_secs() as u64,
                                ip,
                            )
                        {
                            push_beacon_section(
                                &mut beacon,
                                super::experimental::BEACON_SECTION_CDEF,
                                &section,
                            );
                        }
                    }
                    if let Err(e) = beacon_sock.send_to(&beacon, mc_addr).await {
                        tracing::debug!("Beacon send error: {e}");
                    }
                }

                // Always gossip known peers via PEX regardless of UDP multicast beacon setting
                let peer_fps: Vec<String> = addrs.iter().map(|e| e.key().clone()).collect();
                for dest_fp in peer_fps {
                    send_pex(&nc, &nc.socket, &dest_fp, &addrs, &known_descriptors_tx).await;
                }
                sleep(interval).await;
            }
        });
    }

    {
        let nc = Arc::clone(&nc);
        let pending = Arc::clone(&pending_hs);
        let peers = Arc::clone(&addrs);
        let carrier_pins = Arc::clone(&carrier);
        let rl = Arc::clone(&revocation_list);
        let nat_p = Arc::clone(&nat_puncher);
        let router = Arc::clone(&shard_router);
        let relay_role = relay_role.clone();
        let routes = Arc::clone(&fallback_routes);
        let known_relays = Arc::clone(&known_relays);
        let pinned_peers = Arc::clone(&skywave_only);
        tokio::spawn(async move {
            let zk_required = std::env::var("GHOST_ZK_DISCOVERY")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if zk_required && psk.is_none() {
                tracing::error!(
                    "GHOST_ZK_DISCOVERY=1 without GHOST_PSK: no beacon can carry a verifiable membership proof, so discovery will accept nothing — set GHOST_PSK or unset GHOST_ZK_DISCOVERY"
                );
            }
            let listen_sock = match (|| -> std::io::Result<UdpSocket> {
                let s2 = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                let _ = s2.set_reuse_address(true);
                let sa: std::net::SocketAddr = format!("0.0.0.0:{}", BEACON_PORT).parse().unwrap();
                s2.bind(&sa.into())?;
                s2.set_nonblocking(true)?;
                let std_sock: std::net::UdpSocket = s2.into();
                UdpSocket::from_std(std_sock)
            })() {
                Ok(s) => {
                    let _ = s.join_multicast_v4(
                        std::net::Ipv4Addr::new(239, 255, 0, 1),
                        std::net::Ipv4Addr::UNSPECIFIED,
                    );
                    s
                }
                Err(e) => {
                    tracing::error!("Beacon listener: {e}");
                    return;
                }
            };
            let mut buf = vec![0u8; 1472];
            let local_fp = nc.fingerprint();
            while nc.running.load(Ordering::Relaxed) {
                if let Ok((amt, src)) = listen_sock.recv_from(&mut buf).await {
                    if amt < 112 {
                        continue;
                    }
                    if &buf[..16] != BEACON_PREFIX {
                        continue;
                    }
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&buf[16..48]);
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&buf[48..112]);
                    if !l0_identity::verify_peer_signature(&pk, &buf[16..48], &sig) {
                        tracing::warn!(peer = %src, "Beacon signature invalid — dropped");
                        continue;
                    }

                    let mut advertises_relay = false;
                    let mut advertised_port: Option<u16> = None;
                    let beacon_fp = hex::encode(&pk[..8]);
                    let peer_offer = match parse_beacon_sections(&buf, amt) {
                        Some(sections) => {
                            advertises_relay = sections.relay_capable;
                            advertised_port = sections.mesh_port;
                            if let Some(commitment) = sections.pq_commitment {
                                carrier_pins.pin_commitment(&beacon_fp, *commitment);
                            }
                            match sections.zk {
                                Some((context, proof))
                                    if !ZkAuthenticator::verify_proof(
                                        &pk,
                                        psk.as_ref(),
                                        context,
                                        proof,
                                    ) =>
                                {
                                    tracing::warn!(peer = %src, "Beacon membership proof failed — dropped");
                                    continue;
                                }
                                Some(_) => {}
                                None if zk_required => {
                                    tracing::warn!(peer = %src, "Beacon rejected — GHOST_ZK_DISCOVERY requires a membership proof");
                                    continue;
                                }
                                None => {}
                            }
                            sections.ice_offer.map(str::to_string)
                        }
                        None => {
                            if zk_required {
                                tracing::warn!(peer = %src, "Beacon rejected — GHOST_ZK_DISCOVERY requires a membership proof");
                                continue;
                            }
                            None
                        }
                    };
                    if beacon_fp == local_fp {
                        continue;
                    }
                    let peer_mesh_addr = advertised_port
                        .filter(|&p| p != 0)
                        .map(|p| SocketAddr::new(src.ip(), p))
                        .unwrap_or(src);
                    tracing::info!(peer = %peer_mesh_addr, fingerprint = %beacon_fp, "Discovered via beacon");

                    if let Ok(local_sa) = nc.local_addr.parse::<SocketAddr>() {
                        nat_p.register_peer(&beacon_fp, peer_mesh_addr, local_sa);
                    }

                    if advertises_relay {
                        known_relays.insert(beacon_fp.clone(), peer_mesh_addr);
                        routes.record_relay(&beacon_fp, peer_mesh_addr);
                        let relay_count = known_relays.len();
                        vantablack::ghost::net::mesh::update_wan_telemetry(|snap| {
                            snap.relay_count = relay_count;
                        });
                        tracing::debug!(relay = %beacon_fp, addr = %peer_mesh_addr, "DERP: peer advertises relay capability");
                    }
                    if let Some(relay) = relay_role.as_ref() {
                        if advertises_relay {
                            relay.add_relay_candidate(&beacon_fp, peer_mesh_addr);
                        }
                        relay.authorize(&beacon_fp, peer_mesh_addr);
                    }

                    if let Some(offer_text) = peer_offer {
                        match vantablack::ghost::net::ice::IceOffer::decode(&offer_text) {
                            Ok(offer) => {
                                let peer_turn = offer
                                    .candidates
                                    .iter()
                                    .find(|c| {
                                        c.ctype == vantablack::ghost::net::ice::CandidateType::Relay
                                    })
                                    .map(|c| c.addr);
                                nat_p.set_ice_offer(&beacon_fp, offer);
                                if !nat_p.is_connected(&beacon_fp) {
                                    let np = Arc::clone(&nat_p);
                                    let sock = Arc::clone(&nc.socket);
                                    let fp = beacon_fp.clone();
                                    let node = Arc::clone(&nc);
                                    let me = local_fp.clone();
                                    let r = Arc::clone(&router);
                                    let routes = Arc::clone(&routes);
                                    let peers_ice = Arc::clone(&peers);
                                    let pending_ice = Arc::clone(&pending);
                                    #[cfg(feature = "reality-front")]
                                    let peer_front = peer_mesh_addr;
                                    let relay_candidates: Vec<(String, SocketAddr)> = known_relays
                                        .iter()
                                        .map(|e| (e.key().clone(), *e.value()))
                                        .collect();
                                    let turn_relayed = peer_turn;
                                    let pinned = Arc::clone(&pinned_peers);
                                    tokio::spawn(async move {
                                        if pinned.contains(&fp) {
                                            tracing::debug!(
                                                peer = %fp,
                                                "ICE: peer is pinned to the skywave carrier — \
                                                 direct checks skipped"
                                            );
                                            return;
                                        }
                                        if np.punch_hole(&sock, &fp).await {
                                            tracing::info!(peer = %fp, "ICE: direct path established");
                                            routes.clear(&fp);
                                            if let Some(nominated_sa) = np.nominated_addr(&fp) {
                                                peers_ice.insert(fp.clone(), nominated_sa);
                                                if !node.sessions.contains_key(&fp)
                                                    && pending_ice.len() < MAX_PENDING_HANDSHAKES
                                                {
                                                    initiate_handshake(
                                                        &node,
                                                        &node.socket,
                                                        nominated_sa,
                                                        &pending_ice,
                                                    )
                                                    .await;
                                                    tracing::info!(
                                                        peer = %fp,
                                                        addr = %nominated_sa,
                                                        "ICE: handshake initiated on nominated path"
                                                    );
                                                }
                                            }
                                            if let Some(rtt) = np.selected_rtt(&fp) {
                                                vantablack::ghost::v2::chronos::observe_outer_rtt(
                                                    rtt,
                                                );
                                                node.contact_plan.write().await.observe_link(
                                                    &me,
                                                    &fp,
                                                    rtt,
                                                    unix_now_secs(),
                                                    ICE_CONTACT_WINDOW_SECS,
                                                    0.0,
                                                );
                                                tracing::debug!(
                                                    peer = %fp,
                                                    rtt_ms = rtt.as_millis(),
                                                    "CGR: direct contact registered from measured RTT"
                                                );
                                            }
                                        } else {
                                            r.record_loss(&fp);
                                            #[cfg(feature = "reality-front")]
                                            if super::reality_front::try_dial(peer_front) {
                                                tracing::info!(
                                                    peer = %fp,
                                                    front = %SocketAddr::new(peer_front.ip(), super::reality_front::dial_port()),
                                                    "ICE: no direct UDP path — dialing the peer's REALITY front"
                                                );
                                            }
                                            #[cfg(feature = "quic")]
                                            if super::masque::try_dial(&node, peer_mesh_addr) {
                                                tracing::info!(
                                                    peer = %fp,
                                                    masque = %SocketAddr::new(peer_mesh_addr.ip(), super::masque::dial_port()),
                                                    "ICE: no direct UDP path — dialing the peer's MASQUE endpoint"
                                                );
                                            }
                                            let chosen = fallback::choose_fallback_with_skywave(
                                                &me,
                                                &fp,
                                                &relay_candidates,
                                                turn_relayed,
                                                net::sdr_bridge::SkywaveBridge::global()
                                                    .and_then(|b| b.nvis_freq_khz()),
                                            );
                                            match chosen {
                                                Some(path) => {
                                                    if routes.set(&fp, path.clone()) {
                                                        tracing::warn!(
                                                            peer = %fp,
                                                            path = %path.label(),
                                                            "ICE: no direct path — every candidate pair failed; \
                                                             falling back to a relay"
                                                        );
                                                    } else {
                                                        tracing::warn!(
                                                            peer = %fp,
                                                            "ICE: peer advertises a TURN relay but this node \
                                                             holds no allocation (GHOST_TURN_*) — unreachable"
                                                        );
                                                    }
                                                }
                                                None => {
                                                    routes.clear(&fp);
                                                    tracing::warn!(
                                                        peer = %fp,
                                                        "ICE: no direct path and no relay available \
                                                         (no mesh relay advertises capability and no TURN \
                                                         allocation is configured) — this peer is unreachable"
                                                    );
                                                }
                                            }
                                        }
                                    });
                                }
                            }
                            Err(e) => tracing::warn!(
                                peer = %src,
                                "Beacon carried an invalid ICE offer: {e}"
                            ),
                        }
                    }

                    if rl.reject_handshake(&beacon_fp) {
                        tracing::warn!(peer = %src, fingerprint = %beacon_fp, "Discovered peer is revoked, ignoring");
                        continue;
                    }

                    if !peers.contains_key(&beacon_fp) {
                        if std::env::var("GHOST_BEACON")
                            .is_ok_and(|v| v.eq_ignore_ascii_case("off") || v == "0")
                        {
                            continue;
                        }
                        if pending.len() >= MAX_PENDING_HANDSHAKES {
                            tracing::warn!("Pending-handshake table full — auto-handshake skipped");
                            continue;
                        }
                        initiate_handshake(&nc, &nc.socket, peer_mesh_addr, &pending).await;
                        tracing::info!(target = %peer_mesh_addr, fingerprint = %beacon_fp, "Auto-handshake sent");
                    }
                }
            }
        });
    }

    #[cfg(feature = "vpn")]
    let vpn_rx: Option<VpnMode> = vpn_mode.as_ref().map(|m| match m {
        VpnMode::Hub(h) => VpnMode::Hub(Arc::clone(h)),
        VpnMode::Client(c, t) => VpnMode::Client(Arc::clone(c), Arc::clone(t)),
    });
    #[cfg(not(feature = "vpn"))]
    let vpn_rx: Option<VpnMode> = None;
    let rx = Arc::new(RxContext {
        node: Arc::clone(&nc),
        peers: Arc::clone(&addrs),
        spool: Arc::clone(&spool),
        pending_hs: Arc::clone(&pending_hs),
        revocation_list: Arc::clone(&revocation_list),
        reputation: Arc::clone(&reputation_matrix),
        vpn: vpn_rx,
        exit_tunnels: Arc::clone(&exit_tunnels),
        sessions_rx: Arc::clone(&sess_chan),
        rx_state_map: Arc::clone(&rx_state_map),
        connect_acks: Arc::clone(&connect_acks),
        connect_ok_ctrs: Arc::clone(&connect_ok_ctrs),
        trusted_exits: Arc::clone(&trusted_exits),
        psk,
        tft: Arc::clone(&tft),
        rotator: exit_rotator.clone(),
        relay_role: relay_role.clone(),
        fallback: Some(Arc::clone(&fallback_routes)),
        dispatcher: Arc::new(net::dispatcher::LocklessDispatcher::new(4, 1024)),
        socket: nc.socket.clone(),
        connected: Arc::clone(&consumer_connected),
        nat_puncher: Some(Arc::clone(&nat_puncher)),
        known_descriptors: Some(Arc::clone(&known_descriptors)),
    });
    #[cfg(feature = "reality-front")]
    {
        let _front_listener = super::reality_front::spawn();
        if let Some(mut inbound) = front_inbound {
            let rx_front = Arc::clone(&rx);
            tokio::spawn(async move {
                while let Some((frame, src)) = inbound.recv().await {
                    rx_front.ingest(&frame, src).await;
                }
            });
        }
    }
    #[cfg(feature = "quic")]
    {
        let (tx, mut inbound) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
        super::masque::install_ingress(tx.clone());
        if super::masque::spawn(Arc::clone(&nc), tx).is_some() {
            let rx_masque = Arc::clone(&rx);
            tokio::spawn(async move {
                while let Some((frame, src)) = inbound.recv().await {
                    rx_masque.ingest(&frame, src).await;
                }
            });
        }
    }
    {
        let _tunnel = super::tunnel::spawn(Arc::clone(&nc), Arc::clone(&addrs));
    }
    {
        let _dtn = super::dtn::spawn_flush_loop(
            Arc::clone(&nc),
            Arc::clone(&addrs),
            std::time::Duration::from_secs(5),
        );
    }
    maintenance::spawn_threat_feed_task();
    {
        let (tx, mut inbound) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
        if super::bonding::spawn(tx).is_some() {
            let rx_bond = Arc::clone(&rx);
            tokio::spawn(async move {
                while let Some((frame, src)) = inbound.recv().await {
                    rx_bond.ingest(&frame, src).await;
                }
            });
        }
    }
    {
        let nc_bye = Arc::clone(&nc);
        let addrs_bye = Arc::clone(&addrs);
        let _fb_bye = Arc::clone(&fallback_routes);
        #[cfg(feature = "vpn")]
        let _vpn_bye: Option<VpnMode> = vpn_mode.as_ref().map(|m| match m {
            VpnMode::Hub(h) => VpnMode::Hub(Arc::clone(h)),
            VpnMode::Client(c, t) => VpnMode::Client(Arc::clone(c), Arc::clone(t)),
        });
        #[cfg(not(feature = "vpn"))]
        let _vpn_bye: Option<VpnMode> = None;
        tokio::spawn(async move {
            let running_poll = async {
                while nc_bye.running.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Ctrl+C received — broadcasting GHOST_BYE before shutdown");
                    nc_bye.running.store(false, Ordering::Relaxed);
                    broadcast_goodbye(&nc_bye, &addrs_bye);
                    std::process::exit(0);
                }
                _ = running_poll => {
                    tracing::info!("Node stopping — broadcasting GHOST_BYE to mesh peers");
                    broadcast_goodbye(&nc_bye, &addrs_bye);
                }
            }
        });
    }
    {
        let rx = Arc::clone(&rx);
        let stun_tx = stun_tx.clone();
        let pending_hs_stun = Arc::clone(&pending_hs);
        tokio::spawn(async move {
            let sock = Arc::clone(&rx.socket);
            let mut buf = vec![0u8; GTF_BULK_SIZE + 64];
            while rx.node.running.load(Ordering::Relaxed) {
                if let Ok((amt, src)) = sock.recv_from(&mut buf).await {
                    if vantablack::ghost::net::stun::is_stun_packet(&buf[..amt]) {
                        if !wan_rate_limiter().allow(
                            src.ip(),
                            pending_hs_stun.len(),
                            MAX_PENDING_HANDSHAKES,
                        ) {
                            continue;
                        }
                        let _ = stun_tx.send((buf[..amt].to_vec(), src));
                        continue;
                    }
                    rx.ingest(&buf[..amt], src).await;
                }
            }
        });
    }

    {
        let nc_stun_resp = Arc::clone(&nc);
        let np_resp = Arc::clone(&nat_puncher);
        let mut stun_rx = stun_tx.subscribe();
        tokio::spawn(async move {
            while nc_stun_resp.running.load(Ordering::Relaxed) {
                match stun_rx.recv().await {
                    Ok((pkt, from)) => {
                        np_resp
                            .try_respond_inbound_stun(&nc_stun_resp.socket, &pkt, from)
                            .await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    {
        let nc_stun = Arc::clone(&nc);
        let stun_tx_probe = stun_tx.clone();
        let nat_p_probe = Arc::clone(&nat_puncher);
        let offer_text_probe = Arc::clone(&our_offer_text);
        let mut offer_agent_candidates = offer_agent.local_candidates().to_vec();
        let host_cand = host_candidate;
        let upnp_mapped = upnp_public.is_some();
        tokio::spawn(async move {
            let pool = vantablack::ghost::net::mesh::resolve_stun_pool(
                Duration::from_secs(2),
                host_cand.is_ipv4(),
            )
            .await;
            if pool.is_empty() {
                if let Some(pub_addr) = upnp_public {
                    let nt = vantablack::ghost::net::mesh::classify_nat_type(
                        Some(host_cand),
                        &[pub_addr],
                    );
                    nat_p_probe.set_nat_type(nt);
                    vantablack::ghost::net::mesh::update_wan_telemetry(|snap| {
                        snap.public_addr = Some(pub_addr);
                        snap.nat_type = nt;
                        snap.upnp_mapped = true;
                    });
                }
                return;
            }
            let mut reflexive_samples = Vec::new();
            let mut first_server = None;
            let mut probe_agent = vantablack::ghost::net::ice::IceAgent::new(
                vantablack::ghost::net::ice::IceRole::Controlling,
            );
            for server in pool.iter().copied().take(2) {
                let mut rx = stun_tx_probe.subscribe();
                match probe_agent
                    .gather_reflexive_mux(&nc_stun.socket, server, Duration::from_secs(2), &mut rx)
                    .await
                {
                    Ok(c) => {
                        if first_server.is_none() {
                            first_server = Some(server);
                        }
                        reflexive_samples.push(c.addr);
                        if !offer_agent_candidates.iter().any(|e| e.addr == c.addr) {
                            offer_agent_candidates.push(c);
                        }
                    }
                    Err(e) => {
                        tracing::debug!(server = %server, "STUN: reflexive probe failed: {e}");
                    }
                }
            }
            if !reflexive_samples.is_empty() {
                let pub_addr = reflexive_samples[0];
                let nt = vantablack::ghost::net::mesh::classify_nat_type(
                    Some(host_cand),
                    &reflexive_samples,
                );
                nat_p_probe.set_public_addr(pub_addr);
                nat_p_probe.set_nat_type(nt);
                let updated = vantablack::ghost::net::ice::IceOffer::new(
                    nat_p_probe.local_credentials().clone(),
                    offer_agent_candidates,
                    true,
                );
                let encoded_offer = updated.encode();
                if let Ok(mut w) = offer_text_probe.write() {
                    *w = encoded_offer.clone();
                }
                vantablack::ghost::net::mesh::set_local_node_offer(mesh_port, Some(encoded_offer));
                vantablack::ghost::net::mesh::update_wan_telemetry(|snap| {
                    snap.public_addr = Some(pub_addr);
                    snap.nat_type = nt;
                    snap.stun_server = first_server;
                    snap.upnp_mapped = upnp_mapped;
                });
                tracing::info!(
                    public = %pub_addr,
                    nat_type = %nt.as_str(),
                    "STUN: public address & NAT classification updated"
                );
            }
        });
    }

    maintenance::spawn_nat_keepalive_task(
        Arc::clone(&nc),
        Arc::clone(&nat_puncher),
        Arc::clone(&addrs),
        Arc::clone(&known_relays),
        Arc::clone(&fallback_routes),
    );

    {
        let rx = Arc::clone(&rx);
        let sky = Arc::clone(&skywave_bridge);
        tokio::spawn(async move {
            let air = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
            while rx.node.running.load(Ordering::Relaxed) {
                let frames = sky.try_rx();
                if frames.is_empty() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                for frame in frames {
                    rx.ingest(&frame, air).await;
                }
            }
        });
    }

    if let Some(mut ingress) = turn_rx.take() {
        let rx = Arc::clone(&rx);
        tokio::spawn(async move {
            while let Some((peer, frame)) = ingress.recv().await {
                rx.ingest(&frame, peer).await;
            }
            tracing::warn!("TURN: allocation closed, relayed datagrams will no longer arrive");
        });
    }

    spawn_carrier_tasks!(&carrier, &rx, &nc, &nat_puncher, &addrs);

    maintenance::spawn_peer_watchdog_task(
        Arc::clone(&nc),
        Arc::clone(&fallback_routes),
        Arc::clone(&nat_puncher),
    );

    #[cfg(feature = "vpn")]
    super::vpn_pumps::spawn_vpn_pumps(
        &nc,
        &addrs,
        &fallback_routes,
        &pending_hs,
        vpn_mode.as_ref(),
    );

    maintenance::spawn_retransmit_task(Arc::clone(&nc), Arc::clone(&addrs));

    maintenance::spawn_ratchet_task(
        Arc::clone(&nc),
        Arc::clone(&addrs),
        Arc::clone(&fallback_routes),
        Arc::clone(&qel_ctrl),
        quantum_enabled,
    );

    let _cover = spawn_cover_task(Arc::clone(&nc), Arc::clone(&addrs), relay_role.clone());

    maintenance::spawn_keepalive_task(
        Arc::clone(&nc),
        Arc::clone(&addrs),
        Arc::clone(&sess_chan),
        Arc::clone(&exit_tunnels),
    );

    maintenance::spawn_session_cleanup_task(
        Arc::clone(&nc),
        Arc::clone(&addrs),
        #[cfg(feature = "vpn")]
        vpn_mode.as_ref().cloned(),
    );

    maintenance::spawn_reputation_heartbeat(Arc::clone(&reputation_matrix));

    maintenance::spawn_tft_audit_task(Arc::clone(&tft), Arc::clone(&nc));

    super::repl::run_stdin_repl(super::repl::StdinReplCtx {
        nc,
        addrs,
        pending_hs,
        default_exit,
        trusted_exits,
        exit_rotator,
        fallback_routes,
        revocation_list,
        reputation_matrix,
        tft,
        shard_router,
        turn_path,
        carrier,
        verified_ring,
        ldpc_enabled,
        socks,
        #[cfg(feature = "vpn")]
        vpn_mode,
    })
    .await;
    Ok(())
}

fn init_logging() {
    let env_filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    #[cfg(feature = "webview")]
    {
        let configured = std::env::var("GHOST_LOG")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| vantablack::ghost::paths::data_file_string("ghost.log"));
        let file = if configured.eq_ignore_ascii_case("off") {
            None
        } else {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&configured)
                .ok()
                .map(|f| Arc::new(std::sync::Mutex::new(f)))
        };
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(TeeWriter { file })
            .init();
    }
    #[cfg(not(feature = "webview"))]
    {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    }
}

#[cfg(test)]
mod trusted_exit_tests {
    use super::resolve_trusted_exits;
    use std::collections::HashSet;

    fn set(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn public_mode_is_not_an_exit_node_by_default() {
        let (is_exit, allow) = resolve_trusted_exits("public", false, false, None);
        assert!(
            !is_exit,
            "public mode must not silently relay for strangers"
        );
        assert!(allow.is_empty(), "a non-exit node needs no allowlist");
    }

    #[test]
    fn a_private_mode_is_an_exit_node_with_an_open_allowlist() {
        for mode in ["ghost", "private", "", "  private  "] {
            let (is_exit, allow) = resolve_trusted_exits(mode, false, false, None);
            assert!(is_exit, "mode {mode:?} should be an exit node by default");
            assert_eq!(allow, set(&["any"]));
        }
    }

    #[test]
    fn the_public_mode_check_ignores_case_and_padding() {
        let (is_exit, _) = resolve_trusted_exits("  PUBLIC ", false, false, None);
        assert!(!is_exit);
    }

    #[test]
    fn an_explicit_switch_overrides_the_mode_default() {
        let (on, allow_on) = resolve_trusted_exits("public", true, false, None);
        assert!(on, "GHOST_EXIT=1 must turn relaying on even in public mode");
        assert_eq!(allow_on, set(&["any"]));

        let (off, allow_off) = resolve_trusted_exits("ghost", false, true, None);
        assert!(
            !off,
            "GHOST_EXIT=0 must turn relaying off even in private mode"
        );
        assert!(allow_off.is_empty());
    }

    #[test]
    fn off_wins_when_both_switches_are_set() {
        let (is_exit, _) = resolve_trusted_exits("ghost", true, true, None);
        assert!(!is_exit, "a contradictory config must fail closed");
    }

    #[test]
    fn an_allowlist_is_trimmed_and_drops_empty_entries() {
        let (is_exit, allow) = resolve_trusted_exits("public", true, false, Some("a, b ,,  c ,"));
        assert!(is_exit);
        assert_eq!(allow, set(&["a", "b", "c"]));
    }

    #[test]
    fn an_explicit_allowlist_is_never_replaced_with_any() {
        let (is_exit, allow) = resolve_trusted_exits("ghost", false, false, Some("peer-1"));
        assert!(is_exit);
        assert_eq!(allow, set(&["peer-1"]), "the operator's list must survive");
        assert!(!allow.contains("any"));
    }

    #[test]
    fn an_allowlist_survives_even_when_relaying_is_off() {
        let (is_exit, allow) = resolve_trusted_exits("ghost", false, true, Some("peer-1,peer-2"));
        assert!(!is_exit);
        assert_eq!(
            allow,
            set(&["peer-1", "peer-2"]),
            "the parsed list is returned even though relaying is disabled"
        );
    }

    #[test]
    fn an_empty_allowlist_string_is_treated_as_absent() {
        let (is_exit, allow) = resolve_trusted_exits("ghost", false, false, Some("  ,  ,"));
        assert!(is_exit);
        assert_eq!(allow, set(&["any"]));
    }
}
