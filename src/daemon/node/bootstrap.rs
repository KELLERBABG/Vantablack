use super::*;

pub(super) fn spawn_seed_bootstrap_task(
    nc: Arc<GhostNode>,
    pending_hs: PendingHandshakes,
    addrs: Arc<DashMap<String, SocketAddr>>,
) {
    let nc = Arc::clone(&nc);
    let pending_hs = Arc::clone(&pending_hs);
    let addrs_ref = Arc::clone(&addrs);
    tokio::spawn(async move {
        let mut seeds: Vec<SocketAddr> = Vec::new();
        if let Ok(seed_env) = std::env::var("GHOST_SEEDS") {
            for s in seed_env.split(',').map(|x| x.trim()) {
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    seeds.push(sa);
                } else {
                    // G13: a seed host name is resolved by the host resolver.
                    vantablack::ghost::v2::xray::note_direct_dns_query();
                    if let Ok(resolved) = tokio::net::lookup_host(s).await {
                        seeds.extend(resolved);
                    }
                }
            }
        }
        if let Ok(dns_seed) = std::env::var("GHOST_DNS_SEED") {
            let host_port = if dns_seed.contains(':') {
                dns_seed
            } else {
                format!("{}:2270", dns_seed)
            };
            vantablack::ghost::v2::xray::note_direct_dns_query();
            match tokio::net::lookup_host(&host_port).await {
                Ok(iter) => {
                    let count_before = seeds.len();
                    for sa in iter {
                        seeds.push(sa);
                    }
                    tracing::info!(
                        "DNS seed {} resolved {} peer address(es)",
                        host_port,
                        seeds.len().saturating_sub(count_before)
                    );
                }
                Err(e) => {
                    tracing::warn!("DNS seed lookup failed for {}: {}", host_port, e);
                }
            };
        }
        let data_dir = vantablack::ghost::paths::data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        let peers_cache = std::fs::canonicalize(&data_dir)
            .ok()
            .map(|base| (base.clone(), base.join("peers.cache")))
            .filter(|(base, p)| p.starts_with(base))
            .map(|(_, p)| p);
        if let Some(cache_str) = peers_cache
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
        {
            for line in cache_str
                .lines()
                .map(|l| l.trim().trim_start_matches('\u{feff}'))
            {
                if let Ok(sa) = line.parse::<SocketAddr>() {
                    if !seeds.contains(&sa) {
                        seeds.push(sa);
                    }
                }
            }
            tracing::info!("Loaded {} cached peer(s) from peers.cache", seeds.len());
        }
        for s in EMBEDDED_SEEDS {
            if let Ok(sa) = s.parse::<SocketAddr>() {
                if !seeds.contains(&sa) {
                    seeds.push(sa);
                }
            }
        }
        if !seeds.is_empty() {
            tracing::info!("Bootstrap peer targets: {:?}", seeds);
            for _ in 0..30 {
                if !nc.sessions.is_empty() {
                    tracing::info!("Bootstrap: session established via seed/cache");
                    break;
                }
                for t in &seeds {
                    if pending_hs.len() >= MAX_PENDING_HANDSHAKES {
                        continue;
                    }
                    initiate_handshake(&nc, &nc.socket, *t, &pending_hs).await;
                    tracing::info!(seed = %t, "Bootstrap handshake sent");
                }
                sleep(Duration::from_secs(5)).await;
            }
        }
        loop {
            sleep(Duration::from_secs(60)).await;
            if !addrs_ref.is_empty() {
                let mut peer_lines = Vec::new();
                for item in addrs_ref.iter() {
                    peer_lines.push(item.value().to_string());
                }
                peer_lines.sort();
                peer_lines.dedup();
                if let Some(ref cache_path) = peers_cache {
                    let _ = std::fs::write(cache_path, peer_lines.join("\n"));
                }
            }
        }
    });
}

pub(super) fn spawn_tier1_bootstrap_task(
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    pending_hs: PendingHandshakes,
    nat_puncher: Arc<vantablack::ghost::net::mesh::NatHolePuncher>,
    fallback_routes: Arc<Fallback>,
    known_relays: Arc<DashMap<String, SocketAddr>>,
    known_descriptors: Arc<DashMap<String, vantablack::ghost::net::discovery::PeerDescriptorV2>>,
    our_offer_text: Arc<std::sync::RwLock<String>>,
    mesh_port: u16,
    relay_enabled: bool,
    is_exit_node: bool,
    vpn_hub_active: bool,
) {
    let nc_boot = Arc::clone(&nc);
    let addrs_boot = Arc::clone(&addrs);
    let pending_boot = Arc::clone(&pending_hs);
    let np_boot = Arc::clone(&nat_puncher);
    let fb_boot = Arc::clone(&fallback_routes);
    let kr_boot = Arc::clone(&known_relays);
    let kd_boot = Arc::clone(&known_descriptors);
    let offer_boot = Arc::clone(&our_offer_text);
    let mesh_port_boot = mesh_port;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (v2_cached, legacy_addrs) = load_tier1_peer_cache();
        for desc in v2_cached {
            install_peer_descriptor_v2(
                &nc_boot,
                &nc_boot.socket,
                &addrs_boot,
                &pending_boot,
                Some(np_boot.as_ref()),
                Some(fb_boot.as_ref()),
                Some(kr_boot.as_ref()),
                Some(kd_boot.as_ref()),
                desc,
            )
            .await;
        }
        if std::env::var("GHOST_BEACON").is_ok_and(|v| v.eq_ignore_ascii_case("off") || v == "0") {
            return;
        }
        for peer_addr in legacy_addrs {
            initiate_handshake(&nc_boot, &nc_boot.socket, peer_addr, &pending_boot).await;
        }

        if let Ok(rz_url) = std::env::var("GHOST_RENDEZVOUS_URL") {
            let rz_url = rz_url.trim().to_string();
            if !rz_url.is_empty() {
                blind_rendezvous_sync(
                    &rz_url,
                    &nc_boot,
                    &addrs_boot,
                    &pending_boot,
                    &np_boot,
                    &fb_boot,
                    &kr_boot,
                    &kd_boot,
                    mesh_port_boot,
                    relay_enabled,
                    is_exit_node,
                    vpn_hub_active,
                    &offer_boot,
                )
                .await;
                return;
            }
        }

        let bootstrap_peers = http_bootstrap(mesh_port_boot, Some(&nc_boot.fingerprint())).await;
        for peer_addr in bootstrap_peers {
            initiate_handshake(&nc_boot, &nc_boot.socket, peer_addr, &pending_boot).await;
        }
    });
}

pub(super) fn spawn_lan_sweep_task(
    nc: Arc<GhostNode>,
    pending_hs: PendingHandshakes,
    addrs: Arc<DashMap<String, SocketAddr>>,
    scan_notify: Arc<tokio::sync::Notify>,
    scan_interval_secs: Arc<AtomicU32>,
    mesh_port: u16,
) {
    let nc_sweep = Arc::clone(&nc);
    let phs_sweep = Arc::clone(&pending_hs);
    let addrs_sweep = Arc::clone(&addrs);
    let scan_notify_sweep = Arc::clone(&scan_notify);
    let interval_atomic = Arc::clone(&scan_interval_secs);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        sweep_lan_subnet(&nc_sweep, &phs_sweep, &addrs_sweep, mesh_port).await;

        loop {
            let secs = interval_atomic.load(Ordering::Relaxed);
            let delay = if secs == 0 {
                Duration::from_secs(3600 * 24)
            } else {
                Duration::from_secs(secs as u64)
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {
                    let active_nodes = if nc_sweep.sessions.is_empty() { 1 } else { 1 + nc_sweep.sessions.len() };
                    if active_nodes >= 5 {
                        tracing::info!(
                            active_nodes,
                            "Private mesh quorum achieved (>= 5 nodes) - running autonomous local mesh"
                        );
                    } else {
                        tracing::info!(
                            active_nodes,
                            "Private mesh has {} nodes (need 5 for autonomous local quorum) - WAN mesh assisted mode active",
                            active_nodes
                        );
                    }
                    sweep_lan_subnet(&nc_sweep, &phs_sweep, &addrs_sweep, mesh_port).await;
                }
                _ = scan_notify_sweep.notified() => {
                    tracing::info!("Manual LAN discovery sweep triggered");
                    sweep_lan_subnet(&nc_sweep, &phs_sweep, &addrs_sweep, mesh_port).await;
                }
            }
        }
    });
}
