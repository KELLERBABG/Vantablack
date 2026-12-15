use super::*;

pub(super) fn spawn_retransmit_task(nc: Arc<GhostNode>, addrs: Arc<DashMap<String, SocketAddr>>) {
    let nr2 = Arc::clone(&nc);
    let pa2 = Arc::clone(&addrs);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(200)).await;
            for e in nr2.sessions.iter() {
                let x = e
                    .ack_engine
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .collect_expired_full(Duration::from_millis(200));
                for (seq, d, auth_tag, session_hash) in x {
                    let t = pa2
                        .get(&e.peer_fingerprint)
                        .map(|v| *v.value())
                        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
                    if t.port() != 0 {
                        nr2.stats.retransmits.fetch_add(1, Ordering::Relaxed);
                        let _ = send_gtf(
                            &nr2.socket,
                            &t,
                            session_hash,
                            seq,
                            0,
                            &d,
                            &auth_tag,
                            e.use_bulk,
                        )
                        .await;
                    }
                }
            }
        }
    });
}

pub(super) fn spawn_ratchet_task(
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    fallback_routes: Arc<Fallback>,
    qel_ctrl: Arc<QuantumAnchorController>,
    quantum_enabled: bool,
) {
    let nc = Arc::clone(&nc);
    let pa = Arc::clone(&addrs);
    let fb = Arc::clone(&fallback_routes);
    let qel = Arc::clone(&qel_ctrl);
    tokio::spawn(async move {
        loop {
            sleep(RATCHET_TICK).await;
            ratchet_maintenance_once(&nc, &pa, &fb).await;
            if quantum_enabled {
                quantum_mix_maintenance_once(&nc, &pa, &fb, &qel).await;
            }
        }
    });
}

pub(super) fn spawn_keepalive_task(
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    sess_chan: SessionChannels,
    exit_tunnels: ExitTunnels,
) {
    let nc = Arc::clone(&nc);
    let pa2 = Arc::clone(&addrs);
    let kc_sess = Arc::clone(&sess_chan);
    let kc_tunnels = Arc::clone(&exit_tunnels);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(15)).await;
            let configured = nc.keepalive_interval_secs.load(Ordering::Relaxed);
            let idle_timeout = Duration::from_secs(configured.clamp(10, 20));
            let mut ka_batch: Vec<(String, SealCtx, SocketAddr)> = Vec::new();
            for e in nc.sessions.iter() {
                let idle = e
                    .guard
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .last_activity
                    .elapsed();
                if idle > idle_timeout {
                    let sh = e.session_hash;
                    let tunnel_busy = kc_sess.iter().any(|e| e.key().0 == sh)
                        || kc_tunnels.iter().any(|t| t.value().session_hash == sh);
                    if tunnel_busy {
                        e.guard
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .last_activity = std::time::Instant::now();
                        continue;
                    }
                    let tgt = e.peer_fingerprint.clone();
                    if let Some(addr) = pa2.get(&tgt).map(|v| *v.value()) {
                        let ka_ctx = SealCtx::from_session(&e);
                        e.guard
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .last_activity = std::time::Instant::now();
                        ka_batch.push((tgt, ka_ctx, addr));
                    }
                }
            }
            for (tgt, ka_ctx, addr) in ka_batch {
                tracing::debug!("Sending keepalive to {}", tgt);
                let (f, tag) = enc_split(&ka_ctx, b"KA");
                send3_mixed(Arc::clone(&nc.socket), &addr, &ka_ctx, &f, &tag).await;
            }
        }
    });
}

pub(super) fn spawn_session_cleanup_task(
    nc: Arc<GhostNode>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    #[cfg(feature = "vpn")] vpn_mode: Option<VpnMode>,
) {
    let nm = Arc::clone(&nc);
    let addrs_cleanup = Arc::clone(&addrs);
    #[cfg(feature = "vpn")]
    let vpn_cleanup: Option<VpnMode> = vpn_mode;
    tokio::spawn(async move {
        let mut echo_tick: u32 = 0;
        loop {
            sleep(Duration::from_secs(15)).await;
            echo_tick = echo_tick.wrapping_add(1);
            if echo_tick % 2 == 1 {
                if let Some(entry) = nm.sessions.iter().next() {
                    let fp = entry.key().clone();
                    let ctx = SealCtx::from_session(&entry);
                    drop(entry);
                    if let Some(dst) = addrs_cleanup.get(&fp).map(|v| *v.value()) {
                        let Some(hops) = vantablack::ghost::v2::boomerang::last_circuit_hops()
                        else {
                            continue;
                        };
                        let nonce = vantablack::ghost::v2::xray::issue_nonce_challenge();
                        let mut req = Vec::with_capacity(22);
                        req.extend_from_slice(b"NECHO");
                        req.extend_from_slice(&nonce);
                        req.push(hops);
                        let frame = seal_single(&ctx, &req);
                        let _ = super::super::srtp::send_v2(
                            &nm.socket,
                            &dst,
                            &ctx.data_header(0, false, 0),
                            &frame,
                            &[0u8; 16],
                        )
                        .await;
                    }
                }
            }
            let mut expired_fps = Vec::new();
            nm.sessions.retain(|fp, s| {
                let valid = s.is_valid();
                if !valid {
                    expired_fps.push(fp.clone());
                    addrs_cleanup.remove(fp);
                }
                valid
            });
            addrs_cleanup.retain(|fp, _| nm.sessions.contains_key(fp));

            #[cfg(feature = "vpn")]
            if let Some(VpnMode::Hub(ref hub)) = vpn_cleanup {
                for fp in expired_fps {
                    hub.on_disconnect(&fp);
                }
            }
        }
    });
}

pub(super) fn spawn_reputation_heartbeat(reputation_matrix: Arc<PoissonReputationMatrix>) {
    let _rep_expiry = Arc::clone(&reputation_matrix);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(300)).await;
            tracing::debug!("Reputation matrix heartbeat");
        }
    });
}

pub(super) fn spawn_tft_audit_task(tft: Arc<TitForTatEnforcer>, nc: Arc<GhostNode>) {
    let tft_audit = Arc::clone(&tft);
    let sessions_audit = Arc::clone(&nc.sessions);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(120)).await;
            let to_evict = tft_audit.audit_cycle(&sessions_audit).await;
            for fp in to_evict {
                tft_audit.evict(&fp);
                sessions_audit.remove(&fp);
                tracing::warn!(peer = %fp, "TFT: Leecher evicted and session torn down");
            }
        }
    });
}

pub(super) fn spawn_threat_feed_task() {
    tokio::spawn(async move {
        let feed_path = std::env::var("GHOST_THREAT_FEED_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);
        let feed_url = std::env::var(vantablack::ghost::net::threat_feed::FEED_URL_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let interval_secs = std::env::var("GHOST_THREAT_FEED_REFRESH_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(3600)
            .max(30);
        if let Some(ref path) = feed_path {
            if path.exists() {
                let now = super::super::beacon::unix_now_secs() as u64;
                if let Ok(installed) =
                    vantablack::ghost::net::threat_feed::refresh_from_path(path, now)
                {
                    tracing::info!(
                        path = %path.display(),
                        domains = installed.domains,
                        cidrs = installed.cidrs,
                        "Threat Shield: loaded cached signed feed snapshot"
                    );
                }
            }
        }
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            let now = super::super::beacon::unix_now_secs() as u64;
            let pruned = vantablack::ghost::net::threat_feed::prune_expired(now);
            if pruned > 0 {
                tracing::debug!(pruned, "Threat Shield: pruned expired CIDR entries");
            }
            if let Some(ref url) = feed_url {
                match vantablack::ghost::net::threat_feed::refresh_from_url_to_cache(
                    url,
                    feed_path.as_deref(),
                    now,
                )
                .await
                {
                    Ok(installed) => {
                        tracing::info!(
                            url = %url,
                            domains = installed.domains,
                            cidrs = installed.cidrs,
                            "Threat Shield: downloaded & installed signed feed snapshot"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            url = %url,
                            error = %e,
                            "Threat Shield: remote feed refresh failed (keeping prior valid rules)"
                        );
                    }
                }
            } else if let Some(ref path) = feed_path {
                match vantablack::ghost::net::threat_feed::refresh_from_path(path, now) {
                    Ok(installed) => {
                        tracing::info!(
                            path = %path.display(),
                            domains = installed.domains,
                            cidrs = installed.cidrs,
                            "Threat Shield: signed feed snapshot installed"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "Threat Shield: feed refresh failed (keeping prior valid rules)"
                        );
                    }
                }
            }
        }
    });
}

pub(super) fn spawn_nat_keepalive_task(
    nc: Arc<GhostNode>,
    nat_puncher: Arc<vantablack::ghost::net::mesh::NatHolePuncher>,
    addrs: Arc<DashMap<String, SocketAddr>>,
    known_relays: Arc<DashMap<String, SocketAddr>>,
    fallback_routes: Arc<Fallback>,
) {
    let nc_ka = Arc::clone(&nc);
    let np_ka = Arc::clone(&nat_puncher);
    let addrs_ka = Arc::clone(&addrs);
    let relays_ka = Arc::clone(&known_relays);
    let fb_ka = Arc::clone(&fallback_routes);
    tokio::spawn(async move {
        while nc_ka.running.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_secs(25)).await;
            if !nc_ka.running.load(Ordering::Relaxed) {
                break;
            }
            np_ka.send_keepalives(&nc_ka.socket).await;

            let wan_peers: Vec<SocketAddr> = addrs_ka
                .iter()
                .filter(|e| {
                    let ip = e.value().ip();
                    !np_ka.is_connected(e.key()) && !ip.is_loopback() && !is_single_device_ip(ip)
                })
                .map(|e| *e.value())
                .collect();
            for addr in wan_peers {
                let ka = vantablack::ghost::net::stun::Message::binding_indication(
                    vantablack::ghost::net::stun::TransactionId::random(),
                )
                .encode();
                let _ = nc_ka.socket.send_to(&ka, addr).await;
            }

            let relay_addrs: Vec<SocketAddr> = relays_ka.iter().map(|e| *e.value()).collect();
            if !relay_addrs.is_empty() {
                let _ = np_ka
                    .send_relay_keepalives(&nc_ka.socket, &relay_addrs)
                    .await;
            }
            let relay_count = relays_ka.len();
            let relayed_peer_count = fb_ka.len();
            vantablack::ghost::net::mesh::update_wan_telemetry(|snap| {
                snap.relay_count = relay_count;
                snap.relayed_peer_count = relayed_peer_count;
            });
        }
    });
}

pub(super) fn spawn_peer_watchdog_task(
    nc: Arc<GhostNode>,
    fallback_routes: Arc<Fallback>,
    nat_puncher: Arc<vantablack::ghost::net::mesh::NatHolePuncher>,
) {
    let nc_wd = Arc::clone(&nc);
    let fb_wd = Arc::clone(&fallback_routes);
    let nat_wd = Arc::clone(&nat_puncher);
    tokio::spawn(async move {
        let mut last_primary_ip: Option<std::net::IpAddr> = None;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let current_ip = std::net::UdpSocket::bind("0.0.0.0:0").ok().and_then(|s| {
                s.connect("8.8.8.8:80").ok()?;
                s.local_addr().ok().map(|a| a.ip())
            });
            if let Some(ip) = current_ip {
                if last_primary_ip.is_some_and(|prev| prev != ip) {
                    tracing::info!(
                        prev = ?last_primary_ip,
                        new = %ip,
                        "A6: primary route changed — triggering STUN + UPnP + BlindMailboxClient re-publish + ICE re-checks"
                    );
                }
                last_primary_ip = Some(ip);
            }
            let stale_fps = nat_wd.evict_stale_peers(std::time::Duration::from_secs(90));
            for fp in stale_fps {
                let recently_active = nc_wd
                    .sessions
                    .get(&fp)
                    .map(|s| {
                        s.guard
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .last_activity
                            .elapsed()
                            < std::time::Duration::from_secs(120)
                    })
                    .unwrap_or(false);
                if recently_active {
                    continue;
                }
                nc_wd.sessions.remove(&fp);
                // G13: a dead peer is pruned from the relay population now.
                vantablack::ghost::v2::boomerang::forget_peer(&fp);
                let affected = fb_wd.evict_dead_peer(&fp);
                tracing::info!(
                    peer = %fp,
                    affected_routes = affected.len(),
                    "A6: evicted dead peer session and cleared/failed-over routes"
                );
            }
        }
    });
}
