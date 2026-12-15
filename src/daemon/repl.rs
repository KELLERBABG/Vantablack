//! Interactive stdin REPL for the headless/daemon node (daemon::repl).
//!
//! Extracted from daemon::node::run_node so the main node orchestrator stays focused.

use crate::*;

pub(crate) struct StdinReplCtx {
    pub(crate) nc: Arc<GhostNode>,
    pub(crate) addrs: Arc<DashMap<String, SocketAddr>>,
    pub(crate) pending_hs: PendingHandshakes,
    pub(crate) default_exit: Arc<std::sync::Mutex<Option<String>>>,
    pub(crate) trusted_exits: Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
    pub(crate) exit_rotator: Option<Arc<ExitIpRotator>>,
    pub(crate) fallback_routes: Arc<Fallback>,
    pub(crate) revocation_list: Arc<RevocationList>,
    pub(crate) reputation_matrix: Arc<PoissonReputationMatrix>,
    pub(crate) tft: Arc<TitForTatEnforcer>,
    pub(crate) shard_router: Arc<vantablack::ghost::net::mesh::AdaptiveShardRouter>,
    pub(crate) turn_path: Option<Arc<TurnPath>>,
    pub(crate) carrier: Arc<net::carrier::Carrier>,
    pub(crate) verified_ring: Arc<VerifiedRingBuffer<Vec<u8>>>,
    pub(crate) ldpc_enabled: bool,
    pub(crate) socks: bool,
    #[cfg(feature = "vpn")]
    pub(crate) vpn_mode: Option<VpnMode>,
}

pub(crate) async fn run_stdin_repl(ctx: StdinReplCtx) {
    let StdinReplCtx {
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
    } = ctx;
    if !socks {
        tracing::info!("Commands: PEER <ip:port>, CHAT <fp> <msg>, SENDRELAY <dest> <relay> <payload>, EXIT <fp>, EXITS, TFT [fp], FEC, MEMSEC, SHAMIR <split|join>, FINGERPRINT, PEERS, STATUS, STATS, BEACON <on/off>, REVOKE, REP, HELP");
    }

    loop {
        let mut inp = String::new();
        if std::io::stdin().read_line(&mut inp).unwrap_or(0) == 0 {
            sleep(Duration::from_millis(100)).await;
            continue;
        }
        let inp = inp.trim();
        if inp.is_empty() {
            continue;
        }
        let p: Vec<&str> = inp.splitn(4, ' ').collect();
        match p[0].to_uppercase().as_str() {
            "EXIT" => match p.get(1).copied() {
                Some(fp) if !fp.is_empty() => {
                    *default_exit.lock().unwrap() = Some(fp.to_string());
                    println!("Exit node set: {}", fp);
                }
                _ => println!("Usage: EXIT <fingerprint>"),
            },
            "EXITNODE" => match p.get(1).copied().map(str::to_lowercase).as_deref() {
                Some("on") => {
                    trusted_exits.write().unwrap().insert("any".to_string());
                    println!("Exit node service: ACTIVATED (all authenticated peers allowed, round-robin IP egress active)");
                }
                Some("off") => {
                    trusted_exits.write().unwrap().clear();
                    println!("Exit node service: DEACTIVATED");
                }
                _ => {
                    let allowed = trusted_exits.read().unwrap().contains("any");
                    let pool = exit_rotator.as_ref().map(|r| r.pool_size()).unwrap_or(0);
                    println!(
                        "Exit node status: {}",
                        if allowed { "ACTIVE" } else { "INACTIVE" }
                    );
                    println!("Round-robin egress pool: {} IP(s)", pool);
                    println!("Usage: EXITNODE <on|off|status>");
                }
            },
            "EXITAUTH" => {
                match p.get(1).copied() {
                    Some("off") => {
                        trusted_exits.write().unwrap().clear();
                        println!("Exit allowlist cleared — exit service disabled (closed by default)");
                    }
                    Some("any") => {
                        trusted_exits.write().unwrap().insert("any".to_string());
                        println!("Exit allowlist: any authenticated peer may use this node as exit");
                    }
                    Some(fp) if !fp.is_empty() => {
                        trusted_exits.write().unwrap().insert(fp.to_string());
                        println!("Exit allowlist: added {}", fp);
                    }
                    _ => println!("Usage: EXITAUTH <fingerprint|any|off> — allowlist who may use this node as an exit"),
                }
            }
            "EXPORTTOPOLOGY" => {
                let path = inp
                    .find(' ')
                    .and_then(|i| inp.get(i.saturating_add(1)..))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| qel_topology_path().to_string_lossy().into_owned());
                let (json, nodes, links) = {
                    let plan = nc.contact_plan.read().await;
                    mesh_topology_json(&nc, &addrs, &plan)
                };
                let raw_path = std::path::Path::new(&path);
                let safe_target = raw_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains(['/', '\\']))
                    .and_then(|file_name| {
                        let parent = raw_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| std::path::Path::new("."));
                        let _ = std::fs::create_dir_all(parent);
                        let canon_parent = std::fs::canonicalize(parent).ok()?;
                        let target = canon_parent.join(file_name);
                        target.starts_with(&canon_parent).then_some(target)
                    });
                match safe_target {
                    Some(target) => match std::fs::write(&target, json) {
                        Ok(_) => println!(
                            "Exported {nodes} nodes, {links} links to {}",
                            target.display()
                        ),
                        Err(e) => println!("Export failed: {e}"),
                    },
                    None => println!("Export failed: invalid target path"),
                }
            }
            "PEER" => {
                let t: SocketAddr = match p.get(1).and_then(|x| x.parse().ok()) {
                    Some(a) => a,
                    None => {
                        tracing::warn!("Usage: PEER <ip:port>");
                        continue;
                    }
                };
                initiate_handshake(&nc, &nc.socket, t, &pending_hs).await;
                for _ in 0..20 {
                    sleep(Duration::from_millis(500)).await;
                    if !nc.sessions.is_empty() {
                        break;
                    }
                }
                tracing::info!("Sessions after wait: {}", nc.sessions.len());
            }
            "FINGERPRINT" => println!("{}", nc.fingerprint()),
            "PEERS" => {
                println!("Peers: {}", addrs.len());
                for e in addrs.iter() {
                    println!("  {} -> {}", e.key(), e.value());
                }
            }
            "STATUS" => {
                let uptime = nc.created_at.elapsed();
                println!("Uptime: {:.0}s", uptime.as_secs_f64());
                println!("Sessions: {}", nc.sessions.len());
                println!("Fingerprint: {}", nc.fingerprint());
                println!("Address: {}", nc.local_addr);
                println!("Revocations: active");
                println!("Reputation: active");
            }
            "STATS" => {
                let (sent_bytes, recv_bytes, send_rate, recv_rate) = nc.throughput_report(1000);
                println!(
                    "TX: {:.1} Mbps ({:.0} MB)",
                    send_rate * 8.0 / 1_000_000.0,
                    sent_bytes / 1_000_000.0
                );
                println!(
                    "RX: {:.1} Mbps ({:.0} MB)",
                    recv_rate * 8.0 / 1_000_000.0,
                    recv_bytes / 1_000_000.0
                );
                println!(
                    "Retransmits: {}",
                    nc.stats.retransmits.load(Ordering::Relaxed)
                );
                println!("Drops: {}", nc.stats.drops.load(Ordering::Relaxed));
            }
            "BEACON" => match p.get(1).copied() {
                Some("on" | "ON" | "1" | "true") => {
                    nc.beacon_enabled.store(true, Ordering::Relaxed);
                    println!("Beacon ON");
                }
                Some("off" | "OFF" | "0" | "false") => {
                    nc.beacon_enabled.store(false, Ordering::Relaxed);
                    println!("Beacon OFF");
                }
                _ => println!("Usage: BEACON on|off"),
            },
            "REVOKE" => {
                let fp = p.get(1).copied().unwrap_or("");
                if fp.is_empty() {
                    println!("Usage: REVOKE <fingerprint>");
                } else {
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let reason = RevocationReason::KeyCompromise;
                    let msg = format!("REVOKE:{}:{}:{}", fp, ts, reason.as_str());
                    let sig = nc.identity.sign(msg.as_bytes()).to_bytes().to_vec();
                    let entry = vantablack::ghost::net::security::RevocationEntry {
                        fingerprint: fp.to_string(),
                        timestamp: ts,
                        signature: sig,
                        issuer_id: nc.fingerprint(),
                        reason,
                    };
                    let my_pk = nc.identity.public_key_bytes();
                    if revocation_list.revoke_with_issuer_pk(entry, Some(&my_pk)) {
                        println!("Revoked (cryptographically signed): {}", fp);
                    } else {
                        println!("Failed to revoke (signature mismatch or older entry exists?)");
                    }
                }
            }
            "EXITVOUCHER" => {
                let subject = p.get(1).copied().unwrap_or("");
                let scope = p.get(2).copied().unwrap_or("");
                let ttl = p
                    .get(3)
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(3600);
                if subject.is_empty() || scope.is_empty() {
                    println!("Usage: EXITVOUCHER <peer_fp> <host> [ttl_seconds]");
                    continue;
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                match vantablack::ghost::net::relay::ExitCapability::issue(
                    &nc.identity,
                    subject,
                    scope,
                    now.saturating_add(ttl),
                )
                .and_then(|capability| capability.encode())
                {
                    Some(encoded) => println!("EXITAUTH voucher (hex): {}", hex::encode(encoded)),
                    None => println!("Could not issue voucher: subject or scope is too long"),
                }
            }
            "SENDRELAY" => {
                let dest = p.get(1).copied().unwrap_or("");
                let relay = p.get(2).copied().unwrap_or("");
                let (middle, payload) = if p.len() >= 5 {
                    (Some(p[3]), p[4])
                } else {
                    (None, p.get(3).copied().unwrap_or(""))
                };
                if dest.is_empty() || relay.is_empty() || payload.is_empty() {
                    println!("Usage: SENDRELAY <dest_fp> <guard_fp> [<middle_fp>] <payload>");
                    continue;
                }
                let Some(ds) = nc.sessions.get(dest) else {
                    println!("No session with destination {dest}");
                    continue;
                };
                let (dkey, drole) = (ds.master_key, ds.role);
                drop(ds);
                let dctr = nc
                    .sessions
                    .get(dest)
                    .map(|s| s.next_tx_counter())
                    .unwrap_or(2);
                let mut blob = (payload.len() as u16).to_be_bytes().to_vec();
                blob.extend_from_slice(payload.as_bytes());
                if !blob.len().is_multiple_of(2) {
                    blob.push(0);
                }
                let wire_nonce = random_xnonce();
                if xchacha_seal_in_place(&dkey, &wire_nonce, 0, dir_for(drole), &mut blob).is_err()
                {
                    println!("SENDRELAY: AEAD encryption failed");
                    continue;
                }
                let mut inner = dctr.to_be_bytes().to_vec();
                inner.extend_from_slice(&wire_nonce);
                inner.extend_from_slice(&blob);
                let route = match middle {
                    Some(middle) if !middle.is_empty() && middle != relay && middle != dest => {
                        build_onion_route(&[relay, middle, dest], &inner)
                    }
                    None => build_onion_route(&[relay, dest], &inner),
                    _ => None,
                };
                let Some(relay_pkt) = route else {
                    println!("SENDRELAY: invalid or duplicate relay route");
                    continue;
                };
                let Some(rs) = nc.sessions.get(relay) else {
                    println!("No session with relay {relay}");
                    continue;
                };
                let (rkey, rsh, rrole) = (rs.master_key, rs.session_hash, rs.role);
                drop(rs);
                let rctr = nc
                    .sessions
                    .get(relay)
                    .map(|s| s.next_tx_counter())
                    .unwrap_or(2);
                let relay_ctx = nc
                    .sessions
                    .get(relay)
                    .map(|s| SealCtx::from_session(&s))
                    .unwrap_or_else(|| SealCtx {
                        key: rkey,
                        epoch: 0,
                        counter: rctr,
                        nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                        direction: dir_for(rrole),
                        session_hash: rsh,
                        ratchet_due: false,
                        tail: vantablack::ghost::net::random_tail(),
                    });
                let (f, tag) = enc_split(&relay_ctx, &relay_pkt);
                let tgt = addrs
                    .get(relay)
                    .map(|v| *v.value())
                    .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
                send3_mixed(Arc::clone(&nc.socket), &tgt, &relay_ctx, &f, &tag).await;
                println!("Relay sent: {payload} -> {dest} via {relay}");
            }
            "CHAT" => {
                let dest = p.get(1).copied().unwrap_or("");
                let msg = if let Some(stripped) = inp.strip_prefix(&format!("{} {}", p[0], dest)) {
                    stripped.trim()
                } else {
                    p.get(2).copied().unwrap_or("")
                };
                if dest.is_empty() || msg.is_empty() {
                    println!("Usage: CHAT <dest_fp> <message>");
                    continue;
                }
                if msg.len() > 900 {
                    println!("Message too long (max 900 bytes)");
                    continue;
                }
                let Some(sess) = nc.sessions.get(dest) else {
                    println!("No session with {dest}. Use PEER first.");
                    continue;
                };
                let (key, sh, role) = (sess.master_key, sess.session_hash, sess.role);
                drop(sess);
                let ctr = nc
                    .sessions
                    .get(dest)
                    .map(|s| s.next_tx_counter())
                    .unwrap_or(2);
                let mut payload = b"CHAT!".to_vec();
                payload.extend_from_slice(msg.as_bytes());
                let chat_ctx = nc
                    .sessions
                    .get(dest)
                    .map(|s| SealCtx::from_session(&s))
                    .unwrap_or_else(|| SealCtx {
                        key,
                        epoch: 0,
                        counter: ctr,
                        nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                        direction: dir_for(role),
                        session_hash: sh,
                        ratchet_due: false,
                        tail: vantablack::ghost::net::random_tail(),
                    });
                let (f, tag) = enc_split(&chat_ctx, &payload);
                let tgt = addrs
                    .get(dest)
                    .map(|v| *v.value())
                    .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
                let me = nc.fingerprint();
                let plan = nc.contact_plan.read().await;
                let route = fallback_routes.path(dest);
                let routed = send3_adaptive(
                    &nc,
                    &nc.socket,
                    &tgt,
                    dest,
                    &chat_ctx,
                    &f,
                    &tag,
                    &shard_router,
                    &addrs,
                    Some(&plan),
                    &me,
                    route.as_ref(),
                    turn_path.as_ref(),
                    Some(&carrier),
                )
                .await;
                match routed {
                    Routed::Unroutable => println!(
                        "Chat to {} could not leave: no direct path and no relay could carry it",
                        &dest[..8.min(dest.len())]
                    ),
                    _ => println!("Chat sent to {}: {}", &dest[..8.min(dest.len())], msg),
                }
            }
            "REP" => {
                let local_fp = nc.fingerprint();
                let from = p.get(1).copied().unwrap_or(&local_fp);
                let to = p.get(2).copied().unwrap_or("");
                if to.is_empty() {
                    println!("Usage: REP <from_fp> <to_fp>");
                } else {
                    let rep = &*reputation_matrix;
                    println!(
                        "Reputation {}→{}: byzantine={}, error_rate={:.4}, p_value={:.6}",
                        from,
                        to,
                        rep.is_byzantine(from, to),
                        rep.observed_error_rate(from, to),
                        rep.cosmic_consistency_p_value(from, to)
                    );
                }
            }
            #[cfg(feature = "vpn")]
            "LEASES" => {
                if let Some(VpnMode::Hub(hub)) = vpn_mode.as_ref() {
                    println!("VPN leases:");
                    for l in hub.leases_snapshot() {
                        println!(
                            "  {}  {}  epoch {}  endpoint {}  v_max {}  idle {:.0}s",
                            &l.fingerprint[..16.min(l.fingerprint.len())],
                            l.overlay_ip,
                            l.epoch,
                            l.endpoint,
                            l.tunnel_v_max,
                            l.last_seen.elapsed().as_secs_f32()
                        );
                    }
                    let (i, o, dr, lc, tc) = hub.stats();
                    println!("  in={i} out={o} dropped={dr} leases={lc} tcp_flows={tc}");
                } else {
                    println!("VPN not in hub mode (GHOST_VPN=hub)");
                }
            }
            #[cfg(feature = "vpn")]
            "VPNSTATS" => match vpn_mode.as_ref() {
                Some(VpnMode::Hub(hub)) => {
                    let (i, o, dr, lc, tc) = hub.stats();
                    println!("VPN hub: in={i} out={o} dropped={dr} leases={lc} tcp_flows={tc}");
                }
                Some(VpnMode::Client(c, _)) => {
                    println!(
                        "VPN client: hub={} epoch={} tx_ctr={}",
                        c.fingerprint,
                        c.current_epoch(),
                        c.tx_counter()
                    );
                }
                None => println!("VPN disabled (set GHOST_VPN=hub|client)"),
            },
            #[cfg(feature = "vpn")]
            "VPN" => match p.get(1).copied().map(str::to_uppercase).as_deref() {
                Some("STATUS") => match vpn_mode.as_ref() {
                    Some(VpnMode::Hub(hub)) => {
                        let views = hub.lease_views();
                        println!("VPN hub — {} lease(s)", views.len());
                        if views.is_empty() {
                            println!("  (no leases yet: no client has handshaked)");
                        } else {
                            println!(
                                "  {:<17} {:<13} {:<22} {:>5} {:>6} {:>6} {:>8} {:>10}",
                                "fingerprint",
                                "overlay",
                                "endpoint",
                                "epoch",
                                "flows",
                                "v_max",
                                "idle",
                                "headroom"
                            );
                            for v in &views {
                                println!(
                                    "  {:<17} {:<13} {:<22} {:>5} {:>6} {:>6} {:>7.0}s {:>10}",
                                    &v.fingerprint[..16.min(v.fingerprint.len())],
                                    v.overlay_ip,
                                    v.endpoint,
                                    v.epoch,
                                    v.udp_flows,
                                    v.tunnel_v_max,
                                    v.idle_secs,
                                    v.counter_headroom
                                );
                            }
                        }
                        let m = hub.metrics();
                        println!(
                            "  totals: leases={} tcp_flows={} udp_flows={} in={} out={} dropped={} headroom_min={}",
                            m.leases, m.tcp_flows, m.udp_flows,
                            m.frames_in, m.frames_out, m.frames_dropped, m.counter_headroom_min
                        );
                    }
                    Some(VpnMode::Client(c, _)) => {
                        let ctr = c.tx_counter();
                        let (dead, attempts) = {
                            let wd = c.watchdog.lock();
                            (wd.is_dead(), wd.attempts())
                        };
                        println!("VPN client:");
                        println!("  hub fingerprint : {}", c.fingerprint);
                        println!("  epoch           : {}", c.current_epoch());
                        println!(
                            "  tx counter      : {}  (headroom {})",
                            ctr,
                            u64::MAX.saturating_sub(ctr)
                        );
                        println!(
                            "  watchdog        : {} (re-handshake attempts {})",
                            if dead { "DEAD" } else { "healthy" },
                            attempts
                        );
                    }
                    None => println!("VPN disabled (set GHOST_VPN=hub|client)"),
                },
                _ => println!("Usage: VPN STATUS"),
            },
            #[cfg(not(feature = "vpn"))]
            "VPN" => println!("VPN disabled (build with --features vpn)"),
            #[cfg(not(feature = "vpn"))]
            "LEASES" | "VPNSTATS" => println!("VPN disabled (build with --features vpn)"),
            "TFT" => {
                let target = p.get(1).copied().unwrap_or("");
                if target.is_empty() {
                    println!("Tit-for-Tat Peer Accounting:");
                    let stats = tft.all_stats();
                    if stats.is_empty() {
                        println!("  No peer reciprocity records yet.");
                    } else {
                        for (fp, for_us, for_them, ratio, evicted) in stats {
                            println!(
                                "  Peer {}: for_us={} B, for_them={} B, ratio={:.2}, evicted={}",
                                &fp[..8.min(fp.len())],
                                for_us,
                                for_them,
                                ratio,
                                evicted
                            );
                        }
                    }
                } else {
                    let (for_us, for_them, ratio, evicted) = tft.peer_stats(target);
                    println!("Tit-for-Tat Stats for {}:", target);
                    println!("  Bytes forwarded for us   : {}", for_us);
                    println!("  Bytes forwarded for them : {}", for_them);
                    println!("  Reciprocity ratio        : {:.2}", ratio);
                    println!("  Transit evicted          : {}", evicted);
                }
            }
            "EXITS" => match exit_rotator.as_ref() {
                Some(r) => {
                    let idx = r.current_idx.load(std::sync::atomic::Ordering::Relaxed);
                    println!(
                        "Exit IP Rotator Pool ({} IP(s), current index: {}):",
                        r.pool_size(),
                        idx
                    );
                    let pool_size = r.pool_size();
                    let active_idx = idx.checked_rem(pool_size).unwrap_or(0);
                    for (i, ip) in r.egress_ips.iter().enumerate() {
                        let marker = if pool_size > 0 && i == active_idx {
                            " -> [active]"
                        } else {
                            ""
                        };
                        println!("  [{}] {}{}", i, ip, marker);
                    }
                }
                None => println!("Exit IP Rotator disabled (set GHOST_EXIT_IPS=ip1,ip2,...)"),
            },
            "FEC" => {
                println!("Forward Error Correction Status:");
                println!(
                    "  L4 Reed-Solomon (2,1)     : ALWAYS ACTIVE (per-packet erasure sharding)"
                );
                println!(
                    "  L7 LDPC IRA (1024,512)   : {}",
                    if ldpc_enabled {
                        "ENABLED (GHOST_LDPC_FEC=1)"
                    } else {
                        "STANDBY (set GHOST_LDPC_FEC=1)"
                    }
                );
                println!(
                    "  Codeword block size       : {} bytes (data: {} bytes, parity: {} bytes)",
                    vantablack::ghost::layers::l7_ldpc::LDPC_BLOCK_BYTES,
                    vantablack::ghost::layers::l7_ldpc::LDPC_DATA_BYTES,
                    vantablack::ghost::layers::l7_ldpc::LDPC_BLOCK_BYTES
                        - vantablack::ghost::layers::l7_ldpc::LDPC_DATA_BYTES
                );
            }
            "MEMSEC" => {
                println!("Memory Security & Protection Status:");
                println!(
                    "  L8 AES-256-XTS Engine     : ACTIVE (hardware-accelerated RAM encryption)"
                );
                println!(
                    "  L8 Verified Ring Buffer   : ACTIVE (capacity 1024 slots, drops: {})",
                    verified_ring.drops()
                );
                println!(
                    "  L0/L1 LockedMemory Guard  : ACTIVE (mlock / VirtualLock RAM page pinning)"
                );
            }
            "SHAMIR" => {
                if p.len() < 2 {
                    println!(
                        "Usage: SHAMIR SPLIT [hex_secret] | SHAMIR JOIN <share1_hex> <share2_hex>"
                    );
                } else {
                    match p[1].to_uppercase().as_str() {
                        "SPLIT" => {
                            let secret = if p.len() >= 3 {
                                match hex::decode(p[2].trim()) {
                                    Ok(b) if b.len() == 32 => {
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(&b);
                                        arr
                                    }
                                    _ => {
                                        println!("Error: Key must be 32 bytes (64 hex characters)");
                                        continue;
                                    }
                                }
                            } else {
                                let mut arr = [0u8; 32];
                                rand::thread_rng().fill_bytes(&mut arr);
                                println!("Generated fresh 32-byte secret key: {}", hex::encode(arr));
                                arr
                            };
                            let shares = vantablack::ghost::layers::l3_shamir::split_secret_bytes(&secret);
                            println!("L3 Shamir Secret Sharing (2-of-3 threshold split):");
                            for (i, share) in shares.iter().enumerate() {
                                println!("  Share {}: {}", i.saturating_add(1), hex::encode(share));
                            }
                            println!("Any 2 of these 3 shares will reconstruct the original secret.");
                        }
                        "JOIN" => {
                            if p.len() < 4 {
                                println!("Usage: SHAMIR JOIN <share1_hex> <share2_hex>");
                            } else {
                                match (hex::decode(p[2].trim()), hex::decode(p[3].trim())) {
                                    (Ok(s1), Ok(s2)) => {
                                        let secret = vantablack::ghost::layers::l3_shamir::join_shares(&s1, &s2);
                                        println!("Reconstructed secret ({} bytes): {}", secret.len(), hex::encode(&secret));
                                    }
                                    _ => {
                                        println!("Error: Invalid hex strings for shares");
                                    }
                                }
                            }
                        }
                        _ => println!("Usage: SHAMIR SPLIT [hex_secret] | SHAMIR JOIN <share1_hex> <share2_hex>"),
                    }
                }
            }
            "HELP" => {
                println!("Commands:");
                println!("  PEER <ip:port>     - Connect to a peer");
                println!("  CHAT <fp> <msg>    - Send a direct encrypted chat message");
                println!("  SENDRELAY <dest> <relay> <payload> - Multi-hop message");
                println!("  FINGERPRINT         - Show node identity");
                println!("  PEERS               - List known peers");
                println!("  STATUS              - Show node status");
                println!("  STATS               - Show throughput metrics");
                println!("  BEACON <on|off>     - Toggle beacon discovery");
                println!("  REVOKE <fp>         - Revoke a compromised identity");
                println!("  REP <from> <to>     - Show reputation between peers");
                println!(
                    "  TFT [fp]            - Tit-for-Tat fair-share accounting and eviction status"
                );
                println!("  EXITS               - Show configured egress IP rotation pool");
                println!("  EXITNODE <on|off|status> - Toggle this node as active exit node with round-robin IP egress");
                println!(
                    "  FEC                 - Show Forward Error Correction status (RS + LDPC)"
                );
                println!(
                    "  MEMSEC              - Show runtime memory encryption & ring buffer status"
                );
                println!(
                    "  SHAMIR SPLIT [hex]  - Split a 32-byte secret into 3 Shamir shares (2-of-3)"
                );
                println!("  SHAMIR JOIN <s1> <s2> - Reconstruct a secret from any 2 Shamir shares");
                println!("  LEASES               - VPN hub: client leases (raw)");
                println!("  VPNSTATS             - VPN in/out/flow totals");
                println!("  VPN STATUS           - VPN per-lease detail (hub) / client state");
                println!("  HELP                - This help");
            }
            _ => tracing::warn!("Unknown command: {}. Type HELP for commands.", p[0]),
        }
    }
}
