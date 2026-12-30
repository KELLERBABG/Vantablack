use super::pump::{
    batch, control_frame, drain_batch, initiate_nonblocking_handshake, is_tunnel_healthy,
    perform_handshake, perform_lan_discovery, pump_batch, seal_hub_tunnel_frame,
    send_lan_sweep_nonblocking, GHOST_KA_MAGIC,
};
use super::*;

#[allow(unused_imports)]
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", msg);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_init(
    mut env: JNIEnv,
    _class: JClass,
    hub_fp: JString,
    storage_dir: JString,
) -> jlong {
    let fp: String = match env.get_string(&hub_fp) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    let dir: String = match env.get_string(&storage_dir) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    let identity = {
        let key_path = if !dir.is_empty() {
            std::path::PathBuf::from(dir).join("identity.key")
        } else {
            std::path::PathBuf::from("/data/data/dev.globalghost.net/files/identity.key")
        };
        if let Some(parent) = key_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let p_str = key_path.to_str().unwrap_or("identity.key");
        GhostIdentity::load_or_generate(p_str)
    };
    let effective_fp = if fp.is_empty() || fp == "auto" {
        hex::encode(&identity.public_key_bytes()[..8])
    } else {
        fp
    };
    let core = Box::new(AndroidCore {
        state: Arc::new(ClientState::new(effective_fp.clone(), [0u8; 32])),
        ingress: Arc::new(VpnIngress::new()),
        tun: None,
        sock: None,
        hub_addr: None,
        hub_fp: effective_fp,
        stop: Arc::new(AtomicBool::new(false)),
        rx_ctr: Arc::new(AtomicU32::new(0)),
        tx_ctr: Arc::new(AtomicU32::new(0)),
        rx_bytes: Arc::new(AtomicU64::new(0)),
        tx_bytes: Arc::new(AtomicU64::new(0)),
        identity,
        session_key: Mutex::new(None),
        session_hash: Mutex::new([0u8; 4]),
        ratchet: Mutex::new(None),
        tx_seq: AtomicU32::new(0),
        known_peers: Mutex::new(std::collections::HashMap::new()),
        bye_sent: AtomicBool::new(false),
        lan_ip: Mutex::new(None),
        pinned_hub: Mutex::new(None),
        pinned_peers: Mutex::new(Vec::new()),
        pending_hs: Mutex::new(std::collections::HashMap::new()),
        rx_hs_shards: Mutex::new(std::collections::HashMap::new()),
        relay_ratchets: Mutex::new(std::collections::HashMap::new()),
        circuit_id: rand::random::<u64>() | 1,
        multi_hop_logged: AtomicBool::new(false),
        pmtu_last: Mutex::new(std::time::Instant::now()),
        handover: Mutex::new(
            vantablack_core::ghost::net::vpn::handover::HandoverLadder::new(
                vantablack_core::ghost::net::vpn::handover::DEFAULT_HANDOVER_WINDOW,
            ),
        ),
        pending_sock: Mutex::new(None),
        handover_validated: AtomicBool::new(false),
        tcp_bridge: Mutex::new(None),
        ka_sent_ms: AtomicU64::new(0),
        dns_inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    Box::into_raw(core) as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setSessionKey(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    key: JByteArray,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return;
    };
    let Ok(k) = env.convert_byte_array(&key) else {
        return;
    };
    if k.len() != 32 {
        throw(&mut env, "session key must be 32 bytes");
        return;
    }
    let arr: [u8; 32] = k.try_into().unwrap();
    core.state.set_key(arr);
    core.install_session(arr, compute_session_hash(&arr));
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_updateTun(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    tun_fd: jint,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return;
    };
    if let Some(tun) = core.tun.as_ref() {
        tun.set_fd(tun_fd);
    } else {
        core.tun = Some(AndroidTun::from_fd(tun_fd));
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setAdblockEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    vantablack_core::ghost::net::adblock::set_enabled(enabled != 0);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getAdsBlocked(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    vantablack_core::ghost::net::adblock::blocked_count() as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setThreatShieldEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    vantablack_core::ghost::net::threat_shield::set_enabled(enabled != 0);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getThreatShieldBlocked(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    vantablack_core::ghost::net::threat_shield::blocked_total() as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_allowThreatShieldDomain(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) {
    let raw: String = match env.get_string(&domain) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if !clean.is_empty() {
        vantablack_core::ghost::net::threat_shield::allow_domain(&clean);
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getThreatShieldJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let recent: Vec<serde_json::Value> =
        vantablack_core::ghost::net::threat_shield::recent_blocks(16)
            .into_iter()
            .map(|ev| {
                serde_json::json!({
                    "target": ev.value,
                    "kind": ev.kind.as_str(),
                    "timestamp_secs": ev.at,
                })
            })
            .collect();
    let json = serde_json::json!({
        "enabled": vantablack_core::ghost::net::threat_shield::is_enabled(),
        "blocked_total": vantablack_core::ghost::net::threat_shield::blocked_total(),
        "recent": recent,
    })
    .to_string();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setExperimentalFlag(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    enabled: jboolean,
) {
    let key_str: String = match env.get_string(&key) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    let on = enabled != 0;
    match key_str.as_str() {
        "exp_pow_shield" => vantablack_core::ghost::net::pow::set_enabled(on),
        "exp_dtn_reconcile" => vantablack_core::ghost::net::dtn_reconcile::set_enabled(on),
        "exp_universal_tunnel" => vantablack_core::ghost::net::universal_tunnel::set_enabled(on),
        "exp_collective_defense" => {
            vantablack_core::ghost::net::collective_defense::set_enabled(on)
        }
        "exp_rendezvous" => vantablack_core::ghost::net::rendezvous::set_enabled(on),
        "exp_diffusion" => vantablack_core::ghost::net::diffusion::set_enabled(on),
        _ => {}
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setRegime(
    mut env: JNIEnv,
    _class: JClass,
    regime: JString,
) {
    let raw: String = match env.get_string(&regime) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    if let Some(parsed) = vantablack_core::ghost::v2::regime::Regime::parse(&raw) {
        set_cached_regime(parsed);
        std::env::set_var(
            vantablack_core::ghost::v2::regime::REGIME_ENV,
            parsed.as_str(),
        );
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setQelEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    std::env::set_var("GHOST_QEL_ENABLED", if enabled != 0 { "1" } else { "0" });
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getXrayJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    ptr: jlong,
) -> jstring {
    let (peers, connected, fp, seed) = match unsafe { (ptr as *const AndroidCore).as_ref() } {
        Some(core) => {
            let peers = core.known_peers.lock().len();
            let connected = core.hub_addr.is_some() && core.session_key.lock().is_some();
            let fp = core.identity.fingerprint();
            let seed = core.identity.long_term_signing.to_bytes();
            (peers, connected, fp, Some(seed))
        }
        None => (0, false, String::new(), None),
    };
    let regime = cached_regime();
    let state = vantablack_core::ghost::v2::api::ApiState {
        peers: if connected { peers.max(1) } else { peers },
        regime,
        socks_port: 1080,
        // G13: no transport name unless the session recorded one.
        transport: None,
        exit_ip: None,
        node_fingerprint: fp,
        witnesses: vantablack_core::ghost::v2::api::Witnesses {
            dns_leak: vantablack_core::ghost::v2::xray::dns_leak_witness(),
            ..Default::default()
        },
        identity_seed: seed.map(vantablack_core::ghost::v2::api::NodeSecret::new),
        ..Default::default()
    };
    let json = vantablack_core::ghost::v2::api::xray(&state).to_string();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_start(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    tun_fd: jint,
    sock_fd: jint,
    hub_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        throw(&mut env, "core not initialized");
        return 0;
    };
    let addr: String = match env.get_string(&hub_addr) {
        Ok(s) => s.into(),
        Err(_) => "".to_string(),
    };
    core.tun = Some(AndroidTun::from_fd(tun_fd));
    use std::os::fd::FromRawFd;
    let sock = Arc::new(unsafe { UdpSocket::from_raw_fd(sock_fd) });
    let sock_ref = socket2::SockRef::from(&*sock);
    let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(15)));

    *core.pinned_hub.lock() = None;
    if !addr.is_empty()
        && addr != "auto"
        && !addr.starts_with("0.0.0.0")
        && !addr.starts_with("192.0.2.1")
    {
        if let Some(hub) = resolve_socket_addr(&addr) {
            *core.pinned_hub.lock() = Some(hub);
            core.hub_addr = Some(hub);
            if let Some((key, sh)) = perform_handshake(&sock, hub, &core.identity) {
                core.known_peers.lock().insert(hub, (key, sh));
                core.state.rotate_epoch();
                core.state.set_key(key);
                core.state.note_inbound();
                core.install_session(key, sh);
            }
        }
    }

    if core.session_key.lock().is_none() {
        let has_pinned = core.pinned_hub.lock().is_some();
        let found = perform_lan_discovery(&sock, &core.identity);
        for (peer, key, sh) in found {
            core.known_peers.lock().insert(peer, (key, sh));
            if !has_pinned && core.session_key.lock().is_none() {
                core.hub_addr = Some(peer);
                core.state.rotate_epoch();
                core.state.set_key(key);
                core.state.note_inbound();
                core.install_session(key, sh);
            }
        }
        if !has_pinned {
            if let Ok(builtin_hub) = vantablack_core::ghost::net::directory::builtin()
                .addr
                .parse::<std::net::SocketAddr>()
            {
                let builtin_hub = canonicalize_addr(builtin_hub);
                *core.pinned_hub.lock() = Some(builtin_hub);
                if let Some((key, sh)) = perform_handshake(&sock, builtin_hub, &core.identity) {
                    core.hub_addr = Some(builtin_hub);
                    core.known_peers.lock().insert(builtin_hub, (key, sh));
                    core.state.rotate_epoch();
                    core.state.set_key(key);
                    core.state.note_inbound();
                    core.install_session(key, sh);
                } else {
                    core.hub_addr = Some(builtin_hub);
                }
            }
        }
    }

    core.sock = Some(sock);
    1
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getFingerprint(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return env.new_string("").unwrap().into_raw();
    };
    let fp = hex::encode(&core.identity.public_key_bytes()[..8]);
    env.new_string(fp).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getPeersCount(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return 0;
    };
    let count = core.known_peers.lock().len();
    if count > 0 {
        count as jint
    } else if core.session_key.lock().is_some() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setLanIp(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    lan_ip: JString,
) {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return;
    };
    let Ok(s) = env.get_string(&lan_ip) else {
        return;
    };
    let raw: String = s.into();
    match raw.trim().parse::<std::net::Ipv4Addr>() {
        Ok(v4) if !v4.is_loopback() && !v4.is_unspecified() => {
            *core.lan_ip.lock() = Some(v4);
        }
        _ => {
            *core.lan_ip.lock() = None;
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_sendKeepalives(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return;
    };
    let Some(sock) = core.sock.as_ref() else {
        return;
    };
    let mut targets: Vec<(std::net::SocketAddr, [u8; 32], [u8; 4])> = core
        .known_peers
        .lock()
        .iter()
        .map(|(&addr, &(k, sh))| (addr, k, sh))
        .collect();
    if let (Some(hub), Some(k)) = (core.hub_addr, *core.session_key.lock()) {
        let sh = *core.session_hash.lock();
        if !targets.iter().any(|(a, _, _)| *a == hub) {
            targets.push((hub, k, sh));
        }
    }
    // A4: build every frame first, then hand the whole batch to one
    // `sendmmsg`. Keepalives go to every known peer at once, so this turns N
    // syscalls into one.
    let mut pending: Vec<(Vec<u8>, std::net::SocketAddr)> = Vec::with_capacity(targets.len());
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if now_ms > 0 {
        core.ka_sent_ms.store(now_ms, Ordering::Relaxed);
    }
    for (peer, key, sh) in targets {
        let is_hub = core.hub_addr == Some(peer);
        let (epoch, ctr, seal_key) = if is_hub {
            let mut rg = core.ratchet.lock();
            if let Some(r) = rg.as_mut() {
                let (c, k) = r.advance_seal(NonceDirection::InitiatorToResponder);
                (r.epoch(), c, k)
            } else {
                (0, core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64, key)
            }
        } else {
            (0, core.tx_seq.fetch_add(1, Ordering::Relaxed) as u64, key)
        };
        let frame = control_frame(
            &seal_key,
            sh,
            epoch,
            ctr,
            NonceDirection::InitiatorToResponder,
            GHOST_KA_MAGIC,
        );
        pending.push((frame, peer));
    }
    let sent = batch::send_many(sock, &pending);
    if sent < pending.len() {
        alog!("sendKeepalives: {sent}/{} datagrams sent", pending.len());
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_scanLan(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    if let Some(pin) = *core.pinned_hub.lock() {
        let on_pinned = core
            .hub_addr
            .map(|h| h == pin || h.ip() == pin.ip())
            .unwrap_or(false);
        if !on_pinned || core.session_key.lock().is_none() || !is_tunnel_healthy(core) {
            initiate_nonblocking_handshake(core, sock, pin);
        }
    } else if core.session_key.lock().is_none() || !is_tunnel_healthy(core) {
        if let Some(hub) = core.hub_addr {
            initiate_nonblocking_handshake(core, sock, hub);
        }
    }
    let pinned: Vec<std::net::SocketAddr> = core.pinned_peers.lock().clone();
    for peer in pinned {
        initiate_nonblocking_handshake(core, sock, peer);
    }
    let _probed = send_lan_sweep_nonblocking(core, sock);
    core.known_peers.lock().len() as jint
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_connectPeer(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    peer_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    let addr_str: String = match env.get_string(&peer_addr) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    let Some(peer) = resolve_socket_addr(&addr_str) else {
        return 0;
    };
    if initiate_nonblocking_handshake(core, sock, peer) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_selectHub(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    peer_addr: JString,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    let Some(sock) = core.sock.as_ref() else {
        return 0;
    };
    let addr_str: String = match env.get_string(&peer_addr) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    if addr_str == "auto" {
        *core.pinned_hub.lock() = None;
        alog!("selectHub: cleared pinned hub (auto mesh)");
        return 1;
    }
    let Some(peer) = resolve_socket_addr(&addr_str) else {
        return 0;
    };
    *core.pinned_hub.lock() = Some(peer);
    core.hub_addr = Some(peer);
    core.multi_hop_logged.store(false, Ordering::Relaxed);
    let session = core
        .known_peers
        .lock()
        .get(&peer)
        .copied()
        .or_else(|| perform_handshake(sock, peer, &core.identity));
    if let Some((key, sh)) = session {
        core.known_peers.lock().insert(peer, (key, sh));
        core.hub_addr = Some(peer);
        core.state.rotate_epoch();
        core.state.set_key(key);
        core.state.note_inbound();
        core.install_session(key, sh);
        alog!("selectHub: switched active exit hub to {:?}", peer);
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHub(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let hub_str = if core.session_key.lock().is_some() && is_tunnel_healthy(core) {
        core.hub_addr.map(|a| a.to_string()).unwrap_or_default()
    } else {
        String::new()
    };
    match env.new_string(&hub_str) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Name and region of the exit gateway, for the UI: `VB-S [DE-FR]` and
/// `Germany · Frankfurt`. Deliberately never the address — a UI has no use for
/// it, and the person holding the phone has less. See `ghost::net::directory`.
fn exit_gateway_display(core: Option<&AndroidCore>) -> (String, String) {
    match core {
        Some(core) if core.session_key.lock().is_some() && is_tunnel_healthy(core) => {
            if let Some(addr) = core.hub_addr {
                if core.is_tcp_bridge_addr(addr) {
                    return ("Direct Peer (TLS/WS)".to_string(), "1-Hop Fallback".to_string());
                }
                if let Some(g) = vantablack_core::ghost::net::directory::for_addr(&addr.to_string())
                {
                    return (g.name().to_string(), g.region());
                }
                let kind = match addr.ip() {
                    std::net::IpAddr::V4(v4) if v4.is_private() => "LAN · 1-Hop",
                    _ => "WAN · 1-Hop",
                };
                ("Direct Peer".to_string(), kind.to_string())
            } else {
                ("Ad-Shield".to_string(), "Local DNS · No exit hub".to_string())
            }
        }
        Some(_) => ("Ad-Shield".to_string(), "Local DNS · No exit hub".to_string()),
        None => ("Disconnected".to_string(), String::new()),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHubLabel(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let (label, _) = exit_gateway_display(unsafe { (ptr as *const AndroidCore).as_ref() });
    match env.new_string(&label) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getActiveHubRegion(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let (_, region) = exit_gateway_display(unsafe { (ptr as *const AndroidCore).as_ref() });
    match env.new_string(&region) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getKnownPeers(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jstring {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let mut list: Vec<String> = Vec::new();
    if let Some(hub) = core.hub_addr {
        if core.session_key.lock().is_some() {
            list.push(hub.to_string());
        }
    }
    for peer in core.known_peers.lock().keys() {
        let s = peer.to_string();
        if !list.contains(&s) {
            list.push(s);
        }
    }
    let joined = list.join(",");
    match env.new_string(&joined) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_stats(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jlongArray {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_ref() }) else {
        return std::ptr::null_mut();
    };
    let vals: [jlong; 6] = [
        core.rx_ctr.load(Ordering::Relaxed) as jlong,
        core.tx_ctr.load(Ordering::Relaxed) as jlong,
        core.state.current_epoch() as jlong,
        core.state.tx_counter() as jlong,
        core.rx_bytes.load(Ordering::Relaxed) as jlong,
        core.tx_bytes.load(Ordering::Relaxed) as jlong,
    ];
    match env.new_long_array(6) {
        Ok(arr) => {
            let _ = env.set_long_array_region(&arr, 0, &vals);
            arr.into_raw()
        }
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_pump(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return;
    };
    if core.stop.load(Ordering::Relaxed) {
        return;
    }
    // A4: the pump is the latency-critical thread. Raise its priority once
    // (nice -8 is best effort — the platform may refuse) and bind an ADPF hint
    // session so the scheduler sees the real work duration.
    super::handover::configure_pump_thread();
    let started = std::time::Instant::now();

    pump_batch(core, 16);

    // A5: a candidate that never proved itself must not linger. Kotlin polls
    // `handoverValidated` and rolls back, but the native side must also stop
    // reading from a dead candidate if Kotlin dies first.
    if core.handover.lock().expire(std::time::Instant::now()) {
        core.pending_sock.lock().take();
    }

    // A6: one path-MTU probe per second on the live socket. The reply arrives
    // through the normal drain path and confirms the size.
    let due = {
        let mut at = core.pmtu_last.lock();
        if at.elapsed() >= Duration::from_secs(1) {
            *at = std::time::Instant::now();
            true
        } else {
            false
        }
    };
    if due {
        let now = std::time::Instant::now();
        if let Some(wire) = core.state.pmtu_probe_wire(now, Duration::from_millis(900)) {
            if let (Some(sock), Some(hub), Some(session_key)) =
                (core.sock.as_ref(), core.hub_addr, *core.session_key.lock())
            {
                let session_hash = *core.session_hash.lock();
                let frame = seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
                let _ = sock.send_to(&frame, hub).or_else(|_| sock.send(&frame));
            }
        }
    }
    super::handover::report_pump_work(started.elapsed().as_nanos() as i64);
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_drain(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    if core.stop.load(Ordering::Relaxed) {
        return 0;
    }
    // A4: one `recvmmsg` for the whole burst instead of one `recv_from` per
    // datagram; the second call catches a burst that arrived while the first was
    // being decrypted. `drain_once` remains for the single-frame callers.
    let mut received = false;
    for _ in 0..2 {
        if drain_batch(core, 8) > 0 {
            received = true;
        } else {
            break;
        }
    }
    received as jboolean
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_destroy(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    if ptr != 0 {
        drop(unsafe { Box::from_raw(ptr as *mut AndroidCore) });
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_startTcpFallback(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    tcp_fd: jint,
    sni: JString,
) -> jstring {
    let empty = env
        .new_string("")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut());
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return empty;
    };
    let sni_str: String = env.get_string(&sni).map(|s| s.into()).unwrap_or_default();
    let bridge = match tcp_fallback::TcpFrontBridge::start_from_protected_fd(tcp_fd, sni_str) {
        Ok(b) => b,
        Err(err) => {
            let msg = format!("ERR:{err}");
            return env.new_string(msg).map(|s| s.into_raw()).unwrap_or(empty);
        }
    };
    let addr = bridge.local_addr().to_string();
    *core.tcp_bridge.lock() = Some(bridge);
    env.new_string(addr).map(|s| s.into_raw()).unwrap_or(empty)
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_isTcpFallbackAlive(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    let alive = core
        .tcp_bridge
        .lock()
        .as_ref()
        .map(|b| b.is_alive())
        .unwrap_or(false);
    alive as jboolean
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_stopTcpFallback(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return;
    };
    core.tcp_bridge.lock().take();
}

static RENDEZVOUS_URL: Mutex<String> = Mutex::new(String::new());

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_importInvite(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    invite: jni::objects::JString,
) -> jni::sys::jstring {
    let raw: String = match env.get_string(&invite) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("err:invalid string")
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let trimmed = raw.trim();
    let mut targets: Vec<std::net::SocketAddr> = Vec::new();
    let res = if trimmed.starts_with("vb-net://") {
        match vantablack_core::ghost::net::discovery::NetworkInvite::from_uri(trimmed) {
            Some(inv) => {
                if let Some(url) = inv.rendezvous_url.as_ref() {
                    *RENDEZVOUS_URL.lock() = url.clone();
                }
                if let Some(p) = inv.bootstrap_peer.as_ref() {
                    targets.push(p.endpoint);
                    for lan in &p.lan_endpoints {
                        if !targets.contains(lan) {
                            targets.push(*lan);
                        }
                    }
                }
                let ep = targets.first().map(|a| a.to_string()).unwrap_or_default();
                format!("ok:{ep}")
            }
            None => "err:invalid network invite".to_string(),
        }
    } else if trimmed.starts_with("vb://") {
        match vantablack_core::ghost::net::discovery::PeerDescriptorV2::from_uri(trimmed) {
            Some(desc) => {
                targets.push(desc.endpoint);
                for lan in &desc.lan_endpoints {
                    if !targets.contains(lan) {
                        targets.push(*lan);
                    }
                }
                let ep = desc.endpoint.to_string();
                format!("ok:{ep}")
            }
            None => "err:invalid peer descriptor".to_string(),
        }
    } else {
        "err:unsupported invite scheme".to_string()
    };

    if !targets.is_empty() {
        if let Some(core) = unsafe { (ptr as *const AndroidCore).as_ref() } {
            {
                let mut pinned = core.pinned_peers.lock();
                for &t in &targets {
                    let c = canonicalize_addr(t);
                    if !pinned.contains(&c) {
                        pinned.push(c);
                    }
                }
            }
            if let Some(sock) = core.sock.as_ref() {
                for t in targets {
                    if initiate_nonblocking_handshake(core, sock, t) {
                        alog!("importInvite: initiated handshake to {:?}", t);
                    }
                }
            }
        }
    }

    env.new_string(res)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_exportInvite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    ptr: jlong,
    endpoint: jni::objects::JString<'local>,
) -> jni::sys::jstring {
    let ep_str: String = env
        .get_string(&endpoint)
        .map(Into::into)
        .unwrap_or_default();
    let out = unsafe { (ptr as *mut AndroidCore).as_ref() }
        .and_then(|core| {
            let addr: std::net::SocketAddr = ep_str.trim().parse().ok()?;
            Some(
                vantablack_core::ghost::net::discovery::PeerDescriptorV2::sign_new(
                    &core.identity,
                    &[],
                    addr,
                    vec![addr],
                    addr.port(),
                    0,
                    0,
                    None,
                )
                .to_uri(),
            )
        })
        .unwrap_or_default();
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_setRendezvousUrl(
    mut env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
    url: jni::objects::JString,
) {
    if let Ok(s) = env.get_string(&url) {
        let u: String = s.into();
        *RENDEZVOUS_URL.lock() = u.trim().to_string();
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getConnectionPath(
    env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jni::sys::jstring {
    let path = if let Some(core) = unsafe { (ptr as *const AndroidCore).as_ref() } {
        if core.session_key.lock().is_some() && is_tunnel_healthy(core) {
            if let Some(hub) = core.hub_addr {
                if core.is_tcp_bridge_addr(hub) {
                    "TCP/443 Fallback (1-Hop)"
                } else {
                    match hub.ip() {
                        std::net::IpAddr::V4(v4) if v4.is_private() => "Wi-Fi Direct LAN (1-Hop)",
                        _ => "Direct 1-Hop WAN",
                    }
                }
            } else {
                "Ad-Shield (Local DNS)"
            }
        } else {
            "Ad-Shield (Local DNS)"
        }
    } else {
        "Disconnected"
    };
    env.new_string(path)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getRttMs(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) -> jlong {
    let v = LAST_RTT_MS.load(Ordering::Relaxed);
    if v == u64::MAX {
        -1
    } else {
        v as jlong
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_getHandoverCount(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) -> jlong {
    HANDOVER_COUNT.load(Ordering::Relaxed) as jlong
}

#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_recordHandover(
    _env: JNIEnv,
    _class: JClass,
    _ptr: jlong,
) {
    HANDOVER_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// A5 — stage a candidate socket without touching the live one.
///
/// Kotlin creates and protects a second UDP socket, detaches its fd and passes
/// it here. Ownership of the fd moves into the core; the primary socket keeps
/// carrying traffic until [`commitHandover`]. A probe is sent immediately so
/// the hub's reply lands on the candidate and proves the new path.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_stageSocket(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
    fd: jint,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    super::handover::stage_candidate(core, fd) as jboolean
}

/// A6 — confirmed inner MTU. Kotlin rebuilds the TUN with this size when the
/// path is proven smaller than 1280, which is the only way an inner MTU can
/// change (`VpnService.Builder.setMtu` is not adjustable on a live TUN).
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_pmtuMtu(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jint {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return vantablack_core::ghost::net::vpn::TUN_MTU as jint;
    };
    core.state.confirmed_inner_mtu() as jint
}

/// A5 — true once the candidate delivered a frame. Kotlin waits on this.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_handoverValidated(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *const AndroidCore).as_ref() }) else {
        return 0;
    };
    core.handover_validated.load(Ordering::Acquire) as jboolean
}

/// A5 — promote the candidate. The old socket closes when its last `Arc` drops.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_commitHandover(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    super::handover::commit_handover(core) as jboolean
}

/// A5 — drop the candidate. The primary socket was never replaced.
#[no_mangle]
pub extern "system" fn Java_dev_globalghost_net_GhostCore_rollbackHandover(
    _env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) -> jboolean {
    let Some(core) = (unsafe { (ptr as *mut AndroidCore).as_mut() }) else {
        return 0;
    };
    super::handover::rollback_handover(core) as jboolean
}
