use super::*;

pub(crate) async fn handle_exit_connect(
    node: Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    sock: &UdpSocket,
    src: &SocketAddr,
    key: &[u8; 32],
    sh: &[u8; 4],
    peer_fp: &str,
    via_relay: Option<String>,
    dest: &[u8],
    tunnels: &ExitTunnels,
    connect_ctr: u64,
    exit_rotator: Option<&ExitIpRotator>,
    fallback_state: Option<&Fallback>,
) {
    let raw_request = String::from_utf8_lossy(dest).into_owned();
    let (stream_id, request) = if let Some(rest) = raw_request.strip_prefix("STREAM!") {
        match rest.split_once('!') {
            Some((sid_str, actual_dest)) => {
                (sid_str.parse::<u32>().unwrap_or(0), actual_dest.to_string())
            }
            None => (0u32, raw_request),
        }
    } else {
        (0u32, raw_request)
    };
    let (voucher, dest) = if let Some(rest) = request.strip_prefix("EXITAUTH!") {
        match rest.split_once('!') {
            Some((encoded, target)) => (hex::decode(encoded).ok(), target.to_string()),
            None => (None, request.clone()),
        }
    } else {
        (None, request.clone())
    };
    let (host, port) = match dest.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => return,
        },
        None => return,
    };

    let exit_policy = vantablack::ghost::net::relay::ExitPolicy::from_env();
    if !exit_policy.allows(&host) {
        tracing::warn!(peer = %peer_fp, host = %host, "Exit: destination rejected by policy");
        return;
    }
    let require_voucher = std::env::var("GHOST_EXIT_REQUIRE_VOUCHER")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if require_voucher {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let Some(raw_voucher) = voucher else {
            tracing::warn!(peer = %peer_fp, host = %host, "Exit: capability voucher required");
            return;
        };
        let Some(capability) = vantablack::ghost::net::relay::ExitCapability::decode(&raw_voucher)
        else {
            tracing::warn!(peer = %peer_fp, host = %host, "Exit: malformed capability voucher");
            return;
        };
        if capability.issuer_pk != node.identity.public_key_bytes()
            || !capability.verify(now, peer_fp, &host)
        {
            tracing::warn!(peer = %peer_fp, host = %host, "Exit: invalid, untrusted, or expired capability voucher");
            return;
        }
    }

    // G13: every branch below resolves `host` on the host when it is a name
    // (`lookup_host`, or `TcpStream::connect((host, port))`). Record that once
    // here instead of at each of the five call sites, so a new branch cannot
    // forget to report it.
    if host.parse::<std::net::IpAddr>().is_err() {
        vantablack::ghost::v2::xray::note_direct_dns_query();
    }

    let stream = if let Some(rotator) = exit_rotator {
        if rotator.pool_size() > 0 {
            let egress_addr = rotator.get_next_socket_addr(0);
            let connect_res = match egress_addr {
                SocketAddr::V4(v4) => {
                    let socket = tokio::net::TcpSocket::new_v4();
                    match socket {
                        Ok(s) => match s.bind(SocketAddr::V4(v4)) {
                            Ok(()) => match tokio::net::lookup_host(format!("{host}:{port}")).await
                            {
                                Ok(mut addrs) => match addrs.next() {
                                    Some(target) => s.connect(target).await.ok(),
                                    None => None,
                                },
                                Err(_) => None,
                            },
                            Err(e) => {
                                tracing::debug!("Egress bind to {egress_addr} failed: {e}; falling back to default route");
                                tokio::net::TcpStream::connect((host.as_str(), port))
                                    .await
                                    .ok()
                            }
                        },
                        Err(_) => tokio::net::TcpStream::connect((host.as_str(), port))
                            .await
                            .ok(),
                    }
                }
                SocketAddr::V6(v6) => {
                    let socket = tokio::net::TcpSocket::new_v6();
                    match socket {
                        Ok(s) => match s.bind(SocketAddr::V6(v6)) {
                            Ok(()) => match tokio::net::lookup_host(format!("{host}:{port}")).await
                            {
                                Ok(mut addrs) => match addrs.next() {
                                    Some(target) => s.connect(target).await.ok(),
                                    None => None,
                                },
                                Err(_) => None,
                            },
                            Err(e) => {
                                tracing::debug!("Egress bind to {egress_addr} failed: {e}; falling back to default route");
                                tokio::net::TcpStream::connect((host.as_str(), port))
                                    .await
                                    .ok()
                            }
                        },
                        Err(_) => tokio::net::TcpStream::connect((host.as_str(), port))
                            .await
                            .ok(),
                    }
                }
            };
            match connect_res {
                Some(s) => s,
                None => {
                    tracing::warn!(dest = %dest, "Exit: CONNECT failed via rotator");
                    return;
                }
            }
        } else {
            match tokio::net::TcpStream::connect((host.as_str(), port)).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(dest = %dest, "Exit: CONNECT failed: {e}");
                    return;
                }
            }
        }
    } else {
        match tokio::net::TcpStream::connect((host.as_str(), port)).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(dest = %dest, "Exit: CONNECT failed: {e}");
                return;
            }
        }
    };

    let ok_ctx = node
        .sessions
        .get(peer_fp)
        .map(|s| SealCtx::from_session(&s))
        .unwrap_or_else(|| SealCtx {
            key: *key,
            epoch: 0,
            counter: 2,
            nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
            direction: NonceDirection::ResponderToInitiator,
            session_hash: *sh,
            ratchet_due: false,
            tail: vantablack::ghost::net::random_tail(),
        });
    let ok_payload = if stream_id > 0 {
        format!("OK!{stream_id}!").into_bytes()
    } else {
        b"OK".to_vec()
    };
    if let Some(relay_fp) = via_relay.as_deref() {
        let dctr = node
            .sessions
            .get(peer_fp)
            .map(|s| s.next_tx_counter())
            .unwrap_or(2);
        let mut blob = (ok_payload.len() as u16).to_be_bytes().to_vec();
        blob.extend_from_slice(&ok_payload);
        if !blob.len().is_multiple_of(2) {
            blob.push(0);
        }
        let wire_nonce = vantablack::ghost::layers::l2_aead::random_xnonce();
        if vantablack::ghost::layers::l2_aead::xchacha_seal_in_place(
            key,
            &wire_nonce,
            0,
            NonceDirection::ResponderToInitiator,
            &mut blob,
        )
        .is_ok()
        {
            let mut inner = Vec::with_capacity(8 + 12 + blob.len());
            inner.extend_from_slice(&dctr.to_be_bytes());
            inner.extend_from_slice(&wire_nonce);
            inner.extend_from_slice(&blob);
            let relay_envelope = build_relay_packet(peer_fp, 1, &inner);

            let relay_tgt = peers.get(relay_fp).map(|v| *v.value()).unwrap_or(*src);
            let relay_ctx = node
                .sessions
                .get(relay_fp)
                .map(|s| SealCtx::from_session(&s))
                .unwrap_or_else(|| SealCtx {
                    key: *key,
                    epoch: 0,
                    counter: 2,
                    nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                    direction: NonceDirection::ResponderToInitiator,
                    session_hash: *sh,
                    ratchet_due: false,
                    tail: vantablack::ghost::net::random_tail(),
                });
            let (f, tag) = enc_split(&relay_ctx, &relay_envelope);
            send3(sock, &relay_tgt, &relay_ctx, &f, &tag).await;
        }
    } else {
        let (f, tag) = enc_split(&ok_ctx, &ok_payload);
        match fallback_state.and_then(|f| f.path(peer_fp)) {
            Some(path) => {
                let _ = send3_via_fallback(
                    &node,
                    sock,
                    peer_fp,
                    &ok_ctx,
                    &f,
                    &tag,
                    &path,
                    fallback_state.and_then(|f| f.turn()),
                )
                .await;
            }
            None => send3(sock, src, &ok_ctx, &f, &tag).await,
        }
    }

    let tkey = exit_tunnel_key(src, sh, stream_id);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let rx = RxState {
        next: Some(connect_ctr.saturating_add(1)),
        ..Default::default()
    };
    tunnels.insert(
        tkey.clone(),
        ExitTunnel {
            out_tx,
            rx,
            session_hash: *sh,
        },
    );
    tracing::info!(dest = %dest, peer = %peer_fp, stream_id = stream_id, "Exit tunnel established");

    let sock2 = Arc::clone(&node.socket);
    let sessions2 = Arc::clone(&node.sessions);
    let fp2 = peer_fp.to_string();
    let tunnels2 = Arc::clone(tunnels);
    let sh2 = *sh;
    let key2 = *key;
    let addr2 = *src;
    let tkey2 = tkey.clone();
    let node3 = Arc::clone(&node);
    let route2 = fallback_state.and_then(|f| f.path(peer_fp));
    let turn2 = fallback_state.and_then(|f| f.turn().cloned());
    let via_relay_rd = via_relay.clone();
    let relay_target_addr = via_relay
        .as_deref()
        .and_then(|rfp| peers.get(rfp).map(|v| *v.value()))
        .unwrap_or(*src);
    tokio::spawn(async move {
        let (mut rd, mut wr) = stream.into_split();
        let sock3 = sock2;
        let rd_handle = tokio::spawn(async move {
            let mut rbuf = vec![0u8; 900]; // keeps each RS shard ≤ 486 B privacy-frame cap
            loop {
                match rd.read(&mut rbuf).await {
                    Ok(0) | Err(_) => {
                        if stream_id > 0 {
                            let close_msg = format!("CLOSE!{stream_id}!");
                            if let Some(relay_fp) = via_relay_rd.as_deref() {
                                let dctr = sessions2
                                    .get(&fp2)
                                    .map(|s| s.next_tx_counter())
                                    .unwrap_or(2);
                                let mut blob = (close_msg.len() as u16).to_be_bytes().to_vec();
                                blob.extend_from_slice(close_msg.as_bytes());
                                if !blob.len().is_multiple_of(2) {
                                    blob.push(0);
                                }
                                let wire_nonce =
                                    vantablack::ghost::layers::l2_aead::random_xnonce();
                                if vantablack::ghost::layers::l2_aead::xchacha_seal_in_place(
                                    &key2,
                                    &wire_nonce,
                                    0,
                                    NonceDirection::ResponderToInitiator,
                                    &mut blob,
                                )
                                .is_ok()
                                {
                                    let mut inner =
                                        Vec::with_capacity(blob.len().saturating_add(20));
                                    inner.extend_from_slice(&dctr.to_be_bytes());
                                    inner.extend_from_slice(&wire_nonce);
                                    inner.extend_from_slice(&blob);
                                    let relay_envelope = build_relay_packet(&fp2, 1, &inner);
                                    let relay_ctx = sessions2
                                        .get(relay_fp)
                                        .map(|s| SealCtx::from_session(&s))
                                        .unwrap_or_else(|| SealCtx {
                                            key: key2,
                                            epoch: 0,
                                            counter: 2,
                                            nonce:
                                                vantablack::ghost::layers::l2_aead::random_xnonce(),
                                            direction: NonceDirection::ResponderToInitiator,
                                            session_hash: sh2,
                                            ratchet_due: false,
                                            tail: vantablack::ghost::net::random_tail(),
                                        });
                                    let (rf, rtag) = enc_split(&relay_ctx, &relay_envelope);
                                    send3_mixed(
                                        Arc::clone(&sock3),
                                        &relay_target_addr,
                                        &relay_ctx,
                                        &rf,
                                        &rtag,
                                    )
                                    .await;
                                }
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        let payload_to_seal = if stream_id > 0 {
                            let mut framed = Vec::with_capacity(n.saturating_add(4));
                            framed.extend_from_slice(&stream_id.to_be_bytes());
                            framed.extend_from_slice(&rbuf[..n]);
                            framed
                        } else {
                            rbuf[..n].to_vec()
                        };

                        if let Some(relay_fp) = via_relay_rd.as_deref() {
                            let dctr = sessions2
                                .get(&fp2)
                                .map(|s| s.next_tx_counter())
                                .unwrap_or(2);
                            let mut blob = (payload_to_seal.len() as u16).to_be_bytes().to_vec();
                            blob.extend_from_slice(&payload_to_seal);
                            if !blob.len().is_multiple_of(2) {
                                blob.push(0);
                            }
                            let wire_nonce = vantablack::ghost::layers::l2_aead::random_xnonce();
                            if vantablack::ghost::layers::l2_aead::xchacha_seal_in_place(
                                &key2,
                                &wire_nonce,
                                0,
                                NonceDirection::ResponderToInitiator,
                                &mut blob,
                            )
                            .is_ok()
                            {
                                let mut inner = Vec::with_capacity(8 + 12 + blob.len());
                                inner.extend_from_slice(&dctr.to_be_bytes());
                                inner.extend_from_slice(&wire_nonce);
                                inner.extend_from_slice(&blob);
                                let relay_envelope = build_relay_packet(&fp2, 1, &inner);

                                let relay_ctx = sessions2
                                    .get(relay_fp)
                                    .map(|s| SealCtx::from_session(&s))
                                    .unwrap_or_else(|| SealCtx {
                                        key: key2,
                                        epoch: 0,
                                        counter: 2,
                                        nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                                        direction: NonceDirection::ResponderToInitiator,
                                        session_hash: sh2,
                                        ratchet_due: false,
                                        tail: vantablack::ghost::net::random_tail(),
                                    });
                                let (rf, rtag) = enc_split(&relay_ctx, &relay_envelope);
                                send3_mixed(
                                    Arc::clone(&sock3),
                                    &relay_target_addr,
                                    &relay_ctx,
                                    &rf,
                                    &rtag,
                                )
                                .await;
                            }
                        } else {
                            let ctx2 = sessions2
                                .get(&fp2)
                                .map(|s| SealCtx::from_session(&s))
                                .unwrap_or_else(|| SealCtx {
                                    key: key2,
                                    epoch: 0,
                                    counter: 2,
                                    nonce: vantablack::ghost::layers::l2_aead::random_xnonce(),
                                    direction: NonceDirection::ResponderToInitiator,
                                    session_hash: sh2,
                                    ratchet_due: false,
                                    tail: vantablack::ghost::net::random_tail(),
                                });
                            let (f, tag) = enc_split(&ctx2, &payload_to_seal);
                            match route2.as_ref() {
                                Some(path) => {
                                    let _ = send3_via_fallback(
                                        &node3,
                                        &sock3,
                                        &fp2,
                                        &ctx2,
                                        &f,
                                        &tag,
                                        path,
                                        turn2.as_ref(),
                                    )
                                    .await;
                                }
                                None => {
                                    send3_mixed(Arc::clone(&sock3), &addr2, &ctx2, &f, &tag).await
                                }
                            }
                        }
                    }
                }
            }
        });
        loop {
            tokio::select! {
                chunk = out_rx.recv() => {
                    match chunk {
                        Some(c) => {
                            if wr.write_all(&c).await.is_err() { break; }
                        }
                        None => break,
                    }
                }
                _ = sleep(Duration::from_secs(30)) => break,
            }
        }
        rd_handle.abort();
        tunnels2.remove(&tkey2);
        tracing::info!(dest = %dest, "Exit tunnel closed");
    });
}
