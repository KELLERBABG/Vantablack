use super::*;

pub(super) async fn handle_handshake(
    node: &Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    pending_hs: &PendingHandshakes,
    sock: &UdpSocket,
    ctr: u64,
    data: &[u8],
    src: &SocketAddr,
    revocation_list: Option<&RevocationList>,
    reputation_matrix: Option<&PoissonReputationMatrix>,
    psk: Option<[u8; 32]>,
    vpn_mode: Option<&VpnMode>,
    relay_role: Option<&DerpRelay>,
    fallback_state: Option<&Fallback>,
) -> bool {
    if ctr == 0 && data.starts_with(HANDSHAKE_NEGOTIATION_MAGIC) {
        if !super::super::experimental::pow_admit(*src) {
            tracing::debug!(peer = %src, "PoW shield: suite-list handshake without a token — dropped");
            return true;
        }
        let Some(hs) = parse_negotiated_handshake_pdu(data) else {
            tracing::warn!(peer = %src, "Invalid suite-list handshake");
            return true;
        };
        let Some(material) = data.get(..data.len().saturating_sub(64)) else {
            return true;
        };
        if !l0_identity::verify_peer_signature(&hs.identity_pk, material, &hs.signature) {
            tracing::warn!(peer = %src, "Suite-list handshake signature invalid");
            return true;
        }
        let local = [
            HybridCipherSuite::X25519MlKem768V3,
            HybridCipherSuite::X25519MlKem512V2,
        ];
        let Some(selected) = negotiate_cipher_suite(
            &local,
            &hs.supported.iter().map(|s| s.wire_id()).collect::<Vec<_>>(),
        ) else {
            tracing::warn!(peer = %src, "No mutually supported cipher suite");
            return true;
        };
        let Some((_, peer_key)) = hs.kyber_keys.iter().find(|(suite, _)| *suite == selected) else {
            return true;
        };
        let kem = match selected {
            HybridCipherSuite::X25519MlKem512V2 => {
                kyber_encapsulate(peer_key).map(|(ct, ss)| (ct.to_vec(), ss))
            }
            HybridCipherSuite::X25519MlKem768V3 => kyber768_encapsulate(peer_key),
        };
        let Ok((ct, kem_ss)) = kem else {
            tracing::warn!(peer = %src, "Suite-list KEM encapsulation failed");
            return true;
        };
        let responder_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand::thread_rng());
        let responder_public = x25519_dalek::PublicKey::from(&responder_secret);
        let x_shared =
            responder_secret.diffie_hellman(&x25519_dalek::PublicKey::from(hs.x25519_pub));
        let master = derive_hybrid_master_key_with_transcript(
            selected,
            x_shared.as_bytes(),
            &kem_ss,
            psk.as_ref(),
            &hs.x25519_pub,
            responder_public.as_bytes(),
            &ct,
            &hs.pq_commitment,
            &node.identity.pq_commitment(),
        );
        let response = build_negotiated_response_pdu(
            selected,
            &node.identity.public_key_bytes(),
            &node.identity.pq_commitment(),
            |m| node.identity.sign(m).to_bytes(),
            responder_public.as_bytes(),
            &ct,
        )
        .expect("valid suite-list response");
        let mut encoded = response;
        let raw = l4_rs::encode(&mut encoded);
        let tag = [0u8; 16];
        for (i, shard) in raw.iter().take(3).enumerate() {
            let _ = send_gtf(
                sock,
                src,
                [0, 0, 0, 0],
                1,
                i as u8,
                &frame_shard(shard),
                &tag,
                false,
            )
            .await;
        }
        let fp = hex::encode(&hs.identity_pk[..8]);
        if fp == node.fingerprint() {
            tracing::debug!(peer = %src, "Handshake from self ignored");
            return true;
        }
        let mut session = Session::new_with_role(master, fp.clone(), SessionRole::Responder);
        session.set_cipher_suite(selected);
        session.pin_peer_identity(hs.identity_pk);
        session.pin_peer_pq_commitment(hs.pq_commitment);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, suite = selected.wire_id(), "Explicit suite-negotiated session established");
        send_pq_auth_proof(node, sock, src, fallback_state, &fp).await;
        return true;
    }

    if ctr == 0 && data.starts_with(HANDSHAKE_V3_MAGIC) {
        let Some(hs) = parse_handshake_pdu_suite(data) else {
            tracing::warn!(peer = %src, "Invalid suite-negotiation handshake");
            return true;
        };
        let mut signed = Vec::with_capacity(hs.kyber_pub.len().saturating_add(65));
        signed.push(hs.suite.wire_id());
        signed.extend_from_slice(&hs.x25519_pub);
        signed.extend_from_slice(&hs.kyber_pub);
        signed.extend_from_slice(&hs.identity_pk);
        if !l0_identity::verify_peer_signature(&hs.identity_pk, &signed, &hs.signature) {
            tracing::warn!(peer = %src, "Suite handshake signature invalid");
            return true;
        }
        let kem_result = match hs.suite {
            HybridCipherSuite::X25519MlKem512V2 => {
                kyber_encapsulate(&hs.kyber_pub).map(|(ct, ss)| (ct.to_vec(), ss))
            }
            HybridCipherSuite::X25519MlKem768V3 => kyber768_encapsulate(&hs.kyber_pub),
        };
        let (ct, ks) = match kem_result {
            Ok(value) => value,
            Err(_) => {
                tracing::warn!(peer = %src, "Suite handshake KEM encapsulation failed");
                return true;
            }
        };
        let bs = x25519_dalek::EphemeralSecret::random_from_rng(rand::thread_rng());
        let bp = x25519_dalek::PublicKey::from(&bs);
        let xs = bs.diffie_hellman(&x25519_dalek::PublicKey::from(hs.x25519_pub));
        let d = derive_hybrid_master_key_with_suite(hs.suite, xs.as_bytes(), &ks, psk.as_ref());
        let mut bp_arr = [0u8; 32];
        bp_arr.copy_from_slice(bp.as_bytes());
        let resp = build_response_pdu_suite(
            hs.suite,
            &node.identity.public_key_bytes(),
            |m| node.identity.sign(m).to_bytes(),
            &bp_arr,
            &ct,
        )
        .expect("suite response layout");
        let mut rc = resp;
        let raw = l4_rs::encode(&mut rc);
        let tag = [0u8; 16];
        let is_bulk = raw
            .iter()
            .any(|s| frame_shard(s).len() > vantablack::ghost::net::MAX_PAYLOAD_LEN);
        for (i, shard) in raw.iter().take(3).enumerate() {
            let _ = send_gtf(
                sock,
                src,
                [0, 0, 0, 0],
                1,
                i as u8,
                &frame_shard(shard),
                &tag,
                is_bulk,
            )
            .await;
        }
        let fp = hex::encode(&hs.identity_pk[..8]);
        if fp == node.fingerprint() {
            tracing::debug!(peer = %src, "Handshake from self ignored");
            return true;
        }
        let mut session = Session::new_with_role(d, fp.clone(), SessionRole::Responder);
        session.set_cipher_suite(hs.suite);
        session.pin_peer_identity(hs.identity_pk);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, fingerprint = %fp, suite = hs.suite.wire_id(), "Suite-negotiated session established");
        return true;
    }

    if uniform_handshake_enabled()
        && ctr == 0
        && data.len() >= vantablack::ghost::layers::l1_kem::UNIFORM_HANDSHAKE_BLOB_LEN
    {
        if !super::super::experimental::pow_admit(*src) {
            tracing::debug!(peer = %src, "PoW shield: uniform handshake without a token — dropped");
            return true;
        }
        let wire = &data[..vantablack::ghost::layers::l1_kem::UNIFORM_HANDSHAKE_BLOB_LEN];
        let Some(hs) = parse_uniform_handshake_pdu(wire) else {
            return true;
        };
        let Some(signed_material) = uniform_handshake_signed_material(wire) else {
            return true;
        };
        if !l0_identity::verify_peer_signature(&hs.identity_pk, &signed_material, &hs.signature) {
            tracing::warn!(peer = %src, "Uniform handshake signature invalid");
            return true;
        }
        let fp = hex::encode(&hs.identity_pk[..8]);
        if node.sessions.len() >= MAX_SESSIONS || node.sessions.contains_key(&fp) {
            tracing::warn!(peer = %src, fingerprint = %fp, "Uniform handshake rejected — session limit or replay");
            return true;
        }
        let Ok((ct, ks)) = kyber_encapsulate(&hs.kyber_pub) else {
            tracing::warn!(peer = %src, "Uniform handshake KEM encapsulation failed");
            return true;
        };
        let bs = x25519_dalek::EphemeralSecret::random_from_rng(rand::thread_rng());
        let bp = x25519_dalek::PublicKey::from(&bs);
        let xs = bs.diffie_hellman(&x25519_dalek::PublicKey::from(hs.x25519_pub));
        let master = derive_hybrid_master_key_with_psk(xs.as_bytes(), &ks, psk.as_ref());
        let mut bp_arr = [0u8; 32];
        bp_arr.copy_from_slice(bp.as_bytes());
        let resp = build_uniform_response_pdu(
            &node.identity.public_key_bytes(),
            |m| node.identity.sign(m).to_bytes(),
            &bp_arr,
            &ct,
        );
        let mut encoded = resp;
        let raw = l4_rs::encode(&mut encoded);
        let tag = [0u8; 16];
        for (i, shard) in raw.iter().take(3).enumerate() {
            let _ = send_gtf(
                sock,
                src,
                [0, 0, 0, 0],
                1,
                i as u8,
                &frame_shard(shard),
                &tag,
                false,
            )
            .await;
        }
        let session = Session::new_with_role(master, fp.clone(), SessionRole::Responder);
        session.pin_peer_identity(hs.identity_pk);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, "Uniform handshake session established");
        return true;
    }

    if data.len() >= 112 && &data[..16] == BEACON_PREFIX {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&data[16..48]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&data[48..112]);
        if l0_identity::verify_peer_signature(&pk, &data[16..48], &sig) {
            if let Some(sections) = super::super::beacon::parse_beacon_sections(data, data.len()) {
                if let Some(cdef) = sections.cdef {
                    if super::super::experimental::note_observable(cdef, *src) {
                        tracing::warn!(
                            peer = %src,
                            "Collective defense: a region crossed the k-anonymity threshold — \
                             peers report sustained loss there"
                        );
                    }
                }
            }
            let beacon_fp = hex::encode(&pk[..8]);
            if beacon_fp != node.fingerprint() {
                tracing::info!(peer = %src, fingerprint = %beacon_fp, "Mesh beacon received on main socket");
                if !peers.contains_key(&beacon_fp)
                    && pending_hs.len() < MAX_PENDING_HANDSHAKES
                    && !std::env::var("GHOST_BEACON")
                        .is_ok_and(|v| v.eq_ignore_ascii_case("off") || v == "0")
                {
                    initiate_handshake(node, sock, *src, pending_hs).await;
                }
            }
        }
        return true;
    }

    if ctr == 0 && data.len() >= 16 && &data[..16] == b"GHOST_HANDSHAKE_" {
        if !super::super::experimental::pow_admit(*src) {
            tracing::debug!(peer = %src, "PoW shield: handshake without a token — dropped");
            return true;
        }
        if data.len() < HANDSHAKE_BLOB_LEN {
            tracing::warn!(peer = %src, "Short handshake");
            return true;
        }
        let mut b = data.to_vec();
        b.truncate(HANDSHAKE_BLOB_LEN);
        if node.sessions.len() >= MAX_SESSIONS {
            tracing::warn!(peer = %src, "Session table full — handshake rejected");
            return true;
        }
        let hs = match parse_handshake_pdu(&b) {
            Some(h) => h,
            None => {
                tracing::warn!(peer = %src, "Invalid handshake PDU");
                return true;
            }
        };
        let fp = hex::encode(&hs.identity_pk[..8]);
        if fp == node.fingerprint() {
            tracing::debug!(peer = %src, "Handshake from self ignored");
            return true;
        }
        if node.sessions.contains_key(&fp) {
            tracing::info!(peer = %src, fingerprint = %fp, "Re-handshake from known peer — evicting stale session");
            node.sessions.remove(&fp);
        }

        #[cfg(feature = "vpn")]
        if let Some(VpnMode::Hub(hub)) = vpn_mode {
            if !hub.authorized(&fp) {
                tracing::warn!(
                    peer = %src, fingerprint = %fp,
                    "Handshake rejected — not in the VPN allowlist (GHOST_VPN_CLIENTS)"
                );
                if let Some(rep) = reputation_matrix {
                    rep.record_interaction(&node.fingerprint(), &fp, false);
                }
                return true;
            }
        }

        if let Some(rep) = reputation_matrix {
            if rep.is_byzantine(&node.fingerprint(), &fp) {
                tracing::warn!(peer = %src, fingerprint = %fp, "Handshake rejected — peer flagged Byzantine");
                return true;
            }
        }

        if let Some(rl) = revocation_list {
            if rl.reject_handshake(&fp) {
                tracing::warn!(peer = %src, fingerprint = %fp, "Handshake rejected — identity revoked");
                if let Some(rep) = reputation_matrix {
                    rep.record_interaction(&node.fingerprint(), &fp, false);
                }
                return true;
            }
        }

        let sm = [&hs.x25519_pub[..], &hs.kyber_pub[..]].concat();
        if !l0_identity::verify_peer_signature(&hs.identity_pk, &sm, &hs.signature) {
            tracing::warn!(peer = %src, "Bad handshake signature");
            if let Some(rep) = reputation_matrix {
                rep.record_interaction(&node.fingerprint(), &fp, false);
            }
            return true;
        }
        tracing::info!(fingerprint = %fp, peer = %src, "Verified peer");

        let (ct, ks) = match kyber_encapsulate(&hs.kyber_pub) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(peer = %src, "Kyber encapsulate failed: {e}");
                if let Some(rep) = reputation_matrix {
                    rep.record_interaction(&node.fingerprint(), &fp, false);
                }
                return true;
            }
        };
        let bs = x25519_dalek::EphemeralSecret::random_from_rng(rand::thread_rng());
        let bp = x25519_dalek::PublicKey::from(&bs);
        let xs = bs.diffie_hellman(&x25519_dalek::PublicKey::from(hs.x25519_pub));
        let d = derive_hybrid_master_key_with_psk(xs.as_bytes(), &ks, psk.as_ref());

        if let Some(mut locked) = LockedMemory::allocate(32) {
            locked.as_mut_slice()[..32].copy_from_slice(&d);
        }

        let mut bp_arr = [0u8; 32];
        bp_arr.copy_from_slice(bp.as_bytes());
        let ct_arr = ct;
        let resp_pdu = build_response_pdu(
            &node.identity.public_key_bytes(),
            |d| node.identity.sign(d).to_bytes(),
            &bp_arr,
            &ct_arr,
        );
        let mut rc = resp_pdu;
        let raw = l4_rs::encode(&mut rc);
        let tag = [0u8; 16];
        for (i, shard) in raw.iter().take(3).enumerate() {
            let _ = send_gtf(
                sock,
                src,
                [0, 0, 0, 0],
                1,
                i as u8,
                &frame_shard(shard),
                &tag,
                false,
            )
            .await;
        }
        let responder_session = Session::new_with_role(d, fp.clone(), SessionRole::Responder);
        responder_session.set_v1_wire(true);
        // G2: the v1 compatibility path exchanges no PQ binding, so it must not
        // claim PQ authentication. The session stays UNSET and is treated as
        // legacy: application traffic is refused for it unless the operator sets
        // GHOST_ALLOW_LEGACY_V1=1. Setting `true` here made a downgrade silent.
        tracing::warn!(
            peer = %src,
            "Legacy v1 handshake accepted without a post-quantum proof (responder side)"
        );
        responder_session.pin_peer_identity(hs.identity_pk);
        register_peer_session(node, peers, &fp, *src, responder_session, vpn_mode);
        if let Some(relay) = relay_role {
            relay.authorize(&fp, *src);
        }
        #[cfg(feature = "vpn")]
        if let Some(VpnMode::Hub(hub)) = vpn_mode {
            hub.on_handshake(&fp, *src);
        }
        if std::env::var("GGN_DEBUG_SESSION_KEY").is_ok() {
            tracing::info!(peer = %src, session_key8 = %hex::encode(&d[..8]), "Session established");
        } else {
            tracing::info!(peer = %src, "Session established");
        }

        if let Some(rep) = reputation_matrix {
            rep.record_interaction(&node.fingerprint(), &fp, true);
        }
        return true;
    }

    if ctr == 1 && data.starts_with(RESPONSE_NEGOTIATION_MAGIC) {
        let Some(resp) = parse_negotiated_response_pdu(data) else {
            tracing::warn!(peer = %src, bytes = data.len(), "Invalid suite-list response");
            return true;
        };
        let Some(material) = data.get(..negotiated_response_len(resp.suite).saturating_sub(64))
        else {
            return true;
        };
        if !l0_identity::verify_peer_signature(&resp.identity_pk, material, &resp.signature) {
            tracing::warn!(peer = %src, "Suite-list response signature invalid");
            return true;
        }
        let Some((_, pending)) = pending_hs.remove(&src.to_string()) else {
            tracing::warn!(peer = %src, "Suite-list response has no pending handshake");
            return true;
        };
        let PendingHandshake::Negotiated {
            x_secret,
            kem512,
            kem768,
            offered,
        } = pending
        else {
            tracing::warn!(peer = %src, "Suite-list response matched a legacy pending handshake");
            return true;
        };
        let local = [
            HybridCipherSuite::X25519MlKem768V3,
            HybridCipherSuite::X25519MlKem512V2,
        ];
        let expected = negotiate_cipher_suite(
            &local,
            &offered
                .iter()
                .map(|suite| suite.wire_id())
                .collect::<Vec<_>>(),
        );
        if expected != Some(resp.suite) {
            tracing::warn!(
                peer = %src,
                selected = resp.suite.wire_id(),
                expected = ?expected,
                "Downgrade/unsupported suite response rejected"
            );
            return true;
        }
        let kem_ss = match resp.suite {
            HybridCipherSuite::X25519MlKem512V2 => {
                let Ok(ct) = Ciphertext::<MlKem512>::try_from(resp.kyber_ct.as_slice()) else {
                    return true;
                };
                kem512.decapsulate(&ct).as_slice().to_vec()
            }
            HybridCipherSuite::X25519MlKem768V3 => {
                let Ok(ss) = kyber768_decapsulate(&kem768, &resp.kyber_ct) else {
                    return true;
                };
                ss
            }
        };
        let initiator_public = x25519_dalek::PublicKey::from(&x_secret);
        let x_shared = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pub));
        let master = derive_hybrid_master_key_with_transcript(
            resp.suite,
            x_shared.as_bytes(),
            &kem_ss,
            psk.as_ref(),
            initiator_public.as_bytes(),
            &resp.x25519_pub,
            &resp.kyber_ct,
            &node.identity.pq_commitment(),
            &resp.pq_commitment,
        );
        let fp = hex::encode(&resp.identity_pk[..8]);
        let mut session = Session::new(master, fp.clone());
        session.set_cipher_suite(resp.suite);
        session.pin_peer_identity(resp.identity_pk);
        session.pin_peer_pq_commitment(resp.pq_commitment);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, suite = resp.suite.wire_id(), "Explicit suite-negotiated session established (initiator)");
        send_pq_auth_proof(node, sock, src, fallback_state, &fp).await;
        return true;
    }

    if ctr == 1 && data.starts_with(RESPONSE_V3_MAGIC) {
        let Some(resp) = parse_response_pdu_suite(data) else {
            tracing::warn!(peer = %src, "Invalid suite-negotiation response");
            return true;
        };
        let mut signed = Vec::with_capacity(resp.kyber_ct.len().saturating_add(65));
        signed.push(resp.suite.wire_id());
        signed.extend_from_slice(&resp.x25519_pub);
        signed.extend_from_slice(&resp.kyber_ct);
        signed.extend_from_slice(&resp.identity_pk);
        if !l0_identity::verify_peer_signature(&resp.identity_pk, &signed, &resp.signature) {
            tracing::warn!(peer = %src, "Suite response signature invalid");
            return true;
        }
        let fp = hex::encode(&resp.identity_pk[..8]);
        let Some((_, pending)) = pending_hs.remove(&src.to_string()) else {
            tracing::warn!(peer = %src, "Suite response has no pending handshake");
            return true;
        };
        let Some((ax, ky_ss)) = (match (resp.suite, pending) {
            (HybridCipherSuite::X25519MlKem512V2, PendingHandshake::Kem512(ax, dk)) => {
                let ct = Ciphertext::<MlKem512>::try_from(resp.kyber_ct.as_slice()).ok();
                ct.map(|ct| (ax, dk.decapsulate(&ct).as_slice().to_vec()))
            }
            _ => None,
        }) else {
            tracing::warn!(peer = %src, "Suite response does not match pending handshake");
            return true;
        };
        let xs = ax.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pub));
        let d =
            derive_hybrid_master_key_with_suite(resp.suite, xs.as_bytes(), &ky_ss, psk.as_ref());
        let mut session = Session::new(d, fp.clone());
        session.set_cipher_suite(resp.suite);
        session.pin_peer_identity(resp.identity_pk);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, fingerprint = %fp, suite = %resp.suite.wire_id(), "Suite-negotiated session established (initiator)");
        return true;
    }

    if uniform_handshake_enabled()
        && ctr == 1
        && data.len() >= vantablack::ghost::layers::l1_kem::UNIFORM_RESPONSE_BLOB_LEN
    {
        let wire = &data[..vantablack::ghost::layers::l1_kem::UNIFORM_RESPONSE_BLOB_LEN];
        let Some(resp) = parse_uniform_response_pdu(wire) else {
            return true;
        };
        let Some(signed_material) = uniform_response_signed_material(wire) else {
            return true;
        };
        if !l0_identity::verify_peer_signature(&resp.identity_pk, &signed_material, &resp.signature)
        {
            tracing::warn!(peer = %src, "Uniform response signature invalid");
            return true;
        }
        let Some((_, PendingHandshake::Kem512(ax, dk))) = pending_hs.remove(&src.to_string())
        else {
            tracing::warn!(peer = %src, "Uniform response has no pending handshake");
            return true;
        };
        let ct = Ciphertext::<MlKem512>::from(resp.kyber_ct);
        let ks = dk.decapsulate(&ct);
        let xs = ax.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pub));
        let master = derive_hybrid_master_key_with_psk(xs.as_bytes(), ks.as_slice(), psk.as_ref());
        let fp = hex::encode(&resp.identity_pk[..8]);
        let session = Session::new(master, fp.clone());
        session.pin_peer_identity(resp.identity_pk);
        register_peer_session(node, peers, &fp, *src, session, vpn_mode);
        tracing::info!(peer = %src, "Uniform handshake session established (initiator)");
        return true;
    }

    if ctr == 1 && data.len() >= 16 && &data[..16] == b"GHOST_RESPONSE__" {
        let mut rd = data.to_vec();
        if rd.len() < RESPONSE_BLOB_LEN {
            return true;
        }
        rd.truncate(RESPONSE_BLOB_LEN);
        let resp = match parse_response_pdu(&rd) {
            Some(r) => r,
            None => {
                return true;
            }
        };

        let signed_material = {
            let mut m = vec![0u8; 800];
            m[0..32].copy_from_slice(&resp.x25519_pub);
            m[32..800].copy_from_slice(&resp.kyber_ct);
            m
        };
        if !l0_identity::verify_peer_signature(&resp.identity_pk, &signed_material, &resp.signature)
        {
            tracing::warn!(peer = %src, "Response signature verification failed");
            return true;
        }

        let ct = Ciphertext::<MlKem512>::from(resp.kyber_ct);
        let fp = hex::encode(&resp.identity_pk[..8]);
        if let Some(rep) = reputation_matrix {
            if rep.is_byzantine(&node.fingerprint(), &fp) {
                tracing::warn!(peer = %src, fingerprint = %fp, "Response from peer flagged Byzantine — dropped");
                return true;
            }
        }
        if let Some(rl) = revocation_list {
            if rl.reject_handshake(&fp) {
                tracing::warn!(peer = %src, fingerprint = %fp, "Response from revoked identity");
                return true;
            }
        }
        if let Some((_, PendingHandshake::Kem512(ax, dk))) = pending_hs.remove(&src.to_string()) {
            let ks = dk.decapsulate(&ct);
            let ky_ss: Vec<u8> = ks.as_slice().to_vec();
            let xs = ax.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pub));
            let d = derive_hybrid_master_key_with_suite(
                HybridCipherSuite::X25519MlKem512V2,
                xs.as_bytes(),
                &ky_ss,
                psk.as_ref(),
            );

            if let Some(mut locked) = LockedMemory::allocate(32) {
                locked.as_mut_slice()[..32].copy_from_slice(&d);
            }

            let initiator_session = Session::new(d, fp.clone());
            initiator_session.set_v1_wire(true);
            // G2: no PQ proof on this path — leave the PQ state UNSET (see the
            // responder branch above).
            tracing::warn!(
                peer = %src,
                "Legacy v1 handshake accepted without a post-quantum proof (initiator side)"
            );
            initiator_session.pin_peer_identity(resp.identity_pk);
            register_peer_session(node, peers, &fp, *src, initiator_session, vpn_mode);
            if let Some(relay) = relay_role {
                relay.authorize(&fp, *src);
            }
            #[cfg(feature = "vpn")]
            match vpn_mode {
                Some(VpnMode::Client(client, _)) => {
                    let e = client.rotate_epoch();
                    client.set_key(d);
                    tracing::info!(epoch = e, "VPN client: epoch rotated for fresh session");
                }
                Some(VpnMode::Hub(hub)) => {
                    hub.on_handshake(&fp, *src);
                }
                None => {}
            }
            tracing::info!(peer = %src, "Session established (initiator)");
        } else {
            tracing::warn!(peer = %src, "No pending handshake for this peer");
        }
        return true;
    }
    false
}
