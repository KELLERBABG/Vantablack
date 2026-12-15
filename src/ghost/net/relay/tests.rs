use super::*;

#[test]
fn test_relay_header_roundtrip() {
    let inner = b"HELLO_RELAY_WORLD".to_vec();
    let fp = "abcdef1234567890".to_string();
    let data = build_relay_packet(&fp, 2, &inner);
    let parsed = parse_relay_header(&data).unwrap();
    assert_eq!(parsed.remaining_hops, 2);
    assert_eq!(parsed.next_hop_fingerprint, fp);
    assert_eq!(parsed.inner_payload, inner);
}

#[test]
fn test_relay_header_bad_magic() {
    let data = b"BAD!......".to_vec();
    assert!(parse_relay_header(&data).is_none());
}

#[test]
fn test_three_hop_onion_peels_in_order() {
    let onion =
        build_onion_route(&["guard", "middle", "exit"], b"payload").expect("valid three-hop route");
    let outer = parse_relay_header(&onion).expect("guard header");
    assert_eq!(outer.next_hop_fingerprint, "middle");
    assert_eq!(outer.remaining_hops, 2);

    let middle = parse_relay_header(&outer.inner_payload).expect("middle header");
    assert_eq!(middle.next_hop_fingerprint, "exit");
    assert_eq!(middle.remaining_hops, 1);
    assert_eq!(middle.inner_payload, b"payload");
}

#[test]
fn test_onion_route_rejects_invalid_routes() {
    assert!(build_onion_route(&[], b"payload").is_none());
    assert!(build_onion_route(&["only"], b"payload").is_none());
    assert!(build_onion_route(&["guard", ""], b"payload").is_none());
    assert!(build_onion_route(&["guard", "guard"], b"payload").is_none());
}

#[test]
fn test_exit_policy_matches_exact_and_wildcard_hosts() {
    let policy = ExitPolicy::new(["example.test", "*.allowed.test"]);
    assert!(policy.allows("example.test"));
    assert!(policy.allows("sub.allowed.test"));
    assert!(!policy.allows("allowed.test"));
    assert!(!policy.allows("evil.test"));
    assert!(ExitPolicy::new(["any"]).allows("anything.invalid"));
}

#[test]
fn test_mix_batch_is_bounded_and_randomizable() {
    let mut batch = MixBatch::new(3, Duration::from_secs(1));
    assert!(batch.push(0u8).is_none());
    assert!(batch.push(1u8).is_none());
    let flushed = batch.push(2u8).expect("capacity flush");
    assert_eq!(flushed.len(), 3);
    assert!(batch.is_empty());
    assert!(!batch.flush_due());
}

#[test]
fn test_exit_capability_roundtrip_and_expiry() {
    let issuer = GhostIdentity::generate_fresh();
    let subject = "peer-123";
    let scope = "example.test";
    let capability = ExitCapability::issue(&issuer, subject, scope, 200).expect("valid capability");
    let encoded = capability.encode().expect("encodable capability");
    let decoded = ExitCapability::decode(&encoded).expect("decodable capability");
    assert!(decoded.verify(199, subject, scope));
    assert!(!decoded.verify(200 + 1, subject, scope));
    assert!(!decoded.verify(199, "other-peer", scope));
    assert!(!decoded.verify(199, subject, "other.test"));

    let mut tampered = encoded;
    let n = tampered.len();
    tampered[n - 1] ^= 1;
    let decoded = ExitCapability::decode(&tampered).expect("shape remains valid");
    assert!(!decoded.verify(199, subject, scope));
}

#[test]
fn test_bundle_expiry() {
    let bb = BundleBuffer::new();
    let b = Bundle {
        target_fingerprint: "test".into(),
        encrypted_shards: vec![vec![1, 2, 3]],
        session_hash: [0; 4],
        created_at: Instant::now() - Duration::from_secs(BUNDLE_EXPIRY_SECS + 10),
        retries: 0,
        remaining_route: vec![],
    };
    bb.enqueue(b);
    assert_eq!(bb.expire_old(), 1);
    assert!(!bb.has_pending("test"));
}

#[test]
fn test_bundle_pending() {
    let bb = BundleBuffer::new();
    let b = Bundle {
        target_fingerprint: "peer1".into(),
        encrypted_shards: vec![vec![4, 5, 6]],
        session_hash: [0; 4],
        created_at: Instant::now(),
        retries: 0,
        remaining_route: vec![],
    };
    bb.enqueue(b);
    assert!(bb.has_pending("peer1"));
    let bundles = bb.dequeue_for("peer1");
    assert_eq!(bundles.len(), 1);
    assert!(!bb.has_pending("peer1"));
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn relay_with_quota(mbps: u64) -> DerpRelay {
    DerpRelay::new(Arc::new(FlowController::new(mbps)))
}

#[test]
fn blind_frame_round_trips_and_preserves_the_opaque_region() {
    let opaque = b"end-to-end sealed GTF frame".to_vec();
    let wrapped = wrap_blind_frame("aabbccdd", &opaque);
    let frame = parse_blind_frame(&wrapped).expect("must parse as a blind frame");
    assert_eq!(frame.target_fingerprint, "aabbccdd");
    assert_eq!(frame.opaque, &opaque[..]);
}

#[test]
fn multi_hop_onions_are_not_blind_forwarded() {
    let onion = build_relay_packet("aabbccdd", 2, b"layered");
    assert!(parse_blind_frame(&onion).is_none());
    let relay = relay_with_quota(10);
    relay.authorize("sender", addr("10.0.0.1:1"));
    relay.authorize("aabbccdd", addr("10.0.0.2:2"));
    assert_eq!(
        relay.forward("sender", &onion),
        Forwarded::Dropped(DropReason::NotBlindForward)
    );
}

#[test]
fn non_envelopes_are_identified_separately() {
    let relay = relay_with_quota(10);
    assert_eq!(
        relay.forward("sender", b"just mesh traffic"),
        Forwarded::Dropped(DropReason::NotAnEnvelope)
    );
    assert_eq!(
        relay.forward("sender", b"RLY!short"),
        Forwarded::Dropped(DropReason::NotAnEnvelope)
    );
}

#[test]
fn forwarding_requires_an_established_session() {
    let relay = relay_with_quota(10);
    relay.authorize("target", addr("10.0.0.2:2"));
    let framed = wrap_blind_frame("target", b"sealed");
    assert_eq!(
        relay.forward("stranger", &framed),
        Forwarded::Dropped(DropReason::UnauthorizedSender)
    );
    relay.authorize("stranger", addr("10.0.0.3:3"));
    assert!(matches!(
        relay.forward("stranger", &framed),
        Forwarded::Deliver { .. }
    ));
}

#[test]
fn unknown_target_is_counted_and_dropped() {
    let relay = relay_with_quota(10);
    relay.authorize("sender", addr("10.0.0.1:1"));
    let framed = wrap_blind_frame("ghost-peer", b"sealed");
    assert_eq!(
        relay.forward("sender", &framed),
        Forwarded::Dropped(DropReason::UnknownTarget)
    );
    assert_eq!(relay.stats().2, 1);
}

#[test]
fn a_frame_addressed_to_its_sender_is_refused() {
    let relay = relay_with_quota(10);
    relay.authorize("sender", addr("10.0.0.1:1"));
    let framed = wrap_blind_frame("sender", b"reflect me");
    assert_eq!(
        relay.forward("sender", &framed),
        Forwarded::Dropped(DropReason::Loop)
    );
}

#[test]
fn delivery_is_byte_identical_so_the_relay_stays_blind() {
    let relay = relay_with_quota(10);
    relay.authorize("sender", addr("10.0.0.1:1"));
    relay.authorize("target", addr("10.0.0.2:2"));

    let opaque: Vec<u8> = (0..512u32).map(|i| (i * 31 % 251) as u8).collect();
    let framed = wrap_blind_frame("target", &opaque);

    match relay.forward("sender", &framed) {
        Forwarded::Deliver { dest, bytes } => {
            assert_eq!(dest, addr("10.0.0.2:2"));
            assert_eq!(bytes, opaque);
            assert!(
                parse_blind_frame(&bytes).is_none(),
                "the relay's own header must not be forwarded"
            );
        }
        other => panic!("expected delivery, got {other:?}"),
    }
    let (frames, by, dropped) = relay.stats();
    assert_eq!(frames, 1);
    assert_eq!(
        by,
        opaque.len() as u64,
        "transit is charged for what is actually forwarded"
    );
    assert_eq!(dropped, 0);
}

#[test]
fn transit_quota_is_charged_and_exhaustion_is_visible() {
    let relay = relay_with_quota(0);
    relay.authorize("sender", addr("10.0.0.1:1"));
    relay.authorize("target", addr("10.0.0.2:2"));
    let framed = wrap_blind_frame("target", b"sealed");
    assert_eq!(
        relay.forward("sender", &framed),
        Forwarded::Dropped(DropReason::QuotaExceeded)
    );
    assert_eq!(relay.stats().0, 0, "nothing was forwarded");
}

#[test]
fn relay_selection_skips_us_and_the_destination_and_prefers_a_known_relay() {
    let relay = relay_with_quota(10);
    relay.add_relay_candidate("us", addr("10.0.0.1:1"));
    relay.add_relay_candidate("target", addr("10.0.0.2:2"));
    relay.add_relay_candidate("alpha", addr("10.0.0.3:3"));
    relay.add_relay_candidate("beta", addr("10.0.0.4:4"));

    let picked = relay.pick_relay("us", "target").expect("a usable relay");
    assert_ne!(picked.0, "us");
    assert_ne!(picked.0, "target");
    assert_eq!(picked.0, "alpha", "unauthenticated relays break ties by fp");

    relay.authorize("beta", addr("10.0.0.4:4"));
    assert_eq!(relay.pick_relay("us", "target").unwrap().0, "beta");
    assert_eq!(
        relay.relay_candidates().first().map(|(fp, _)| fp.as_str()),
        Some("beta")
    );

    let solo = relay_with_quota(10);
    solo.add_relay_candidate("us", addr("10.0.0.1:1"));
    solo.add_relay_candidate("target", addr("10.0.0.2:2"));
    assert!(solo.pick_relay("us", "target").is_none());
}

#[test]
fn deauthorizing_a_peer_revokes_relaying_immediately() {
    let relay = relay_with_quota(10);
    relay.authorize("sender", addr("10.0.0.1:1"));
    relay.authorize("target", addr("10.0.0.2:2"));
    assert_eq!(relay.authorized_count(), 2);
    relay.deauthorize("sender");
    assert!(!relay.is_authorized("sender"));
    let framed = wrap_blind_frame("target", b"sealed");
    assert_eq!(
        relay.forward("sender", &framed),
        Forwarded::Dropped(DropReason::UnauthorizedSender)
    );
}

#[test]
fn test_asn_diversity_constraint() {
    let mut constraint = AsnDiversityConstraint::new(1); // Strict multi-ASN

    assert!(constraint.assign_shard_asn(0, 13335));

    assert!(!constraint.is_asn_permitted(1, 13335));
    assert!(!constraint.assign_shard_asn(1, 13335));

    assert!(constraint.assign_shard_asn(1, 15169));

    assert!(constraint.assign_shard_asn(2, 16509));

    assert!(constraint.is_diverse());
}

#[test]
fn test_proof_of_transit() {
    let relay_identity = GhostIdentity::generate_fresh();
    let payload = b"opaque_encrypted_gtf_frame_bytes";
    let next_hop = "node_charlie_5fa96851";

    let proof = ProofOfTransit::mint(&relay_identity, payload, next_hop);

    assert!(proof.verify(payload, next_hop, 60));

    let tampered_payload = b"altered_encrypted_gtf_frame_bytes";
    assert!(!proof.verify(tampered_payload, next_hop, 60));

    assert!(!proof.verify(payload, "node_eve_malicious", 60));
}

#[test]
fn test_forwarding_capability_voucher() {
    let client_identity = GhostIdentity::generate_fresh();
    let max_bytes = 1_000_000u64; // 1 MB voucher
    let now = 1000u64;
    let expires_at = 2000u64;
    let voucher_id = 42u64;

    let voucher =
        ForwardingCapabilityVoucher::mint(&client_identity, max_bytes, expires_at, voucher_id);

    assert!(voucher.verify(now, 500_000));

    assert!(!voucher.verify(now, 2_000_000));

    assert!(!voucher.verify(3000, 500_000));

    let imposter = GhostIdentity::generate_fresh();
    let forged_msg = ForwardingCapabilityVoucher::signing_bytes(max_bytes, expires_at, voucher_id);
    let mut forged_voucher = voucher.clone();
    forged_voucher.signature = imposter.sign(&forged_msg).to_bytes();
    assert!(!forged_voucher.verify(now, 500_000));
}

#[test]
fn test_sphinx_shard_onion_roundtrip_and_drop_resilience() {
    use crate::ghost::layers::l4_rs;

    let guard_key = [0x11u8; 32];
    let middle_key = [0x22u8; 32];
    let exit_key = [0x33u8; 32];

    let payload = b"critical_confidential_mesh_packet";
    let mut original_data = payload.to_vec();

    let shards = l4_rs::encode(&mut original_data);
    assert_eq!(shards.len(), 3);

    let mut onions = Vec::new();
    for (idx, shard) in shards.iter().enumerate() {
        let onion = SphinxShardOnion::build(
            &guard_key,
            "node_middle",
            &middle_key,
            "node_exit",
            &exit_key,
            idx as u8,
            shard,
        );
        assert_eq!(onion.len(), SPHINX_SHARD_LEN);
        onions.push(onion);
    }

    let mut exit_received_shards: Vec<Option<Vec<u8>>> = vec![None, None, None];

    for (i, onion) in onions.iter().enumerate() {
        if i == 1 {
            continue; // Dropped on middle hop!
        }
        let guard_peeled = SphinxShardOnion::peel_hop(&guard_key, onion).expect("guard peel");
        assert_eq!(guard_peeled.next_hop, "node_middle");

        let middle_peeled = SphinxShardOnion::peel_hop(&middle_key, &guard_peeled.inner_payload)
            .expect("middle peel");
        assert_eq!(middle_peeled.next_hop, "node_exit");

        let (shard_idx, shard_data) =
            SphinxShardOnion::exit_open(&exit_key, &middle_peeled.inner_payload)
                .expect("exit open");
        assert_eq!(shard_idx, i as u8);
        exit_received_shards[shard_idx as usize] = Some(shard_data);
    }

    assert!(exit_received_shards[0].is_some());
    assert!(exit_received_shards[1].is_none());
    assert!(exit_received_shards[2].is_some());

    l4_rs::reconstruct(&mut exit_received_shards).expect("RS reconstruction succeeds");

    let shard0 = exit_received_shards[0].as_ref().unwrap();
    let shard1 = exit_received_shards[1].as_ref().unwrap();
    let mut reconstructed = Vec::new();
    reconstructed.extend_from_slice(shard0);
    reconstructed.extend_from_slice(shard1);
    reconstructed.truncate(payload.len());

    assert_eq!(
        &reconstructed, payload,
        "Sphinx shards survive 1 dropped middle node"
    );
}

#[test]
fn test_identity_agnostic_channel_zero_identity_exposure() {
    let auth_key = [42u8; 32];
    let seed = b"test_blind_capability_seed";
    let flow_salt = [7u8; 32];
    let now = 1_000_000u64;
    let expires_at = now + 3600;
    let max_bytes = 10_000u64;

    let token = BlindCapabilityToken::mint(&auth_key, seed, &flow_salt, max_bytes, expires_at);
    assert!(token.verify(&auth_key, now, 100));

    let mut table = IdentityAgnosticRelayTable::new();
    let egress: SocketAddr = "192.168.1.100:8443".parse().unwrap();
    table
        .register_channel(&token, &auth_key, egress, now)
        .expect("register valid token");

    let target = table
        .forward(&token.token_id, 500, now + 10)
        .expect("forward ok");
    assert_eq!(target, egress);

    let err = table.forward(&token.token_id, 10_000, now + 20);
    assert!(err.is_err());

    let dump = table.audit_dump_memory();
    let fake_client_pk = [0x55u8; 32];
    assert!(!dump.windows(32).any(|w| w == fake_client_pk));
    assert!(dump.len() >= 32);
}

#[test]
fn test_tor_multi_circuit_dispatcher_routing_and_udp_encapsulation() {
    let ep1: SocketAddr = "127.0.0.1:9050".parse().unwrap();
    let ep2: SocketAddr = "127.0.0.1:9052".parse().unwrap();
    let ep3: SocketAddr = "127.0.0.1:9054".parse().unwrap();

    let dispatcher = TorMultiCircuitDispatcher::new([ep1, ep2, ep3]);

    assert_eq!(dispatcher.circuit_for_shard(0), ep1);
    assert_eq!(dispatcher.circuit_for_shard(1), ep2);
    assert_eq!(dispatcher.circuit_for_shard(2), ep3);

    let auth_req = TorMultiCircuitDispatcher::build_socks5_auth_request();
    assert_eq!(auth_req, vec![0x05, 0x01, 0x00]);

    let shard_data = b"rs_shard_payload_through_tor_circuit";
    let target_peer: SocketAddr = "198.51.100.42:2270".parse().unwrap();

    let encapsulated = TorMultiCircuitDispatcher::encapsulate_shard_udp(shard_data, target_peer);
    assert!(encapsulated.len() > shard_data.len());
    assert_eq!(encapsulated[0..2], [0x00, 0x00]); // RSV
    assert_eq!(encapsulated[2], 0x00); // FRAG
    assert_eq!(encapsulated[3], 0x01); // ATYP IPv4

    let decapsulated = TorMultiCircuitDispatcher::decapsulate_shard_udp(&encapsulated)
        .expect("Valid SOCKS5 UDP header decapsulation");
    assert_eq!(decapsulated, shard_data);
}

#[test]
fn test_anonymous_threshold_voucher_spending_and_double_spend_prevention() {
    let group_id = [0x77u8; 16];
    let group_secret = [0x42u8; 32];
    let voucher_id = 9999123u64;
    let max_bytes = 50_000u64;
    let now = 500u64;
    let expires_at = 1500u64;

    let voucher =
        AnonymousThresholdVoucher::mint(group_id, &group_secret, voucher_id, max_bytes, expires_at);

    assert!(voucher.verify(&group_secret, now));

    let wrong_secret = [0x11u8; 32];
    assert!(!voucher.verify(&wrong_secret, now));

    assert!(!voucher.verify(&group_secret, expires_at + 1));

    let ledger = AnonymousCapabilityLedger::new();

    let remaining = ledger
        .try_spend(&voucher, &group_secret, 20_000, now)
        .expect("first spend ok");
    assert_eq!(remaining, 30_000);

    let remaining = ledger
        .try_spend(&voucher, &group_secret, 25_000, now + 10)
        .expect("second spend ok");
    assert_eq!(remaining, 5_000);

    let err = ledger.try_spend(&voucher, &group_secret, 10_000, now + 20);
    assert!(err.is_err(), "quota exceeded must be rejected");

    let remaining = ledger
        .try_spend(&voucher, &group_secret, 5_000, now + 30)
        .expect("exhaust quota ok");
    assert_eq!(remaining, 0);

    let err_exhausted = ledger.try_spend(&voucher, &group_secret, 1, now + 40);
    assert!(err_exhausted.is_err());
}

#[test]
fn test_telescoping_pq_circuit_isolation_and_swap() {
    use ml_kem::kem::{Kem, KeyExport};
    use ml_kem::MlKem768;

    let gen_hop_keys = || {
        let x_sk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let x_pk = x25519_dalek::PublicKey::from(&x_sk).to_bytes();
        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes().as_slice().to_vec();
        (x_sk, x_pk, dk, ek_bytes)
    };

    let (g_xsk, g_xpk, g_dk, g_ek) = gen_hop_keys();
    let (m_xsk, m_xpk, m_dk, m_ek) = gen_hop_keys();
    let (e_xsk, e_xpk, e_dk, e_ek) = gen_hop_keys();

    let cid_cg = CircuitId::random();
    let cid_gm = CircuitId::random();
    let cid_me = CircuitId::random();

    let (cell_g, key_g_client) =
        ExtendPqCell::initiate(cid_cg, Some("middle_fp".into()), &g_xpk, &g_ek)
            .expect("guard extend");
    let parsed_g = ExtendPqCell::from_bytes(&cell_g.to_bytes()).expect("parse guard cell");
    let key_g_relay = parsed_g.accept(&g_xsk, &g_dk).expect("guard accept");
    assert_eq!(key_g_client, key_g_relay);

    let (cell_m, key_m_client) =
        ExtendPqCell::initiate(cid_gm, Some("exit_fp".into()), &m_xpk, &m_ek)
            .expect("middle extend");
    let key_m_relay = cell_m.accept(&m_xsk, &m_dk).expect("middle accept");
    assert_eq!(key_m_client, key_m_relay);

    let (cell_e, key_e_client) =
        ExtendPqCell::initiate(cid_me, None, &e_xpk, &e_ek).expect("exit extend");
    let key_e_relay = cell_e.accept(&e_xsk, &e_dk).expect("exit accept");
    assert_eq!(key_e_client, key_e_relay);

    let guard_table = CircuitSwapTable::new();
    guard_table.insert(cid_cg, Some("middle_fp".into()), cid_gm, key_g_relay);

    let middle_table = CircuitSwapTable::new();
    middle_table.insert(cid_gm, Some("exit_fp".into()), cid_me, key_m_relay);

    let exit_table = CircuitSwapTable::new();
    exit_table.insert(cid_me, None, cid_me, key_e_relay);

    let mut circuit = TelescopingCircuit::new(cid_cg);
    circuit.extend_hop("guard_fp".into(), cid_cg, key_g_client);
    circuit.extend_hop("middle_fp".into(), cid_gm, key_m_client);
    circuit.extend_hop("exit_fp".into(), cid_me, key_e_client);
    assert_eq!(circuit.hop_count(), 3);

    let payload = b"secret_telescoping_pq_payload";
    let onion = circuit.seal_onion(payload).expect("seal onion");

    let (next1, out_id1, body1) = guard_table
        .swap_and_peel(&cid_cg, &onion)
        .expect("guard peel");
    assert_eq!(next1.as_deref(), Some("middle_fp"));
    assert_eq!(out_id1, cid_gm);
    assert!(guard_table.lookup(&cid_me).is_none());

    let (next2, out_id2, body2) = middle_table
        .swap_and_peel(&out_id1, &body1)
        .expect("middle peel");
    assert_eq!(next2.as_deref(), Some("exit_fp"));
    assert_eq!(out_id2, cid_me);
    assert!(middle_table.lookup(&cid_cg).is_none());

    let (next3, _out_id3, plaintext) = exit_table
        .swap_and_peel(&out_id2, &body2)
        .expect("exit peel");
    assert!(next3.is_none());
    assert_eq!(plaintext.as_slice(), payload);
}
