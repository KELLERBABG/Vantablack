use super::*;
use std::path::Path;

fn host_state_lock() -> parking_lot::MutexGuard<'static, ()> {
    static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    LOCK.lock()
}

fn fresh_voucher(
    epoch: u64,
    quota: u32,
) -> vantablack::ghost::net::bandwidth_voucher::BandwidthVoucher {
    let mut preimage = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut preimage);
    vantablack::ghost::net::bandwidth_voucher::BandwidthVoucher::mint(
        preimage,
        epoch,
        quota,
        [0x51u8; 32],
    )
}

#[test]
fn a_braid_fork_revokes_the_peer_and_a_replay_is_stale() {
    let mut real = braid_identity::BraidLock::from_seed([0x42u8; 32]);
    let mut clone =
        braid_identity::BraidLock::restore(real.secret_state().0, real.braid(), real.height());
    let a = real.advance(b"wifi");
    let b = clone.advance(b"five-g");
    assert_eq!(a.parent_pk, b.parent_pk);

    let peer = "braid-unit-fork";
    let mut first = braid::MAGIC.to_vec();
    first.extend_from_slice(&a.to_bytes());
    assert!(braid::handle_pdu(peer, &first));
    assert!(!braid::peer_revoked(peer), "one transition is not a fork");

    let mut second = braid::MAGIC.to_vec();
    second.extend_from_slice(&b.to_bytes());
    assert!(braid::handle_pdu(peer, &second));
    assert!(
        braid::peer_revoked(peer),
        "two children of one key revoke it"
    );

    assert!(braid::handle_pdu(peer, &first));
    assert!(braid::peer_revoked(peer));
    let (tracked, revoked) = braid::stats();
    assert!(tracked >= 1 && revoked >= 1);
}

#[test]
fn a_tampered_braid_transition_never_revokes_an_innocent_peer() {
    let mut node = braid_identity::BraidLock::from_seed([0x43u8; 32]);
    let mut transition = node.advance(b"tamper").to_bytes();
    transition[48] ^= 0x01; // the child key, inside the signed message
    let peer = "braid-unit-tamper";
    let mut payload = braid::MAGIC.to_vec();
    payload.extend_from_slice(&transition);
    assert!(braid::handle_pdu(peer, &payload));
    assert!(!braid::peer_revoked(peer));
    assert!(!braid::handle_pdu("other-peer", b"not a braid"));
}

#[test]
fn three_entropy_shares_freeze_a_round_and_advance_the_grid() {
    let round = beacon_wire::current_round(now_secs());
    let before = beacon_wire::snapshot();
    for (i, fingerprint) in ["entropy-a", "entropy-b", "entropy-c"].iter().enumerate() {
        let mut payload = beacon_wire::MAGIC.to_vec();
        payload.extend_from_slice(&round.to_be_bytes());
        payload.extend_from_slice(&[0x10 + i as u8; 32]);
        let grid = vantablack::ghost::net::BeaconGridEpoch::new(0, 0, [0u8; 16]).to_bytes();
        payload.extend_from_slice(&grid);
        assert!(beacon_wire::handle_pdu(fingerprint, &payload));
    }
    let frozen = beacon_wire::last_output().expect("a third share finalizes the round");
    assert_ne!(frozen, [0u8; 32]);

    let mut late = beacon_wire::MAGIC.to_vec();
    late.extend_from_slice(&round.to_be_bytes());
    late.extend_from_slice(&[0x44u8; 32]);
    assert!(beacon_wire::handle_pdu("entropy-d", &late));
    assert_eq!(beacon_wire::last_output(), Some(frozen));

    let after = beacon_wire::snapshot();
    assert_eq!(
        after.1,
        before.1 + 1,
        "the grid cycle advances on every frozen round"
    );
    assert_eq!(after.2, before.2 + 1, "exactly one round was frozen");
}

#[test]
fn a_dtn_payload_survives_the_vault_and_is_gone_after_its_epoch() {
    let peer = "vault-unit-peer";
    let payload = b"GHOST_PEX2____ descriptor batch that belongs in a blind chunk";
    let epoch = vault::epoch_secs();
    let now = (now_secs() / epoch) * epoch + 10;
    let descriptor = vault::deposit_at(peer, payload, now).expect("deposits");
    assert!(descriptor.starts_with(vault::DESCRIPTOR_MAGIC));
    assert!(vault::chunk_count() >= 1);

    let recovered = vault::open_at(&descriptor, now + 1).expect("opens inside the epoch");
    assert_eq!(recovered, payload);
    assert!(
        vault::stored_count() >= 1,
        "the descriptor is still retryable"
    );

    let descriptor = vault::deposit_at(peer, b"second bundle", now).expect("second deposit");
    assert_eq!(
        vault::open_at(&descriptor, now + 10_000),
        Err(vault::OpenError::Expired),
        "a bundle past its die_at cannot be opened even with its descriptor"
    );
}

#[test]
fn a_tampered_descriptor_is_corrupt_not_delivered() {
    let epoch = vault::epoch_secs();
    let now = (now_secs() / epoch) * epoch + 10;
    let mut descriptor = vault::deposit_at("vault-tamper", b"payload", now).expect("deposits");
    let last = descriptor.len() - 1;
    descriptor[last] ^= 0xFF; // last commitment byte
    assert_eq!(
        vault::open_at(&descriptor, now + 1),
        Err(vault::OpenError::Corrupt)
    );
    assert_eq!(
        vault::open_at(b"GHOST_PEX_____ legacy", now),
        Ok(b"GHOST_PEX_____ legacy".to_vec())
    );
}

#[test]
fn relay_transit_is_refused_without_a_voucher_and_charged_with_one() {
    let peer = "voucher-unit-peer";
    assert!(
        !voucher::charge_for_test(peer, 1024),
        "no voucher, no transit"
    );

    let epoch = now_secs() / 3_600;
    let granted = voucher::present_for_test(peer, &fresh_voucher(epoch, 8)).expect("redeems");
    assert_eq!(granted, 8);
    assert!(voucher::charge_for_test(peer, 3_000_000), "one MB charged");
    assert!(
        voucher::charge_for_test(peer, 3_000_000),
        "second MB charged"
    );
    assert!(
        !voucher::charge_for_test(peer, 32 * 1_048_576),
        "overdraw refused"
    );
}

#[test]
fn a_polysemic_probe_learns_which_paths_survived() {
    let (id, n, k, shards) = worlds::encode_probe(3, b"PROB").expect("encodes");
    assert_eq!((n, k), (3, 2));
    assert_eq!(shards.len(), 3);

    let from: IpAddr = "192.0.2.7".parse().unwrap();
    assert!(worlds::handle_datagram(&worlds::wrap(&id, 0, n, k, &shards[0]), from).is_none());
    let (survivors, message) =
        worlds::handle_datagram(&worlds::wrap(&id, 2, n, k, &shards[2]), from)
            .expect("two shards collapse the world");
    assert_eq!(survivors, vec![0, 2]);
    assert_eq!(&message[4..], b"PROB");
    assert_eq!(worlds::group_count(), 0, "the group is consumed");
    assert!(
        worlds::encode_probe(2, b"PROB").is_none(),
        "a 2-path link has no k=n-1 world"
    );
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("vb-braid-{tag}-{}-{nanos}", std::process::id()))
}

fn transition_of(payload: &[u8]) -> braid_identity::Transition {
    braid_identity::Transition::from_bytes(&payload[braid::MAGIC.len()..])
        .expect("a braid payload carries one transition")
}

fn framed_transition(transition: &braid_identity::Transition) -> Vec<u8> {
    let mut payload = braid::MAGIC.to_vec();
    payload.extend_from_slice(&transition.to_bytes());
    payload
}

#[test]
fn a_restarted_node_continues_its_persisted_chain_instead_of_forking() {
    let root = unique_dir("restart");
    let our_fp = "braid-restart-self";
    let peer_fp = "braid-restart-peer";

    let first_payload = braid::advance_with(Some(&root), our_fp, peer_fp, b"session-1")
        .expect("a durable advance publishes");
    let first = transition_of(&first_payload);
    assert_eq!(first.height, 1);
    let mut peer_chain = braid_identity::BraidChain::new();
    assert_eq!(
        peer_chain.accept(&first),
        braid_identity::BraidVerdict::Extended
    );

    braid::forget_for_test(peer_fp);
    assert_eq!(braid::restore_from(&root, our_fp), 1);

    assert_eq!(
        braid::tip_payload(peer_fp).expect("the published tip is restored"),
        first_payload
    );
    let second_payload = braid::advance_with(Some(&root), our_fp, peer_fp, b"session-2")
        .expect("the restored chain advances");
    let second = transition_of(&second_payload);
    assert_eq!(second.height, 2);
    assert_eq!(
        second.parent_pk, first.next_pk,
        "the chain continues from the key the peer accepted"
    );
    assert_eq!(
        peer_chain.accept(&second),
        braid_identity::BraidVerdict::Extended
    );
    assert!(
        !peer_chain.is_revoked(&first.parent_pk),
        "an honest restart must never be revoked as a clone"
    );

    braid::forget_for_test(peer_fp);
    assert_eq!(braid::restore_from(&root, our_fp), 1);
    let third = transition_of(
        &braid::advance_with(Some(&root), our_fp, peer_fp, b"session-3").expect("advances again"),
    );
    assert_eq!(third.height, 3);
    assert_eq!(third.parent_pk, second.next_pk);
    assert_eq!(
        peer_chain.accept(&third),
        braid_identity::BraidVerdict::Extended
    );

    braid::forget_for_test(peer_fp);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ingesting_a_peers_transition_never_seeds_or_advances_our_own_chain() {
    let peer_fp = "braid-split-peer";
    let mut theirs = braid_identity::BraidLock::from_seed([0x77u8; 32]);
    let their_transition = theirs.advance(b"their session");

    let mut payload = braid::MAGIC.to_vec();
    payload.extend_from_slice(&their_transition.to_bytes());
    assert!(braid::handle_pdu(peer_fp, &payload));
    assert_eq!(braid::our_height(peer_fp), None, "a verifier is not a lock");
    assert!(braid::tip_payload(peer_fp).is_none());

    let ours_payload = braid::advance_with(None, "braid-split-self", peer_fp, b"our session")
        .expect("publishes in memory");
    let ours = transition_of(&ours_payload);
    assert_eq!(ours.height, 1);
    let genesis =
        braid_identity::BraidLock::from_seed(braid::seed_for("braid-split-self", peer_fp));
    assert_eq!(ours.parent_pk, genesis.identity());
    assert_ne!(ours.parent_pk, their_transition.next_pk);
    assert_eq!(braid::our_height(peer_fp), Some(1));
    braid::forget_for_test(peer_fp);
}

#[test]
fn a_transition_before_boot_restore_is_refused_rather_than_signed() {
    let peer_fp = "braid-preboot-peer";
    assert!(
        braid::advance_and_tip("braid-preboot-self", peer_fp, b"early session").is_none(),
        "no durable root means no signature"
    );
    assert_eq!(braid::our_height(peer_fp), None, "no lock was created");
    assert!(braid::tip_payload(peer_fp).is_none());
}

#[test]
fn verifier_state_and_fork_proofs_survive_restart_through_the_journal() {
    let root = unique_dir("verifier");

    let mut honest = braid_identity::BraidLock::from_seed([0x31u8; 32]);
    let mut sibling = braid_identity::BraidLock::restore(
        honest.secret_state().0,
        honest.braid(),
        honest.height(),
    );
    let linear = honest.advance(b"first session");
    let sibling_transition = sibling.advance(b"a sibling of it");
    assert_eq!(linear.parent_pk, sibling_transition.parent_pk);
    let peer_linear = "braid-journal-linear";
    assert!(braid::handle_pdu_at(
        Some(&root),
        peer_linear,
        &framed_transition(&linear)
    ));

    let mut real = braid_identity::BraidLock::from_seed([0x32u8; 32]);
    let mut clone =
        braid_identity::BraidLock::restore(real.secret_state().0, real.braid(), real.height());
    let a = real.advance(b"wifi");
    let b = clone.advance(b"five-g");
    let peer_fork = "braid-journal-fork";
    assert!(braid::handle_pdu_at(
        Some(&root),
        peer_fork,
        &framed_transition(&a)
    ));
    assert!(!braid::peer_revoked(peer_fork));
    assert!(braid::handle_pdu_at(
        Some(&root),
        peer_fork,
        &framed_transition(&b)
    ));
    assert!(braid::peer_revoked(peer_fork));

    braid::forget_for_test(peer_linear);
    braid::forget_for_test(peer_fork);
    assert!(!braid::peer_revoked(peer_fork));

    assert_eq!(braid::restore_verifiers(&root), 2);
    assert!(
        braid::peer_revoked(peer_fork),
        "the fork is remembered across the restart"
    );

    assert!(braid::handle_pdu_at(
        Some(&root),
        peer_linear,
        &framed_transition(&sibling_transition)
    ));
    assert!(
        braid::peer_revoked(peer_linear),
        "the accepted child was replayed from the journal"
    );

    braid::forget_for_test(peer_linear);
    braid::forget_for_test(peer_fork);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_transition_whose_state_cannot_be_fsynced_is_not_published() {
    let blocker = unique_dir("unwritable");
    std::fs::write(&blocker, b"not a directory").expect("create the blocker file");
    let peer_fp = "braid-unwritable-peer";

    assert!(
        braid::advance_with(
            Some(blocker.as_path()),
            "braid-unwritable-self",
            peer_fp,
            b"session"
        )
        .is_none(),
        "a state directory that cannot be written must not yield a transition"
    );
    assert!(
        braid::tip_payload(peer_fp).is_none(),
        "nothing was published, so there is no tip to re-gossip"
    );
    braid::forget_for_test(peer_fp);
    let _ = std::fs::remove_file(Path::new(&blocker));
}

#[test]
fn three_hosts_hold_every_piece_and_none_stays_local() {
    let peer = "vault-mesh-peer";
    let payload = b"GHOST_PEX2____ a batch that belongs on three other machines";
    let epoch = vault::epoch_secs();
    let now = (now_secs() / epoch) * epoch + 10;
    let hosts: Vec<String> = ["mesh-host-a", "mesh-host-b", "mesh-host-c"]
        .iter()
        .map(|host| host.to_string())
        .collect();
    let _serial = host_state_lock();
    vault::clear_hosts_for_test();

    let descriptor =
        vault::deposit_with_hosts(peer, payload, now, &hosts).expect("deposits for placement");
    assert_eq!(
        vault::distributed_hosts_for_test(&descriptor).as_deref(),
        Some(hosts.as_slice()),
        "the plan names exactly the three hosts"
    );
    assert_eq!(
        vault::local_chunks_for_test(&descriptor),
        Some(0),
        "a placed bundle leaves no chunk in the local vault"
    );
    assert_eq!(
        vault::open_at(&descriptor, now + 1),
        Err(vault::OpenError::Corrupt),
        "this node holds below threshold and must not be able to open it"
    );

    let mut placements = 0usize;
    for host in &hosts {
        for pdu in vault::take_outbox(host) {
            assert!(
                vault::handle_pdu(host, &pdu).is_some(),
                "every queued PDU is a vault PDU"
            );
            placements += 1;
        }
    }
    assert!(
        placements > 6,
        "three shares, three archive shards and at least one chunk were placed"
    );
    assert_eq!(
        vault::hosted_counts_for_test(),
        (3, 3, 1),
        "each host keeps one share, one shard and its chunk"
    );

    let recovered = vault::open_from_hosts_for_test(&descriptor, now + 1)
        .expect("the hosted pieces reconstruct the bundle");
    assert_eq!(recovered, payload);

    vault::forget(&descriptor);
    for host in &hosts {
        for pdu in vault::take_outbox(host) {
            assert!(vault::handle_pdu(host, &pdu).is_some());
        }
    }
    assert_eq!(
        vault::hosted_counts_for_test(),
        (0, 0, 0),
        "forget purges the mesh copy too"
    );
}

#[test]
fn fewer_than_three_hosts_keeps_the_bundle_local() {
    let epoch = vault::epoch_secs();
    let now = (now_secs() / epoch) * epoch + 10;
    let hosts = vec!["only-host".to_string(), "second-host".to_string()];
    let descriptor = vault::deposit_with_hosts(
        "vault-local-peer",
        b"two hosts is not a committee",
        now,
        &hosts,
    )
    .expect("deposits locally");
    assert!(
        vault::distributed_hosts_for_test(&descriptor).is_none(),
        "the plan is local, not distributed"
    );
    assert!(
        vault::take_outbox("only-host").is_empty(),
        "no placement PDU was queued"
    );
    assert_eq!(
        vault::open_at(&descriptor, now + 1),
        Ok(b"two hosts is not a committee".to_vec())
    );
}

#[test]
fn a_keep_proof_pdu_renews_a_hosted_chunks_retention() {
    let _serial = host_state_lock();
    let id = [0x5Au8; 32];
    let commitment = dead_drop::BlindDeadDropBlob::derive_commitment(&id, 0);
    let store = vault::store_chunk_for_test(&id, &commitment, 1_000, 100, b"blind chunk");
    assert!(vault::handle_pdu("keep-host", &store).is_some());
    assert_eq!(
        vault::hosted_keep_timestamp(&commitment),
        Some(1_000),
        "the chunk is stamped with its deposit time"
    );

    assert!(vault::handle_pdu("keep-host", &vault::keep_for_test(&id, &[commitment])).is_some());
    assert!(
        vault::hosted_keep_timestamp(&commitment) > Some(1_000),
        "the keep-proof moved the retention stamp to now"
    );
    vault::handle_pdu("keep-host", &vault::purge_for_test(&id));
}

#[test]
fn erosion_windows_are_parsed_with_a_floor() {
    assert_eq!(vault::window_value_for_test(Some("120"), 3_600, 60), 120);
    assert_eq!(
        vault::window_value_for_test(Some(" 45 "), 900, 1),
        45,
        "surrounding whitespace is trimmed"
    );
    assert_eq!(
        vault::window_value_for_test(Some("10"), 3_600, 60),
        3_600,
        "below the floor is treated as unset"
    );
    assert_eq!(
        vault::window_value_for_test(Some("not a number"), 3_600, 60),
        3_600
    );
    assert_eq!(vault::window_value_for_test(None, 3_600, 60), 3_600);
    assert!(vault::epoch_secs() >= 60 && vault::ttl_secs() >= 1);
}

#[test]
fn onion_and_blind_transit_draw_on_the_same_voucher() {
    let peer = "voucher-unified-peer";
    let epoch = now_secs() / 3_600;
    voucher::present_for_test(peer, &fresh_voucher(epoch, 4)).expect("redeems");
    assert!(voucher::charge_as_for_test(
        peer,
        2 * 1_048_576,
        voucher::Transit::Onion
    ));
    assert!(
        voucher::charge_as_for_test(peer, 2 * 1_048_576, voucher::Transit::Blind),
        "the same quota pays for both forwarding paths"
    );
    assert!(
        !voucher::charge_as_for_test(peer, 1_048_576, voucher::Transit::Onion),
        "one bank, exhausted"
    );
    let stats = voucher::stats();
    assert!(stats["onion_bytes"].as_u64().unwrap_or(0) >= 2 * 1_048_576);
    assert!(stats["blind_bytes"].as_u64().unwrap_or(0) >= 2 * 1_048_576);
}

#[test]
fn the_status_document_reports_beacon_and_braid_counters() {
    let status = status_json(7);
    assert_eq!(status["entropy_beacon"]["threshold"], 3);
    assert_eq!(status["entropy_beacon"]["participants"], 7);
    assert_eq!(
        status["entropy_beacon"]["peers_per_round"], 2,
        "seven peers can fill two three-share rounds"
    );
    assert_eq!(
        status_json(2)["entropy_beacon"]["peers_per_round"],
        0,
        "two peers cannot fill a round"
    );
    assert!(status["braid"]["tracked_peers"].is_number());
    assert!(status["braid"]["revoked_peers"].is_number());
    assert!(status["braid"]["quarantined_peers"].is_number());
    assert!(status["vault"]["epoch_secs"].as_u64().unwrap_or(0) >= 60);
    assert!(status["voucher"]["onion_bytes"].is_number());
    assert!(status["sheaf"]["vertices"].is_number());
    assert!(status["metabolic"]["domains"].is_number());
    assert!(status["metabolic"]["theta"].is_number());
    assert!(status["energy_currency"]["accepted_receipts"].is_number());
    assert_eq!(status["sharded_compute"]["max_offload_degree"], 2);
}

#[test]
fn sheaf_detects_split_world_cycle_and_accepts_consistent_triangle() {
    let ok = sheaf_monitor::reset_and_record_for_test(&[
        ("a", "b", [1, 2, 0]),
        ("b", "c", [0, -1, 1]),
        ("c", "a", [-1, -1, -1]),
    ]);
    assert_eq!(ok["vertices"], 3);
    assert_eq!(ok["edges"], 3);
    assert_eq!(ok["split_world_detected"], false);
    assert_eq!(ok["obstruction_cycles"], 0);

    let split = sheaf_monitor::reset_and_record_for_test(&[
        ("a", "b", [1, 0, 0]),
        ("b", "c", [0, 0, 0]),
        ("c", "a", [0, 0, 0]),
    ]);
    assert_eq!(split["split_world_detected"], true);
    assert_eq!(split["obstruction_cycles"], 1);
}

#[test]
fn metabolic_collapses_same_prefix_sybils_and_decays_across_half_life() {
    let sybil_pulses: Vec<(IpAddr, u64)> = (1u8..=50)
        .map(|host| {
            (
                IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, host)),
                1_000,
            )
        })
        .collect();
    let sybil = metabolic_guard::reset_and_record_for_test(60.0, 1.5, &sybil_pulses, 1_000);
    assert_eq!(sybil["domains"], 1);
    assert_eq!(sybil["mass"], 1.0);
    assert_eq!(sybil["authorized"], false);

    let mut two_domains = sybil_pulses;
    two_domains.push((IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 5)), 1_000));
    let alive = metabolic_guard::reset_and_record_for_test(60.0, 1.5, &two_domains, 1_000);
    assert_eq!(alive["domains"], 2);
    assert_eq!(alive["mass"], 2.0);
    assert_eq!(alive["authorized"], true);
    assert_eq!(alive["projected_death_secs"], 1_025);

    let decayed = metabolic_guard::status_at(1_060);
    assert_eq!(decayed["mass"], 1.0);
    assert_eq!(decayed["authorized"], false);
}

/// Tier 2: energy_currency requires distinct mutually-signed worker+witness
/// receipts, rejects self-repair and duplicate proof_id minting, and spends
/// earned credits for forwarding priority.
#[test]
fn repair_ledger_requires_distinct_mutual_signatures_and_rejects_replay() {
    use ed25519_dalek::SigningKey;
    repair_ledger::reset_for_test();
    let worker_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let witness_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let worker_pk = worker_sk.verifying_key().to_bytes();

    let proof = vantablack::ghost::net::energy_currency::ErasureRepairProof::mint(
        &worker_sk,
        [[0xAAu8; 32], [0xBBu8; 32]],
        [0xCCu8; 32],
        42,
    );

    let self_signed = repair_ledger::MutualRepairReceipt::sign_witness(proof.clone(), &worker_sk);
    assert!(
        repair_ledger::record_mutual_receipt(&self_signed).is_err(),
        "self-repair receipt must be rejected"
    );

    let valid = repair_ledger::MutualRepairReceipt::sign_witness(proof, &witness_sk);
    let pdu = valid.to_pdu();
    assert!(repair_ledger::handle_pdu("witness-peer", &pdu));
    assert_eq!(repair_ledger::balance_of(&worker_pk), 10);

    assert!(repair_ledger::handle_pdu("witness-peer", &pdu));
    assert_eq!(
        repair_ledger::balance_of(&worker_pk),
        10,
        "duplicate proof_id must not double-mint"
    );
    assert_eq!(repair_ledger::spend_for_priority(&worker_pk, 10), Ok(1));
    assert_eq!(repair_ledger::balance_of(&worker_pk), 0);
}

/// Tier 2: sharded_compute (LC-Vantablack) rejects degree > 2 non-linear
/// layers per scope rule and recovers quadratic inference across stragglers.
#[test]
fn compute_offload_enforces_quadratic_degree_bound_and_recovers_with_stragglers() {
    use vantablack::ghost::net::sharded_compute::lagrange::apply_layer;
    compute_offload::reset_for_test();

    let inputs = vec![vec![5u64, 7], vec![11, 13]];
    let asns = [64512u32, 64513, 64514, 64515, 64516, 64517];

    assert!(
        compute_offload::prepare_offload(&[1, 1, 1, 1], &inputs, 1, &asns).is_err(),
        "degree 3 non-linear layer must stay client-side"
    );

    let quad_layer = [1u64, 2, 3]; // 1 + 2x + 3x^2
    let tasks = compute_offload::prepare_offload(&quad_layer, &inputs, 1, &asns)
        .expect("quadratic layer offloads");
    let mut outputs: Vec<Option<_>> = tasks
        .iter()
        .map(|t| Some(apply_layer(&quad_layer, t)))
        .collect();
    outputs[2] = None; // drop 1 straggler; 5 remaining satisfy deg 4 + 1 = 5

    let recovered =
        compute_offload::complete_offload(2, 1, 2, 0, &outputs).expect("recovers quadratic output");
    assert_eq!(
        recovered,
        vec![
            vec![1 + 2 * 5 + 3 * 25, 1 + 2 * 7 + 3 * 49],
            vec![1 + 2 * 11 + 3 * 121, 1 + 2 * 13 + 3 * 169],
        ]
    );
    let st = compute_offload::status();
    assert_eq!(st["offloaded_jobs"], 1);
    assert_eq!(st["completed_jobs"], 1);
    assert_eq!(st["rejected_nonlinear_jobs"], 1);
}
