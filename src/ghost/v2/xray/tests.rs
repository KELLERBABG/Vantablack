use super::witness::*;
use super::*;

fn attested(fp: &str, endpoint: &str) -> (String, PeerWitness) {
    (
        fp.to_string(),
        PeerWitness {
            fingerprint: fp.to_string(),
            capabilities: 0,
            domain: domain_cluster(endpoint),
            observed_domain: None,
            seen_at: crate::ghost::v2::now_secs(),
        },
    )
}

#[test]
fn circuit_diversity_counts_attested_networks_not_hops() {
    let peers: HashMap<String, PeerWitness> = [
        attested("a", "203.0.113.7:55225"),
        attested("b", "203.0.113.9:55225"),
        attested("c", "198.51.100.4:55225"),
    ]
    .into_iter()
    .collect();
    let route = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    assert_eq!(distinct_circuit_networks(&route, &peers), Some(2));
}

#[test]
fn an_unwitnessed_hop_does_not_count_as_diverse() {
    let peers: HashMap<String, PeerWitness> = [
        attested("a", "203.0.113.7:55225"),
        attested("c", "198.51.100.4:55225"),
    ]
    .into_iter()
    .collect();
    let route = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    assert_eq!(distinct_circuit_networks(&route, &peers), None);
}

#[test]
fn an_empty_route_has_no_diversity_witness() {
    assert_eq!(distinct_circuit_networks(&[], &HashMap::new()), None);
}

#[test]
fn dns_path_is_unknown_until_a_query_is_observed() {
    assert_eq!(dns_leak_from(&DnsObservation::default(), 1_000), None);
}

#[test]
fn a_tunnelled_query_verifies_the_dns_path() {
    let obs = DnsObservation {
        first_tunnelled_at: Some(1_000),
        last_tunnelled_at: Some(1_000),
        last_direct_at: None,
    };
    assert_eq!(dns_leak_from(&obs, 1_010), Some(false));
}

#[test]
fn a_direct_lookup_fails_the_dns_path() {
    let obs = DnsObservation {
        first_tunnelled_at: Some(1_000),
        last_tunnelled_at: Some(1_000),
        last_direct_at: Some(1_020),
    };
    assert_eq!(dns_leak_from(&obs, 1_030), Some(true));
}

#[test]
fn an_old_direct_lookup_stops_failing_the_check() {
    let obs = DnsObservation {
        first_tunnelled_at: Some(1_000),
        last_tunnelled_at: Some(3_000),
        last_direct_at: Some(1_020),
    };
    assert_eq!(dns_leak_from(&obs, 3_000), Some(false));
}

#[test]
fn a_stale_tunnelled_witness_is_unknown() {
    let obs = DnsObservation {
        first_tunnelled_at: Some(1_000),
        last_tunnelled_at: Some(1_000),
        last_direct_at: None,
    };
    assert_eq!(dns_leak_from(&obs, 1_000 + DNS_WITNESS_TTL_SECS + 1), None);
}

fn witness<P: Measure>(value: P::Value) -> WireWitness<P> {
    WireWitness::observed(value, crate::ghost::v2::now_secs())
}

fn verified_input() -> LedgerInput {
    LedgerInput {
        regime: Some(Regime::Vantablack),
        public_relays: Some(500),
        circuit_hops: Some(witness(3)),
        circuit_asns: Some(3),
        transport: Some("quic".into()),
        outer_sni: Some("cdn.example".into()),
        exit_ip: None,
        cover_tx: Some(witness(1_024)),
        shaping: Some(super::super::racs::shaping_evidence_for(
            0x5EED,
            240,
            1_024,
            crate::ghost::v2::now_secs(),
        )),
        dns_leak: Some(false),
        pq_hybrid: Some(true),
        chronos: Some(super::super::chronos::ChronosEvidence {
            inner_rtt_ms: 150.0,
            outer_rtt_ms: 30.0,
            horizon_ms: 160.0,
            residual_ms: 0.0,
            observations: 2,
            observed_at: crate::ghost::v2::now_secs(),
            verdict: super::super::chronos::ClockVerdict::Consistent,
        }),
        cap_relay_verified: Some(3),
        nonce_echo_hops: Some(witness(3)),
        relay_domains: Some(vec![1; 500]),
        nvis: None,
        census: Some(census::CensusEstimate {
            cells_observed: 500,
            m: census::DEFAULT_SKETCH_M,
            u_m: 0.06,
            n_hat: 500.0,
            n_lower_99: 480,
            saturated: false,
        }),
    }
}

#[test]
fn a_fully_measured_vantablack_node_may_claim_anonymity() {
    let ledger = build(&verified_input());
    assert!(ledger.all_verified(), "{:?}", ledger.invariants);
    assert_eq!(
        ledger.claim,
        "anonymous among 500 independent public relays"
    );
    assert!(!ledger.headline().contains("FAIL"));
}

#[test]
fn too_few_relays_downgrades_the_headline() {
    let mut input = verified_input();
    input.public_relays = Some(12);
    input.relay_domains = Some(vec![1; 12]);
    let ledger = build(&input);
    assert!(ledger.claim.contains("withheld"));
    assert!(ledger.headline().contains("failing"));
    assert!(ledger
        .invariants
        .iter()
        .any(|i| i.id == "relay_population" && i.state == State::Failed));
}

#[test]
fn ghost_never_claims_anonymity_even_with_a_huge_population() {
    let mut input = verified_input();
    input.regime = Some(Regime::Ghost);
    input.circuit_asns = None; // ghost does not require diversity
    let ledger = build(&input);
    assert_eq!(ledger.claim, "ghost (umbra) — no anonymity claim");
}

#[test]
fn formal_attestation_matches_the_committed_models() {
    use sha2::{Digest, Sha256};
    for &(file, expected, _) in formal::MODELS {
        let bytes = std::fs::read(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        let actual: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            actual, expected,
            "{file} changed without re-running scripts/formal_attest.sh"
        );
    }
    let provenance = formal::provenance();
    assert!(provenance.models >= 5);
    assert!(provenance.all_queries_hold, "{provenance:?}");
}

fn chronos_at(
    age: u64,
    inner_ms: f64,
    verdict: super::super::chronos::ClockVerdict,
) -> super::super::chronos::ChronosEvidence {
    super::super::chronos::ChronosEvidence {
        inner_rtt_ms: inner_ms,
        outer_rtt_ms: 30.0,
        horizon_ms: 160.0,
        residual_ms: 0.0,
        observations: 2,
        observed_at: crate::ghost::v2::now_secs().saturating_sub(age),
        verdict,
    }
}

#[test]
fn cover_claim_is_withheld_without_fresh_shaping_evidence() {
    let mut input = verified_input();
    input.shaping = None;
    let ledger = build(&input);
    let cover = ledger
        .invariants
        .iter()
        .find(|i| i.id == "cover_traffic")
        .unwrap();
    assert_eq!(cover.state, State::Unknown, "{cover:?}");
    assert!(!ledger.all_verified());
    assert!(ledger.claim.contains("withheld") || ledger.claim.contains("unmeasured"));
}

#[test]
fn a_shaping_burst_violation_fails_the_cover_claim() {
    let mut input = verified_input();
    input.shaping = Some(super::super::racs::ShapingEvidence {
        slots: 240,
        emissions: 1_024,
        max_on_run: super::super::racs::MAX_ON_RUN_SLOTS + 1,
        duty: 0.1,
        last_emission_unix: crate::ghost::v2::now_secs(),
    });
    let ledger = build(&input);
    let cover = ledger
        .invariants
        .iter()
        .find(|i| i.id == "cover_traffic")
        .unwrap();
    assert_eq!(cover.state, State::Failed, "{cover:?}");
    assert!(!ledger.all_verified());
}

#[test]
fn stale_chronos_evidence_is_unmeasured_not_verified() {
    let mut input = verified_input();
    input.chronos = Some(chronos_at(
        super::super::chronos::EVIDENCE_TTL_SECS + 1,
        150.0,
        super::super::chronos::ClockVerdict::Consistent,
    ));
    let ledger = build(&input);
    let clocks = ledger
        .invariants
        .iter()
        .find(|i| i.id == "layer_clocks")
        .unwrap();
    assert_eq!(clocks.state, State::Unknown, "{clocks:?}");
    assert!(!ledger.all_verified());
}

#[test]
fn a_circuit_outside_the_stationary_horizon_fails_the_clock_claim() {
    let mut input = verified_input();
    input.chronos = Some(chronos_at(
        0,
        161.0,
        super::super::chronos::ClockVerdict::Divergent,
    ));
    let ledger = build(&input);
    let clocks = ledger
        .invariants
        .iter()
        .find(|i| i.id == "layer_clocks")
        .unwrap();
    assert_eq!(clocks.state, State::Failed, "{clocks:?}");
}

#[test]
fn fast_and_shielded_are_not_charged_timing_hardening() {
    for regime in [Regime::Fast, Regime::Shielded] {
        let mut input = verified_input();
        input.regime = Some(regime);
        input.chronos = Some(chronos_at(
            0,
            400.0,
            super::super::chronos::ClockVerdict::Divergent,
        ));
        input.shaping = Some(super::super::racs::ShapingEvidence {
            slots: 1,
            emissions: 0,
            max_on_run: 99,
            duty: 1.0,
            last_emission_unix: 0,
        });
        let ledger = build(&input);
        assert!(
            !ledger
                .invariants
                .iter()
                .any(|i| i.id == "layer_clocks" || i.id == "cover_traffic"),
            "{regime:?} must not inherit Umbra timing requirements: {:?}",
            ledger.invariants
        );
    }
}

#[test]
fn nvis_claim_requires_a_fresh_measurement() {
    let mut profile = super::super::nvis::NvisProfile::from_measurement(
        5_000,
        12_000,
        32,
        crate::ghost::v2::now_secs(),
    )
    .unwrap();
    let mut input = verified_input();
    input.nvis = Some(profile);
    assert_eq!(
        build(&input)
            .invariants
            .iter()
            .find(|i| i.id == "nvis_profile")
            .unwrap()
            .state,
        State::Verified
    );

    profile.measured_at =
        crate::ghost::v2::now_secs().saturating_sub(super::super::nvis::EVIDENCE_TTL_SECS + 1);
    input.nvis = Some(profile);
    assert_eq!(
        build(&input)
            .invariants
            .iter()
            .find(|i| i.id == "nvis_profile")
            .unwrap()
            .state,
        State::Unknown,
        "a stale radio measurement is not a profile claim"
    );
}

#[test]
fn stale_wire_witnesses_degrade_to_unmeasured_not_to_verified() {
    let mut input = verified_input();
    let old = crate::ghost::v2::now_secs().saturating_sub(86_400);
    input.circuit_hops = Some(WireWitness::observed(3u8, old));
    input.cover_tx = Some(WireWitness::observed(1_024u64, old));
    input.nonce_echo_hops = Some(WireWitness::observed(3u8, old));
    let ledger = build(&input);
    for id in ["circuit_length", "cover_traffic", "nonce_echo"] {
        let invariant = ledger.invariants.iter().find(|i| i.id == id).unwrap();
        assert_eq!(invariant.state, State::Unknown, "{id}: {invariant:?}");
    }
    assert!(ledger.claim.contains("withheld"));
}

#[test]
fn unmeasured_is_not_a_pass() {
    let ledger = build(&LedgerInput {
        regime: Some(Regime::Vantablack),
        ..Default::default()
    });
    assert!(ledger.invariants.iter().any(|i| i.state == State::Unknown));
    assert!(!ledger.all_verified());
    assert!(ledger.claim.contains("withheld"));
    assert!(ledger.headline().contains("unmeasured"));
}

#[test]
fn dns_leak_and_missing_cover_are_failures() {
    let mut input = verified_input();
    input.dns_leak = Some(true);
    input.cover_tx = Some(witness(0));
    let ledger = build(&input);
    let failed: Vec<&str> = ledger.failed().map(|i| i.id).collect();
    assert!(failed.contains(&"dns_path"));
    assert!(failed.contains(&"cover_traffic"));
}

#[test]
fn an_observed_endpoint_replaces_the_advertised_cluster() {
    let fp = "xray-observed-g13";
    note_verified_peer(fp, CAP_RELAY, "192.0.2.10:2270");
    note_observed_peer_endpoint(fp, "198.51.100.9:51000");
    let w = verified_peers()
        .into_iter()
        .find(|w| w.fingerprint == fp)
        .expect("the peer is registered");
    assert_eq!(w.domain, "192.0.2.0/24", "the attested address is kept");
    assert_eq!(w.observed_domain.as_deref(), Some("198.51.100.0/24"));
    forget_verified_peer(fp);
}

#[test]
fn an_observation_never_creates_a_peer() {
    note_observed_peer_endpoint("xray-never-verified-g13", "198.51.100.70:1");
    assert!(!verified_peers()
        .iter()
        .any(|w| w.fingerprint == "xray-never-verified-g13"));
}

#[test]
fn a_pruned_peer_leaves_the_population() {
    let fp = "xray-prune-g13";
    note_verified_peer(fp, CAP_RELAY, "203.0.113.9:2270");
    assert!(verified_peers().iter().any(|w| w.fingerprint == fp));
    forget_verified_peer(fp);
    assert!(!verified_peers().iter().any(|w| w.fingerprint == fp));
    let (population, groups) = relay_population();
    assert_eq!(groups.iter().sum::<usize>(), population);
}

#[test]
fn a_domain_cluster_is_a_subnet_not_an_address() {
    assert_eq!(domain_cluster("192.0.2.10:2270"), "192.0.2.0/24");
    assert_eq!(domain_cluster("192.0.2.11:2270"), "192.0.2.0/24");
    assert_eq!(domain_cluster("198.51.100.7:2270"), "198.51.100.0/24");
    assert_eq!(domain_cluster("[2001:db8:1::5]:2270"), "2001:db8:1::/48");
}

#[test]
fn the_verified_registry_is_the_source_of_the_population() {
    let fp = "xray-witness-test-9f3a";
    note_verified_peer(fp, CAP_RELAY, "192.0.2.200:2270");
    assert!(verified_peers().iter().any(|w| w.fingerprint == fp));
    let (population, groups) = relay_population();
    assert_eq!(groups.iter().sum::<usize>(), population);
    forget_verified_peer(fp);
    assert!(!verified_peers().iter().any(|w| w.fingerprint == fp));
}

#[test]
fn concurrent_verifications_do_not_lose_a_peer() {
    let fingerprints: Vec<String> = (0..8).map(|i| format!("xray-rcu-test-{i}")).collect();
    std::thread::scope(|scope| {
        for fp in &fingerprints {
            scope.spawn(move || {
                note_verified_peer(fp, CAP_RELAY, "198.51.100.9:2270");
            });
        }
    });
    let seen = verified_peers();
    for fp in &fingerprints {
        assert!(
            seen.iter().any(|w| &w.fingerprint == fp),
            "{fp} was lost by a concurrent insert"
        );
        forget_verified_peer(fp);
    }
}

#[test]
fn one_host_with_many_addresses_is_not_a_population() {
    let mut input = verified_input();
    input.public_relays = Some(500);
    input.relay_domains = Some(vec![500]);
    let ledger = build(&input);
    assert!(
        ledger.failed().any(|i| i.id == "relay_population"),
        "N_eff of one domain is 1, not 500"
    );
    assert!(ledger.claim.contains("withheld"));
}

#[test]
fn an_unmeasured_domain_grouping_is_unknown_rather_than_optimistic() {
    let mut input = verified_input();
    input.relay_domains = None;
    let ledger = build(&input);
    let population = ledger
        .invariants
        .iter()
        .find(|i| i.id == "relay_population")
        .unwrap();
    assert_eq!(population.state, State::Unknown);
    assert!(population.detail.contains("N_eff is unknown"));
}

#[test]
fn isp_view_does_not_pretend_to_hide_a_phantom_exit() {
    let input = LedgerInput {
        regime: Some(Regime::Fast),
        exit_ip: Some("203.0.113.7".into()),
        ..Default::default()
    };
    let ledger = build(&input);
    let site = ledger
        .observations
        .iter()
        .find(|o| o.observer == "The website")
        .unwrap();
    assert!(site.sees.iter().any(|s| s.contains("203.0.113.7")));
    assert!(ledger.claim.contains("no anonymity claim"));
}

#[test]
fn signed_nonce_echo_verifies_and_rejects_forgeries() {
    let id = crate::ghost::layers::l0_identity::GhostIdentity::generate_fresh();
    let pk = id.long_term_signing.verifying_key().to_bytes();
    let nonce = issue_nonce_challenge();
    let msg = nonce_echo_signing_input(&nonce, 3);
    let mut bad_sig = id.sign(&msg).to_bytes();
    bad_sig[0] ^= 0xff;
    assert!(!verify_nonce_echo(&nonce, &pk, &bad_sig, 3));

    let nonce2 = issue_nonce_challenge();
    let msg2 = nonce_echo_signing_input(&nonce2, 3);
    let sig2 = id.sign(&msg2).to_bytes();
    assert!(verify_nonce_echo(&nonce2, &pk, &sig2, 3));
    assert_eq!(last_nonce_echo_hops(), Some(3));
    assert!(!verify_nonce_echo(&nonce2, &pk, &sig2, 3));
}
