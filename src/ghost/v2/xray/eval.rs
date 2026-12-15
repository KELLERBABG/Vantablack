use super::*;

pub fn build(input: &LedgerInput) -> TruthLedger {
    let regime = input.regime.unwrap_or(Regime::Ghost);
    let plane = regime.plane();
    let relays = input.public_relays;
    let circuit_hops = input
        .circuit_hops
        .as_ref()
        .filter(|w| w.is_fresh())
        .map(|w| w.value());
    let cover_tx = input
        .cover_tx
        .as_ref()
        .filter(|w| w.is_fresh())
        .map(|w| w.value());
    let nonce_echo_hops = input
        .nonce_echo_hops
        .as_ref()
        .filter(|w| w.is_fresh())
        .map(|w| w.value());
    let neff = input
        .relay_domains
        .as_deref()
        .filter(|groups| !groups.is_empty())
        .map(effective_population)
        .map(|n| n.round() as usize);

    let mut invariants = Vec::with_capacity(12);

    invariants.push(match input.pq_hybrid {
        Some(true) => inv(
            "pq_hybrid_handshake",
            State::Verified,
            "handshake used X25519 + ML-KEM-768 (hybrid)",
        ),
        Some(false) => inv(
            "pq_hybrid_handshake",
            State::Failed,
            "handshake fell back to a classical-only suite",
        ),
        None => inv(
            "pq_hybrid_handshake",
            State::Unknown,
            "no session handshake has completed in this process",
        ),
    });

    let required_hops = regime.hops().hops();
    invariants.push(match circuit_hops {
        Some(n) if n >= required_hops => inv(
            "circuit_length",
            State::Verified,
            format!("{n} hops, {required_hops} required by {}", regime.as_str()),
        ),
        Some(n) => inv(
            "circuit_length",
            State::Failed,
            format!(
                "{n} hops in use but {} requires {required_hops}",
                regime.as_str()
            ),
        ),
        None => inv(
            "circuit_length",
            State::Unknown,
            "no circuit is established",
        ),
    });

    if plane == Plane::Umbra {
        invariants.push(match input.cap_relay_verified {
            Some(n) if n >= required_hops as usize => inv(
                "relay_capability",
                State::Verified,
                format!("{n} peers verified CAP_RELAY, {required_hops} required"),
            ),
            Some(n) => inv(
                "relay_capability",
                State::Failed,
                format!(
                    "only {n} peers verified CAP_RELAY; {} needs {required_hops}",
                    regime.as_str()
                ),
            ),
            None => inv(
                "relay_capability",
                State::Unknown,
                "CAP_RELAY not verified against signed peer descriptors",
            ),
        });
        invariants.push(match nonce_echo_hops {
            Some(n) if n >= required_hops => inv(
                "nonce_echo",
                State::Verified,
                format!("{n}-hop signed nonce echo returned within the horizon"),
            ),
            Some(n) => inv(
                "nonce_echo",
                State::Failed,
                format!("signed nonce echo reached {n} of {required_hops} hops"),
            ),
            None => inv(
                "nonce_echo",
                State::Unknown,
                "no signed nonce echo witness for a live circuit",
            ),
        });
    }

    if regime.requires_asn_diversity() {
        invariants.push(match input.circuit_asns {
            Some(n) if n >= required_hops as usize => inv(
                "asn_diversity",
                State::Verified,
                format!("{n} distinct networks across {required_hops} hops"),
            ),
            Some(n) => inv(
                "asn_diversity",
                State::Failed,
                format!("{n} distinct networks across {required_hops} hops — not independent"),
            ),
            None => inv(
                "asn_diversity",
                State::Unknown,
                "network diversity not measured",
            ),
        });
    }

    if plane == Plane::Umbra {
        invariants.push(match (relays, neff) {
            (Some(n), Some(e)) if e >= MIN_ANONYMITY_RELAYS => inv(
                "relay_population",
                State::Verified,
                format!(
                    "{e} independent relays (N_eff) among {n} reachable (floor {MIN_ANONYMITY_RELAYS})"
                ),
            ),
            (Some(n), Some(e)) => inv(
                "relay_population",
                State::Failed,
                format!(
                    "{e} independent relays (N_eff) among {n} reachable; anonymity needs at least {MIN_ANONYMITY_RELAYS}"
                ),
            ),
            (Some(n), None) => inv(
                "relay_population",
                State::Unknown,
                format!(
                    "{n} relays reachable, but their administrative domains are unmeasured, so N_eff is unknown"
                ),
            ),
            (None, _) => inv(
                "relay_population",
                State::Unknown,
                "public relay count not measured",
            ),
        });
    }

    if plane == Plane::Umbra {
        invariants.push(match input.census {
            Some(e) if e.n_lower_99 >= MIN_ANONYMITY_RELAYS => inv(
                "census_population",
                State::Verified,
                format!(
                    "at least {} distinct cells (99% lower bound from {} tickets, floor {MIN_ANONYMITY_RELAYS})",
                    e.n_lower_99, e.cells_observed
                ),
            ),
            Some(e) => inv(
                "census_population",
                State::Failed,
                format!(
                    "at least {} distinct cells (99% lower bound from {} tickets); anonymity needs {MIN_ANONYMITY_RELAYS}",
                    e.n_lower_99, e.cells_observed
                ),
            ),
            None => inv(
                "census_population",
                State::Unknown,
                "no blind-census tickets received; the population is not proven",
            ),
        });
    }

    invariants.push(match input.dns_leak {
        Some(false) => inv(
            "dns_path",
            State::Verified,
            "DNS resolution goes through the mesh",
        ),
        Some(true) => inv(
            "dns_path",
            State::Failed,
            "DNS queries leave directly — the resolver sees every name",
        ),
        None => inv("dns_path", State::Unknown, "DNS path not measured"),
    });

    if regime.cover_traffic() {
        let shaping = input.shaping.filter(|e| e.is_fresh());
        invariants.push(match cover_tx {
            Some(n) if n > 0 => match shaping {
                None => inv(
                    "cover_traffic",
                    State::Unknown,
                    format!("{n} cover frames emitted, but no fresh shaped-schedule evidence: emission alone does not prove the burst bound"),
                ),
                Some(e) if !e.measured_enough() => inv(
                    "cover_traffic",
                    State::Unknown,
                    format!(
                        "only {} slots observed; {} required before shaping is evidence",
                        e.slots,
                        super::super::racs::MIN_SHAPING_SLOTS
                    ),
                ),
                Some(e) if !e.within_contract() => inv(
                    "cover_traffic",
                    State::Failed,
                    format!(
                        "shaping violates the burst contract: max ON run {} slots (limit {}), duty {:.2} (limit {})",
                        e.max_on_run,
                        super::super::racs::MAX_ON_RUN_SLOTS,
                        e.duty,
                        super::super::racs::MAX_DUTY
                    ),
                ),
                Some(e) => inv(
                    "cover_traffic",
                    State::Verified,
                    format!(
                        "{n} cover frames; {}-slot window, max burst {} slots, duty {:.2}",
                        e.slots, e.max_on_run, e.duty
                    ),
                ),
            },
            Some(_) => inv(
                "cover_traffic",
                State::Failed,
                format!(
                    "{} requires cover traffic but the emitter reports none",
                    regime.as_str()
                ),
            ),
            None => inv(
                "cover_traffic",
                State::Unknown,
                "cover traffic emission not measured",
            ),
        });
    }

    if plane == Plane::Umbra {
        let now = super::super::now_secs();
        invariants.push(match input.chronos {
            None => inv(
                "layer_clocks",
                State::Unknown,
                "no measured clock evidence for the live circuit",
            ),
            Some(e) if !e.is_fresh() => inv(
                "layer_clocks",
                State::Unknown,
                format!(
                    "clock evidence is {}s old (limit {}s)",
                    now.saturating_sub(e.observed_at),
                    super::super::chronos::EVIDENCE_TTL_SECS
                ),
            ),
            Some(e) if e.is_verified() => inv(
                "layer_clocks",
                State::Verified,
                format!(
                    "inner {:.1} ms inside the stationary {:.0} ms horizon; residual {:.1} ms",
                    e.inner_rtt_ms, e.horizon_ms, e.residual_ms
                ),
            ),
            Some(e) => inv(
                "layer_clocks",
                State::Failed,
                format!(
                    "inner {:.1} ms / horizon {:.0} ms; clocks {:?} — a cross-layer classifier can see the relay",
                    e.inner_rtt_ms, e.horizon_ms, e.verdict
                ),
            ),
        });
    }

    if let Some(profile) = input.nvis {
        invariants.push(if profile.is_fresh() {
            inv(
                "nvis_profile",
                State::Verified,
                format!(
                    "{} kHz / {} Hz / {} bps measured: {:.0} s per {}-byte cell at {:.1} dB spreading",
                    profile.freq_khz,
                    profile.bandwidth_hz,
                    profile.info_bps,
                    profile.airtime_secs,
                    super::super::nvis::CELL_BYTES,
                    profile.spreading_gain_db
                ),
            )
        } else {
            inv(
                "nvis_profile",
                State::Unknown,
                "the last NVIS channel measurement is stale; no profile is claimed",
            )
        });
    }

    let failed = invariants
        .iter()
        .filter(|i| i.state == State::Failed)
        .count();
    let unknown = invariants
        .iter()
        .filter(|i| i.state == State::Unknown)
        .count();

    let claim = if !regime.anonymity_claim_allowed() {
        format!(
            "{} ({}) — no anonymity claim",
            regime.as_str(),
            plane.as_str()
        )
    } else if failed > 0 || unknown > 0 {
        "Vantablack — anonymity claim withheld while a check fails or is unmeasured".to_string()
    } else {
        format!(
            "anonymous among {} independent public relays",
            neff.unwrap_or(0)
        )
    };

    let headline = if failed > 0 {
        format!(
            "{} {} check{} failing — {}",
            failed,
            "invariant",
            if failed == 1 { " is" } else { "s are" },
            claim
        )
    } else if unknown > 0 {
        format!(
            "{} check{} unmeasured — {claim}",
            unknown,
            if unknown == 1 { " is" } else { "s are" }
        )
    } else {
        claim.clone()
    };

    let mut isp_sees = vec![
        match input.transport.as_deref() {
            Some("quic") => "one QUIC/HTTP-3 flow to a single address".to_string(),
            Some("webrtc") => "a WebRTC media session (DTLS-SRTP)".to_string(),
            Some("tls") => "a TLS 1.3 connection to one host".to_string(),
            Some(other) => format!("one UDP flow ({other}) to a single address"),
            None => "one encrypted flow".to_string(),
        },
        if input
            .chronos
            .as_ref()
            .is_some_and(super::super::chronos::ChronosEvidence::is_verified)
        {
            "an outer RTT that matches the circuit's"
        } else {
            "an outer RTT that may not match the circuit's"
        }
        .to_string(),
    ];
    if let Some(sni) = &input.outer_sni {
        isp_sees.push(format!("the server name indicator: {sni}"));
    }
    let mut isp_not = vec![
        "which sites you visit inside the circuit".to_string(),
        "the contents of any frame".to_string(),
    ];
    if plane == Plane::Umbra {
        isp_not.push("your exit address or the sites it reaches".to_string());
    }
    if input.dns_leak == Some(false) {
        isp_not.push("the names you resolve".to_string());
    }

    let mut guard_sees = vec![format!(
        "{} hop{}",
        circuit_hops.unwrap_or(0),
        if circuit_hops == Some(1) { "" } else { "s" }
    )];
    if input.public_relays.is_some() {
        guard_sees.push(format!(
            "a relay population of {}",
            input.public_relays.unwrap_or(0)
        ));
    }
    let guard_not = vec![
        "the destination, unless it is the exit".to_string(),
        "plaintext or long-term keys".to_string(),
    ];

    let website = match (&input.exit_ip, plane) {
        (Some(ip), _) => vec![
            format!("the exit address {ip}"),
            "your normal TLS fingerprint".to_string(),
        ],
        (None, Plane::Umbra) => vec!["the exit node's address, not yours".to_string()],
        (None, Plane::Phantom) => {
            vec!["your own address — this plane does not hide it".to_string()]
        }
    };

    TruthLedger {
        headline,
        claim,
        regime: regime.as_str().to_string(),
        plane: plane.as_str().to_string(),
        observations: vec![
            Observation {
                observer: "Your ISP".to_string(),
                sees: isp_sees,
                does_not_see: isp_not,
            },
            Observation {
                observer: "The guard relay".to_string(),
                sees: guard_sees,
                does_not_see: guard_not,
            },
            Observation {
                observer: "The website".to_string(),
                sees: website,
                does_not_see: vec!["your identity".to_string(), "where you are".to_string()],
            },
        ],
        invariants,
        formal: formal::provenance(),
        generated_at: super::super::now_secs(),
    }
}
