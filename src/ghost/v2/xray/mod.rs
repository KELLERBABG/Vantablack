//! Adversary Goggles — the truth ledger.
//!
//! A privacy product that says "anonymous" in a badge has made a claim it cannot
//! check. This module builds the opposite: a per-view description of what each
//! observer can actually see, plus invariants that are **evaluated** against the
//! live node rather than asserted in a marketing page.
//!
//! The rules are deliberately unflattering:
//!
//! * no anonymity claim below 200 live public relays (roadmap item 8), and never
//!   from a regime that is not [`Regime::Vantablack`];
//! * a strict circuit with fewer hops than configured is a failure, not a
//!   footnote;
//! * anything the node cannot measure is `Unknown`, never `Verified`. A ledger
//!   that treats "we didn't look" as a pass is worse than no ledger.
//!
//! [`TruthLedger::headline`] is what the dashboard shows at the top. It is
//! derived from the invariants, so a failing check necessarily changes the
//! headline.

use crate::ghost::net::discovery::CAP_RELAY;
use arc_swap::ArcSwap;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use super::regime::{effective_population, Plane, Regime, MIN_ANONYMITY_RELAYS};

pub trait Measure: 'static {
    type Value: Copy + std::fmt::Debug;
    const TTL_SECS: u64;
}

pub struct CircuitHops;
impl Measure for CircuitHops {
    type Value = u8;
    const TTL_SECS: u64 = 300;
}

pub struct CoverTx;
impl Measure for CoverTx {
    type Value = u64;
    const TTL_SECS: u64 = 120;
}

pub struct NonceEchoHops;
impl Measure for NonceEchoHops {
    type Value = u8;
    const TTL_SECS: u64 = 300;
}

mod wire {
    use super::Measure;
    use std::marker::PhantomData;

    pub struct WireWitness<P: Measure> {
        value: P::Value,
        observed_at: u64,
        _marker: PhantomData<P>,
    }

    impl<P: Measure> WireWitness<P> {
        pub(super) fn observed(value: P::Value, observed_at: u64) -> Self {
            Self {
                value,
                observed_at,
                _marker: PhantomData,
            }
        }

        pub fn value(&self) -> P::Value {
            self.value
        }

        pub fn observed_at(&self) -> u64 {
            self.observed_at
        }

        pub fn is_fresh(&self) -> bool {
            super::super::now_secs().saturating_sub(self.observed_at) <= P::TTL_SECS
        }
    }

    impl<P: Measure> Clone for WireWitness<P> {
        fn clone(&self) -> Self {
            Self {
                value: self.value,
                observed_at: self.observed_at,
                _marker: PhantomData,
            }
        }
    }

    impl<P: Measure> std::fmt::Debug for WireWitness<P> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WireWitness")
                .field("value", &self.value)
                .field("observed_at", &self.observed_at)
                .finish()
        }
    }
}

pub use wire::WireWitness;

pub mod formal {
    use serde::Serialize;

    include!(concat!(env!("OUT_DIR"), "/formal_attest.rs"));

    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct FormalProvenance {
        pub proverif: &'static str,
        pub attested_at: &'static str,
        pub models: usize,
        pub all_queries_hold: bool,
    }

    pub fn provenance() -> FormalProvenance {
        FormalProvenance {
            proverif: PROVERIF_VERSION,
            attested_at: ATTESTED_AT,
            models: MODELS.len(),
            all_queries_hold: MODELS
                .iter()
                .all(|(_, _, results)| results.iter().any(|line| line.ends_with("is true."))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Verified,
    Failed,
    Unknown,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Verified => "verified",
            State::Failed => "failed",
            State::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invariant {
    pub id: &'static str,
    pub state: State,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct LedgerInput {
    pub regime: Option<Regime>,
    pub public_relays: Option<usize>,
    pub circuit_hops: Option<WireWitness<CircuitHops>>,
    pub circuit_asns: Option<usize>,
    pub transport: Option<String>,
    pub outer_sni: Option<String>,
    pub exit_ip: Option<String>,
    pub cover_tx: Option<WireWitness<CoverTx>>,
    pub shaping: Option<super::racs::ShapingEvidence>,
    pub dns_leak: Option<bool>,
    pub pq_hybrid: Option<bool>,
    pub chronos: Option<super::chronos::ChronosEvidence>,
    pub cap_relay_verified: Option<usize>,
    pub nonce_echo_hops: Option<WireWitness<NonceEchoHops>>,
    pub relay_domains: Option<Vec<usize>>,
    pub nvis: Option<super::nvis::NvisProfile>,
    pub census: Option<census::CensusEstimate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub observer: String,
    pub sees: Vec<String>,
    pub does_not_see: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TruthLedger {
    pub headline: String,
    pub claim: String,
    pub regime: String,
    pub plane: String,
    pub observations: Vec<Observation>,
    pub invariants: Vec<Invariant>,
    pub formal: formal::FormalProvenance,
    pub generated_at: u64,
}

impl TruthLedger {
    pub fn headline(&self) -> &str {
        &self.headline
    }

    pub fn failed(&self) -> impl Iterator<Item = &Invariant> {
        self.invariants.iter().filter(|i| i.state == State::Failed)
    }

    pub fn all_verified(&self) -> bool {
        !self.invariants.is_empty() && self.invariants.iter().all(|i| i.state == State::Verified)
    }
}

fn inv(id: &'static str, state: State, detail: impl Into<String>) -> Invariant {
    Invariant {
        id,
        state,
        detail: detail.into(),
    }
}

pub mod census;
mod eval;
#[cfg(test)]
mod tests;
mod witness;

pub use eval::build;
#[cfg(test)]
pub use witness::test_witness;
pub use witness::{
    cap_relay_verified, circuit_hops_witness, circuit_network_witness, cover_tx_witness,
    dns_leak_witness, domain_cluster, forget_verified_peer, issue_nonce_challenge,
    last_nonce_echo_hops, nonce_echo_signing_input, nonce_echo_witness, note_direct_dns_query,
    note_observed_peer_endpoint, note_tunnelled_dns_query, note_verified_peer, observed_domain,
    relay_domains, relay_population, verified_peers, verify_nonce_echo, PeerWitness,
    CIRCUIT_WITNESS_TTL_SECS, DNS_LEAK_HOLD_SECS, DNS_WITNESS_TTL_SECS,
};
