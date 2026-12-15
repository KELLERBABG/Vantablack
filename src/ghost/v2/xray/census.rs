//! Census submodule — extracted verbatim from the inline `pub mod census`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_SKETCH_M: usize = 64;
pub const CENSUS_EPOCH_SECS: u64 = 86_400;
pub const CENSUS_FLOOR: usize = super::MIN_ANONYMITY_RELAYS;

fn census_message(epoch: u64, cell_commit: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(13 + 8 + 32);
    msg.extend_from_slice(b"VB-CENSUS-V1");
    msg.extend_from_slice(&epoch.to_be_bytes());
    msg.extend_from_slice(cell_commit);
    msg
}

pub fn current_epoch() -> u64 {
    super::super::now_secs() / CENSUS_EPOCH_SECS
}

pub fn cell_commit(cell_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VB-CENSUS-CELL-V1");
    h.update(cell_secret);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CensusTicket {
    pub epoch: u64,
    pub cell_commit: [u8; 32],
    pub value: u64,
    #[serde(serialize_with = "serialize_proof_hex")]
    pub proof: [u8; 64],
}

fn serialize_proof_hex<S: serde::Serializer>(
    proof: &[u8; 64],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(proof))
}

impl CensusTicket {
    pub fn issue(epoch: u64, cell_secret: &[u8; 32], key: &ed25519_dalek::SigningKey) -> Self {
        use ed25519_dalek::Signer;
        let cell_commit = cell_commit(cell_secret);
        let proof = key.sign(&census_message(epoch, &cell_commit)).to_bytes();
        Self {
            epoch,
            cell_commit,
            value: value_of(&proof),
            proof,
        }
    }

    pub fn verify(&self, epoch: u64, key: &ed25519_dalek::VerifyingKey) -> bool {
        use ed25519_dalek::{Signature, Verifier};
        if self.epoch != epoch || self.value != value_of(&self.proof) {
            return false;
        }
        let signature = Signature::from_bytes(&self.proof);
        key.verify(&census_message(epoch, &self.cell_commit), &signature)
            .is_ok()
    }
}

fn value_of(proof: &[u8; 64]) -> u64 {
    let digest = Sha256::digest(proof);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CensusEstimate {
    pub cells_observed: usize,
    pub m: usize,
    pub u_m: f64,
    pub n_hat: f64,
    pub n_lower_99: usize,
    pub saturated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CensusSketch {
    pub epoch: u64,
    pub m: usize,
    pub tickets: Vec<CensusTicket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireTicket {
    pub value: u64,
    pub cell_commit: String,
}

impl CensusSketch {
    pub fn new(epoch: u64, m: usize) -> Self {
        Self {
            epoch,
            m: m.max(2),
            tickets: Vec::new(),
        }
    }

    pub fn insert(&mut self, ticket: CensusTicket) -> bool {
        if ticket.epoch != self.epoch {
            return false;
        }
        self.insert_cell(ticket.cell_commit, ticket.value)
    }

    pub fn insert_cell(&mut self, cell_commit: [u8; 32], value: u64) -> bool {
        if let Some(existing) = self
            .tickets
            .iter_mut()
            .find(|t| t.cell_commit == cell_commit)
        {
            if value >= existing.value {
                return false;
            }
            existing.value = value;
        } else {
            if self.tickets.len() >= self.m
                && self.tickets.last().is_some_and(|last| value >= last.value)
            {
                return false;
            }
            self.tickets.push(CensusTicket {
                epoch: self.epoch,
                cell_commit,
                value,
                proof: [0u8; 64],
            });
        }
        self.tickets.sort_by_key(|t| (t.value, t.cell_commit));
        self.tickets.truncate(self.m);
        true
    }

    pub fn insert_verified(
        &mut self,
        ticket: CensusTicket,
        key: &ed25519_dalek::VerifyingKey,
    ) -> bool {
        ticket.verify(self.epoch, key) && self.insert(ticket)
    }

    pub fn distinct_cells(&self) -> usize {
        self.tickets.len()
    }

    pub fn wire_tickets(&self) -> Vec<WireTicket> {
        self.tickets
            .iter()
            .map(|t| WireTicket {
                value: t.value,
                cell_commit: hex::encode(t.cell_commit),
            })
            .collect()
    }

    pub fn estimate(&self) -> Option<CensusEstimate> {
        let observed = self.tickets.len();
        if observed == 0 {
            return None;
        }
        let last = self.tickets.last()?;
        let u_m = ((last.value as f64) + 1.0) / (u64::MAX as f64 + 1.0);
        if observed < self.m {
            return Some(CensusEstimate {
                cells_observed: observed,
                m: self.m,
                u_m,
                n_hat: observed as f64,
                n_lower_99: observed,
                saturated: true,
            });
        }
        Some(CensusEstimate {
            cells_observed: observed,
            m: self.m,
            u_m,
            n_hat: (self.m as f64 - 1.0) / u_m,
            n_lower_99: lower_confidence_bound(self.m, u_m),
            saturated: false,
        })
    }
}

fn binomial_tail(n: u64, u: f64, m: usize) -> f64 {
    let u = u.clamp(1e-12, 1.0 - 1e-12);
    let q = 1.0 - u;
    let mut p = q.powf(n as f64);
    let mut cdf = p;
    for k in 1..m {
        p *= (n as f64 - k as f64 + 1.0) / k as f64 * (u / q);
        cdf += p;
        if cdf >= 1.0 {
            break;
        }
    }
    (1.0 - cdf).clamp(0.0, 1.0)
}

pub fn lower_confidence_bound(m: usize, u_m: f64) -> usize {
    const ALPHA: f64 = 0.01;
    let mut lo = m as u64;
    let mut hi = 1u64 << 40;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if binomial_tail(mid, u_m, m) >= ALPHA {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    usize::try_from(lo).unwrap_or(usize::MAX)
}

fn global_sketch() -> &'static Mutex<CensusSketch> {
    static SKETCH: OnceLock<Mutex<CensusSketch>> = OnceLock::new();
    SKETCH.get_or_init(|| {
        Mutex::new(CensusSketch::new(
            super::super::now_secs() / CENSUS_EPOCH_SECS,
            DEFAULT_SKETCH_M,
        ))
    })
}

pub fn local_cell_secret(fingerprint: &str, epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VB-CENSUS-LOCAL-CELL-V1");
    h.update(fingerprint.as_bytes());
    h.update(epoch.to_be_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn observed_cell(endpoint: &str, epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VB-CENSUS-OBSERVED-CELL-V1");
    h.update(super::domain_cluster(endpoint).as_bytes());
    h.update(epoch.to_be_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn observed_value(cell_commit: &[u8; 32], epoch: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(b"VB-CENSUS-CELL-VALUE-V1");
    h.update(epoch.to_be_bytes());
    h.update(cell_commit);
    let digest = h.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusBroadcast {
    pub fingerprint: String,
    pub verifying_key: [u8; 32],
    pub ticket: CensusTicket,
}

pub const CENSUS_WIRE_ENTRY_LEN: usize = 16 + 32 + 8 + 32 + 8 + 64;

pub fn announcement(
    key: &ed25519_dalek::SigningKey,
    fingerprint: &str,
    epoch: u64,
) -> CensusBroadcast {
    let cell_secret = local_cell_secret(fingerprint, epoch);
    CensusBroadcast {
        fingerprint: fingerprint.to_string(),
        verifying_key: key.verifying_key().to_bytes(),
        ticket: CensusTicket::issue(epoch, &cell_secret, key),
    }
}

pub fn encode_gossip(entries: &[CensusBroadcast]) -> Vec<u8> {
    let count = entries.len().min(8);
    let mut out = Vec::with_capacity(1 + count * CENSUS_WIRE_ENTRY_LEN);
    out.push(count as u8);
    for entry in entries.iter().take(count) {
        let mut fingerprint = [0u8; 16];
        let bytes = entry.fingerprint.as_bytes();
        let len = bytes.len().min(16);
        fingerprint[..len].copy_from_slice(&bytes[..len]);
        out.extend_from_slice(&fingerprint);
        out.extend_from_slice(&entry.verifying_key);
        out.extend_from_slice(&entry.ticket.epoch.to_be_bytes());
        out.extend_from_slice(&entry.ticket.cell_commit);
        out.extend_from_slice(&entry.ticket.value.to_be_bytes());
        out.extend_from_slice(&entry.ticket.proof);
    }
    out
}

pub fn decode_gossip(body: &[u8]) -> Vec<CensusBroadcast> {
    let Some((&count, mut rest)) = body.split_first() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..count {
        if rest.len() < CENSUS_WIRE_ENTRY_LEN {
            break;
        }
        let (entry, tail) = rest.split_at(CENSUS_WIRE_ENTRY_LEN);
        rest = tail;
        let fingerprint = String::from_utf8_lossy(&entry[..16])
            .trim_end_matches('\0')
            .to_string();
        let mut verifying_key = [0u8; 32];
        verifying_key.copy_from_slice(&entry[16..48]);
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&entry[48..56]);
        let mut cell_commit = [0u8; 32];
        cell_commit.copy_from_slice(&entry[56..88]);
        let mut value = [0u8; 8];
        value.copy_from_slice(&entry[88..96]);
        let mut proof = [0u8; 64];
        proof.copy_from_slice(&entry[96..160]);
        out.push(CensusBroadcast {
            fingerprint,
            verifying_key,
            ticket: CensusTicket {
                epoch: u64::from_be_bytes(epoch),
                cell_commit,
                value: u64::from_be_bytes(value),
                proof,
            },
        });
    }
    out
}

pub fn observed_entry(
    announcement: &CensusBroadcast,
    observed_endpoint: &str,
    epoch: u64,
) -> Option<([u8; 32], u64)> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(&announcement.verifying_key).ok()?;
    if hex::encode(&announcement.verifying_key[..8]) != announcement.fingerprint {
        return None;
    }
    if !announcement.ticket.verify(epoch, &key) {
        return None;
    }
    let cell = observed_cell(observed_endpoint, epoch);
    Some((cell, observed_value(&cell, epoch)))
}

fn note_observed_cell(cell_commit: [u8; 32], value: u64) -> bool {
    let epoch = current_epoch();
    let mut sketch = global_sketch().lock().unwrap_or_else(|e| e.into_inner());
    if sketch.epoch != epoch {
        *sketch = CensusSketch::new(epoch, DEFAULT_SKETCH_M);
    }
    sketch.insert_cell(cell_commit, value)
}

pub fn note_announcement(announcement: &CensusBroadcast, observed_endpoint: &str) -> bool {
    let epoch = current_epoch();
    match observed_entry(announcement, observed_endpoint, epoch) {
        Some((cell, value)) => note_observed_cell(cell, value),
        None => false,
    }
}

pub fn note_ticket(ticket: CensusTicket) -> bool {
    let epoch = super::super::now_secs() / CENSUS_EPOCH_SECS;
    let mut sketch = global_sketch().lock().unwrap_or_else(|e| e.into_inner());
    if sketch.epoch != epoch {
        *sketch = CensusSketch::new(epoch, DEFAULT_SKETCH_M);
    }
    sketch.insert(ticket)
}

pub fn current_estimate() -> Option<CensusEstimate> {
    global_sketch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .estimate()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }
    }

    fn tickets(n: usize) -> Vec<CensusTicket> {
        let mut rng = Rng(0xC3E5);
        (0..n)
            .map(|i| {
                let mut cell = [0u8; 32];
                cell[..8].copy_from_slice(&(i as u64).to_be_bytes());
                CensusTicket {
                    epoch: 7,
                    cell_commit: cell_commit(&cell),
                    value: rng.next(),
                    proof: [0u8; 64],
                }
            })
            .collect()
    }

    fn population(rng: &mut Rng, n: usize) -> CensusSketch {
        let mut sketch = CensusSketch::new(7, DEFAULT_SKETCH_M);
        for i in 0..n {
            let mut cell = [0u8; 32];
            cell[..8].copy_from_slice(&(i as u64).to_be_bytes());
            sketch.insert(CensusTicket {
                epoch: 7,
                cell_commit: cell_commit(&cell),
                value: rng.next(),
                proof: [0u8; 64],
            });
        }
        sketch
    }

    #[test]
    fn the_sketch_is_an_unbiased_estimator_of_a_population() {
        let mut rng = Rng(0x9E37);
        let trials = 41;
        let mut sum = 0.0;
        let mut above_truth = 0;
        for _ in 0..trials {
            let sketch = population(&mut rng, 1_000);
            let estimate = sketch.estimate().expect("non-empty sketch");
            assert_eq!(estimate.cells_observed, DEFAULT_SKETCH_M);
            assert!(!estimate.saturated);
            if estimate.n_lower_99 > 1_000 {
                above_truth += 1;
            }
            assert!(
                estimate.n_lower_99 <= 1_100,
                "the bound missed the true population by more than sampling noise: {}",
                estimate.n_lower_99
            );
            assert!(
                estimate.n_lower_99 > 600,
                "the bound should be informative, got {}",
                estimate.n_lower_99
            );
            sum += estimate.n_hat;
        }
        assert!(
            above_truth <= 3,
            "{above_truth}/{trials} bounds exceeded the true population; a 99% bound expects ~1%"
        );
        let mean = sum / trials as f64;
        assert!(
            (mean - 1_000.0).abs() < 80.0,
            "mean estimate {mean:.1} is biased away from 1000"
        );
    }

    #[test]
    fn sybils_in_one_cell_collapse_to_one_entry() {
        let mut sketch = CensusSketch::new(7, DEFAULT_SKETCH_M);
        let cell = [0x5Au8; 32];
        for i in 0..500u64 {
            let mut proof = [0u8; 64];
            proof[..8].copy_from_slice(&i.to_be_bytes());
            let mut ticket = tickets(1).remove(0);
            ticket.cell_commit = cell_commit(&cell);
            ticket.proof = proof;
            ticket.value = value_of(&proof);
            sketch.insert(ticket);
        }
        let estimate = sketch.estimate().expect("one cell");
        assert_eq!(estimate.cells_observed, 1);
        assert_eq!(estimate.n_hat, 1.0);
        assert!(estimate.saturated, "one cell is the whole population seen");
    }

    #[test]
    fn a_ticket_is_bound_to_its_epoch_cell_and_key() {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[0x11u8; 32]);
        let other = SigningKey::from_bytes(&[0x22u8; 32]);
        let cell = [0x33u8; 32];
        let ticket = CensusTicket::issue(5, &cell, &key);
        assert!(ticket.verify(5, &key.verifying_key()));
        assert!(!ticket.verify(6, &key.verifying_key()), "wrong epoch");
        assert!(
            !ticket.verify(5, &other.verifying_key()),
            "another relay's key must not verify"
        );

        let mut forged = ticket.clone();
        forged.value ^= 1;
        assert!(!forged.verify(5, &key.verifying_key()));

        assert_eq!(ticket, CensusTicket::issue(5, &cell, &key));
    }

    #[test]
    fn the_gossiped_sketch_carries_no_address() {
        let mut sketch = CensusSketch::new(7, DEFAULT_SKETCH_M);
        for ticket in tickets(80) {
            sketch.insert(ticket);
        }
        let json = serde_json::to_string(&sketch.wire_tickets()).expect("serialises");
        for needle in ["ip", "port", "addr", "192.", "::1", "cell_secret"] {
            assert!(
                !json.to_ascii_lowercase().contains(needle),
                "census wire form leaks {needle:?}: {json}"
            );
        }
        assert!(!json.is_empty());
    }

    #[test]
    fn a_live_announcement_counts_the_observed_cell_not_the_claimed_one() {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[0x44u8; 32]);
        let fingerprint = hex::encode(&key.verifying_key().to_bytes()[..8]);
        let epoch = 19_000u64;
        let broadcast = announcement(&key, &fingerprint, epoch);

        let (cell, value) = observed_entry(&broadcast, "203.0.113.9:55225", epoch)
            .expect("the epoch signature verifies");
        assert_eq!(cell, observed_cell("203.0.113.9:55225", epoch));
        assert_ne!(
            cell, broadcast.ticket.cell_commit,
            "the sender's claimed cell must not be what is counted"
        );
        assert_eq!(value, observed_value(&cell, epoch));

        let mut sketch = CensusSketch::new(epoch, DEFAULT_SKETCH_M);
        assert!(sketch.insert_cell(cell, value));
        assert_eq!(sketch.distinct_cells(), 1);
    }

    #[test]
    fn sybils_in_one_subnet_are_one_cell_whatever_they_claim() {
        use ed25519_dalek::SigningKey;
        let epoch = 19_001u64;
        let mut sketch = CensusSketch::new(epoch, DEFAULT_SKETCH_M);
        let mut claimed_cells = std::collections::BTreeSet::new();
        for seed in 1u8..=50 {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let fingerprint = hex::encode(&key.verifying_key().to_bytes()[..8]);
            let broadcast = announcement(&key, &fingerprint, epoch);
            claimed_cells.insert(broadcast.ticket.cell_commit);
            let (cell, value) =
                observed_entry(&broadcast, "198.51.100.17:4433", epoch).expect("verifies");
            let _ = sketch.insert_cell(cell, value);
        }
        assert_eq!(claimed_cells.len(), 50, "fifty distinct claimed cells");
        let estimate = sketch.estimate().expect("one cell");
        assert_eq!(estimate.cells_observed, 1, "one /24 is one cell");
        assert!(estimate.saturated);
        assert_eq!(estimate.n_lower_99, 1);
    }

    #[test]
    fn a_grinded_value_cannot_move_the_census() {
        use ed25519_dalek::SigningKey;
        let epoch = 19_002u64;
        let a = SigningKey::from_bytes(&[0x71u8; 32]);
        let b = SigningKey::from_bytes(&[0x72u8; 32]);
        let broadcast_a = announcement(&a, &hex::encode(&a.verifying_key().to_bytes()[..8]), epoch);
        let broadcast_b = announcement(&b, &hex::encode(&b.verifying_key().to_bytes()[..8]), epoch);

        let (cell_a, value_a) =
            observed_entry(&broadcast_a, "192.0.2.10:1", epoch).expect("a verifies");
        let (cell_b, value_b) =
            observed_entry(&broadcast_b, "192.0.2.10:1", epoch).expect("b verifies");
        assert_eq!(cell_a, cell_b);
        assert_eq!(value_a, value_b);

        let (cell_c, _) = observed_entry(&broadcast_a, "192.0.3.10:1", epoch).expect("c");
        assert_ne!(cell_a, cell_c);
    }

    #[test]
    fn a_stale_or_mislabelled_announcement_is_refused() {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[0x31u8; 32]);
        let fingerprint = hex::encode(&key.verifying_key().to_bytes()[..8]);
        let broadcast = announcement(&key, &fingerprint, 19_003);

        assert!(observed_entry(&broadcast, "192.0.2.1:1", 19_003).is_some());
        assert!(
            observed_entry(&broadcast, "192.0.2.1:1", 19_004).is_none(),
            "last epoch's announcement is not this epoch's evidence"
        );

        let mut mislabelled = broadcast.clone();
        mislabelled.fingerprint = hex::encode([0xAAu8; 8]);
        assert!(
            observed_entry(&mislabelled, "192.0.2.1:1", 19_003).is_none(),
            "a fingerprint that is not the key's must be refused"
        );

        let mut tampered = broadcast.clone();
        tampered.ticket.value ^= 1;
        assert!(
            observed_entry(&tampered, "192.0.2.1:1", 19_003).is_none(),
            "the claimed value must be the one the proof produces"
        );
    }

    #[test]
    fn the_pex_batch_round_trips_and_carries_no_address() {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[0x55u8; 32]);
        let fingerprint = hex::encode(&key.verifying_key().to_bytes()[..8]);
        let broadcast = announcement(&key, &fingerprint, 19_005);
        let wire = encode_gossip(std::slice::from_ref(&broadcast));

        assert_eq!(wire.len(), 1 + CENSUS_WIRE_ENTRY_LEN);
        assert_eq!(decode_gossip(&wire), vec![broadcast]);
        assert!(
            !wire.windows(11).any(|w| w == b"203.0.113.9"),
            "the announcement must not carry the sender's address"
        );
        assert!(decode_gossip(&wire[..wire.len() - 1]).is_empty());
        assert!(decode_gossip(&[]).is_empty());
    }

    #[test]
    fn two_hundred_routing_domains_clear_the_anonymity_floor() {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[0x77u8; 32]);
        let fingerprint = hex::encode(&key.verifying_key().to_bytes()[..8]);
        let epoch = 19_010u64;
        let broadcast = announcement(&key, &fingerprint, epoch);
        let mut sketch = CensusSketch::new(epoch, DEFAULT_SKETCH_M);
        let mut distinct = std::collections::BTreeSet::new();

        for i in 0..512u32 {
            let endpoint = format!("10.{}.{}.7:55225", (i / 256) % 256, i % 256);
            let (cell, value) = observed_entry(&broadcast, &endpoint, epoch).expect("verifies");
            distinct.insert(cell);
            let _ = sketch.insert_cell(cell, value);
        }

        assert_eq!(distinct.len(), 512, "one cell per /24");
        let estimate = sketch.estimate().expect("non-empty");
        assert_eq!(estimate.cells_observed, DEFAULT_SKETCH_M);
        assert!(!estimate.saturated);
        assert!(
            estimate.n_lower_99 >= CENSUS_FLOOR,
            "512 routing domains should clear the {CENSUS_FLOOR} floor, got {}",
            estimate.n_lower_99
        );
    }

    #[test]
    fn the_lower_bound_is_never_above_the_truth_for_a_small_sketch() {
        let mut sketch = CensusSketch::new(7, DEFAULT_SKETCH_M);
        for ticket in tickets(12) {
            sketch.insert(ticket);
        }
        let estimate = sketch.estimate().expect("non-empty");
        assert!(estimate.saturated);
        assert_eq!(estimate.n_lower_99, 12);
        assert!(estimate.n_lower_99 < CENSUS_FLOOR);
    }
}
