use super::*;

#[derive(Debug, Clone)]
pub struct PeerWitness {
    pub fingerprint: String,
    pub capabilities: u8,
    /// Subnet of the endpoint the peer advertises in its signed descriptor.
    pub domain: String,
    /// G13: subnet of the endpoint the node actually observed for this peer
    /// (a completed handshake or a signed frame). `None` until one is seen.
    /// [`relay_population`] prefers it over the self-declared address, so a
    /// descriptor cannot choose its own cluster.
    pub observed_domain: Option<String>,
    pub seen_at: u64,
}

const PEER_WITNESS_TTL_SECS: u64 = 7 * 86_400;

/// Verified-peer registry (B4).
///
/// Read-mostly: the ledger and the control plane read it on every request, while
/// a peer is inserted or forgotten only on a handshake, an expiry or a
/// disconnect. It used to be an `RwLock`, so every reader took a lock and every
/// writer blocked them. `ArcSwap` makes a read one atomic load of an immutable
/// snapshot, and a write a read-copy-update that publishes a new snapshot.
///
/// `rcu` retries on a concurrent write, so two peers verified at the same moment
/// are both kept — a plain load-store would lose one.
fn witnesses() -> &'static ArcSwap<HashMap<String, PeerWitness>> {
    static W: OnceLock<ArcSwap<HashMap<String, PeerWitness>>> = OnceLock::new();
    W.get_or_init(|| ArcSwap::from_pointee(HashMap::new()))
}

pub fn domain_cluster(endpoint: &str) -> String {
    use std::net::IpAddr;
    let host = endpoint
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(['[', ']']))
        .unwrap_or(endpoint);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let o = ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(ip)) => {
            let s = ip.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        Err(_) => format!("unparsed:{endpoint}"),
    }
}

pub fn note_verified_peer(fingerprint: &str, capabilities: u8, endpoint: &str) {
    let witness = PeerWitness {
        fingerprint: fingerprint.to_string(),
        capabilities,
        domain: domain_cluster(endpoint),
        observed_domain: None,
        seen_at: super::super::now_secs(),
    };
    witnesses().rcu(|current| {
        let mut next = (**current).clone();
        next.insert(fingerprint.to_string(), witness.clone());
        Arc::new(next)
    });
}

/// G13: observed endpoints, keyed by fingerprint.
///
/// Kept apart from the verified registry on purpose: an observation is not a
/// verification, so it must never create a peer, and it must survive arriving
/// before the signed descriptor does (a session can be registered first).
fn observed_endpoints() -> &'static ArcSwap<HashMap<String, (String, u64)>> {
    static O: OnceLock<ArcSwap<HashMap<String, (String, u64)>>> = OnceLock::new();
    O.get_or_init(|| ArcSwap::from_pointee(HashMap::new()))
}

/// G13: records the endpoint the node actually saw for `fingerprint`.
///
/// The value is only read for peers that are already verified, so this never
/// inflates the population. `domain` stays as advertised, which keeps the asn
/// witness honest about what was attested, while [`relay_population`] stops
/// trusting a self-declared address.
pub fn note_observed_peer_endpoint(fingerprint: &str, endpoint: &str) {
    let entry = (domain_cluster(endpoint), super::super::now_secs());
    observed_endpoints().rcu(|current| {
        let mut next = (**current).clone();
        next.insert(fingerprint.to_string(), entry.clone());
        Arc::new(next)
    });
}

/// The observed cluster for one peer, if the observation is still fresh.
pub fn observed_domain(fingerprint: &str, now: u64) -> Option<String> {
    let obs = observed_endpoints().load();
    obs.get(fingerprint)
        .filter(|(_, seen_at)| now.saturating_sub(*seen_at) <= PEER_WITNESS_TTL_SECS)
        .map(|(domain, _)| domain.clone())
}

fn forget_observed_peer(fingerprint: &str) {
    observed_endpoints().rcu(|current| {
        if !current.contains_key(fingerprint) {
            return Arc::clone(current);
        }
        let mut next = (**current).clone();
        next.remove(fingerprint);
        Arc::new(next)
    });
}

pub fn forget_verified_peer(fingerprint: &str) {
    witnesses().rcu(|current| {
        let mut next = (**current).clone();
        next.remove(fingerprint);
        Arc::new(next)
    });
    // G13: an eviction prunes the observation too. A stale observation must not
    // survive into a later re-verification of the same fingerprint.
    forget_observed_peer(fingerprint);
}

#[derive(Default)]
struct NonceEchoState {
    pending: std::collections::HashMap<[u8; 16], u64>,
    last_verified: Option<(u8, u64)>,
}

fn nonce_echo_state() -> &'static std::sync::Mutex<NonceEchoState> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<NonceEchoState>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(|| std::sync::Mutex::new(NonceEchoState::default()))
}

pub fn nonce_echo_signing_input(nonce: &[u8; 16], hops: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 16 + 1);
    out.extend_from_slice(b"VB-NONCE-ECHO-V1");
    out.extend_from_slice(nonce);
    out.push(hops);
    out
}

pub fn issue_nonce_challenge() -> [u8; 16] {
    let nonce: [u8; 16] = rand::random();
    let now = super::super::now_secs();
    let mut st = nonce_echo_state().lock().unwrap_or_else(|e| e.into_inner());
    st.pending.retain(|_, ts| now.saturating_sub(*ts) <= 120);
    if st.pending.len() >= 64 {
        st.pending.clear();
    }
    st.pending.insert(nonce, now);
    nonce
}

pub fn verify_nonce_echo(
    nonce: &[u8; 16],
    signer_pk: &[u8; 32],
    sig_bytes: &[u8; 64],
    hops: u8,
) -> bool {
    let now = super::super::now_secs();
    {
        let mut st = nonce_echo_state().lock().unwrap_or_else(|e| e.into_inner());
        let Some(issued_at) = st.pending.remove(nonce) else {
            return false;
        };
        if now.saturating_sub(issued_at) > 120 {
            return false;
        }
    }
    let msg = nonce_echo_signing_input(nonce, hops);
    if !crate::ghost::layers::l0_identity::verify_peer_signature(signer_pk, &msg, sig_bytes) {
        return false;
    }
    let mut st = nonce_echo_state().lock().unwrap_or_else(|e| e.into_inner());
    st.last_verified = Some((hops, now));
    true
}

pub fn last_nonce_echo_hops() -> Option<u8> {
    let now = super::super::now_secs();
    nonce_echo_measurement().and_then(|(hops, ts)| (now.saturating_sub(ts) <= 300).then_some(hops))
}

fn nonce_echo_measurement() -> Option<(u8, u64)> {
    let st = nonce_echo_state().lock().unwrap_or_else(|e| e.into_inner());
    st.last_verified
}

pub fn circuit_hops_witness() -> Option<WireWitness<CircuitHops>> {
    let (hops, observed_at) = super::super::boomerang::last_circuit_measurement()?;
    Some(WireWitness::observed(hops, observed_at))
}

/// How long a recorded route stays usable as a diversity witness.
pub const CIRCUIT_WITNESS_TTL_SECS: u64 = 300;

/// Counts the distinct attested network groups across a recorded route.
///
/// Pure so the rule is testable without a live mesh: every hop must have a
/// verified peer witness, because the group comes from the endpoint that peer
/// signed. A hop with no witness makes the answer `None` — an unmeasured hop
/// must not quietly count as a distinct network.
pub(super) fn distinct_circuit_networks(
    route: &[String],
    peers: &HashMap<String, PeerWitness>,
) -> Option<usize> {
    if route.is_empty() {
        return None;
    }
    let mut groups: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for fp in route {
        let witness = peers.get(fp)?;
        groups.insert(witness.domain.as_str());
    }
    Some(groups.len())
}

/// G13 producer for `Witnesses.circuit_asns`.
///
/// The number is the distinct network groups (`/24` for IPv4, `/48` for IPv6)
/// of the hops in the last recorded SOCKS route. Each group comes from the
/// endpoint in the peer's own signed descriptor, so it is an attested value and
/// not a configuration guess. It is a lower bound on ASN diversity: two
/// different `/24`s can still belong to one operator, and one ASN can span many.
pub fn circuit_network_witness() -> Option<usize> {
    let (route, _policy, recorded_at) = super::super::boomerang::last_circuit()?;
    if super::super::now_secs().saturating_sub(recorded_at) > CIRCUIT_WITNESS_TTL_SECS {
        return None;
    }
    let reg = witnesses().load();
    distinct_circuit_networks(&route, &reg)
}

/// How long a direct (host-resolved) lookup keeps the DNS check failing.
pub const DNS_LEAK_HOLD_SECS: u64 = 900;
/// How long a tunnelled query stays fresh enough to be a witness at all.
pub const DNS_WITNESS_TTL_SECS: u64 = 3600;

#[derive(Debug, Clone, Default)]
pub(super) struct DnsObservation {
    pub(super) first_tunnelled_at: Option<u64>,
    pub(super) last_tunnelled_at: Option<u64>,
    pub(super) last_direct_at: Option<u64>,
}

fn dns_observation() -> &'static std::sync::Mutex<DnsObservation> {
    static OBS: OnceLock<std::sync::Mutex<DnsObservation>> = OnceLock::new();
    OBS.get_or_init(|| std::sync::Mutex::new(DnsObservation::default()))
}

/// A DNS query was handed to the tunnel instead of the host resolver.
pub fn note_tunnelled_dns_query() {
    let now = super::super::now_secs();
    let mut obs = dns_observation().lock().unwrap_or_else(|e| e.into_inner());
    obs.first_tunnelled_at.get_or_insert(now);
    obs.last_tunnelled_at = Some(now);
}

/// A name was resolved on the host, outside the mesh.
///
/// Called only from paths that really do call the system resolver (seed names,
/// trusted-exit host names, the STUN pool). Bootstrap lookups that happen before
/// any tunnel query are recorded but cannot fail the check, because
/// [`dns_leak_from`] needs at least one tunnelled observation first.
pub fn note_direct_dns_query() {
    let now = super::super::now_secs();
    let mut obs = dns_observation().lock().unwrap_or_else(|e| e.into_inner());
    obs.last_direct_at = Some(now);
}

/// Pure decision behind [`dns_leak_witness`].
pub(super) fn dns_leak_from(obs: &DnsObservation, now: u64) -> Option<bool> {
    let first = obs.first_tunnelled_at?;
    if now.saturating_sub(first) > DNS_WITNESS_TTL_SECS {
        return None;
    }
    match obs.last_direct_at {
        Some(at) if now.saturating_sub(at) <= DNS_LEAK_HOLD_SECS => Some(true),
        _ => Some(false),
    }
}

/// G13 producer for `Witnesses.dns_leak`.
///
/// `Some(false)` means every observed DNS query went into the tunnel and no
/// direct lookup has happened in the hold window. `Some(true)` means a lookup
/// left the host directly while the tunnel was in use. `None` means nothing was
/// observed, which the ledger reports as `unknown` rather than as a pass.
pub fn dns_leak_witness() -> Option<bool> {
    let now = super::super::now_secs();
    let obs = dns_observation().lock().unwrap_or_else(|e| e.into_inner());
    dns_leak_from(&obs, now)
}

pub fn cover_tx_witness() -> Option<WireWitness<CoverTx>> {
    let (count, observed_at) = super::super::racs::cover_measurement();
    (observed_at != 0).then(|| WireWitness::observed(count, observed_at))
}

pub fn nonce_echo_witness() -> Option<WireWitness<NonceEchoHops>> {
    let (hops, observed_at) = nonce_echo_measurement()?;
    Some(WireWitness::observed(hops, observed_at))
}

#[cfg(test)]
pub fn test_witness<P: Measure>(value: P::Value) -> WireWitness<P> {
    WireWitness::observed(value, super::super::now_secs())
}

fn live_witnesses() -> Vec<PeerWitness> {
    let now = super::super::now_secs();
    let reg = witnesses().load();
    reg.values()
        .filter(|w| now.saturating_sub(w.seen_at) <= PEER_WITNESS_TTL_SECS)
        .cloned()
        .map(|mut w| {
            w.observed_domain = observed_domain(&w.fingerprint, now);
            w
        })
        .collect()
}

pub fn verified_peers() -> Vec<PeerWitness> {
    live_witnesses()
}

pub fn cap_relay_verified() -> usize {
    live_witnesses()
        .iter()
        .filter(|w| w.capabilities & CAP_RELAY != 0)
        .count()
}

pub fn relay_population() -> (usize, Vec<usize>) {
    let peers: Vec<PeerWitness> = live_witnesses()
        .into_iter()
        .filter(|w| w.capabilities & CAP_RELAY != 0)
        .collect();
    let mut groups: HashMap<String, usize> = HashMap::new();
    for peer in &peers {
        // G13: cluster on the observed endpoint when one exists. The advertised
        // address is a self-declaration, so a Sybil that announces a fresh
        // endpoint per heartbeat buys no new cluster once it is observed.
        let key = peer.observed_domain.as_deref().unwrap_or(&peer.domain);
        let slot = groups.entry(key.to_string()).or_default();
        *slot = slot.saturating_add(1);
    }
    (peers.len(), groups.into_values().collect())
}

pub fn relay_domains() -> Vec<usize> {
    relay_population().1
}
