//! Multi-hop Encrypted Packet Forwarding.
//!
//! Implements onion-style encrypted relay through intermediate GhostNet nodes,
//! ensuring intermediate nodes strip only their outer session layer while preserving
//! end-to-end payload confidentiality and forward secrecy.

use std::net::SocketAddr;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;

use dashmap::DashMap;
use tokio::net::UdpSocket;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::ghost::layers::l0_identity::{verify_peer_signature, GhostIdentity};
use crate::ghost::layers::l2_aead::xchacha_seal_in_place_with_aad;
use crate::ghost::layers::l4_rs;
use crate::ghost::net::frame_shard;
use crate::ghost::net::send_gtf_v2;
use crate::ghost::net::FlowController;
use crate::ghost::net::GtfV2Header;
use crate::ghost::session::SessionTable;

pub const RELAY_MAGIC: &[u8; 4] = b"RLY!";

pub const BLIND_MAGIC: &[u8; 4] = b"BLND";

pub const MAX_HOPS: usize = 5;

pub const BUNDLE_EXPIRY_SECS: u64 = 3600; // 1 hour

pub struct MixBatch<T> {
    items: Vec<(Instant, T)>,
    capacity: usize,
    max_delay: Duration,
}

impl<T> MixBatch<T> {
    pub fn new(capacity: usize, max_delay: Duration) -> Self {
        Self {
            items: Vec::with_capacity(capacity.max(1)),
            capacity: capacity.max(1),
            max_delay,
        }
    }

    pub fn push(&mut self, item: T) -> Option<Vec<T>> {
        self.items.push((Instant::now(), item));
        if self.items.len() >= self.capacity {
            Some(self.drain_randomized())
        } else {
            None
        }
    }

    pub fn flush_due(&self) -> bool {
        let deadline = if self.max_delay == Duration::ZERO {
            Duration::ZERO
        } else {
            Duration::from_millis(crate::ghost::net::mix_batch_delay_ms())
        };
        self.items
            .first()
            .map(|(created, _)| created.elapsed() >= deadline)
            .unwrap_or(false)
    }

    pub fn drain_randomized(&mut self) -> Vec<T> {
        let mut rng = rand::thread_rng();
        self.items.shuffle(&mut rng);
        self.items.drain(..).map(|(_, item)| item).collect()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub target_fingerprint: String,
    pub encrypted_shards: Vec<Vec<u8>>,
    pub session_hash: [u8; 4],
    pub created_at: Instant,
    pub retries: u8,
    pub remaining_route: Vec<String>,
}

pub struct BundleBuffer {
    pub bundles: DashMap<String, Vec<Bundle>>,
    pub running: AtomicBool,
}

impl Default for BundleBuffer {
    fn default() -> Self {
        Self {
            bundles: DashMap::new(),
            running: AtomicBool::new(true),
        }
    }
}

impl BundleBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&self, bundle: Bundle) {
        let fp = bundle.target_fingerprint.clone();
        self.bundles.entry(fp.clone()).or_default().push(bundle);
        debug!(
            "Bundle enqueued for {}, buffer size: {}",
            fp,
            self.bundles.len()
        );
    }

    pub fn dequeue_for(&self, peer_fp: &str) -> Vec<Bundle> {
        self.bundles
            .remove(peer_fp)
            .map(|(_, v)| v)
            .unwrap_or_default()
    }

    pub fn expire_old(&self) -> usize {
        let mut expired = 0usize;
        let cutoff = Duration::from_secs(BUNDLE_EXPIRY_SECS);
        self.bundles.retain(|_, bundles| {
            bundles.retain(|b| {
                let keep = b.created_at.elapsed() < cutoff;
                if !keep {
                    expired = expired.saturating_add(1);
                }
                keep
            });
            !bundles.is_empty()
        });
        expired
    }

    pub fn has_pending(&self, peer_fp: &str) -> bool {
        self.bundles
            .get(peer_fp)
            .map(|b| !b.is_empty())
            .unwrap_or(false)
    }
}

pub async fn try_forward_relay(
    socket: &UdpSocket,
    sessions: &SessionTable,
    peer_addrs: &DashMap<String, SocketAddr>,
    relay_payload: &[u8], // decrypted outer layer = relay header + inner encrypted
    bundle_buffer: &BundleBuffer,
) -> bool {
    let header = match parse_relay_header(relay_payload) {
        Some(h) => h,
        None => {
            warn!("Invalid relay header, dropping");
            return false;
        }
    };

    if header.remaining_hops == 0 {
        warn!("Relay packet with 0 remaining hops, dropping");
        return false;
    }

    let next_fp = &header.next_hop_fingerprint;
    let next_addr = match peer_addrs.get(next_fp) {
        Some(e) => *e.value(),
        None => {
            debug!("No address for next hop {}, buffering bundle", next_fp);
            let bundle = Bundle {
                target_fingerprint: next_fp.clone(),
                encrypted_shards: vec![header.inner_payload.clone()],
                session_hash: [0u8; 4],
                created_at: Instant::now(),
                retries: 0,
                remaining_route: vec![],
            };
            bundle_buffer.enqueue(bundle);
            return false;
        }
    };

    let session_entry = match sessions.get(next_fp) {
        Some(s) => s,
        None => {
            warn!("No session for next hop {}", next_fp);
            return false;
        }
    };

    let material = session_entry.seal_material();
    let sh = session_entry.session_hash;
    let use_bulk = session_entry.use_bulk;
    drop(session_entry);

    let new_remaining = header.remaining_hops - 1;

    let inner_relay = if new_remaining > 0 {
        header.inner_payload.clone()
    } else {
        let mut direct = Vec::with_capacity(4 + header.inner_payload.len());
        direct.extend_from_slice(b"DIR!");
        direct.extend_from_slice(&header.inner_payload);
        direct
    };

    let mut framed = inner_relay;
    let needs_padding = if framed.len() % 2 != 0 { 1 } else { 0 };
    if needs_padding > 0 {
        framed.push(0);
    }
    let tail = if use_bulk {
        [0u8; crate::ghost::net::JITTER_MAX]
    } else {
        crate::ghost::net::random_tail()
    };
    let aad: &[u8] = if use_bulk { &[] } else { &tail[..] };

    xchacha_seal_in_place_with_aad(
        &material.key,
        &material.nonce,
        material.epoch,
        material.direction,
        &mut framed,
        aad,
    )
    .expect("sealing an owned buffer cannot fail");

    let tag = if framed.len() >= 16 {
        let mut t = [0u8; 16];
        if let Some(slice) = framed.get(framed.len().saturating_sub(16)..) {
            if slice.len() == 16 {
                t.copy_from_slice(slice);
            }
        }
        t
    } else {
        [0u8; 16]
    };
    let shards = l4_rs::encode(&mut framed);

    for (i, shard) in shards.iter().take(3).enumerate() {
        let shard_data = frame_shard(shard);
        let header = GtfV2Header {
            session_hash: sh,
            counter: material.counter,
            epoch: material.epoch,
            nonce: material.nonce,
            shard_index: i as u8,
            flags: 0,
            bulk: use_bulk,
            tail,
        };
        if let Err(e) = send_gtf_v2(socket, &next_addr, &header, &shard_data, &tag).await {
            debug!("Relay send error to {}: {}", next_fp, e);
            return false;
        }
    }

    info!(
        "Relayed packet {} hop(s) remaining via {}",
        new_remaining, next_fp
    );
    true
}

pub fn spawn_store_forward_task(
    socket: Arc<UdpSocket>,
    sessions: Arc<SessionTable>,
    peer_addrs: Arc<DashMap<String, SocketAddr>>,
    bundle_buffer: Arc<BundleBuffer>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let check_interval = Duration::from_secs(15);
        loop {
            sleep(check_interval).await;

            let expired = bundle_buffer.expire_old();
            if expired > 0 {
                debug!("Expired {} stale bundles", expired);
            }

            let pending_peers: Vec<String> = bundle_buffer
                .bundles
                .iter()
                .map(|e| e.key().clone())
                .collect();

            for fp in pending_peers {
                let has_route = sessions.contains_key(&fp) && peer_addrs.contains_key(&fp);
                if has_route {
                    let bundles = bundle_buffer.dequeue_for(&fp);
                    for bundle in bundles {
                        let relay_header = build_relay_packet(
                            &fp,
                            1, // one hop remaining — direct delivery
                            &bundle.encrypted_shards[0],
                        );
                        let _ = try_forward_relay(
                            &socket,
                            &sessions,
                            &peer_addrs,
                            &relay_header,
                            &bundle_buffer,
                        )
                        .await;
                    }
                }
            }
        }
    })
}

#[derive(Debug, Clone)]
pub struct WanRateLimiter {
    buckets: Arc<DashMap<std::net::IpAddr, (f64, Instant)>>,
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
}

impl Default for WanRateLimiter {
    fn default() -> Self {
        Self::new(8.0, 2.0)
    }
}

impl WanRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            buckets: Arc::new(DashMap::new()),
            capacity: capacity.max(1.0),
            refill_per_sec: refill_per_sec.max(0.1),
            max_entries: 4096,
        }
    }

    pub fn allow(
        &self,
        ip: std::net::IpAddr,
        pending_hs_len: usize,
        max_pending_hs: usize,
    ) -> bool {
        if pending_hs_len < max_pending_hs / 2 {
            return true;
        }
        self.allow_strict(ip)
    }

    pub fn allow_strict(&self, ip: std::net::IpAddr) -> bool {
        let now = Instant::now();
        if self.buckets.len() >= self.max_entries && !self.buckets.contains_key(&ip) {
            self.buckets
                .retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(60));
            if self.buckets.len() >= self.max_entries {
                return false;
            }
        }
        let mut entry = self
            .buckets
            .entry(ip)
            .or_insert_with(|| (self.capacity, now));
        let (tokens, last) = entry.value_mut();
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.refill_per_sec).min(self.capacity);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn issue_cookie(secret: &[u8; 32], ip: std::net::IpAddr, now_secs: u64) -> [u8; 16] {
        use sha2::{Digest, Sha256};
        let window = now_secs / 60;
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(b"GGN_HS_COOKIE_V1");
        hasher.update(window.to_be_bytes());
        match ip {
            std::net::IpAddr::V4(v4) => hasher.update(v4.octets()),
            std::net::IpAddr::V6(v6) => hasher.update(v6.octets()),
        };
        let hash = hasher.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash[..16]);
        out
    }

    pub fn verify_cookie(
        secret: &[u8; 32],
        ip: std::net::IpAddr,
        cookie: &[u8],
        now_secs: u64,
    ) -> bool {
        if cookie.len() != 16 {
            return false;
        }
        let current = Self::issue_cookie(secret, ip, now_secs);
        if cookie == current {
            return true;
        }
        if now_secs >= 60 {
            let prev = Self::issue_cookie(secret, ip, now_secs - 60);
            if cookie == prev {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitId(pub [u8; 16]);

impl CircuitId {
    pub fn random() -> Self {
        let mut id = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
        Self(id)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEntry {
    pub next_hop: Option<String>,
    pub outgoing_circuit_id: CircuitId,
    pub hop_key: [u8; 32],
}

#[derive(Debug, Default)]
pub struct CircuitSwapTable {
    entries: DashMap<CircuitId, SwapEntry>,
}

impl CircuitSwapTable {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn insert(
        &self,
        in_id: CircuitId,
        next_hop: Option<String>,
        out_id: CircuitId,
        hop_key: [u8; 32],
    ) {
        self.entries.insert(
            in_id,
            SwapEntry {
                next_hop,
                outgoing_circuit_id: out_id,
                hop_key,
            },
        );
    }

    pub fn lookup(&self, in_id: &CircuitId) -> Option<SwapEntry> {
        self.entries.get(in_id).map(|e| e.value().clone())
    }

    pub fn remove(&self, in_id: &CircuitId) -> Option<SwapEntry> {
        self.entries.remove(in_id).map(|(_, v)| v)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn swap_and_peel(
        &self,
        in_id: &CircuitId,
        sealed_cell: &[u8],
    ) -> Option<(Option<String>, CircuitId, Vec<u8>)> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        if sealed_cell.len() < 12 + 16 {
            return None;
        }
        let entry = self.entries.get(in_id)?;
        let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&entry.hop_key));
        let nonce = Nonce::from_slice(&sealed_cell[..12]);
        let plaintext = cipher.decrypt(nonce, &sealed_cell[12..]).ok()?;
        Some((entry.next_hop.clone(), entry.outgoing_circuit_id, plaintext))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendPqCell {
    pub circuit_id: CircuitId,
    pub next_hop: Option<String>,
    pub client_x25519_pk: [u8; 32],
    pub ml_kem_ct: Vec<u8>,
}

impl ExtendPqCell {
    const MAGIC: &'static [u8; 4] = b"XPQ1";

    fn derive_hop_key(
        circuit_id: &CircuitId,
        x25519_ss: &[u8; 32],
        ml_kem_ss: &[u8],
    ) -> Option<[u8; 32]> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let mut ikm = Vec::with_capacity(32 + ml_kem_ss.len());
        ikm.extend_from_slice(x25519_ss);
        ikm.extend_from_slice(ml_kem_ss);

        let hk = Hkdf::<Sha256>::new(Some(circuit_id.as_bytes()), &ikm);
        let mut okm = [0u8; 32];
        hk.expand(b"GGN_TELESCOPING_PQ_V1", &mut okm).ok()?;
        Some(okm)
    }

    pub fn initiate(
        circuit_id: CircuitId,
        next_hop: Option<String>,
        hop_x25519_pk: &[u8; 32],
        hop_ml_kem_ek: &[u8],
    ) -> Option<(Self, [u8; 32])> {
        use ml_kem::kem::{Encapsulate, TryKeyInit};
        use ml_kem::MlKem768;

        let esk = x25519_dalek::EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_x25519_pk = x25519_dalek::PublicKey::from(&esk).to_bytes();
        let x25519_ss = esk.diffie_hellman(&x25519_dalek::PublicKey::from(*hop_x25519_pk));

        let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(hop_ml_kem_ek).ok()?;
        let (ct, ml_kem_ss) = ek.encapsulate();

        let hop_key =
            Self::derive_hop_key(&circuit_id, x25519_ss.as_bytes(), ml_kem_ss.as_slice())?;
        let cell = Self {
            circuit_id,
            next_hop,
            client_x25519_pk,
            ml_kem_ct: ct.as_slice().to_vec(),
        };
        Some((cell, hop_key))
    }

    pub fn accept(
        &self,
        hop_x25519_sk: &x25519_dalek::StaticSecret,
        hop_ml_kem_dk: &ml_kem::DecapsulationKey<ml_kem::MlKem768>,
    ) -> Option<[u8; 32]> {
        use ml_kem::kem::Decapsulate;
        use ml_kem::MlKem768;

        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(self.ml_kem_ct.as_slice()).ok()?;
        let ml_kem_ss = hop_ml_kem_dk.decapsulate(&ct);
        let x25519_ss =
            hop_x25519_sk.diffie_hellman(&x25519_dalek::PublicKey::from(self.client_x25519_pk));
        Self::derive_hop_key(&self.circuit_id, x25519_ss.as_bytes(), ml_kem_ss.as_slice())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let next_bytes = self.next_hop.as_deref().unwrap_or("").as_bytes();
        let mut out =
            Vec::with_capacity(4 + 16 + 2 + next_bytes.len() + 32 + 2 + self.ml_kem_ct.len());
        out.extend_from_slice(Self::MAGIC);
        out.extend_from_slice(self.circuit_id.as_bytes());
        out.extend_from_slice(&(next_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(next_bytes);
        out.extend_from_slice(&self.client_x25519_pk);
        out.extend_from_slice(&(self.ml_kem_ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.ml_kem_ct);
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 4 + 16 + 2 + 32 + 2 || &data[..4] != Self::MAGIC {
            return None;
        }
        let mut cid = [0u8; 16];
        cid.copy_from_slice(&data[4..20]);
        let next_len = u16::from_be_bytes([data[20], data[21]]) as usize;
        let mut idx = 22;
        if data.len() < idx + next_len + 32 + 2 {
            return None;
        }
        let next_hop = if next_len == 0 {
            None
        } else {
            Some(
                std::str::from_utf8(&data[idx..idx + next_len])
                    .ok()?
                    .to_string(),
            )
        };
        idx += next_len;
        let mut client_x25519_pk = [0u8; 32];
        client_x25519_pk.copy_from_slice(&data[idx..idx + 32]);
        idx += 32;
        let ct_len = u16::from_be_bytes([data[idx], data[idx + 1]]) as usize;
        idx += 2;
        if data.len() != idx + ct_len {
            return None;
        }
        Some(Self {
            circuit_id: CircuitId(cid),
            next_hop,
            client_x25519_pk,
            ml_kem_ct: data[idx..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelescopingHop {
    pub peer_fp: String,
    pub circuit_id: CircuitId,
    pub hop_key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct TelescopingCircuit {
    entry_circuit_id: CircuitId,
    hops: Vec<TelescopingHop>,
}

impl TelescopingCircuit {
    pub fn new(entry_circuit_id: CircuitId) -> Self {
        Self {
            entry_circuit_id,
            hops: Vec::new(),
        }
    }

    pub fn extend_hop(&mut self, peer_fp: String, circuit_id: CircuitId, hop_key: [u8; 32]) {
        self.hops.push(TelescopingHop {
            peer_fp,
            circuit_id,
            hop_key,
        });
    }

    pub fn hop_count(&self) -> usize {
        self.hops.len()
    }

    pub fn entry_id(&self) -> CircuitId {
        self.entry_circuit_id
    }

    pub fn seal_onion(&self, payload: &[u8]) -> Option<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        if self.hops.is_empty() {
            return None;
        }
        let mut current = payload.to_vec();
        for hop in self.hops.iter().rev() {
            let mut nonce_bytes = [0u8; 12];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce_bytes);
            let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&hop.hop_key));
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), current.as_slice())
                .ok()?;
            let mut layer = Vec::with_capacity(12 + ct.len());
            layer.extend_from_slice(&nonce_bytes);
            layer.extend_from_slice(&ct);
            current = layer;
        }
        Some(current)
    }
}

pub(super) const RELAY_ENVELOPE_MIN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    NotAnEnvelope,
    NotBlindForward,
    UnauthorizedSender,
    UnknownTarget,
    QuotaExceeded,
    Loop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarded {
    Deliver { dest: SocketAddr, bytes: Vec<u8> },
    Dropped(DropReason),
}

pub struct DerpRelay {
    authorized: Arc<DashMap<String, SocketAddr>>,
    candidates: Arc<DashMap<String, SocketAddr>>,
    flow: Arc<FlowController>,
    forwarded_frames: AtomicU64,
    forwarded_bytes: AtomicU64,
    dropped: AtomicU64,
}

impl DerpRelay {
    pub fn new(flow: Arc<FlowController>) -> Self {
        DerpRelay {
            authorized: Arc::new(DashMap::new()),
            candidates: Arc::new(DashMap::new()),
            flow,
            forwarded_frames: AtomicU64::new(0),
            forwarded_bytes: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn authorize(&self, fp: &str, addr: SocketAddr) {
        self.authorized.insert(fp.to_string(), addr);
    }

    pub fn deauthorize(&self, fp: &str) {
        self.authorized.remove(fp);
    }

    pub fn is_authorized(&self, fp: &str) -> bool {
        self.authorized.contains_key(fp)
    }

    pub fn authorized_count(&self) -> usize {
        self.authorized.len()
    }

    pub fn add_relay_candidate(&self, fp: &str, addr: SocketAddr) {
        self.candidates.insert(fp.to_string(), addr);
    }

    pub fn relay_candidates(&self) -> Vec<(String, SocketAddr)> {
        let mut out: Vec<(String, SocketAddr)> = self
            .candidates
            .iter()
            .map(|e| (e.key().clone(), *e.value()))
            .collect();
        out.sort_by(|a, b| {
            let known = self.authorized.contains_key(&a.0);
            let other_known = self.authorized.contains_key(&b.0);
            (!known, &a.0).cmp(&(!other_known, &b.0))
        });
        out
    }

    pub fn pick_relay(&self, our_fp: &str, target_fp: &str) -> Option<(String, SocketAddr)> {
        self.relay_candidates()
            .into_iter()
            .find(|(fp, _)| fp != our_fp && fp != target_fp)
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.forwarded_frames.load(Ordering::Relaxed),
            self.forwarded_bytes.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }

    pub fn forward(&self, from_fp: &str, payload: &[u8]) -> Forwarded {
        let Some(frame) = parse_blind_frame(payload) else {
            let is_onion = payload.len() >= RELAY_ENVELOPE_MIN && &payload[..4] == RELAY_MAGIC;
            return Forwarded::Dropped(if is_onion {
                DropReason::NotBlindForward
            } else {
                DropReason::NotAnEnvelope
            });
        };

        if !self.authorized.contains_key(from_fp) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            debug!(from = %from_fp, "DERP: refusing to relay for an unauthorized sender");
            return Forwarded::Dropped(DropReason::UnauthorizedSender);
        }
        if frame.target_fingerprint == from_fp {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Forwarded::Dropped(DropReason::Loop);
        }
        let Some(dest) = self
            .authorized
            .get(frame.target_fingerprint)
            .map(|e| *e.value())
        else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Forwarded::Dropped(DropReason::UnknownTarget);
        };
        // Per-peer first: one peer's share is its own, not the node's aggregate.
        if !self.flow.try_consume_transit_for(from_fp, payload.len()) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            debug!(from = %from_fp, "DERP: transit quota exhausted, dropping");
            return Forwarded::Dropped(DropReason::QuotaExceeded);
        }

        self.forwarded_frames.fetch_add(1, Ordering::Relaxed);
        self.forwarded_bytes
            .fetch_add(frame.opaque.len() as u64, Ordering::Relaxed);
        Forwarded::Deliver {
            dest,
            bytes: frame.opaque.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TorMultiCircuitDispatcher {
    pub circuit_endpoints: [SocketAddr; 3],
}

impl Default for TorMultiCircuitDispatcher {
    fn default() -> Self {
        Self {
            circuit_endpoints: [
                "127.0.0.1:9050".parse().unwrap(),
                "127.0.0.1:9052".parse().unwrap(),
                "127.0.0.1:9054".parse().unwrap(),
            ],
        }
    }
}

impl TorMultiCircuitDispatcher {
    pub fn new(endpoints: [SocketAddr; 3]) -> Self {
        Self {
            circuit_endpoints: endpoints,
        }
    }

    pub fn circuit_for_shard(&self, shard_index: u8) -> SocketAddr {
        self.circuit_endpoints[(shard_index as usize) % 3]
    }

    pub fn build_socks5_auth_request() -> Vec<u8> {
        vec![0x05, 0x01, 0x00]
    }

    pub fn encapsulate_shard_udp(shard_data: &[u8], target_addr: SocketAddr) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + shard_data.len());
        out.extend_from_slice(&[0x00, 0x00]); // RSV
        out.push(0x00); // FRAG = 0 (standalone)
        match target_addr {
            SocketAddr::V4(v4) => {
                out.push(0x01); // ATYP IPv4
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(0x04); // ATYP IPv6
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        out.extend_from_slice(shard_data);
        out
    }

    pub fn decapsulate_shard_udp(encapsulated: &[u8]) -> Option<Vec<u8>> {
        if encapsulated.len() < 10 {
            return None;
        }
        let atyp = encapsulated[3];
        let header_len = match atyp {
            0x01 => 10, // 4B header + 4B IPv4 + 2B Port
            0x04 => 22, // 4B header + 16B IPv6 + 2B Port
            _ => return None,
        };
        if encapsulated.len() < header_len {
            return None;
        }
        Some(encapsulated[header_len..].to_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousThresholdVoucher {
    pub group_id: [u8; 16],
    pub voucher_id: u64,
    pub max_bytes: u64,
    pub expires_at: u64,
    pub group_commitment: [u8; 32],
}

impl AnonymousThresholdVoucher {
    pub fn mint(
        group_id: [u8; 16],
        reconstructed_group_secret: &[u8; 32],
        voucher_id: u64,
        max_bytes: u64,
        expires_at: u64,
    ) -> Self {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"GGN_ANONYMOUS_THRESHOLD_VOUCHER_V1");
        hasher.update(group_id);
        hasher.update(reconstructed_group_secret);
        hasher.update(voucher_id.to_be_bytes());
        hasher.update(max_bytes.to_be_bytes());
        hasher.update(expires_at.to_be_bytes());
        let group_commitment = hasher.finalize().into();

        Self {
            group_id,
            voucher_id,
            max_bytes,
            expires_at,
            group_commitment,
        }
    }

    pub fn verify(&self, expected_group_secret: &[u8; 32], current_time: u64) -> bool {
        if current_time > self.expires_at {
            return false;
        }
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"GGN_ANONYMOUS_THRESHOLD_VOUCHER_V1");
        hasher.update(self.group_id);
        hasher.update(expected_group_secret);
        hasher.update(self.voucher_id.to_be_bytes());
        hasher.update(self.max_bytes.to_be_bytes());
        hasher.update(self.expires_at.to_be_bytes());
        let expected: [u8; 32] = hasher.finalize().into();
        expected == self.group_commitment
    }
}

#[derive(Debug, Default)]
pub struct AnonymousCapabilityLedger {
    spent_table: DashMap<u64, u64>,
}

impl AnonymousCapabilityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_spend(
        &self,
        voucher: &AnonymousThresholdVoucher,
        expected_group_secret: &[u8; 32],
        bytes: u64,
        now: u64,
    ) -> Result<u64, &'static str> {
        if !voucher.verify(expected_group_secret, now) {
            return Err("invalid or expired threshold capability voucher");
        }

        let mut consumed = self.spent_table.entry(voucher.voucher_id).or_insert(0);
        let new_total = consumed.saturating_add(bytes);
        if new_total > voucher.max_bytes {
            return Err("voucher quota exceeded (double spend or over-allocation)");
        }
        *consumed = new_total;
        Ok(voucher.max_bytes - new_total)
    }
}

mod onion;
mod policy;
#[cfg(test)]
mod tests;

pub use onion::{
    build_encrypted_onion_route, build_onion_route, build_relay_packet, parse_blind_frame,
    parse_relay_header, peel_encrypted_relay_layer, wrap_blind_frame, BlindFrame, PeeledSphinxHop,
    RelayHeader, SphinxShardOnion, ONION_SEAL_MAGIC, SPHINX_HOP_TAG_LEN, SPHINX_MAX_HOP_NAME,
    SPHINX_SHARD_LEN,
};
pub use policy::{
    AsnDiversityConstraint, BlindCapabilityToken, ExitCapability, ExitPolicy,
    ForwardingCapabilityVoucher, IdentityAgnosticChannel, IdentityAgnosticRelayTable,
    ProofOfTransit,
};
