use super::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use vantablack::ghost::net::dead_drop::DropCommitment;
use vantablack::ghost::session::SessionTable;

pub(crate) const DESCRIPTOR_MAGIC: &[u8; 4] = b"VBSL";
pub(crate) const MAGIC: &[u8; 14] = b"GHOST_VSHARE__";
const CHUNK: usize = dead_drop::DEAD_DROP_FRAME_LEN;

const OP_STORE_SHARE: u8 = 1;
const OP_STORE_SHARD: u8 = 2;
const OP_STORE_CHUNK: u8 = 3;
const OP_FETCH: u8 = 4;
const OP_ITEMS: u8 = 5;
const OP_PURGE: u8 = 6;
const OP_KEEP: u8 = 7;

const ITEM_SHARE: u8 = 0;
const ITEM_SHARD: u8 = 1;
const ITEM_CHUNK: u8 = 2;

const PLACEMENT_HOSTS: usize = 3;
const DEFAULT_EPOCH_SECS: u64 = 3_600;
const DEFAULT_TTL_SECS: u64 = 900;
const MIN_EPOCH_SECS: u64 = 60;
const MAX_INDICES_PER_PDU: usize = 256;
const MAX_OUTBOX_PER_PEER: usize = 64;
const FETCH_TIMEOUT: Duration = Duration::from_millis(700);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    Expired,
    Corrupt,
}

fn window_value(raw: Option<&str>, default: u64, floor: u64) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs >= floor)
        .unwrap_or(default)
}

fn window_env(name: &str, default: u64, floor: u64) -> u64 {
    let raw = std::env::var(name).ok();
    window_value(raw.as_deref(), default, floor)
}

pub(crate) fn epoch_secs() -> u64 {
    static SECS: OnceLock<u64> = OnceLock::new();
    *SECS.get_or_init(|| {
        window_env(
            "GHOST_EROSION_EPOCH_SECS",
            DEFAULT_EPOCH_SECS,
            MIN_EPOCH_SECS,
        )
    })
}

pub(crate) fn ttl_secs() -> u64 {
    static SECS: OnceLock<u64> = OnceLock::new();
    *SECS.get_or_init(|| window_env("GHOST_EROSION_TTL_SECS", DEFAULT_TTL_SECS, 1))
}

#[derive(Clone)]
struct HostedShare {
    share: [u8; 32],
}

impl Drop for HostedShare {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.share.zeroize();
    }
}

#[derive(Clone)]
struct Plan {
    hosts: Vec<String>,
    share_hosts: Vec<Option<String>>,
    shard_hosts: Vec<Option<String>>,
    chunk_hosts: Vec<Option<String>>,
    threshold: usize,
    members: usize,
    deadline: u64,
}

#[derive(Clone)]
struct Stored {
    sealed: erosion::SealedBundle,
    cipher_len: usize,
    content_hash: [u8; 32],
    local_committee: Option<erosion::EphemerizerCommittee>,
    local_archive: Option<mesh_archive::ArchivalRecord>,
    plan: Plan,
}

struct Pieces {
    shares: Vec<Option<[u8; 32]>>,
    shards: Vec<Option<Vec<u8>>>,
    chunks: Vec<Option<Vec<u8>>>,
}

fn enabled_once() -> &'static bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    ENABLED.get_or_init(|| toggle("GHOST_DTN_VAULT", true))
}

pub(crate) fn enabled() -> bool {
    *enabled_once()
}

fn blobs() -> &'static dead_drop::DeadDropVault {
    static VAULT: OnceLock<dead_drop::DeadDropVault> = OnceLock::new();
    VAULT.get_or_init(dead_drop::DeadDropVault::new)
}

fn stored() -> &'static DashMap<[u8; 32], Stored> {
    static STORED: OnceLock<DashMap<[u8; 32], Stored>> = OnceLock::new();
    STORED.get_or_init(DashMap::new)
}

fn hosted_shares() -> &'static DashMap<([u8; 32], u8), HostedShare> {
    static HOSTED: OnceLock<DashMap<([u8; 32], u8), HostedShare>> = OnceLock::new();
    HOSTED.get_or_init(DashMap::new)
}

fn hosted_shards() -> &'static DashMap<([u8; 32], u8), Vec<u8>> {
    static HOSTED: OnceLock<DashMap<([u8; 32], u8), Vec<u8>>> = OnceLock::new();
    HOSTED.get_or_init(DashMap::new)
}

fn hosted_chunks() -> &'static DashMap<[u8; 32], Vec<DropCommitment>> {
    static HOSTED: OnceLock<DashMap<[u8; 32], Vec<DropCommitment>>> = OnceLock::new();
    HOSTED.get_or_init(DashMap::new)
}

fn outbox() -> &'static DashMap<String, Vec<Vec<u8>>> {
    static OUTBOX: OnceLock<DashMap<String, Vec<Vec<u8>>>> = OnceLock::new();
    OUTBOX.get_or_init(DashMap::new)
}

fn pending() -> &'static DashMap<[u8; 8], oneshot::Sender<Vec<(u8, Vec<u8>)>>> {
    static PENDING: OnceLock<DashMap<[u8; 8], oneshot::Sender<Vec<(u8, Vec<u8>)>>>> =
        OnceLock::new();
    PENDING.get_or_init(DashMap::new)
}

fn sessions() -> &'static OnceLock<Arc<SessionTable>> {
    static SESSIONS: OnceLock<Arc<SessionTable>> = OnceLock::new();
    &SESSIONS
}

pub(crate) fn bind_sessions(table: Arc<SessionTable>) {
    let _ = sessions().set(table);
}

fn connected_hosts() -> Vec<String> {
    let Some(table) = sessions().get() else {
        return Vec::new();
    };
    let mut hosts: Vec<String> = table.iter().map(|entry| entry.key().clone()).collect();
    hosts.sort();
    hosts.truncate(PLACEMENT_HOSTS);
    hosts
}

fn fresh_committee(deadline: u64) -> Option<erosion::EphemerizerCommittee> {
    use curve25519_dalek::scalar::Scalar;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    erosion::EphemerizerCommittee::from_secret(2, 3, deadline, Scalar::from_bytes_mod_order(seed))
        .ok()
        .map(|(committee, _)| committee)
}

fn bundle_id(peer_fp: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"VB-DTN-VAULT-BUNDLE-V1");
    hasher.update(peer_fp.as_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

fn enqueue(host: &str, payload: Vec<u8>) {
    if host.is_empty() {
        return;
    }
    let mut queue = outbox().entry(host.to_string()).or_default();
    if queue.len() >= MAX_OUTBOX_PER_PEER {
        tracing::warn!(
            peer = %host,
            cap = MAX_OUTBOX_PER_PEER,
            "vault: placement queue full — the oldest placement is dropped"
        );
        queue.remove(0);
    }
    queue.push(payload);
}

pub(crate) fn take_outbox(peer_fp: &str) -> Vec<Vec<u8>> {
    outbox()
        .remove(peer_fp)
        .map(|(_, queued)| queued)
        .unwrap_or_default()
}

pub(crate) async fn flush_outbox(
    nc: &Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
) -> usize {
    if outbox().is_empty() {
        return 0;
    }
    let hosts: Vec<String> = outbox().iter().map(|entry| entry.key().clone()).collect();
    let mut sent = 0usize;
    for host in hosts {
        if !nc.sessions.contains_key(&host) {
            continue;
        }
        let items = take_outbox(&host);
        let mut failed_at = None;
        for (index, payload) in items.iter().enumerate() {
            if !crate::daemon::tunnel::send_payload(nc, peers, &host, payload).await {
                failed_at = Some(index);
                break;
            }
            sent += 1;
        }
        if let Some(index) = failed_at {
            for payload in items.into_iter().skip(index) {
                enqueue(&host, payload);
            }
        }
    }
    if sent > 0 {
        tracing::info!(
            pdus = sent,
            "vault: placement PDUs delivered to their hosts"
        );
    }
    sent
}

fn random_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut id);
    id
}

fn frame(op: u8, request_id: &[u8; 8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(MAGIC.len() + 9);
    payload.extend_from_slice(MAGIC);
    payload.push(op);
    payload.extend_from_slice(request_id);
    payload
}

fn encode_store_share(
    id: &[u8; 32],
    index: u8,
    members: u8,
    deadline: u64,
    share: &[u8; 32],
) -> Vec<u8> {
    let mut payload = frame(OP_STORE_SHARE, &random_id());
    payload.extend_from_slice(id);
    payload.push(index);
    payload.push(members);
    payload.extend_from_slice(&deadline.to_be_bytes());
    payload.extend_from_slice(share);
    payload
}

fn encode_store_shard(id: &[u8; 32], index: u8, shard: &[u8]) -> Vec<u8> {
    let mut payload = frame(OP_STORE_SHARD, &random_id());
    payload.extend_from_slice(id);
    payload.push(index);
    payload.extend_from_slice(&(shard.len() as u16).to_be_bytes());
    payload.extend_from_slice(shard);
    payload
}

fn encode_store_chunk(
    id: &[u8; 32],
    commitment: &DropCommitment,
    deposited_at: u64,
    ttl: u64,
    bytes: &[u8],
) -> Vec<u8> {
    let mut payload = frame(OP_STORE_CHUNK, &random_id());
    payload.extend_from_slice(id);
    payload.extend_from_slice(commitment);
    payload.extend_from_slice(&deposited_at.to_be_bytes());
    payload.extend_from_slice(&ttl.to_be_bytes());
    payload.extend_from_slice(bytes);
    payload
}

fn encode_fetch(request_id: &[u8; 8], kind: u8, id: &[u8; 32], indices: &[u8]) -> Vec<u8> {
    let mut payload = frame(OP_FETCH, request_id);
    payload.push(kind);
    payload.extend_from_slice(id);
    payload.extend_from_slice(&(indices.len() as u16).to_be_bytes());
    payload.extend_from_slice(indices);
    payload
}

fn encode_items(request_id: &[u8; 8], kind: u8, items: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut payload = frame(OP_ITEMS, request_id);
    payload.push(kind);
    payload.extend_from_slice(&(items.len() as u16).to_be_bytes());
    for (index, bytes) in items {
        payload.push(*index);
        payload.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(bytes);
    }
    payload
}

fn parse_items(body: &[u8]) -> Option<(u8, Vec<(u8, Vec<u8>)>)> {
    if body.len() < 3 {
        return None;
    }
    let kind = body[0];
    let count = u16::from_be_bytes([body[1], body[2]]) as usize;
    if count > MAX_INDICES_PER_PDU {
        return None;
    }
    let mut items = Vec::with_capacity(count);
    let mut pos = 3usize;
    for _ in 0..count {
        if pos + 3 > body.len() {
            return None;
        }
        let index = body[pos];
        let len = u16::from_be_bytes([body[pos + 1], body[pos + 2]]) as usize;
        let start = pos + 3;
        let end = start.checked_add(len)?;
        if end > body.len() {
            return None;
        }
        items.push((index, body[start..end].to_vec()));
        pos = end;
    }
    Some((kind, items))
}

fn encode_purge(id: &[u8; 32]) -> Vec<u8> {
    let mut payload = frame(OP_PURGE, &random_id());
    payload.extend_from_slice(id);
    payload
}

fn encode_keep(id: &[u8; 32], commitments: &[DropCommitment]) -> Vec<u8> {
    let mut payload = frame(OP_KEEP, &random_id());
    payload.extend_from_slice(id);
    payload.extend_from_slice(&(commitments.len() as u16).to_be_bytes());
    for commitment in commitments {
        payload.extend_from_slice(commitment);
    }
    payload
}

pub(crate) fn deposit(peer_fp: &str, payload: &[u8]) -> Option<Vec<u8>> {
    deposit_at(peer_fp, payload, now_secs())
}

pub(crate) fn deposit_at(peer_fp: &str, payload: &[u8], now: u64) -> Option<Vec<u8>> {
    deposit_with_hosts(peer_fp, payload, now, &connected_hosts())
}

pub(crate) fn deposit_with_hosts(
    peer_fp: &str,
    payload: &[u8],
    now: u64,
    connected: &[String],
) -> Option<Vec<u8>> {
    let id = bundle_id(peer_fp, payload);
    if stored().contains_key(&id) {
        return None;
    }
    let die_at = now.saturating_add(ttl_secs());
    let epoch = now / epoch_secs();
    let deadline = (epoch + 1) * epoch_secs();

    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = vantablack::ghost::layers::l2_aead::xchacha_seal(
        &key,
        &nonce,
        0,
        NonceDirection::InitiatorToResponder,
        payload,
    )
    .expect("XChaCha20-Poly1305 seals");

    let mut committee = fresh_committee(deadline)?;
    let threshold = committee.threshold();
    let members = committee.members();
    let Ok(sealed) = erosion::seal_bundle(&committee, &id, die_at, &key, now) else {
        tracing::error!(peer = %peer_fp, "erosion: committee could not seal the bundle");
        return None;
    };

    let mut wrapped = Vec::with_capacity(nonce.len() + cipher.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&cipher);
    let record =
        mesh_archive::ArchivalRecord::create(format!("vb:drop:{}", hex::encode(id)), &wrapped);
    let content_hash = record.content_hash;

    let pieces: Vec<&[u8]> = wrapped.chunks(CHUNK).collect();
    let chunks: Vec<DropCommitment> = (0..pieces.len())
        .map(|index| dead_drop::BlindDeadDropBlob::derive_commitment(&id, index as u64))
        .collect();

    let hosts: Vec<String> = connected.iter().take(PLACEMENT_HOSTS).cloned().collect();
    let distributed = hosts.len() >= PLACEMENT_HOSTS;

    let mut share_hosts = vec![None; committee.members()];
    let mut shard_hosts = vec![None; 3];
    let mut chunk_hosts = vec![None; chunks.len()];
    let mut local_committee = None;
    let mut local_archive = None;

    if distributed {
        for index in 0..committee.members() {
            let host = hosts[index % hosts.len()].clone();
            if let Some(share) = committee.share_bytes(index) {
                enqueue(
                    &host,
                    encode_store_share(
                        &id,
                        index as u8,
                        committee.members() as u8,
                        deadline,
                        &share,
                    ),
                );
                share_hosts[index] = Some(host);
            }
        }
        for (index, shard) in record.shards.iter().enumerate().take(3) {
            let host = hosts[index % hosts.len()].clone();
            enqueue(&host, encode_store_shard(&id, index as u8, shard));
            shard_hosts[index] = Some(host);
        }
        for (index, piece) in pieces.iter().enumerate() {
            let host = hosts[index % hosts.len()].clone();
            enqueue(
                &host,
                encode_store_chunk(&id, &chunks[index], now, ttl_secs(), piece),
            );
            chunk_hosts[index] = Some(host);
        }
        committee.expire();
    } else {
        for (index, piece) in pieces.iter().enumerate() {
            blobs().deposit(dead_drop::BlindDeadDropBlob::new(
                chunks[index],
                piece,
                now,
                ttl_secs(),
            ));
        }
        local_archive = Some(record);
        local_committee = Some(committee);
    }

    stored().insert(
        id,
        Stored {
            sealed: sealed.clone(),
            cipher_len: cipher.len(),
            content_hash,
            local_committee,
            local_archive,
            plan: Plan {
                hosts: if distributed { hosts } else { Vec::new() },
                share_hosts,
                shard_hosts,
                chunk_hosts,
                threshold,
                members,
                deadline,
            },
        },
    );

    tracing::info!(
        peer = %peer_fp,
        bundle = %short(&id),
        bytes = payload.len(),
        chunks = chunks.len(),
        archive_shards = 3,
        epoch,
        die_at,
        hosts = connected.len().min(PLACEMENT_HOSTS),
        distributed,
        "dead-drop: DTN payload sealed into blind chunks under an erosion epoch"
    );

    let mut descriptor = Vec::with_capacity(4 + 32 + 8 + 12 + 32 + 32 + 2 + 32 * chunks.len());
    descriptor.extend_from_slice(DESCRIPTOR_MAGIC);
    descriptor.extend_from_slice(&id);
    descriptor.extend_from_slice(&die_at.to_be_bytes());
    descriptor.extend_from_slice(&nonce);
    descriptor.extend_from_slice(&sealed.wrapped_key);
    descriptor.extend_from_slice(&sealed.tag);
    descriptor.extend_from_slice(&(chunks.len() as u16).to_be_bytes());
    for commitment in &chunks {
        descriptor.extend_from_slice(commitment);
    }
    Some(descriptor)
}

struct Descriptor {
    id: [u8; 32],
    die_at: u64,
    nonce: [u8; 12],
    wrapped_key: [u8; 32],
    tag: [u8; 32],
    chunks: Vec<DropCommitment>,
}

fn parse_descriptor(bytes: &[u8]) -> Option<Descriptor> {
    if bytes.len() < 4 + 32 + 8 + 12 + 32 + 32 + 2 || &bytes[..4] != DESCRIPTOR_MAGIC {
        return None;
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes[4..36]);
    let die_at = u64::from_be_bytes(bytes[36..44].try_into().ok()?);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[44..56]);
    let mut wrapped_key = [0u8; 32];
    wrapped_key.copy_from_slice(&bytes[56..88]);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&bytes[88..120]);
    let count = u16::from_be_bytes(bytes[120..122].try_into().ok()?) as usize;
    if bytes.len() != 122 + 32 * count {
        return None;
    }
    let mut chunks = Vec::with_capacity(count);
    for i in 0..count {
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&bytes[122 + 32 * i..154 + 32 * i]);
        chunks.push(commitment);
    }
    Some(Descriptor {
        id,
        die_at,
        nonce,
        wrapped_key,
        tag,
        chunks,
    })
}

fn fetch_reply(request_id: &[u8; 8], body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 35 {
        return None;
    }
    let kind = body[0];
    let mut id = [0u8; 32];
    id.copy_from_slice(&body[1..33]);
    let count = u16::from_be_bytes([body[33], body[34]]) as usize;
    if count > MAX_INDICES_PER_PDU || body.len() != 35 + count {
        return None;
    }
    let mut items: Vec<(u8, Vec<u8>)> = Vec::with_capacity(count);
    for &index in &body[35..] {
        match kind {
            ITEM_SHARE => {
                if let Some(hosted) = hosted_shares().get(&(id, index)) {
                    items.push((index, hosted.share.to_vec()));
                }
            }
            ITEM_SHARD => {
                if let Some(shard) = hosted_shards().get(&(id, index)) {
                    items.push((index, shard.value().clone()));
                }
            }
            ITEM_CHUNK => {
                let commitment = dead_drop::BlindDeadDropBlob::derive_commitment(&id, index as u64);
                if let Some(blob) = blobs().sweep(&commitment) {
                    items.push((index, blob.opaque_ciphertext.to_vec()));
                }
            }
            _ => return None,
        }
    }
    Some(encode_items(request_id, kind, &items))
}

pub(crate) fn handle_pdu(from_fp: &str, payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    if !payload.starts_with(MAGIC) {
        return None;
    }
    let rest = &payload[MAGIC.len()..];
    if rest.len() < 9 {
        tracing::warn!(peer = %from_fp, bytes = rest.len(), "vault: truncated control PDU");
        return Some(Vec::new());
    }
    let op = rest[0];
    let mut request_id = [0u8; 8];
    request_id.copy_from_slice(&rest[1..9]);
    let body = &rest[9..];
    let mut replies = Vec::new();

    match op {
        OP_STORE_SHARE => {
            if body.len() != 32 + 1 + 1 + 8 + 32 {
                tracing::warn!(peer = %from_fp, "vault: malformed share placement");
            } else {
                let mut id = [0u8; 32];
                id.copy_from_slice(&body[..32]);
                let index = body[32];
                let members = body[33] as usize;
                let deadline = u64::from_be_bytes(body[34..42].try_into().expect("8 bytes"));
                let mut share = [0u8; 32];
                share.copy_from_slice(&body[42..74]);
                if members == 0 || index as usize >= members || deadline == 0 {
                    tracing::warn!(peer = %from_fp, index, members, "vault: share placement out of range");
                } else {
                    hosted_shares().insert((id, index), HostedShare { share });
                    tracing::info!(
                        peer = %from_fp,
                        bundle = %short(&id),
                        index,
                        members,
                        "vault: hosting an erosion share"
                    );
                }
            }
        }
        OP_STORE_SHARD => {
            if body.len() < 35
                || body.len() != 35 + u16::from_be_bytes([body[33], body[34]]) as usize
            {
                tracing::warn!(peer = %from_fp, "vault: malformed shard placement");
            } else {
                let mut id = [0u8; 32];
                id.copy_from_slice(&body[..32]);
                let index = body[32];
                hosted_shards().insert((id, index), body[35..].to_vec());
                tracing::info!(
                    peer = %from_fp,
                    bundle = %short(&id),
                    index,
                    bytes = body.len() - 35,
                    "vault: hosting an archive shard"
                );
            }
        }
        OP_STORE_CHUNK => {
            if body.len() < 80 {
                tracing::warn!(peer = %from_fp, "vault: malformed chunk placement");
            } else {
                let mut id = [0u8; 32];
                id.copy_from_slice(&body[..32]);
                let mut commitment = [0u8; 32];
                commitment.copy_from_slice(&body[32..64]);
                let deposited_at = u64::from_be_bytes(body[64..72].try_into().expect("8 bytes"));
                let ttl = u64::from_be_bytes(body[72..80].try_into().expect("8 bytes"));
                blobs().deposit(dead_drop::BlindDeadDropBlob::new(
                    commitment,
                    &body[80..],
                    deposited_at,
                    ttl,
                ));
                hosted_chunks().entry(id).or_default().push(commitment);
                tracing::debug!(
                    peer = %from_fp,
                    bundle = %short(&id),
                    bytes = body.len() - 80,
                    "vault: hosting a blind chunk"
                );
            }
        }
        OP_FETCH => {
            if let Some(reply) = fetch_reply(&request_id, body) {
                replies.push(reply);
            } else {
                tracing::warn!(peer = %from_fp, "vault: malformed fetch");
            }
        }
        OP_ITEMS => match parse_items(body) {
            Some((_kind, items)) => {
                if let Some((_, waiter)) = pending().remove(&request_id) {
                    let _ = waiter.send(items);
                }
            }
            None => tracing::warn!(peer = %from_fp, "vault: malformed fetch reply"),
        },
        OP_PURGE => {
            if body.len() != 32 {
                tracing::warn!(peer = %from_fp, "vault: malformed purge");
            } else {
                let mut id = [0u8; 32];
                id.copy_from_slice(body);
                hosted_shares().retain(|key, _| key.0 != id);
                hosted_shards().retain(|key, _| key.0 != id);
                if let Some((_, commitments)) = hosted_chunks().remove(&id) {
                    for commitment in commitments {
                        blobs().sweep_and_consume(&commitment);
                    }
                }
                tracing::info!(
                    peer = %from_fp,
                    bundle = %short(&id),
                    "vault: purge — this host's copy is gone"
                );
            }
        }
        OP_KEEP => {
            if body.len() < 34 {
                tracing::warn!(peer = %from_fp, "vault: malformed keep-proof");
            } else {
                let mut id = [0u8; 32];
                id.copy_from_slice(&body[..32]);
                let count = u16::from_be_bytes([body[32], body[33]]) as usize;
                if count > MAX_INDICES_PER_PDU || body.len() != 34 + 32 * count {
                    tracing::warn!(peer = %from_fp, count, "vault: keep-proof does not match its count");
                } else {
                    let now = now_secs();
                    let mut kept = 0usize;
                    for slot in 0..count {
                        let mut commitment = [0u8; 32];
                        commitment.copy_from_slice(&body[34 + 32 * slot..66 + 32 * slot]);
                        if blobs().prove_retention_interest(&commitment, now) {
                            kept += 1;
                        }
                    }
                    tracing::debug!(
                        peer = %from_fp,
                        bundle = %short(&id),
                        kept,
                        "vault: retention interest renewed"
                    );
                }
            }
        }
        other => tracing::warn!(peer = %from_fp, op = other, "vault: unknown control opcode"),
    }
    Some(replies)
}

pub(crate) fn open_at(payload: &[u8], now: u64) -> Result<Vec<u8>, OpenError> {
    let Some(descriptor) = parse_descriptor(payload) else {
        return Ok(payload.to_vec());
    };
    if expired(&descriptor, now) {
        return Err(OpenError::Expired);
    }
    let Some(stored_bundle) = stored()
        .get(&descriptor.id)
        .map(|entry| entry.value().clone())
    else {
        return Err(OpenError::Corrupt);
    };
    if stored_bundle.sealed.tag != descriptor.tag
        || stored_bundle.sealed.die_at != descriptor.die_at
    {
        tracing::warn!(bundle = %short(&descriptor.id), "dead-drop: descriptor does not match the stored bundle");
        return Err(OpenError::Corrupt);
    }
    if !stored_bundle.plan.hosts.is_empty() {
        tracing::warn!(
            bundle = %short(&descriptor.id),
            hosts = stored_bundle.plan.hosts.len(),
            "vault: bundle is distributed — open it over the mesh, not locally"
        );
        return Err(OpenError::Corrupt);
    }
    let pieces = local_pieces(&descriptor, &stored_bundle)?;
    complete(&stored_bundle, &descriptor, pieces, now)
}

pub(crate) async fn open_mesh(
    nc: &Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    payload: &[u8],
) -> Result<Vec<u8>, OpenError> {
    let Some(descriptor) = parse_descriptor(payload) else {
        return Ok(payload.to_vec());
    };
    let now = now_secs();
    if expired(&descriptor, now) {
        return Err(OpenError::Expired);
    }
    let Some(stored_bundle) = stored()
        .get(&descriptor.id)
        .map(|entry| entry.value().clone())
    else {
        return Err(OpenError::Corrupt);
    };
    if stored_bundle.sealed.tag != descriptor.tag
        || stored_bundle.sealed.die_at != descriptor.die_at
    {
        tracing::warn!(bundle = %short(&descriptor.id), "dead-drop: descriptor does not match the stored bundle");
        return Err(OpenError::Corrupt);
    }
    if stored_bundle.plan.hosts.is_empty() {
        return open_at(payload, now);
    }

    let pieces = fetch_pieces(nc, peers, &descriptor, &stored_bundle).await;
    if pieces.shares.iter().flatten().count() < stored_bundle.plan.threshold {
        tracing::warn!(
            bundle = %short(&descriptor.id),
            have = pieces.shares.iter().flatten().count(),
            threshold = stored_bundle.plan.threshold,
            "erosion: hosts did not return threshold shares — the key is unobtainable"
        );
        return Err(OpenError::Expired);
    }
    let plain = complete(&stored_bundle, &descriptor, pieces, now)?;
    keep_hot(&descriptor, &stored_bundle);
    Ok(plain)
}

fn expired(descriptor: &Descriptor, now: u64) -> bool {
    if now < descriptor.die_at {
        return false;
    }
    if let Some((_, bundle)) = stored().remove(&descriptor.id) {
        purge_hosts(&descriptor.id, &bundle.plan);
    }
    reap_expired(now_secs());
    EXPIRED.fetch_add(1, Ordering::Relaxed);
    tracing::warn!(
        bundle = %short(&descriptor.id),
        die_at = descriptor.die_at,
        "erosion: bundle outlived its epoch — key forgotten, payload destroyed"
    );
    true
}

fn local_pieces(descriptor: &Descriptor, stored: &Stored) -> Result<Pieces, OpenError> {
    let total = 12 + stored.cipher_len;
    let mut chunks = Vec::with_capacity(descriptor.chunks.len());
    let mut collected = 0usize;
    for commitment in &descriptor.chunks {
        let Some(blob) = blobs().sweep(commitment) else {
            tracing::warn!(bundle = %short(&descriptor.id), "dead-drop: chunk missing on sweep");
            return Err(OpenError::Corrupt);
        };
        let used = blob
            .opaque_ciphertext
            .len()
            .min(total.saturating_sub(collected));
        collected += used;
        chunks.push(Some(blob.opaque_ciphertext[..used].to_vec()));
    }
    let shares = match &stored.local_committee {
        Some(committee) => (0..committee.members())
            .map(|index| committee.share_bytes(index))
            .collect(),
        None => vec![None; stored.plan.members],
    };
    let shards = match &stored.local_archive {
        Some(record) => (0..3)
            .map(|index| {
                if index == 1 {
                    None
                } else {
                    record.shards.get(index).cloned()
                }
            })
            .collect(),
        None => vec![None; 3],
    };
    Ok(Pieces {
        shares,
        shards,
        chunks,
    })
}

async fn fetch_pieces(
    nc: &Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    descriptor: &Descriptor,
    stored: &Stored,
) -> Pieces {
    let plan = &stored.plan;
    let mut pieces = Pieces {
        shares: vec![None; plan.members],
        shards: vec![None; 3],
        chunks: vec![None; descriptor.chunks.len()],
    };

    let mut share_requests: HashMap<&str, Vec<u8>> = HashMap::new();
    for (index, host) in plan.share_hosts.iter().enumerate() {
        if let Some(host) = host {
            share_requests
                .entry(host.as_str())
                .or_default()
                .push(index as u8);
        }
    }
    for (host, indices) in share_requests {
        for (index, bytes) in fetch(nc, peers, host, ITEM_SHARE, &descriptor.id, &indices).await {
            if bytes.len() == 32 {
                let mut share = [0u8; 32];
                share.copy_from_slice(&bytes);
                if let Some(slot) = pieces.shares.get_mut(index as usize) {
                    *slot = Some(share);
                }
            }
        }
    }

    let mut shard_requests: HashMap<&str, Vec<u8>> = HashMap::new();
    for (index, host) in plan.shard_hosts.iter().enumerate() {
        if let Some(host) = host {
            shard_requests
                .entry(host.as_str())
                .or_default()
                .push(index as u8);
        }
    }
    for (host, indices) in shard_requests {
        for (index, bytes) in fetch(nc, peers, host, ITEM_SHARD, &descriptor.id, &indices).await {
            if let Some(slot) = pieces.shards.get_mut(index as usize) {
                *slot = Some(bytes);
            }
        }
    }

    let mut chunk_requests: HashMap<&str, Vec<u8>> = HashMap::new();
    for (index, host) in plan.chunk_hosts.iter().enumerate() {
        match host {
            Some(host) => chunk_requests
                .entry(host.as_str())
                .or_default()
                .push(index as u8),
            None => {
                if let Some(blob) = blobs().sweep(&descriptor.chunks[index]) {
                    pieces.chunks[index] = Some(blob.opaque_ciphertext.to_vec());
                }
            }
        }
    }
    for (host, indices) in chunk_requests {
        for (index, bytes) in fetch(nc, peers, host, ITEM_CHUNK, &descriptor.id, &indices).await {
            if let Some(slot) = pieces.chunks.get_mut(index as usize) {
                *slot = Some(bytes);
            }
        }
    }
    pieces
}

async fn fetch(
    nc: &Arc<GhostNode>,
    peers: &DashMap<String, SocketAddr>,
    host: &str,
    kind: u8,
    bundle: &[u8; 32],
    indices: &[u8],
) -> Vec<(u8, Vec<u8>)> {
    if indices.is_empty() {
        return Vec::new();
    }
    let request_id = random_id();
    let (sender, receiver) = oneshot::channel();
    pending().insert(request_id, sender);
    let payload = encode_fetch(&request_id, kind, bundle, indices);
    if !crate::daemon::tunnel::send_payload(nc, peers, host, &payload).await {
        pending().remove(&request_id);
        return Vec::new();
    }
    match tokio::time::timeout(FETCH_TIMEOUT, receiver).await {
        Ok(Ok(items)) => items,
        _ => {
            pending().remove(&request_id);
            tracing::debug!(
                peer = %host,
                kind,
                bundle = %short(bundle),
                "vault: host did not answer the fetch"
            );
            Vec::new()
        }
    }
}

fn complete(
    stored: &Stored,
    descriptor: &Descriptor,
    pieces: Pieces,
    now: u64,
) -> Result<Vec<u8>, OpenError> {
    let total = 12 + stored.cipher_len;
    let mut wrapped = Vec::with_capacity(total);
    for slot in &pieces.chunks {
        if wrapped.len() >= total {
            break;
        }
        let Some(bytes) = slot else {
            tracing::warn!(bundle = %short(&descriptor.id), "dead-drop: chunk missing on recovery");
            return Err(OpenError::Corrupt);
        };
        let used = bytes.len().min(total - wrapped.len());
        wrapped.extend_from_slice(&bytes[..used]);
    }
    if wrapped.len() != total {
        tracing::warn!(
            bundle = %short(&descriptor.id),
            got = wrapped.len(),
            want = total,
            "dead-drop: recovered stream is truncated"
        );
        return Err(OpenError::Corrupt);
    }

    let verifier = mesh_archive::ArchivalRecord {
        canonical_uri: format!("vb:drop:{}", hex::encode(descriptor.id)),
        content_hash: stored.content_hash,
        shards: Vec::new(),
    };
    let reconstructed = verifier.reconstruct(&pieces.shards).map_err(|error| {
        tracing::warn!(bundle = %short(&descriptor.id), %error, "mesh-archive: integrity failure");
        OpenError::Corrupt
    })?;
    if reconstructed != wrapped {
        tracing::warn!(bundle = %short(&descriptor.id), "mesh-archive: recovered bytes differ from the sealed stream");
        return Err(OpenError::Corrupt);
    }

    let committee = match &stored.local_committee {
        Some(committee) => committee.clone(),
        None => erosion::EphemerizerCommittee::from_shares(
            stored.plan.threshold,
            stored.plan.members,
            stored.plan.deadline,
            pieces.shares.clone(),
        )
        .map_err(|error| {
            tracing::warn!(bundle = %short(&descriptor.id), %error, "erosion: threshold shares unavailable");
            OpenError::Expired
        })?,
    };
    let sealed = erosion::SealedBundle {
        bundle_id: descriptor.id,
        die_at: descriptor.die_at,
        wrapped_key: descriptor.wrapped_key,
        tag: descriptor.tag,
    };
    let key = erosion::open_bundle(&committee, &sealed, now).map_err(|error| {
        tracing::warn!(
            bundle = %short(&descriptor.id),
            %error,
            "erosion: threshold shares unavailable — plaintext unobtainable"
        );
        OpenError::Expired
    })?;

    let mut cipher = wrapped[12..].to_vec();
    let plain = xchacha_open(
        &key,
        &descriptor.nonce,
        0,
        NonceDirection::InitiatorToResponder,
        &mut cipher,
    )
    .map_err(|_| OpenError::Corrupt)?
    .to_vec();
    DELIVERED.fetch_add(1, Ordering::Relaxed);
    tracing::info!(
        bundle = %short(&descriptor.id),
        bytes = plain.len(),
        "dead-drop: bundle recovered from blind chunks and verified"
    );
    Ok(plain)
}

pub(crate) fn forget(payload: &[u8]) {
    let Some(descriptor) = parse_descriptor(payload) else {
        return;
    };
    if let Some((_, stored_bundle)) = stored().remove(&descriptor.id) {
        purge_hosts(&descriptor.id, &stored_bundle.plan);
    }
    for commitment in &descriptor.chunks {
        blobs().sweep_and_consume(commitment);
    }
}

fn purge_hosts(id: &[u8; 32], plan: &Plan) {
    let mut hosts: Vec<&String> = plan.hosts.iter().collect();
    hosts.sort();
    hosts.dedup();
    for host in hosts {
        enqueue(host, encode_purge(id));
    }
}

fn keep_hot(descriptor: &Descriptor, stored: &Stored) {
    let now = now_secs();
    for commitment in &descriptor.chunks {
        blobs().prove_retention_interest(commitment, now);
    }
    let mut by_host: HashMap<&str, Vec<DropCommitment>> = HashMap::new();
    for (index, host) in stored.plan.chunk_hosts.iter().enumerate() {
        if let Some(host) = host {
            if let Some(commitment) = descriptor.chunks.get(index) {
                by_host.entry(host.as_str()).or_default().push(*commitment);
            }
        }
    }
    for (host, commitments) in by_host {
        enqueue(host, encode_keep(&descriptor.id, &commitments));
    }
}

pub(crate) fn reap_expired(now: u64) -> usize {
    let dead: Vec<[u8; 32]> = stored()
        .iter()
        .filter(|entry| {
            let bundle = entry.value();
            now >= bundle.sealed.die_at || now >= bundle.plan.deadline
        })
        .map(|entry| *entry.key())
        .collect();
    for id in &dead {
        if let Some((_, bundle)) = stored().remove(id) {
            purge_hosts(id, &bundle.plan);
        }
    }
    dead.len()
}

static EXPIRED: AtomicU64 = AtomicU64::new(0);
static DELIVERED: AtomicU64 = AtomicU64::new(0);

fn observed_error_rate() -> f64 {
    let expired = EXPIRED.load(Ordering::Relaxed) as f64;
    let delivered = DELIVERED.load(Ordering::Relaxed) as f64;
    if expired + delivered == 0.0 {
        return 0.0;
    }
    (expired / (expired + delivered)).clamp(0.0, 1.0)
}

pub(crate) fn collect_decay() -> usize {
    let now = now_secs();
    let reaped = reap_expired(now);
    let rate = observed_error_rate();
    let removed = blobs().collect_self_eating_decay(now, rate);
    if removed > 0 || reaped > 0 {
        tracing::info!(
            removed,
            reaped,
            error_rate = rate,
            multiplier = 1.0 + rate * 4.0,
            "dead-drop: self-eating decay reclaimed cold chunks"
        );
    }
    removed + reaped
}

pub(crate) fn status() -> serde_json::Value {
    let total = stored().len();
    let distributed = stored()
        .iter()
        .filter(|entry| !entry.value().plan.hosts.is_empty())
        .count();
    serde_json::json!({
        "stored": total,
        "distributed": distributed,
        "local_only": total.saturating_sub(distributed),
        "hosted_shares": hosted_shares().len(),
        "hosted_shards": hosted_shards().len(),
        "hosted_chunks": hosted_chunks().iter().map(|e| e.value().len()).sum::<usize>(),
        "epoch_secs": epoch_secs(),
        "ttl_secs": ttl_secs(),
    })
}

#[cfg(test)]
pub(crate) fn stored_count() -> usize {
    stored().len()
}

#[cfg(test)]
pub(crate) fn chunk_count() -> usize {
    blobs().stored_count()
}

#[cfg(test)]
pub(crate) fn distributed_hosts_for_test(payload: &[u8]) -> Option<Vec<String>> {
    let descriptor = parse_descriptor(payload)?;
    let bundle = stored().get(&descriptor.id)?.value().clone();
    (!bundle.plan.hosts.is_empty()).then_some(bundle.plan.hosts)
}

#[cfg(test)]
pub(crate) fn open_from_hosts_for_test(payload: &[u8], now: u64) -> Result<Vec<u8>, OpenError> {
    let Some(descriptor) = parse_descriptor(payload) else {
        return Ok(payload.to_vec());
    };
    if now >= descriptor.die_at {
        return Err(OpenError::Expired);
    }
    let Some(bundle) = stored()
        .get(&descriptor.id)
        .map(|entry| entry.value().clone())
    else {
        return Err(OpenError::Corrupt);
    };
    let mut pieces = Pieces {
        shares: vec![None; bundle.plan.members],
        shards: vec![None; 3],
        chunks: vec![None; descriptor.chunks.len()],
    };
    for (index, host) in bundle.plan.share_hosts.iter().enumerate() {
        if host.is_some() {
            if let Some(hosted) = hosted_shares().get(&(descriptor.id, index as u8)) {
                pieces.shares[index] = Some(hosted.share);
            }
        }
    }
    for (index, host) in bundle.plan.shard_hosts.iter().enumerate() {
        if host.is_some() {
            if let Some(shard) = hosted_shards().get(&(descriptor.id, index as u8)) {
                pieces.shards[index] = Some(shard.value().clone());
            }
        }
    }
    for (index, _host) in bundle.plan.chunk_hosts.iter().enumerate() {
        if let Some(blob) = blobs().sweep(&descriptor.chunks[index]) {
            pieces.chunks[index] = Some(blob.opaque_ciphertext.to_vec());
        }
    }
    complete(&bundle, &descriptor, pieces, now)
}

#[cfg(test)]
pub(crate) fn local_chunks_for_test(payload: &[u8]) -> Option<usize> {
    let descriptor = parse_descriptor(payload)?;
    Some(
        descriptor
            .chunks
            .iter()
            .filter(|commitment| blobs().sweep(commitment).is_some())
            .count(),
    )
}

#[cfg(test)]
pub(crate) fn hosted_counts_for_test() -> (usize, usize, usize) {
    (
        hosted_shares().len(),
        hosted_shards().len(),
        hosted_chunks()
            .iter()
            .map(|entry| entry.value().len())
            .sum(),
    )
}

#[cfg(test)]
pub(crate) fn clear_hosts_for_test() {
    hosted_shares().clear();
    hosted_shards().clear();
    for entry in hosted_chunks().iter() {
        for commitment in entry.value() {
            blobs().sweep_and_consume(commitment);
        }
    }
    hosted_chunks().clear();
}

#[cfg(test)]
pub(crate) fn hosted_keep_timestamp(commitment: &DropCommitment) -> Option<u64> {
    blobs()
        .sweep(commitment)
        .map(|blob| blob.last_kept_timestamp)
}

#[cfg(test)]
pub(crate) fn store_chunk_for_test(
    id: &[u8; 32],
    commitment: &DropCommitment,
    deposited_at: u64,
    ttl: u64,
    bytes: &[u8],
) -> Vec<u8> {
    encode_store_chunk(id, commitment, deposited_at, ttl, bytes)
}

#[cfg(test)]
pub(crate) fn keep_for_test(id: &[u8; 32], commitments: &[DropCommitment]) -> Vec<u8> {
    encode_keep(id, commitments)
}

#[cfg(test)]
pub(crate) fn purge_for_test(id: &[u8; 32]) -> Vec<u8> {
    encode_purge(id)
}

#[cfg(test)]
pub(crate) fn window_value_for_test(raw: Option<&str>, default: u64, floor: u64) -> u64 {
    window_value(raw, default, floor)
}
