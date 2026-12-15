use super::*;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

pub(crate) const MAGIC: &[u8; 14] = b"GHOST_BRAID___";

struct OurBraid {
    chain: braid_identity::BraidLock,
    last: Option<braid_identity::Transition>,
}

impl OurBraid {
    fn genesis(our_fp: &str, peer_fp: &str) -> Self {
        Self {
            chain: braid_identity::BraidLock::from_seed(seed_for(our_fp, peer_fp)),
            last: None,
        }
    }
}

fn ours() -> &'static DashMap<String, Mutex<OurBraid>> {
    static OURS: OnceLock<DashMap<String, Mutex<OurBraid>>> = OnceLock::new();
    OURS.get_or_init(DashMap::new)
}

fn chains() -> &'static DashMap<String, Mutex<braid_identity::BraidChain>> {
    static CHAINS: OnceLock<DashMap<String, Mutex<braid_identity::BraidChain>>> = OnceLock::new();
    CHAINS.get_or_init(DashMap::new)
}

fn revoked() -> &'static DashMap<String, [u8; 32]> {
    static REVOKED: OnceLock<DashMap<String, [u8; 32]>> = OnceLock::new();
    REVOKED.get_or_init(DashMap::new)
}

pub(super) fn seed_for(our_fp: &str, peer_fp: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"VB-BRAID-DAEMON-SEED-V1");
    hasher.update(our_fp.as_bytes());
    hasher.update(peer_fp.as_bytes());
    hasher.finalize().into()
}

const STATE_DIR: &str = "braid";
const RECORD_MAGIC: &[u8; 8] = b"VBBRAID1";
const RECORD_VERSION: u8 = 1;

struct Record {
    our_fp: String,
    peer_fp: String,
    height: u64,
    secret: [u8; 32],
    braid: [u8; 32],
    last: Option<braid_identity::Transition>,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn state_root() -> &'static OnceLock<PathBuf> {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    &ROOT
}

fn root() -> Option<&'static Path> {
    state_root().get().map(PathBuf::as_path)
}

pub(crate) fn init(our_fp: &str) -> usize {
    if state_root().get().is_some() {
        return 0;
    }
    let root = vantablack::ghost::paths::data_dir().join(STATE_DIR);
    if let Err(error) = std::fs::create_dir_all(&root) {
        tracing::error!(
            dir = %root.display(),
            %error,
            "braid: cannot create the chain directory — no transition will be published"
        );
    }
    let _ = state_root().set(root.clone());
    let restored = restore_from(&root, our_fp);
    if restored > 0 {
        tracing::info!(
            chains = restored,
            dir = %root.display(),
            "braid: restored persisted identity chains — this boot continues them, it does not replay genesis"
        );
    }
    let verifiers = restore_verifiers(&root);
    if verifiers > 0 {
        tracing::info!(
            verifiers,
            dir = %root.display(),
            "braid: restored peer verifiers and revocations — a restart does not forget a fork"
        );
    }
    restored
}

fn record_path(root: &Path, our_fp: &str, peer_fp: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(b"VB-BRAID-DAEMON-RECORD-V1");
    hasher.update(our_fp.as_bytes());
    hasher.update([0u8]);
    hasher.update(peer_fp.as_bytes());
    let digest = hex::encode(hasher.finalize());
    root.join(format!("{}.braid", &digest[..32]))
}

fn encode_record(record: &Record) -> Vec<u8> {
    let our = record.our_fp.as_bytes();
    let peer = record.peer_fp.as_bytes();
    let mut out =
        Vec::with_capacity(13 + our.len() + peer.len() + 73 + braid_identity::TRANSITION_BYTES);
    out.extend_from_slice(RECORD_MAGIC);
    out.push(RECORD_VERSION);
    out.extend_from_slice(&(our.len() as u16).to_be_bytes());
    out.extend_from_slice(&(peer.len() as u16).to_be_bytes());
    out.extend_from_slice(our);
    out.extend_from_slice(peer);
    out.extend_from_slice(&record.height.to_be_bytes());
    out.extend_from_slice(&record.secret);
    out.extend_from_slice(&record.braid);
    match &record.last {
        Some(transition) => {
            out.push(1);
            out.extend_from_slice(&transition.to_bytes());
        }
        None => out.push(0),
    }
    out
}

fn decode_record(bytes: &[u8]) -> Option<Record> {
    const HEADER: usize = 13; // magic 8 + version 1 + our_len 2 + peer_len 2
    if bytes.len() < HEADER || &bytes[..8] != RECORD_MAGIC || bytes[8] != RECORD_VERSION {
        return None;
    }
    let our_len = u16::from_be_bytes(bytes[9..11].try_into().ok()?) as usize;
    let peer_len = u16::from_be_bytes(bytes[11..13].try_into().ok()?) as usize;
    let our_end = HEADER.checked_add(our_len)?;
    let peer_end = our_end.checked_add(peer_len)?;
    let tail = peer_end.checked_add(72)?;
    if bytes.len() <= tail {
        return None;
    }
    let our_fp = std::str::from_utf8(bytes.get(HEADER..our_end)?)
        .ok()?
        .to_string();
    let peer_fp = std::str::from_utf8(bytes.get(our_end..peer_end)?)
        .ok()?
        .to_string();
    if our_fp.is_empty() || peer_fp.is_empty() {
        return None;
    }
    let height = u64::from_be_bytes(bytes.get(peer_end..peer_end + 8)?.try_into().ok()?);
    let mut secret = [0u8; 32];
    secret.copy_from_slice(bytes.get(peer_end + 8..peer_end + 40)?);
    let mut braid = [0u8; 32];
    braid.copy_from_slice(bytes.get(peer_end + 40..peer_end + 72)?);
    let last = match bytes[tail] {
        0 if bytes.len() == tail + 1 => None,
        1 if bytes.len() == tail + 1 + braid_identity::TRANSITION_BYTES => Some(
            braid_identity::Transition::from_bytes(bytes.get(tail + 1..)?)?,
        ),
        _ => return None,
    };
    Some(Record {
        our_fp,
        peer_fp,
        height,
        secret,
        braid,
        last,
    })
}

fn write_record(root: &Path, record: &Record) -> std::io::Result<()> {
    std::fs::create_dir_all(root)?;
    let path = record_path(root, &record.our_fp, &record.peer_fp);
    let tmp = path.with_extension("braid.tmp");
    let mut bytes = encode_record(record);
    let result: std::io::Result<()> = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(root) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    bytes.zeroize();
    result
}

fn quarantined() -> &'static DashMap<String, &'static str> {
    static QUARANTINED: OnceLock<DashMap<String, &'static str>> = OnceLock::new();
    QUARANTINED.get_or_init(DashMap::new)
}

pub(crate) fn restore_from(root: &Path, our_fp: &str) -> usize {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };
    let mut restored = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("braid") {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(file = %path.display(), %error, "braid: chain record unreadable — a chain may restart from genesis");
                continue;
            }
        };
        let Some(record) = decode_record(&bytes) else {
            tracing::error!(file = %path.display(), "braid: malformed chain record — a chain may restart from genesis");
            continue;
        };
        if record.our_fp != our_fp {
            continue;
        }
        let lock = braid_identity::BraidLock::restore(record.secret, record.braid, record.height);
        if let Some(last) = &record.last {
            if last.height != record.height || last.next_pk != lock.identity() || !last.verify() {
                tracing::error!(
                    peer = %record.peer_fp,
                    file = %path.display(),
                    "braid: chain record fails its own certificate — peer quarantined"
                );
                quarantined().insert(
                    record.peer_fp.clone(),
                    "persisted chain record failed its certificate",
                );
                continue;
            }
        }
        ours().insert(
            record.peer_fp.clone(),
            Mutex::new(OurBraid {
                chain: lock,
                last: record.last.clone(),
            }),
        );
        restored += 1;
    }
    restored
}

const JOURNAL_TRANSITION: u8 = 1;
const JOURNAL_REVOKED: u8 = 2;

fn verifier_dir(root: &Path) -> PathBuf {
    root.join("peers")
}

fn valid_peer_fp(peer_fp: &str) -> bool {
    !peer_fp.is_empty()
        && peer_fp.len() <= 64
        && peer_fp
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn append_journal(root: &Path, peer_fp: &str, kind: u8, body: &[u8]) -> std::io::Result<()> {
    if !valid_peer_fp(peer_fp) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "peer fingerprint is not a safe file name",
        ));
    }
    let dir = verifier_dir(root);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{peer_fp}.journal"));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    let mut frame = Vec::with_capacity(1 + body.len());
    frame.push(kind);
    frame.extend_from_slice(body);
    file.write_all(&frame)?;
    file.sync_all()
}

fn replay_journal(peer_fp: &str, path: &Path) -> Option<braid_identity::BraidChain> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::error!(peer = %peer_fp, %error, "braid: verifier journal unreadable");
            return None;
        }
    };
    let mut chain = braid_identity::BraidChain::new();
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos < bytes.len() {
        let kind = bytes[pos];
        let body_len = match kind {
            JOURNAL_TRANSITION => braid_identity::TRANSITION_BYTES,
            JOURNAL_REVOKED => 32,
            other => {
                tracing::error!(
                    peer = %peer_fp,
                    kind = other,
                    "braid: unknown verifier journal frame — remainder ignored"
                );
                break;
            }
        };
        let start = pos + 1;
        let end = start + body_len;
        if end > bytes.len() {
            tracing::warn!(
                peer = %peer_fp,
                dropped_bytes = bytes.len() - pos,
                "braid: torn verifier journal tail ignored"
            );
            break;
        }
        let body = &bytes[start..end];
        match kind {
            JOURNAL_TRANSITION => {
                let Some(transition) = braid_identity::Transition::from_bytes(body) else {
                    tracing::error!(peer = %peer_fp, "braid: malformed journaled transition — remainder ignored");
                    break;
                };
                if matches!(
                    chain.accept(&transition),
                    braid_identity::BraidVerdict::Invalid
                ) {
                    tracing::error!(peer = %peer_fp, "braid: journaled transition does not verify — remainder ignored");
                    break;
                }
            }
            _ => {
                let mut key = [0u8; 32];
                key.copy_from_slice(body);
                chain.revoke(&key);
                revoked().insert(peer_fp.to_string(), key);
            }
        }
        pos = end;
        frames += 1;
    }
    if frames == 0 {
        None
    } else {
        Some(chain)
    }
}

pub(crate) fn restore_verifiers(root: &Path) -> usize {
    let entries = match std::fs::read_dir(verifier_dir(root)) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };
    let mut restored = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        let Some(peer_fp) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if !valid_peer_fp(peer_fp) {
            continue;
        }
        if let Some(chain) = replay_journal(peer_fp, &path) {
            chains().insert(peer_fp.to_string(), Mutex::new(chain));
            restored += 1;
        }
    }
    restored
}

fn framed(transition: &braid_identity::Transition) -> Vec<u8> {
    let mut payload = Vec::with_capacity(MAGIC.len() + braid_identity::TRANSITION_BYTES);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&transition.to_bytes());
    payload
}

pub(crate) fn advance_and_tip(our_fp: &str, peer_fp: &str, transcript: &[u8]) -> Option<Vec<u8>> {
    let Some(root) = root() else {
        tracing::error!(
            peer = %peer_fp,
            "braid: state directory not initialized — refusing to publish a non-durable transition"
        );
        return None;
    };
    advance_with(Some(root), our_fp, peer_fp, transcript)
}

pub(crate) fn advance_with(
    root: Option<&Path>,
    our_fp: &str,
    peer_fp: &str,
    transcript: &[u8],
) -> Option<Vec<u8>> {
    let blocked = quarantined().get(peer_fp).map(|reason| *reason.value());
    if let Some(reason) = blocked {
        tracing::warn!(
            peer = %peer_fp,
            reason,
            "braid: chain quarantined — transition withheld"
        );
        return None;
    }
    let peers_live = ours().len().max(2);
    let guard = ours()
        .entry(peer_fp.to_string())
        .or_insert_with(|| Mutex::new(OurBraid::genesis(our_fp, peer_fp)));
    let mut peer = guard.lock();
    let transition = peer.chain.advance(transcript);

    if let Some(root) = root {
        let (secret, braid, height) = peer.chain.secret_state();
        let record = Record {
            our_fp: our_fp.to_string(),
            peer_fp: peer_fp.to_string(),
            height,
            secret,
            braid,
            last: Some(transition.clone()),
        };
        if let Err(error) = write_record(root, &record) {
            tracing::error!(
                peer = %peer_fp,
                %error,
                "braid: durable write failed — transition withheld rather than risking a fork"
            );
            return None;
        }
    }

    peer.last = Some(transition.clone());
    tracing::info!(
        peer = %peer_fp,
        height = transition.height,
        parent = %short(&transition.parent_pk),
        next = %short(&transition.next_pk),
        braid = %short(&transition.braid),
        wire_bytes = braid_identity::TRANSITION_BYTES,
        durable = root.is_some(),
        gossip_rounds = ?braid_identity::gossip_rounds_to_collision(peers_live, 4, 1e-6),
        "braid: session braided into the identity chain"
    );
    Some(framed(&transition))
}

pub(crate) fn tip_payload(peer_fp: &str) -> Option<Vec<u8>> {
    let guard = ours().get(peer_fp)?;
    let peer = guard.lock();
    Some(framed(peer.last.as_ref()?))
}

pub(crate) fn handle_pdu(from_fp: &str, payload: &[u8]) -> bool {
    handle_pdu_at(root(), from_fp, payload)
}

pub(crate) fn handle_pdu_at(root: Option<&Path>, from_fp: &str, payload: &[u8]) -> bool {
    if !payload.starts_with(MAGIC) {
        return false;
    }
    let body = &payload[MAGIC.len()..];
    let Some(transition) = braid_identity::Transition::from_bytes(body) else {
        tracing::warn!(peer = %from_fp, bytes = body.len(), "braid: malformed transition dropped");
        return true;
    };
    let guard = chains().entry(from_fp.to_string()).or_default();
    let mut chain = guard.lock();
    let verdict = chain.accept(&transition);

    if let Some(root) = root {
        let frame = match &verdict {
            braid_identity::BraidVerdict::Extended => {
                Some((JOURNAL_TRANSITION, transition.to_bytes().to_vec()))
            }
            braid_identity::BraidVerdict::Fork(proof) => {
                Some((JOURNAL_REVOKED, proof.equivocating_key().to_vec()))
            }
            _ => None,
        };
        if let Some((kind, body)) = frame {
            if let Err(error) = append_journal(root, from_fp, kind, &body) {
                tracing::error!(
                    peer = %from_fp,
                    %error,
                    "braid: verifier journal write failed — a fork may not survive a restart"
                );
            }
        }
    } else {
        tracing::warn!(
            peer = %from_fp,
            "braid: verifier state is not durable yet — journal write skipped"
        );
    }

    match &verdict {
        braid_identity::BraidVerdict::Extended => tracing::info!(
            peer = %from_fp,
            height = transition.height,
            next = %short(&transition.next_pk),
            "braid: peer identity extended"
        ),
        braid_identity::BraidVerdict::Stale => tracing::debug!(
            peer = %from_fp,
            height = transition.height,
            "braid: transition already seen"
        ),
        braid_identity::BraidVerdict::Fork(proof) => {
            let equivocating = proof.equivocating_key();
            revoked().insert(from_fp.to_string(), equivocating);
            tracing::warn!(
                peer = %from_fp,
                equivocating_key = %short(&equivocating),
                proof_bytes = 2 * braid_identity::TRANSITION_BYTES,
                "braid: clone-suicide proof accepted — peer identity revoked"
            );
        }
        braid_identity::BraidVerdict::Revoked(key) => {
            revoked().insert(from_fp.to_string(), *key);
            tracing::warn!(peer = %from_fp, key = %short(key), "braid: transition from an already-revoked key");
        }
        braid_identity::BraidVerdict::Invalid => {
            tracing::warn!(peer = %from_fp, "braid: transition signature refused");
        }
    }
    true
}

pub(crate) fn peer_revoked(peer_fp: &str) -> bool {
    revoked().contains_key(peer_fp)
}

pub(crate) fn stats() -> (usize, usize) {
    let mut tracked = std::collections::HashSet::new();
    for entry in ours().iter() {
        tracked.insert(entry.key().clone());
    }
    for entry in chains().iter() {
        tracked.insert(entry.key().clone());
    }
    (tracked.len(), revoked().len())
}

pub(crate) fn quarantined_count() -> usize {
    quarantined().len()
}

#[cfg(test)]
pub(crate) fn our_height(peer_fp: &str) -> Option<u64> {
    let guard = ours().get(peer_fp)?;
    let height = guard.lock().chain.height();
    Some(height)
}

#[cfg(test)]
pub(crate) fn forget_for_test(peer_fp: &str) {
    ours().remove(peer_fp);
    chains().remove(peer_fp);
    revoked().remove(peer_fp);
}
