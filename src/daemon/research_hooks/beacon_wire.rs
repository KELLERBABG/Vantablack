use super::*;
use vantablack::ghost::net::BeaconGridEpoch;

pub(crate) const MAGIC: &[u8; 14] = b"GHOST_EBEACON_";
pub(crate) const THRESHOLD: usize = 3;
pub(crate) const ROUND_SECS: u64 = 30;

struct Wire {
    commons: entropy_beacon::EntropyBeaconCommons,
    grid: BeaconGridEpoch,
    round: u64,
    finalized: HashMap<u64, [u8; 32]>,
    last: Option<[u8; 32]>,
}

fn state() -> &'static Mutex<Wire> {
    static STATE: OnceLock<Mutex<Wire>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(Wire {
            commons: entropy_beacon::EntropyBeaconCommons::new(THRESHOLD),
            grid: BeaconGridEpoch::new(0, 0, [0u8; 16]),
            round: 0,
            finalized: HashMap::new(),
            last: None,
        })
    })
}

fn contributor(fingerprint: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"VB-ENTROPY-CONTRIBUTOR-V1");
    hasher.update(fingerprint.as_bytes());
    hasher.finalize().into()
}

pub(crate) fn current_round(now: u64) -> u64 {
    now / ROUND_SECS
}

pub(crate) fn share_payload(our_fp: &str) -> Vec<u8> {
    let now = now_secs();
    let round = current_round(now);
    let mut entropy = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut entropy);

    let grid_bytes = {
        let mut wire = state().lock();
        if wire.round != round {
            wire.commons.retain_rounds(|r| r + 2 >= round);
            wire.finalized.retain(|r, _| *r + 2 >= round);
            wire.round = round;
        }
        let share = entropy_beacon::EntropyShare::new(round, contributor(our_fp), entropy);
        wire.commons.submit_share(share);
        let grid = wire.grid.to_bytes();
        finalize_if_ready(&mut wire, round);
        grid
    };

    let mut payload = Vec::with_capacity(MAGIC.len() + 8 + 32 + 32);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&round.to_be_bytes());
    payload.extend_from_slice(&entropy);
    payload.extend_from_slice(&grid_bytes);
    payload
}

fn finalize_if_ready(wire: &mut Wire, round: u64) {
    if wire.finalized.contains_key(&round) {
        return;
    }
    let Some(output) = wire.commons.try_finalize_round(round) else {
        return;
    };
    wire.finalized.insert(round, output.beacon_digest);
    wire.last = Some(output.beacon_digest);
    wire.grid.tick(&output.beacon_digest);
    tracing::info!(
        round = round,
        participants = output.participant_count,
        digest = %short(&output.beacon_digest),
        grid_epoch = wire.grid.grid_epoch,
        grid_cycle = wire.grid.cycle_count,
        "entropy beacon: round frozen — grid epoch advanced"
    );
}

pub(crate) fn handle_pdu(from_fp: &str, payload: &[u8]) -> bool {
    if !payload.starts_with(MAGIC) {
        return false;
    }
    let body = &payload[MAGIC.len()..];
    if body.len() < 40 {
        tracing::warn!(peer = %from_fp, bytes = body.len(), "entropy beacon: truncated share");
        return true;
    }
    let round = u64::from_be_bytes(body[..8].try_into().expect("8 bytes"));
    let mut entropy = [0u8; 32];
    entropy.copy_from_slice(&body[8..40]);
    let now = now_secs();
    if round + 2 < current_round(now) {
        tracing::debug!(peer = %from_fp, round, "entropy beacon: share from a retired round");
        return true;
    }

    let mut wire = state().lock();
    let mut advanced = false;
    if body.len() >= 72 {
        if let Some(remote) = BeaconGridEpoch::from_bytes(&body[40..72]) {
            if wire.grid.reconcile(&remote) {
                advanced = true;
                tracing::info!(
                    peer = %from_fp,
                    grid_epoch = wire.grid.grid_epoch,
                    cycle = wire.grid.cycle_count,
                    "entropy beacon: reconciled the peer's grid epoch"
                );
            }
        }
    }
    wire.commons.submit_share(entropy_beacon::EntropyShare::new(
        round,
        contributor(from_fp),
        entropy,
    ));
    finalize_if_ready(&mut wire, round);
    let _ = advanced;
    true
}

#[cfg(test)]
pub(crate) fn last_output() -> Option<[u8; 32]> {
    state().lock().last
}

pub(crate) fn snapshot() -> (u64, u32, usize) {
    let wire = state().lock();
    (
        wire.grid.grid_epoch,
        wire.grid.cycle_count,
        wire.finalized.len(),
    )
}
