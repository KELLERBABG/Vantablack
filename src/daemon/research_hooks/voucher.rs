use super::*;
use vantablack::ghost::net::bandwidth_voucher::{BandwidthVoucher, RelayBandwidthBank};

pub(crate) const MAGIC: &[u8; 14] = b"GHOST_VOUCHER_";
const QUOTA_MB: u32 = 16;
const EPOCH_SECS: u64 = 3_600;
const POW_BITS: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transit {
    Blind,
    Onion,
}

struct Bank {
    relay: RelayBandwidthBank,
    by_peer: HashMap<String, [u8; 32]>,
    issued: HashMap<String, u64>,
    admitted: u64,
    denied: u64,
    blind_bytes: u64,
    onion_bytes: u64,
}

fn state() -> &'static Mutex<Bank> {
    static STATE: OnceLock<Mutex<Bank>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(Bank {
            relay: RelayBandwidthBank::new(),
            by_peer: HashMap::new(),
            issued: HashMap::new(),
            admitted: 0,
            denied: 0,
            blind_bytes: 0,
            onion_bytes: 0,
        })
    })
}

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| toggle("GHOST_RELAY_VOUCHERS", false))
}

fn proof_of_work(domain: &[u8], seed: &[u8; 32], epoch: u64, bits: u8) -> [u8; 32] {
    for nonce in 0u64.. {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(seed);
        hasher.update(epoch.to_be_bytes());
        hasher.update(nonce.to_be_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let mut zeros = 0u32;
        for byte in digest {
            if byte == 0 {
                zeros += 8;
            } else {
                zeros += byte.leading_zeros();
                break;
            }
        }
        if zeros >= u32::from(bits) {
            return digest;
        }
    }
    unreachable!("a 64-bit nonce space will find an 8-bit proof")
}

pub(crate) fn present_payload(peer_fp: &str) -> Option<Vec<u8>> {
    let now = now_secs();
    let slot = now / EPOCH_SECS;
    let mut bank = state().lock();
    if bank.issued.get(peer_fp).copied() == Some(slot) {
        return None;
    }
    let mut preimage = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut preimage);
    let proof = proof_of_work(b"VB-VOUCHER-POW-V1", &preimage, slot, POW_BITS);
    bank.issued.insert(peer_fp.to_string(), slot);
    let voucher = BandwidthVoucher::mint(preimage, slot, QUOTA_MB, proof);
    tracing::debug!(
        peer = %peer_fp,
        epoch = slot,
        quota_mb = QUOTA_MB,
        nullifier = %short(&voucher.compute_nullifier()),
        "voucher: minted for the next relay transit"
    );
    let mut payload = Vec::with_capacity(MAGIC.len() + 76);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&preimage);
    payload.extend_from_slice(&slot.to_be_bytes());
    payload.extend_from_slice(&QUOTA_MB.to_be_bytes());
    payload.extend_from_slice(&proof);
    Some(payload)
}

pub(crate) fn handle_pdu(from_fp: &str, payload: &[u8]) -> bool {
    if !payload.starts_with(MAGIC) {
        return false;
    }
    let body = &payload[MAGIC.len()..];
    if body.len() != 76 {
        tracing::warn!(peer = %from_fp, bytes = body.len(), "voucher: malformed presentation");
        return true;
    }
    let mut preimage = [0u8; 32];
    preimage.copy_from_slice(&body[..32]);
    let epoch = u64::from_be_bytes(body[32..40].try_into().expect("8 bytes"));
    let quota = u32::from_be_bytes(body[40..44].try_into().expect("4 bytes"));
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&body[44..76]);
    let voucher = BandwidthVoucher::mint(preimage, epoch, quota, proof);
    let nullifier = voucher.compute_nullifier();
    let mut bank = state().lock();
    match bank.relay.redeem_voucher(&voucher) {
        Ok(granted) => {
            bank.by_peer.insert(from_fp.to_string(), nullifier);
            tracing::info!(
                peer = %from_fp,
                granted_mb = granted,
                nullifier = %short(&nullifier),
                "voucher: relay credited the peer's transit"
            );
        }
        Err(reason) => {
            tracing::debug!(peer = %from_fp, reason, "voucher: presentation refused")
        }
    }
    true
}

pub(crate) fn admit_transit(from_fp: &str, bytes: usize) -> bool {
    admit_transit_as(from_fp, bytes, Transit::Blind)
}

pub(crate) fn admit_transit_onion(from_fp: &str, bytes: usize) -> bool {
    admit_transit_as(from_fp, bytes, Transit::Onion)
}

fn admit_transit_as(from_fp: &str, bytes: usize, path: Transit) -> bool {
    if !enabled() {
        return true;
    }
    let mut bank = state().lock();
    let Some(nullifier) = bank.by_peer.get(from_fp).copied() else {
        bank.denied = bank.denied.saturating_add(1);
        tracing::warn!(peer = %from_fp, ?path, "voucher: no banked voucher — relay transit refused");
        return false;
    };
    let charge = (bytes as u64).div_ceil(1_048_576).max(1) as u32;
    if bank.relay.consume_bandwidth(&nullifier, charge) {
        bank.admitted = bank.admitted.saturating_add(1);
        match path {
            Transit::Blind => bank.blind_bytes = bank.blind_bytes.saturating_add(bytes as u64),
            Transit::Onion => bank.onion_bytes = bank.onion_bytes.saturating_add(bytes as u64),
        }
        tracing::debug!(
            peer = %from_fp,
            ?path,
            mb = charge,
            remaining = bank.relay.remaining_quota(&nullifier),
            "voucher: relay transit charged"
        );
        true
    } else {
        bank.denied = bank.denied.saturating_add(1);
        tracing::warn!(peer = %from_fp, ?path, mb = charge, "voucher: credit exhausted — relay transit refused");
        false
    }
}

pub(crate) fn stats() -> serde_json::Value {
    let bank = state().lock();
    serde_json::json!({
        "enabled": enabled(),
        "admitted": bank.admitted,
        "denied": bank.denied,
        "blind_bytes": bank.blind_bytes,
        "onion_bytes": bank.onion_bytes,
    })
}

#[cfg(test)]
pub(crate) fn present_for_test(
    from_fp: &str,
    voucher: &BandwidthVoucher,
) -> Result<u32, &'static str> {
    let mut bank = state().lock();
    let granted = bank.relay.redeem_voucher(voucher)?;
    bank.by_peer
        .insert(from_fp.to_string(), voucher.compute_nullifier());
    Ok(granted)
}

#[cfg(test)]
pub(crate) fn charge_for_test(from_fp: &str, bytes: usize) -> bool {
    charge_as_for_test(from_fp, bytes, Transit::Blind)
}

#[cfg(test)]
pub(crate) fn charge_as_for_test(from_fp: &str, bytes: usize, path: Transit) -> bool {
    let mut bank = state().lock();
    let Some(nullifier) = bank.by_peer.get(from_fp).copied() else {
        return false;
    };
    let charge = (bytes as u64).div_ceil(1_048_576).max(1) as u32;
    let granted = bank.relay.consume_bandwidth(&nullifier, charge);
    if granted {
        match path {
            Transit::Blind => bank.blind_bytes = bank.blind_bytes.saturating_add(bytes as u64),
            Transit::Onion => bank.onion_bytes = bank.onion_bytes.saturating_add(bytes as u64),
        }
    }
    granted
}
