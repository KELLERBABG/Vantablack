use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub(crate) const MAGIC: &[u8; 14] = b"GHOST_REPAIR__";
const WITNESS_DOMAIN: &[u8] = b"VB-REPAIR-WITNESS-V1";
const BODY_LEN: usize = 32 + 32 + 32 + 8 + 32 + 64 + 32 + 64;

#[derive(Debug, Clone)]
pub(crate) struct MutualRepairReceipt {
    pub(crate) proof: energy_currency::ErasureRepairProof,
    pub(crate) witness_pk: [u8; 32],
    pub(crate) witness_sig: [u8; 64],
}

impl MutualRepairReceipt {
    #[allow(dead_code)]
    pub(crate) fn sign_witness(
        proof: energy_currency::ErasureRepairProof,
        witness_sk: &SigningKey,
    ) -> Self {
        let witness_pk = witness_sk.verifying_key().to_bytes();
        let msg = witness_message(&proof.proof_id());
        let witness_sig = witness_sk.sign(&msg).to_bytes();
        Self {
            proof,
            witness_pk,
            witness_sig,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn to_pdu(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAGIC.len() + BODY_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.proof.input_shard_hashes[0]);
        out.extend_from_slice(&self.proof.input_shard_hashes[1]);
        out.extend_from_slice(&self.proof.repaired_shard_hash);
        out.extend_from_slice(&self.proof.epoch.to_be_bytes());
        out.extend_from_slice(&self.proof.worker_pk);
        out.extend_from_slice(&self.proof.signature);
        out.extend_from_slice(&self.witness_pk);
        out.extend_from_slice(&self.witness_sig);
        out
    }

    pub(crate) fn from_body(body: &[u8]) -> Option<Self> {
        if body.len() != BODY_LEN {
            return None;
        }
        let mut h0 = [0u8; 32];
        let mut h1 = [0u8; 32];
        let mut rep = [0u8; 32];
        h0.copy_from_slice(&body[0..32]);
        h1.copy_from_slice(&body[32..64]);
        rep.copy_from_slice(&body[64..96]);
        let epoch = u64::from_be_bytes(body[96..104].try_into().ok()?);
        let mut worker_pk = [0u8; 32];
        worker_pk.copy_from_slice(&body[104..136]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&body[136..200]);
        let mut witness_pk = [0u8; 32];
        witness_pk.copy_from_slice(&body[200..232]);
        let mut witness_sig = [0u8; 64];
        witness_sig.copy_from_slice(&body[232..296]);
        Some(Self {
            proof: energy_currency::ErasureRepairProof {
                input_shard_hashes: [h0, h1],
                repaired_shard_hash: rep,
                epoch,
                worker_pk,
                signature,
            },
            witness_pk,
            witness_sig,
        })
    }
}

fn witness_message(proof_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(WITNESS_DOMAIN);
    h.update(proof_id);
    h.finalize().into()
}

fn verify_witness(receipt: &MutualRepairReceipt) -> bool {
    if receipt.proof.worker_pk == receipt.witness_pk {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(&receipt.witness_pk) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&receipt.witness_sig) else {
        return false;
    };
    let msg = witness_message(&receipt.proof.proof_id());
    vk.verify(&msg, &sig).is_ok()
}

struct RepairState {
    ledger: energy_currency::EnergyCreditLedger,
    accepted_receipts: u64,
    rejected_receipts: u64,
    total_credits_minted: u64,
}

impl Default for RepairState {
    fn default() -> Self {
        Self {
            ledger: energy_currency::EnergyCreditLedger::new(),
            accepted_receipts: 0,
            rejected_receipts: 0,
            total_credits_minted: 0,
        }
    }
}

fn state() -> &'static Mutex<RepairState> {
    static STATE: OnceLock<Mutex<RepairState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(RepairState::default()))
}

pub(crate) fn enabled() -> bool {
    toggle("GHOST_ENERGY_CURRENCY", true)
}

pub(crate) fn record_mutual_receipt(receipt: &MutualRepairReceipt) -> Result<u64, &'static str> {
    if !enabled() {
        return Err("energy currency disabled");
    }
    let mut st = state().lock();
    if !verify_witness(receipt) {
        st.rejected_receipts += 1;
        return Err("missing, invalid, or self-signed witness receipt");
    }
    match st.ledger.credit_repair(&receipt.proof) {
        Ok(bal) => {
            st.accepted_receipts += 1;
            st.total_credits_minted = st.total_credits_minted.saturating_add(10);
            Ok(bal)
        }
        Err(e) => {
            st.rejected_receipts += 1;
            Err(e)
        }
    }
}

pub(crate) fn handle_pdu(from_fp: &str, payload: &[u8]) -> bool {
    if payload.len() < MAGIC.len() || &payload[..MAGIC.len()] != MAGIC {
        return false;
    }
    if !enabled() || braid::peer_revoked(from_fp) {
        return true;
    }
    let Some(receipt) = MutualRepairReceipt::from_body(&payload[MAGIC.len()..]) else {
        state().lock().rejected_receipts += 1;
        return true;
    };
    if let Err(err) = record_mutual_receipt(&receipt) {
        tracing::debug!(peer = %from_fp, error = %err, "repair_ledger: rejected receipt");
    }
    true
}

#[allow(dead_code)]
pub(crate) fn spend_for_priority(worker_pk: &[u8; 32], credits: u64) -> Result<u8, &'static str> {
    state().lock().ledger.spend_for_priority(worker_pk, credits)
}

#[allow(dead_code)]
pub(crate) fn balance_of(worker_pk: &[u8; 32]) -> u64 {
    state().lock().ledger.balance_of(worker_pk)
}

pub(crate) fn status() -> serde_json::Value {
    let st = state().lock();
    serde_json::json!({
        "enabled": enabled(),
        "accepted_receipts": st.accepted_receipts,
        "rejected_receipts": st.rejected_receipts,
        "total_credits_minted": st.total_credits_minted,
    })
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    *state().lock() = RepairState::default();
}
