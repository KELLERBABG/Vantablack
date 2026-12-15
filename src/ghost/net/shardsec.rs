//! ShardSec: independent authenticated encryption for Reed-Solomon shards.
//!
//! A message is RS-encoded first, then each shard is sealed with a distinct
//! key derived from the session secret, epoch, message nonce, and shard index.
//! A captured shard therefore does not expose a decryptable fragment of the
//! message and a tampered shard is discarded before reconstruction.

use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::ghost::layers::l2_aead::{
    xchacha_open, xchacha_open_with_aad, xchacha_seal_in_place, xchacha_seal_in_place_with_aad,
    NonceDirection,
};
use crate::ghost::layers::l4_rs;

pub const SHARDSEC_LABEL: &[u8] = b"GGN_SHARDSEC_V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedShard {
    pub index: u8,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    pub is_honey: bool,
}

pub const HONEY_TRAP_LABEL: &[u8] = b"GGN_HONEY_TRAP_KEY_V1";

/// The HKDF-Extract half of [`shard_key`], computed **once per (master, epoch)**.
///
/// `Hkdf::new` runs extract + expand on every call, so the unseal path used to
/// spend one SHA-256 extract per shard. The PRK depends only on the salt
/// (the session master) and an empty IKM, so a message's three shards share it;
/// this type holds it — zeroized on drop — and expands with `Hkdf::from_prk`.
/// A ratchet step changes the epoch, which is what invalidates the cache:
/// [`EpochKeyring::shard_key_at`] refuses any other epoch, so a stale keyring
/// cannot silently derive a key for the wrong epoch.
pub struct EpochKeyring {
    epoch: u64,
    prk: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for EpochKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the PRK, not even its length.
        f.debug_struct("EpochKeyring")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl EpochKeyring {
    pub fn new(master: &[u8; 32], epoch: u64) -> Self {
        let mut extract = HkdfExtract::<Sha256>::new(Some(master));
        extract.input_ikm(&[]);
        let (prk, _) = extract.finalize();
        let mut cached = Zeroizing::new([0u8; 32]);
        cached.copy_from_slice(&prk);
        Self { epoch, prk: cached }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Expand the shard key for this keyring's epoch. `None` when `epoch` is
    /// not the one the PRK was extracted for.
    pub fn shard_key_at(&self, epoch: u64, nonce: &[u8; 12], index: u8) -> Option<[u8; 32]> {
        if epoch != self.epoch {
            return None;
        }
        let mut info = Vec::with_capacity(SHARDSEC_LABEL.len() + 8 + 12 + 1);
        info.extend_from_slice(SHARDSEC_LABEL);
        info.extend_from_slice(&epoch.to_be_bytes());
        info.extend_from_slice(nonce);
        info.push(index);
        let hk = Hkdf::<Sha256>::from_prk(&self.prk[..]).expect("SHA-256 PRK is 32 bytes");
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut key[..]).expect("32-byte HKDF output");
        Some(*key)
    }

    pub fn shard_key(&self, nonce: &[u8; 12], index: u8) -> [u8; 32] {
        self.shard_key_at(self.epoch, nonce, index)
            .expect("keyring epoch is its own")
    }
}

fn shard_key(master: &[u8; 32], epoch: u64, nonce: &[u8; 12], index: u8) -> [u8; 32] {
    EpochKeyring::new(master, epoch).shard_key(nonce, index)
}

fn shard_nonce(base: &[u8; 12], index: u8) -> [u8; 12] {
    let mut nonce = *base;
    nonce[11] ^= index;
    nonce
}

pub fn seal_shard(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    index: u8,
    mut shard: Vec<u8>,
    aad: &[u8],
) -> SealedShard {
    let key = shard_key(master, epoch, nonce, index);
    let shard_nonce = shard_nonce(nonce, index);
    xchacha_seal_in_place_with_aad(&key, &shard_nonce, epoch, direction, &mut shard, aad)
        .expect("owned shard seal");
    let tag = if shard.len() >= 16 {
        let tag_start = shard.len() - 16;
        let t = shard[tag_start..].try_into().expect("AEAD tag");
        shard.truncate(tag_start);
        t
    } else {
        [0u8; 16]
    };
    SealedShard {
        index,
        ciphertext: shard,
        tag,
        is_honey: false,
    }
}

pub fn seal_honey_shard(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    index: u8,
    mut shard: Vec<u8>,
) -> SealedShard {
    let mut trap_master = *master;
    for (i, b) in HONEY_TRAP_LABEL.iter().enumerate() {
        trap_master[i % 32] ^= b;
    }
    let key = shard_key(&trap_master, epoch, nonce, index);
    let shard_nonce = shard_nonce(nonce, index);
    xchacha_seal_in_place(&key, &shard_nonce, epoch, direction, &mut shard)
        .expect("owned shard seal");
    let tag = if shard.len() >= 16 {
        let tag_start = shard.len() - 16;
        let t = shard[tag_start..].try_into().expect("AEAD tag");
        shard.truncate(tag_start);
        t
    } else {
        [0u8; 16]
    };
    SealedShard {
        index,
        ciphertext: shard,
        tag,
        is_honey: true,
    }
}

pub fn verify_honey_shard(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    honey: &SealedShard,
) -> bool {
    if !honey.is_honey || honey.index >= 3 {
        return false;
    }
    let mut trap_master = *master;
    for (i, b) in HONEY_TRAP_LABEL.iter().enumerate() {
        trap_master[i % 32] ^= b;
    }
    let key = shard_key(&trap_master, epoch, nonce, honey.index);
    let shard_nonce = shard_nonce(nonce, honey.index);
    let mut ciphertext = honey.ciphertext.clone();
    ciphertext.extend_from_slice(&honey.tag);
    xchacha_open(&key, &shard_nonce, epoch, direction, &mut ciphertext).is_ok()
}

pub fn open_shard(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    sealed: &SealedShard,
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    open_shard_with(
        &EpochKeyring::new(master, epoch),
        epoch,
        nonce,
        direction,
        sealed,
        aad,
    )
}

/// [`open_shard`] against a keyring that was already extracted for `epoch`.
fn open_shard_with(
    ring: &EpochKeyring,
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    sealed: &SealedShard,
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if sealed.index >= 3 {
        return Err("invalid shard index");
    }
    let key = ring
        .shard_key_at(epoch, nonce, sealed.index)
        .ok_or("keyring epoch does not match the shard epoch")?;
    let shard_nonce = shard_nonce(nonce, sealed.index);
    let mut ciphertext = sealed.ciphertext.clone();
    ciphertext.extend_from_slice(&sealed.tag);
    xchacha_open_with_aad(&key, &shard_nonce, epoch, direction, &mut ciphertext, aad)
        .map_err(|_| "shard authentication failed")?;
    Ok(ciphertext)
}

pub fn seal_message(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    plaintext: &[u8],
) -> Vec<SealedShard> {
    let mut framed = (plaintext.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(plaintext);
    if !framed.len().is_multiple_of(2) {
        framed.push(0);
    }
    let shards = l4_rs::encode(&mut framed);
    // One extract for the whole message: every shard key expands from the same
    // per-epoch PRK.
    let ring = EpochKeyring::new(master, epoch);
    shards
        .into_iter()
        .enumerate()
        .map(|(index, mut shard)| {
            let key = ring.shard_key(nonce, index as u8);
            let shard_nonce = shard_nonce(nonce, index as u8);
            xchacha_seal_in_place_with_aad(&key, &shard_nonce, epoch, direction, &mut shard, &[])
                .expect("owned shard seal");
            let tag = if shard.len() >= 16 {
                let tag_start = shard.len() - 16;
                let t = shard[tag_start..].try_into().expect("AEAD tag");
                shard.truncate(tag_start);
                t
            } else {
                [0u8; 16]
            };
            SealedShard {
                index: index as u8,
                ciphertext: shard,
                tag,
                is_honey: false,
            }
        })
        .collect()
}

pub fn open_message(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    sealed: &[Option<SealedShard>],
) -> Result<Vec<u8>, &'static str> {
    open_message_counted(master, epoch, nonce, direction, sealed).map(|(plain, _)| plain)
}

/// [`open_message`], also reporting how many AEAD openings were attempted.
///
/// RS(2,1) reconstructs from any two authenticated shards, so the third is
/// redundant the moment two have opened: it is **not** decrypted at all. That
/// removes a third of the receive-side AEAD work per message, and it means a
/// hostile third shard never reaches the cipher.
fn open_message_counted(
    master: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
    direction: NonceDirection,
    sealed: &[Option<SealedShard>],
) -> Result<(Vec<u8>, usize), &'static str> {
    if sealed.len() != 3 {
        return Err("ShardSec requires exactly three shard slots");
    }
    let ring = EpochKeyring::new(master, epoch);
    let mut shards: Vec<Option<Vec<u8>>> = vec![None, None, None];
    let mut attempts = 0usize;
    let mut authenticated = 0usize;
    for candidate in sealed.iter().flatten() {
        if authenticated == 2 {
            break;
        }
        if candidate.index >= 3 || shards[candidate.index as usize].is_some() {
            continue;
        }
        attempts = attempts.saturating_add(1);
        if let Ok(plaintext) = open_shard_with(&ring, epoch, nonce, direction, candidate, &[]) {
            shards[candidate.index as usize] = Some(plaintext);
            authenticated = authenticated.saturating_add(1);
        }
    }
    if authenticated < 2 {
        return Err("fewer than two authenticated shards");
    }
    l4_rs::reconstruct(&mut shards).map_err(|_| "Reed-Solomon reconstruction failed")?;
    let first = shards[0].as_ref().ok_or("missing reconstructed shard")?;
    let second = shards[1].as_ref().ok_or("missing reconstructed shard")?;
    let mut framed = Vec::with_capacity(first.len() + second.len());
    framed.extend_from_slice(first);
    framed.extend_from_slice(second);
    if framed.len() < 2 {
        return Err("reconstructed payload is truncated");
    }
    let length = u16::from_be_bytes([framed[0], framed[1]]) as usize;
    if length + 2 > framed.len() {
        return Err("reconstructed payload length is invalid");
    }
    framed.truncate(length + 2);
    Ok((framed[2..].to_vec(), attempts))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledShard {
    pub shard: SealedShard,
    pub delay_ms: u64,
}

#[derive(Debug, Clone)]
pub struct TemporalShardScheduler {
    pub base_delay_ms: u64,
    pub jitter_ms: u64,
}

impl Default for TemporalShardScheduler {
    fn default() -> Self {
        Self {
            base_delay_ms: 200, // 200ms nominal staggered dispatch
            jitter_ms: 0,
        }
    }
}

impl TemporalShardScheduler {
    pub fn new(base_delay_ms: u64) -> Self {
        Self {
            base_delay_ms,
            jitter_ms: 0,
        }
    }

    pub fn schedule(&self, shards: Vec<SealedShard>) -> Vec<ScheduledShard> {
        shards
            .into_iter()
            .enumerate()
            .map(|(i, shard)| {
                let delay_ms = (i as u64)
                    .saturating_mul(self.base_delay_ms)
                    .saturating_add(self.jitter_ms % self.base_delay_ms.max(1).saturating_add(1));
                ScheduledShard { shard, delay_ms }
            })
            .collect()
    }

    pub fn intercept_window(
        scheduled: &[ScheduledShard],
        window_start_ms: u64,
        window_end_ms: u64,
    ) -> Vec<Option<SealedShard>> {
        let mut captured = vec![None, None, None];
        for s in scheduled {
            if s.delay_ms >= window_start_ms
                && s.delay_ms <= window_end_ms
                && (s.shard.index as usize) < 3
            {
                captured[s.shard.index as usize] = Some(s.shard.clone());
            }
        }
        captured
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceTimeShard {
    pub index: u8,
    pub epoch_slot: u64,
    pub sealed_shard: SealedShard,
}

pub struct SpatioTemporalErosionCodec;

impl SpatioTemporalErosionCodec {
    pub fn encode_space_time(
        epoch_master_keys: &[[u8; 32]; 3],
        base_epoch: u64,
        nonce: &[u8; 12],
        direction: NonceDirection,
        plaintext: &[u8],
    ) -> Vec<SpaceTimeShard> {
        let mut framed = (plaintext.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(plaintext);
        if !framed.len().is_multiple_of(2) {
            framed.push(0);
        }
        let shards = l4_rs::encode(&mut framed);
        shards
            .into_iter()
            .take(3)
            .enumerate()
            .map(|(i, shard)| {
                let epoch = base_epoch.wrapping_add(i as u64);
                let master_key = epoch_master_keys.get(i).unwrap_or(&epoch_master_keys[0]);
                let sealed = seal_shard(master_key, epoch, nonce, direction, i as u8, shard, &[]);
                SpaceTimeShard {
                    index: i as u8,
                    epoch_slot: epoch,
                    sealed_shard: sealed,
                }
            })
            .collect()
    }

    pub fn reconstruct_space_time(
        available_epoch_keys: &[Option<[u8; 32]>; 3],
        _base_epoch: u64,
        nonce: &[u8; 12],
        direction: NonceDirection,
        shards: &[SpaceTimeShard],
    ) -> Result<Vec<u8>, &'static str> {
        let mut opened_shards: Vec<Option<Vec<u8>>> = vec![None, None, None];

        for st in shards {
            let idx = st.index as usize;
            if idx >= 3 {
                continue;
            }
            if let Some(key) = &available_epoch_keys[idx] {
                if let Ok(pt) =
                    open_shard(key, st.epoch_slot, nonce, direction, &st.sealed_shard, &[])
                {
                    opened_shards[idx] = Some(pt);
                }
            }
        }

        if opened_shards.iter().filter(|s| s.is_some()).count() < 2 {
            return Err("spatio-temporal erosion: fewer than 2 valid epoch keys available");
        }

        l4_rs::reconstruct(&mut opened_shards).map_err(|_| "Reed-Solomon reconstruction failed")?;

        let first = opened_shards[0].as_ref().ok_or("missing shard 0")?;
        let second = opened_shards[1].as_ref().ok_or("missing shard 1")?;
        let mut framed = Vec::with_capacity(first.len() + second.len());
        framed.extend_from_slice(first);
        framed.extend_from_slice(second);
        if framed.len() < 2 {
            return Err("truncated payload");
        }
        let length = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        if length + 2 > framed.len() {
            return Err("invalid payload length");
        }
        framed.truncate(length + 2);
        Ok(framed[2..].to_vec())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::ghost::layers::l2_aead::random_xnonce;

    #[test]
    fn two_authenticated_shards_reconstruct() {
        let key = [0x42; 32];
        let nonce = random_xnonce();
        let sealed = seal_message(
            &key,
            3,
            &nonce,
            NonceDirection::InitiatorToResponder,
            b"secret",
        );
        let mut available = vec![Some(sealed[0].clone()), None, Some(sealed[2].clone())];
        assert_eq!(
            open_message(
                &key,
                3,
                &nonce,
                NonceDirection::InitiatorToResponder,
                &available
            )
            .unwrap(),
            b"secret"
        );
        available[0].as_mut().unwrap().ciphertext[0] ^= 1;
        assert!(open_message(
            &key,
            3,
            &nonce,
            NonceDirection::InitiatorToResponder,
            &available
        )
        .is_err());
    }

    #[test]
    fn the_third_shard_is_never_decrypted() {
        let key = [0x5A; 32];
        let nonce = random_xnonce();
        let dir = NonceDirection::InitiatorToResponder;
        let sealed = seal_message(&key, 11, &nonce, dir, b"two of three is enough");
        let all = vec![
            Some(sealed[0].clone()),
            Some(sealed[1].clone()),
            Some(sealed[2].clone()),
        ];

        let (plain, attempts) = open_message_counted(&key, 11, &nonce, dir, &all).unwrap();
        assert_eq!(plain, b"two of three is enough");
        assert_eq!(
            attempts, 2,
            "RS(2,1) needs two shards; the third must not reach the cipher"
        );
    }

    #[test]
    fn a_hostile_third_shard_is_never_attempted() {
        let key = [0x6B; 32];
        let nonce = random_xnonce();
        let dir = NonceDirection::ResponderToInitiator;
        let sealed = seal_message(&key, 4, &nonce, dir, b"garbage third shard");
        let mut third = sealed[2].clone();
        third.ciphertext[0] ^= 0xFF;
        third.tag[0] ^= 0xFF;
        let all = vec![
            Some(sealed[0].clone()),
            Some(sealed[1].clone()),
            Some(third),
        ];

        let (plain, attempts) = open_message_counted(&key, 4, &nonce, dir, &all).unwrap();
        assert_eq!(plain, b"garbage third shard");
        assert_eq!(attempts, 2, "the corrupt third shard was not opened at all");
    }

    #[test]
    fn the_epoch_keyring_matches_the_per_call_derivation_and_refuses_a_new_epoch() {
        let master = [0x21; 32];
        let nonce = [0x0F; 12];
        let ring = EpochKeyring::new(&master, 7);

        for index in 0..3u8 {
            assert_eq!(
                ring.shard_key(&nonce, index),
                shard_key(&master, 7, &nonce, index),
                "shard {index} must derive the same key with or without the cached PRK"
            );
        }

        assert_eq!(ring.epoch(), 7);
        assert!(
            ring.shard_key_at(8, &nonce, 0).is_none(),
            "a ratchet step must invalidate the cached PRK, not reuse it"
        );
        assert_ne!(
            shard_key(&master, 8, &nonce, 0),
            shard_key(&master, 7, &nonce, 0),
            "the new epoch derives a different key"
        );
    }

    #[test]
    fn one_captured_shard_never_opens() {
        let sealed = seal_message(
            &[7; 32],
            1,
            &[9; 12],
            NonceDirection::ResponderToInitiator,
            b"plaintext",
        );
        let available = vec![Some(sealed[1].clone()), None, None];
        assert!(open_message(
            &[7; 32],
            1,
            &[9; 12],
            NonceDirection::ResponderToInitiator,
            &available
        )
        .is_err());
    }

    #[test]
    fn test_honey_shard_tamper_detection() {
        let master = [0x33u8; 32];
        let epoch = 12u64;
        let nonce = [0x55u8; 12];
        let dir = NonceDirection::InitiatorToResponder;
        let payload = b"trap_payload_shard_data".to_vec();

        let honey = seal_honey_shard(&master, epoch, &nonce, dir, 1, payload);
        assert!(honey.is_honey);
        assert!(verify_honey_shard(&master, epoch, &nonce, dir, &honey));

        let mut tampered = honey.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(!verify_honey_shard(&master, epoch, &nonce, dir, &tampered));

        let normal = seal_shard(&master, epoch, &nonce, dir, 0, b"normal".to_vec(), &[]);
        assert!(!normal.is_honey);
        assert!(!verify_honey_shard(&master, epoch, &nonce, dir, &normal));
    }

    #[test]
    fn test_temporal_shard_schedule_and_partial_window_adversary() {
        let master = [0x7au8; 32];
        let epoch = 100u64;
        let nonce = [0x11u8; 12];
        let dir = NonceDirection::InitiatorToResponder;
        let secret = b"temporal_scheduled_message";

        let sealed = seal_message(&master, epoch, &nonce, dir, secret);
        assert_eq!(sealed.len(), 3);

        let scheduler = TemporalShardScheduler::new(200);
        let scheduled = scheduler.schedule(sealed);
        assert_eq!(scheduled.len(), 3);
        assert_eq!(scheduled[0].delay_ms, 0);
        assert_eq!(scheduled[1].delay_ms, 200);
        assert_eq!(scheduled[2].delay_ms, 400);

        let partial_capture = TemporalShardScheduler::intercept_window(&scheduled, 0, 100);
        assert!(partial_capture[0].is_some());
        assert!(partial_capture[1].is_none());
        assert!(partial_capture[2].is_none());
        let open_res = open_message(&master, epoch, &nonce, dir, &partial_capture);
        assert!(
            open_res.is_err(),
            "Partial temporal capture (1 shard) must not reconstruct"
        );

        let full_capture = TemporalShardScheduler::intercept_window(&scheduled, 0, 500);
        let reconstructed = open_message(&master, epoch, &nonce, dir, &full_capture)
            .expect("Full temporal window must reconstruct");
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn test_spatio_temporal_erosion_codec_and_decay() {
        let key_e0 = [0x10u8; 32];
        let key_e1 = [0x20u8; 32];
        let key_e2 = [0x30u8; 32];
        let epoch_keys = [key_e0, key_e1, key_e2];
        let base_epoch = 1000u64;
        let nonce = [0x77u8; 12];
        let dir = NonceDirection::InitiatorToResponder;
        let secret = b"secret_fading_across_space_and_time";

        let st_shards = SpatioTemporalErosionCodec::encode_space_time(
            &epoch_keys,
            base_epoch,
            &nonce,
            dir,
            secret,
        );
        assert_eq!(st_shards.len(), 3);
        assert_eq!(st_shards[0].epoch_slot, base_epoch);
        assert_eq!(st_shards[1].epoch_slot, base_epoch + 1);
        assert_eq!(st_shards[2].epoch_slot, base_epoch + 2);

        let single_epoch_capture = [Some(key_e0), None, None];
        let failed_open = SpatioTemporalErosionCodec::reconstruct_space_time(
            &single_epoch_capture,
            base_epoch,
            &nonce,
            dir,
            &st_shards,
        );
        assert!(
            failed_open.is_err(),
            "Single epoch key must open 0 bytes of secret"
        );

        let multi_epoch_holder = [Some(key_e0), None, Some(key_e2)];
        let opened = SpatioTemporalErosionCodec::reconstruct_space_time(
            &multi_epoch_holder,
            base_epoch,
            &nonce,
            dir,
            &st_shards,
        )
        .expect("2 space-time keys must successfully reconstruct");
        assert_eq!(opened, secret);
    }
}
