use super::*;

pub const SPHINX_SHARD_LEN: usize = 576;
pub const SPHINX_HOP_TAG_LEN: usize = 16;
pub const SPHINX_MAX_HOP_NAME: usize = 32;

#[derive(Debug, Clone)]
pub struct PeeledSphinxHop {
    pub next_hop: String,
    pub inner_payload: Vec<u8>,
}

pub struct SphinxShardOnion;

impl SphinxShardOnion {
    pub fn build(
        guard_key: &[u8; 32],
        middle_hop: &str,
        middle_key: &[u8; 32],
        exit_hop: &str,
        exit_key: &[u8; 32],
        shard_idx: u8,
        shard_data: &[u8],
    ) -> Vec<u8> {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            ChaCha20Poly1305, Nonce,
        };
        use rand::RngCore;
        let mut rng = rand::thread_rng();

        let mut exit_plaintext = Vec::with_capacity(2 + shard_data.len());
        exit_plaintext.push(shard_idx);
        exit_plaintext.push(shard_data.len() as u8);
        exit_plaintext.extend_from_slice(shard_data);

        let mut exit_nonce = [0u8; 12];
        rng.fill_bytes(&mut exit_nonce);
        let exit_cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(exit_key));
        let exit_ct = exit_cipher
            .encrypt(Nonce::from_slice(&exit_nonce), exit_plaintext.as_ref())
            .expect("seal exit");
        let mut exit_sealed = Vec::with_capacity(12 + exit_ct.len());
        exit_sealed.extend_from_slice(&exit_nonce);
        exit_sealed.extend_from_slice(&exit_ct);

        let mut middle_plaintext = Vec::with_capacity(SPHINX_MAX_HOP_NAME + exit_sealed.len());
        let mut exit_hop_bytes = [0u8; SPHINX_MAX_HOP_NAME];
        let bytes_to_copy = exit_hop.len().min(SPHINX_MAX_HOP_NAME);
        exit_hop_bytes[..bytes_to_copy].copy_from_slice(&exit_hop.as_bytes()[..bytes_to_copy]);
        middle_plaintext.extend_from_slice(&exit_hop_bytes);
        middle_plaintext.extend_from_slice(&exit_sealed);

        let mut middle_nonce = [0u8; 12];
        rng.fill_bytes(&mut middle_nonce);
        let middle_cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(middle_key));
        let middle_ct = middle_cipher
            .encrypt(Nonce::from_slice(&middle_nonce), middle_plaintext.as_ref())
            .expect("seal middle");
        let mut middle_sealed = Vec::with_capacity(12 + middle_ct.len());
        middle_sealed.extend_from_slice(&middle_nonce);
        middle_sealed.extend_from_slice(&middle_ct);

        let mut guard_plaintext = Vec::with_capacity(SPHINX_MAX_HOP_NAME + middle_sealed.len());
        let mut middle_hop_bytes = [0u8; SPHINX_MAX_HOP_NAME];
        let bytes_to_copy_m = middle_hop.len().min(SPHINX_MAX_HOP_NAME);
        middle_hop_bytes[..bytes_to_copy_m]
            .copy_from_slice(&middle_hop.as_bytes()[..bytes_to_copy_m]);
        guard_plaintext.extend_from_slice(&middle_hop_bytes);
        guard_plaintext.extend_from_slice(&middle_sealed);

        let mut guard_nonce = [0u8; 12];
        rng.fill_bytes(&mut guard_nonce);
        let guard_cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(guard_key));
        let guard_ct = guard_cipher
            .encrypt(Nonce::from_slice(&guard_nonce), guard_plaintext.as_ref())
            .expect("seal guard");
        let mut guard_sealed = Vec::with_capacity(12 + guard_ct.len());
        guard_sealed.extend_from_slice(&guard_nonce);
        guard_sealed.extend_from_slice(&guard_ct);

        if guard_sealed.len() > SPHINX_SHARD_LEN - 2 {
            panic!(
                "Sphinx shard too large for 576-byte frame: {} > {}",
                guard_sealed.len(),
                SPHINX_SHARD_LEN - 2
            );
        }
        let mut out = vec![0u8; SPHINX_SHARD_LEN];
        let len_bytes = (guard_sealed.len() as u16).to_be_bytes();
        out[..2].copy_from_slice(&len_bytes);
        let copy_len = guard_sealed.len();
        out[2..2 + copy_len].copy_from_slice(&guard_sealed);
        rng.fill_bytes(&mut out[2 + copy_len..]);
        out
    }

    pub fn peel_hop(hop_key: &[u8; 32], ciphertext: &[u8]) -> Option<PeeledSphinxHop> {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        let payload_to_decrypt = if ciphertext.len() == SPHINX_SHARD_LEN {
            let actual_len = u16::from_be_bytes([ciphertext[0], ciphertext[1]]) as usize;
            if actual_len > SPHINX_SHARD_LEN - 2 {
                return None;
            }
            &ciphertext[2..2 + actual_len]
        } else {
            ciphertext
        };

        if payload_to_decrypt.len() < 12 {
            return None;
        }
        let nonce = Nonce::from_slice(&payload_to_decrypt[..12]);
        let ct = &payload_to_decrypt[12..];

        let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(hop_key));
        let pt = cipher.decrypt(nonce, ct).ok()?;
        if pt.len() < SPHINX_MAX_HOP_NAME {
            return None;
        }
        let next_hop_bytes = &pt[..SPHINX_MAX_HOP_NAME];
        let end = next_hop_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(SPHINX_MAX_HOP_NAME);
        let next_hop = String::from_utf8(next_hop_bytes[..end].to_vec()).ok()?;
        let inner_payload = pt[SPHINX_MAX_HOP_NAME..].to_vec();
        Some(PeeledSphinxHop {
            next_hop,
            inner_payload,
        })
    }

    pub fn exit_open(exit_key: &[u8; 32], ciphertext: &[u8]) -> Option<(u8, Vec<u8>)> {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        if ciphertext.len() < 12 {
            return None;
        }
        let nonce = Nonce::from_slice(&ciphertext[..12]);
        let ct = &ciphertext[12..];

        let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(exit_key));
        let pt = cipher.decrypt(nonce, ct).ok()?;
        if pt.len() < 2 {
            return None;
        }
        let shard_idx = pt[0];
        let shard_len = pt[1] as usize;
        if pt.len() < 2 + shard_len {
            return None;
        }
        let shard_data = pt[2..2 + shard_len].to_vec();
        Some((shard_idx, shard_data))
    }
}

#[derive(Debug, Clone)]
pub struct RelayHeader {
    pub remaining_hops: u32,
    pub next_hop_fingerprint: String,
    pub inner_payload: Vec<u8>,
}

pub fn parse_relay_header(data: &[u8]) -> Option<RelayHeader> {
    if data.len() < 44 || &data[..4] != RELAY_MAGIC {
        return None;
    }
    let remaining = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let fp_bytes = &data[8..40];
    let fp_end = fp_bytes.iter().position(|&b| b == 0).unwrap_or(32);
    let fingerprint = String::from_utf8_lossy(&fp_bytes[..fp_end]).to_string();
    let inner = data[40..].to_vec();
    Some(RelayHeader {
        remaining_hops: remaining,
        next_hop_fingerprint: fingerprint,
        inner_payload: inner,
    })
}

pub fn build_relay_packet(
    next_hop_fingerprint: &str,
    remaining_hops: u32,
    inner_payload: &[u8],
) -> Vec<u8> {
    build_envelope(
        RELAY_MAGIC,
        next_hop_fingerprint,
        remaining_hops,
        inner_payload,
    )
}

pub fn build_onion_route(route: &[&str], payload: &[u8]) -> Option<Vec<u8>> {
    if route.len() < 2
        || route.len() > MAX_HOPS + 1
        || route.iter().any(|fp| fp.is_empty())
        || route
            .iter()
            .enumerate()
            .any(|(index, fp)| route.get(..index).map(|s| s.contains(fp)).unwrap_or(false))
    {
        return None;
    }

    let mut inner = payload.to_vec();
    for index in (1..route.len()).rev() {
        let remaining = route.len().saturating_sub(index) as u32;
        let hop = route.get(index).copied().unwrap_or_default();
        inner = build_relay_packet(hop, remaining, &inner);
    }
    Some(inner)
}

pub fn build_encrypted_onion_route(
    route: &[&str],
    hop_keys: &[[u8; 32]],
    payload: &[u8],
) -> Option<Vec<u8>> {
    if route.len() != hop_keys.len()
        || route.len() < 2
        || route.len() > MAX_HOPS + 1
        || route.iter().any(|fp| fp.is_empty())
        || route
            .iter()
            .enumerate()
            .any(|(index, fp)| route[..index].contains(fp))
    {
        return None;
    }

    let mut inner = payload.to_vec();
    for index in (1..route.len()).rev() {
        let remaining = (route.len() - index) as u32;
        let rly = build_relay_packet(route[index], remaining, &inner);
        if index > 1 {
            let nonce = crate::ghost::layers::l2_aead::random_xnonce();
            let mut sealed = rly;
            crate::ghost::layers::l2_aead::xchacha_seal_in_place(
                &hop_keys[index - 1],
                &nonce,
                0,
                crate::ghost::layers::l2_aead::NonceDirection::InitiatorToResponder,
                &mut sealed,
            )
            .ok()?;
            let mut layer = Vec::with_capacity(ONION_SEAL_MAGIC.len() + 12 + sealed.len());
            layer.extend_from_slice(ONION_SEAL_MAGIC);
            layer.extend_from_slice(&nonce);
            layer.extend_from_slice(&sealed);
            inner = layer;
        } else {
            inner = rly;
        }
    }
    Some(inner)
}

pub const ONION_SEAL_MAGIC: &[u8; 4] = b"ONS1";

pub fn peel_encrypted_relay_layer(hop_key: &[u8; 32], encrypted_inner: &[u8]) -> Option<Vec<u8>> {
    let encrypted_inner = encrypted_inner
        .strip_prefix(ONION_SEAL_MAGIC)
        .unwrap_or(encrypted_inner);
    if encrypted_inner.len() < 12 + 16 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&encrypted_inner[..12]);
    let mut ct = encrypted_inner[12..].to_vec();
    crate::ghost::layers::l2_aead::xchacha_open(
        hop_key,
        &nonce,
        0,
        crate::ghost::layers::l2_aead::NonceDirection::InitiatorToResponder,
        &mut ct,
    )
    .ok()
    .map(|pt| pt.to_vec())
}

pub(super) fn build_envelope(
    magic: &[u8; 4],
    fingerprint: &str,
    hops: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(40 + payload.len());
    buf.extend_from_slice(magic);
    buf.extend_from_slice(&hops.to_be_bytes());
    let mut fp_bytes = [0u8; 32];
    let fp = fingerprint.as_bytes();
    let copy_len = fp.len().min(32);
    fp_bytes[..copy_len].copy_from_slice(&fp[..copy_len]);
    buf.extend_from_slice(&fp_bytes);
    buf.extend_from_slice(payload);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindFrame<'a> {
    pub target_fingerprint: &'a str,
    pub opaque: &'a [u8],
}

pub fn parse_blind_frame(raw: &[u8]) -> Option<BlindFrame<'_>> {
    if raw.len() < RELAY_ENVELOPE_MIN || &raw[..4] != BLIND_MAGIC {
        return None;
    }
    let hops = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if hops != 0 {
        return None;
    }
    let fp_bytes = &raw[8..40];
    let end = fp_bytes.iter().position(|&b| b == 0).unwrap_or(32);
    let target_fingerprint = std::str::from_utf8(&fp_bytes[..end]).ok()?;
    Some(BlindFrame {
        target_fingerprint,
        opaque: &raw[RELAY_ENVELOPE_MIN..],
    })
}

pub fn wrap_blind_frame(target_fp: &str, opaque: &[u8]) -> Vec<u8> {
    build_envelope(BLIND_MAGIC, target_fp, 0, opaque)
}
