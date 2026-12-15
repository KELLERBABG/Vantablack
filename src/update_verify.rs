//! Detached-signature verification for the Windows self-updater (G17).
//!
//! Until this module existed, `apply_github_update` launched whatever the
//! release asset contained as long as the file was at least 100 000 bytes. A
//! byte length is not an identity, so a replaced release asset ran with the
//! user's privileges. The only check that matters is a signature over the exact
//! bytes that will be executed.
//!
//! The module is dependency-free on purpose (only `ed25519-dalek` and `hex`,
//! both already in `Cargo.toml`) and self-contained, so `src/control.rs` and
//! `tests/update_signature.rs` can both compile the same source. `control.rs`
//! reaches it with `#[path = "update_verify.rs"] mod update_verify;` because
//! `control` is a binary module, not part of the `vantablack` library.

use ed25519_dalek::{Signature, VerifyingKey};

// The release workflow publishes `<installer>.sig` holding a 64-byte Ed25519
// signature over the installer. `openssl pkeyutl` writes it as binary, so the
// file is transported as hex or standard base64; both are accepted here so a
// mismatch in the publishing tool cannot force a size-only fallback.

/// Standard-alphabet base64 (RFC 4648 §4), padding optional.
fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    fn sextet(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let body = text.trim_end_matches('=');
    if body.len() % 4 == 1 {
        return Err("base64 signature has an impossible length".to_string());
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for byte in body.bytes() {
        let value =
            sextet(byte).ok_or_else(|| format!("invalid base64 character {:?}", byte as char))?;
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Parse either hex (optional whitespace and case) or standard base64 into the
/// 32-byte key or 64-byte signature it encodes.
fn decode_exact<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(format!("{what} is empty"));
    }
    let raw = if compact.len() == N.saturating_mul(2) {
        hex::decode(&compact).map_err(|e| format!("{what} is not hex: {e}"))?
    } else {
        decode_base64(&compact).map_err(|e| format!("{what} is neither hex nor base64: {e}"))?
    };
    raw.try_into()
        .map_err(|raw: Vec<u8>| format!("{what} is {} bytes, expected {N}", raw.len()))
}

/// Verify a detached Ed25519 signature over `bytes`.
///
/// `pubkey_hex` accepts a 32-byte key as hex (whitespace and case ignored) or
/// standard base64. `sig_text` accepts the same two forms for the 64-byte
/// signature. Any parse problem, a malformed key, or a signature that does not
/// match is an `Err`: the caller must treat every error as "do not install".
pub fn verify_update_signature(
    bytes: &[u8],
    sig_text: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    let key_bytes: [u8; 32] = decode_exact(pubkey_hex, "update public key")?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| format!("update public key is not a valid Ed25519 point: {e}"))?;
    let sig_bytes: [u8; 64] = decode_exact(sig_text, "update signature")?;
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify_strict(bytes, &signature)
        .map_err(|_| "update signature does not match the downloaded installer".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn encode_base64(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(n >> 6) as usize & 63] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[n as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn signed_sample() -> (SigningKey, Vec<u8>, String) {
        // Fresh key per run: no private key is stored in the repository, and
        // the test proves the verifier, not a memorised vector.
        let key = SigningKey::generate(&mut rand::thread_rng());
        let installer = b"vantablack installer bytes under test".to_vec();
        let sig_hex = hex::encode(key.sign(&installer).to_bytes());
        (key, installer, sig_hex)
    }

    #[test]
    fn correct_signature_verifies() {
        let (key, installer, sig_hex) = signed_sample();
        let pk = hex::encode(key.verifying_key().to_bytes());
        assert!(verify_update_signature(&installer, &sig_hex, &pk).is_ok());
    }

    #[test]
    fn tampered_installer_fails() {
        let (key, mut installer, sig_hex) = signed_sample();
        installer[0] ^= 0x01;
        let pk = hex::encode(key.verifying_key().to_bytes());
        assert!(verify_update_signature(&installer, &sig_hex, &pk).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let (_key, installer, sig_hex) = signed_sample();
        let other = SigningKey::generate(&mut rand::thread_rng());
        let pk = hex::encode(other.verifying_key().to_bytes());
        assert!(verify_update_signature(&installer, &sig_hex, &pk).is_err());
    }

    #[test]
    fn hex_signature_with_whitespace_verifies() {
        let (key, installer, sig_hex) = signed_sample();
        let pk = hex::encode(key.verifying_key().to_bytes());
        let wrapped = format!("{}\n{}\n", &sig_hex[..64], &sig_hex[64..]);
        assert!(verify_update_signature(&installer, &wrapped, &pk).is_ok());
    }

    #[test]
    fn base64_signature_and_key_verify() {
        let (key, installer, sig_hex) = signed_sample();
        let sig_bytes = hex::decode(&sig_hex).unwrap();
        let pk = encode_base64(&key.verifying_key().to_bytes());
        assert!(verify_update_signature(&installer, &encode_base64(&sig_bytes), &pk).is_ok());
    }

    #[test]
    fn empty_or_garbage_key_fails_closed() {
        let (_key, installer, sig_hex) = signed_sample();
        assert!(verify_update_signature(&installer, &sig_hex, "").is_err());
        assert!(verify_update_signature(&installer, &sig_hex, "   ").is_err());
        assert!(verify_update_signature(&installer, &sig_hex, "not-a-key").is_err());
        assert!(verify_update_signature(&installer, &sig_hex, &"aa".repeat(31)).is_err());
    }

    #[test]
    fn truncated_or_empty_signature_fails() {
        let (key, installer, sig_hex) = signed_sample();
        let pk = hex::encode(key.verifying_key().to_bytes());
        assert!(verify_update_signature(&installer, "", &pk).is_err());
        assert!(verify_update_signature(&installer, &sig_hex[..126], &pk).is_err());
    }
}
