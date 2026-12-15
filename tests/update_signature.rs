//! G17: the self-updater must verify a signature over the installer bytes
//! before it launches them. These tests exercise the exact verification source
//! that `src/control.rs` compiles (`src/update_verify.rs`), because `control` is
//! a binary module and cannot be imported from an integration test.
//!
//! Each test makes a fresh Ed25519 key pair. No private key and no production
//! signing key is stored in the repository.

#[path = "../src/update_verify.rs"]
mod update_verify;

use ed25519_dalek::{Signer, SigningKey};
use update_verify::verify_update_signature;

struct SignedInstaller {
    pubkey_hex: String,
    installer: Vec<u8>,
    sig_hex: String,
}

fn sign_fresh_installer() -> SignedInstaller {
    let key = SigningKey::generate(&mut rand::thread_rng());
    let installer = b"GGN-SETUP fake installer payload for the signature test".to_vec();
    let sig_hex = hex::encode(key.sign(&installer).to_bytes());
    SignedInstaller {
        pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
        installer,
        sig_hex,
    }
}

#[test]
fn valid_signature_is_accepted() {
    let s = sign_fresh_installer();
    assert_eq!(
        verify_update_signature(&s.installer, &s.sig_hex, &s.pubkey_hex),
        Ok(())
    );
}

#[test]
fn tampered_installer_is_rejected() {
    let mut s = sign_fresh_installer();
    let last = s.installer.len() - 1;
    s.installer[last] ^= 0xff;
    assert!(
        verify_update_signature(&s.installer, &s.sig_hex, &s.pubkey_hex).is_err(),
        "one changed byte must invalidate the signature"
    );
}

#[test]
fn signature_from_another_key_is_rejected() {
    let s = sign_fresh_installer();
    let other = SigningKey::generate(&mut rand::thread_rng());
    let wrong_key = hex::encode(other.verifying_key().to_bytes());
    assert!(verify_update_signature(&s.installer, &s.sig_hex, &wrong_key).is_err());
}

#[test]
fn hex_signature_with_newlines_is_accepted() {
    let s = sign_fresh_installer();
    let wrapped = format!("{}\r\n{}\n", &s.sig_hex[..64], &s.sig_hex[64..]);
    assert_eq!(
        verify_update_signature(&s.installer, &wrapped, &s.pubkey_hex),
        Ok(())
    );
}

#[test]
fn base64_signature_is_accepted() {
    let s = sign_fresh_installer();
    let raw = hex::decode(&s.sig_hex).unwrap();
    let b64 = base64_encode(&raw);
    assert_eq!(
        verify_update_signature(&s.installer, &b64, &s.pubkey_hex),
        Ok(())
    );
}

#[test]
fn missing_key_fails_closed() {
    let s = sign_fresh_installer();
    assert!(verify_update_signature(&s.installer, &s.sig_hex, "").is_err());
    assert!(verify_update_signature(&s.installer, &s.sig_hex, "   \n").is_err());
}

#[test]
fn malformed_key_or_signature_fails_closed() {
    let s = sign_fresh_installer();
    // 32 bytes of 0xaa is a valid length but not a valid Ed25519 point.
    let not_a_point = "aa".repeat(32);
    assert!(verify_update_signature(&s.installer, &s.sig_hex, &not_a_point).is_err());
    // Empty and truncated signature bodies must not pass.
    assert!(verify_update_signature(&s.installer, "", &s.pubkey_hex).is_err());
    assert!(verify_update_signature(&s.installer, &s.sig_hex[..64], &s.pubkey_hex).is_err());
    // A 64-byte key is a wrong length for Ed25519.
    let long_key = "ab".repeat(64);
    assert!(verify_update_signature(&s.installer, &s.sig_hex, &long_key).is_err());
}

/// Test-local base64 encoder (standard alphabet, padded) so the acceptance
/// case does not depend on a fixture file.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b1 = chunk[0];
        let b2 = chunk.get(1).copied().unwrap_or(0);
        let b3 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b1) << 16) | (u32::from(b2) << 8) | u32::from(b3);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
