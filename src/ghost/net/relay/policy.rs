use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCapability {
    pub issuer_pk: [u8; 32],
    pub subject: String,
    pub scope: String,
    pub expires_at: u64,
    pub signature: [u8; 64],
}

impl ExitCapability {
    const MAGIC: &'static [u8; 8] = b"EXITAUTH";
    const VERSION: u8 = 1;
    const MAX_SUBJECT: usize = 64;
    const MAX_SCOPE: usize = 192;

    fn signing_bytes(subject: &str, scope: &str, expires_at: u64) -> Option<Vec<u8>> {
        if subject.is_empty()
            || subject.len() > Self::MAX_SUBJECT
            || scope.is_empty()
            || scope.len() > Self::MAX_SCOPE
        {
            return None;
        }
        let mut bytes = Vec::with_capacity(32 + subject.len() + scope.len());
        bytes.extend_from_slice(b"GGN_EXITAUTH_V1");
        bytes.extend_from_slice(&expires_at.to_be_bytes());
        bytes.push(subject.len() as u8);
        bytes.extend_from_slice(subject.as_bytes());
        bytes.extend_from_slice(&(scope.len() as u16).to_be_bytes());
        bytes.extend_from_slice(scope.as_bytes());
        Some(bytes)
    }

    pub fn issue(
        issuer: &GhostIdentity,
        subject: impl Into<String>,
        scope: impl Into<String>,
        expires_at: u64,
    ) -> Option<Self> {
        let subject = subject.into();
        let scope = scope.into();
        let signing = Self::signing_bytes(&subject, &scope, expires_at)?;
        Some(Self {
            issuer_pk: issuer.public_key_bytes(),
            subject,
            scope,
            expires_at,
            signature: issuer.sign(&signing).to_bytes(),
        })
    }

    pub fn verify(&self, now: u64, expected_subject: &str, required_scope: &str) -> bool {
        if now > self.expires_at || self.subject != expected_subject || self.scope != required_scope
        {
            return false;
        }
        let Some(signing) = Self::signing_bytes(&self.subject, &self.scope, self.expires_at) else {
            return false;
        };
        verify_peer_signature(&self.issuer_pk, &signing, &self.signature)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(Self::MAGIC);
        out.push(Self::VERSION);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.push(self.subject.len() as u8);
        out.extend_from_slice(self.subject.as_bytes());
        out.extend_from_slice(&(self.scope.len() as u16).to_be_bytes());
        out.extend_from_slice(self.scope.as_bytes());
        out.extend_from_slice(&self.issuer_pk);
        out.extend_from_slice(&self.signature);
        (self.subject.len() <= Self::MAX_SUBJECT && self.scope.len() <= Self::MAX_SCOPE)
            .then_some(out)
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        let mut at = 9usize;
        if raw.len() < Self::MAGIC.len() + 1 + 8 + 1 + 2 + 32 + 64
            || &raw[..8] != Self::MAGIC
            || raw[8] != Self::VERSION
        {
            return None;
        }
        let expires_at = u64::from_be_bytes(raw[at..at + 8].try_into().ok()?);
        at += 8;
        let subject_len = *raw.get(at)? as usize;
        at += 1;
        if subject_len == 0 || subject_len > Self::MAX_SUBJECT || at + subject_len > raw.len() {
            return None;
        }
        let subject = String::from_utf8(raw[at..at + subject_len].to_vec()).ok()?;
        at += subject_len;
        let scope_len = u16::from_be_bytes(raw.get(at..at + 2)?.try_into().ok()?) as usize;
        at += 2;
        if scope_len == 0 || scope_len > Self::MAX_SCOPE || at + scope_len > raw.len() {
            return None;
        }
        let scope = String::from_utf8(raw[at..at + scope_len].to_vec()).ok()?;
        at += scope_len;
        let issuer_pk: [u8; 32] = raw.get(at..at + 32)?.try_into().ok()?;
        at += 32;
        let signature: [u8; 64] = raw.get(at..at + 64)?.try_into().ok()?;
        if at + 64 != raw.len() {
            return None;
        }
        Some(Self {
            issuer_pk,
            subject,
            scope,
            expires_at,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofOfTransit {
    pub relay_pk: [u8; 32],
    pub payload_hash: [u8; 32],
    pub next_hop: String,
    pub timestamp: u64,
    pub signature: [u8; 64],
}

impl ProofOfTransit {
    pub fn signing_bytes(payload_hash: &[u8; 32], next_hop: &str, timestamp: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(32 + 8 + next_hop.len() + 16);
        b.extend_from_slice(b"GGN_TRANSIT_PROOF_V1");
        b.extend_from_slice(payload_hash);
        b.extend_from_slice(&timestamp.to_be_bytes());
        b.extend_from_slice(next_hop.as_bytes());
        b
    }

    pub fn mint(relay: &GhostIdentity, payload: &[u8], next_hop: &str) -> Self {
        use sha2::{Digest, Sha256};
        let payload_hash: [u8; 32] = Sha256::digest(payload).into();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let msg = Self::signing_bytes(&payload_hash, next_hop, now);
        let signature = relay.sign(&msg).to_bytes();
        Self {
            relay_pk: relay.public_key_bytes(),
            payload_hash,
            next_hop: next_hop.to_string(),
            timestamp: now,
            signature,
        }
    }

    pub fn verify(
        &self,
        expected_payload: &[u8],
        expected_next_hop: &str,
        max_age_secs: u64,
    ) -> bool {
        use sha2::{Digest, Sha256};
        let expected_hash: [u8; 32] = Sha256::digest(expected_payload).into();
        if self.payload_hash != expected_hash || self.next_hop != expected_next_hop {
            return false;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(self.timestamp) > max_age_secs {
            return false;
        }
        let msg = Self::signing_bytes(&self.payload_hash, &self.next_hop, self.timestamp);
        verify_peer_signature(&self.relay_pk, &msg, &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingCapabilityVoucher {
    pub client_pk: [u8; 32],
    pub max_bytes: u64,
    pub expires_at: u64,
    pub voucher_id: u64,
    pub signature: [u8; 64],
}

impl ForwardingCapabilityVoucher {
    pub fn signing_bytes(max_bytes: u64, expires_at: u64, voucher_id: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(32 + 24);
        b.extend_from_slice(b"GGN_CAP_VOUCHER_V1");
        b.extend_from_slice(&max_bytes.to_be_bytes());
        b.extend_from_slice(&expires_at.to_be_bytes());
        b.extend_from_slice(&voucher_id.to_be_bytes());
        b
    }

    pub fn mint(client: &GhostIdentity, max_bytes: u64, expires_at: u64, voucher_id: u64) -> Self {
        let msg = Self::signing_bytes(max_bytes, expires_at, voucher_id);
        let signature = client.sign(&msg).to_bytes();
        Self {
            client_pk: client.public_key_bytes(),
            max_bytes,
            expires_at,
            voucher_id,
            signature,
        }
    }

    pub fn verify(&self, now: u64, requested_bytes: u64) -> bool {
        if now > self.expires_at || requested_bytes > self.max_bytes {
            return false;
        }
        let msg = Self::signing_bytes(self.max_bytes, self.expires_at, self.voucher_id);
        verify_peer_signature(&self.client_pk, &msg, &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindCapabilityToken {
    pub token_id: [u8; 32],
    pub max_bytes: u64,
    pub expires_at: u64,
    pub auth_tag: [u8; 32],
}

impl BlindCapabilityToken {
    pub fn compute_token_id(seed: &[u8], flow_salt: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"GGN_BLIND_TOKEN_ID_V1");
        h.update(seed);
        h.update(flow_salt);
        h.finalize().into()
    }

    pub fn compute_auth_tag(
        auth_key: &[u8; 32],
        token_id: &[u8; 32],
        max_bytes: u64,
        expires_at: u64,
    ) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"GGN_BLIND_CAP_AUTH_V1");
        h.update(auth_key);
        h.update(token_id);
        h.update(max_bytes.to_be_bytes());
        h.update(expires_at.to_be_bytes());
        h.finalize().into()
    }

    pub fn mint(
        auth_key: &[u8; 32],
        seed: &[u8],
        flow_salt: &[u8; 32],
        max_bytes: u64,
        expires_at: u64,
    ) -> Self {
        let token_id = Self::compute_token_id(seed, flow_salt);
        let auth_tag = Self::compute_auth_tag(auth_key, &token_id, max_bytes, expires_at);
        Self {
            token_id,
            max_bytes,
            expires_at,
            auth_tag,
        }
    }

    pub fn verify(&self, auth_key: &[u8; 32], now: u64, requested_bytes: u64) -> bool {
        if now > self.expires_at || requested_bytes > self.max_bytes {
            return false;
        }
        let expected =
            Self::compute_auth_tag(auth_key, &self.token_id, self.max_bytes, self.expires_at);
        subtle::ConstantTimeEq::ct_eq(&self.auth_tag[..], &expected[..]).into()
    }
}

#[derive(Debug, Clone)]
pub struct IdentityAgnosticChannel {
    pub egress_endpoint: SocketAddr,
    pub max_bytes: u64,
    pub forwarded_bytes: u64,
    pub expires_at: u64,
}

#[derive(Debug, Default)]
pub struct IdentityAgnosticRelayTable {
    channels: std::collections::HashMap<[u8; 32], IdentityAgnosticChannel>,
}

impl IdentityAgnosticRelayTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_channel(
        &mut self,
        token: &BlindCapabilityToken,
        auth_key: &[u8; 32],
        egress_endpoint: SocketAddr,
        now: u64,
    ) -> Result<(), &'static str> {
        if !token.verify(auth_key, now, 0) {
            return Err("Invalid blind capability voucher or expired");
        }
        self.channels.insert(
            token.token_id,
            IdentityAgnosticChannel {
                egress_endpoint,
                max_bytes: token.max_bytes,
                forwarded_bytes: 0,
                expires_at: token.expires_at,
            },
        );
        Ok(())
    }

    pub fn forward(
        &mut self,
        token_id: &[u8; 32],
        packet_len: usize,
        now: u64,
    ) -> Result<SocketAddr, &'static str> {
        let chan = self.channels.get_mut(token_id).ok_or("Channel not found")?;
        if now > chan.expires_at {
            return Err("Channel expired");
        }
        let next_total = chan.forwarded_bytes.saturating_add(packet_len as u64);
        if next_total > chan.max_bytes {
            return Err("Quota exceeded");
        }
        chan.forwarded_bytes = next_total;
        Ok(chan.egress_endpoint)
    }

    pub fn audit_dump_memory(&self) -> Vec<u8> {
        let mut dump = Vec::new();
        for (token_id, chan) in &self.channels {
            dump.extend_from_slice(token_id);
            dump.extend_from_slice(&chan.max_bytes.to_be_bytes());
            dump.extend_from_slice(&chan.forwarded_bytes.to_be_bytes());
            dump.extend_from_slice(&chan.expires_at.to_be_bytes());
            dump.extend_from_slice(chan.egress_endpoint.to_string().as_bytes());
        }
        dump
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPolicy {
    rules: Vec<String>,
    allow_any: bool,
}

impl ExitPolicy {
    pub fn from_env() -> Self {
        let raw = std::env::var("GHOST_EXIT_ALLOWLIST").unwrap_or_default();
        let rules: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|rule| !rule.is_empty() && !rule.eq_ignore_ascii_case("any"))
            .map(|rule| rule.to_ascii_lowercase())
            .collect();
        Self {
            allow_any: raw.trim().is_empty()
                || raw
                    .split(',')
                    .any(|rule| rule.trim().eq_ignore_ascii_case("any")),
            rules,
        }
    }

    pub fn new(rules: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let rules: Vec<String> = rules
            .into_iter()
            .map(Into::into)
            .map(|rule| rule.trim().to_ascii_lowercase())
            .filter(|rule| !rule.is_empty())
            .collect();
        Self {
            allow_any: rules.iter().any(|rule| rule == "any"),
            rules,
        }
    }

    pub fn allows(&self, host: &str) -> bool {
        if self.allow_any {
            return true;
        }
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().any(|rule| {
            if let Some(suffix) = rule.strip_prefix("*.") {
                host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
            } else {
                host == rule.as_str()
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnDiversityConstraint {
    pub max_shards_per_asn: usize,
    assigned_asns: Vec<(u8, u32)>,
}

impl Default for AsnDiversityConstraint {
    fn default() -> Self {
        Self {
            max_shards_per_asn: 1, // Strict diversity: each shard must use a distinct ASN
            assigned_asns: Vec::new(),
        }
    }
}

impl AsnDiversityConstraint {
    pub fn new(max_shards_per_asn: usize) -> Self {
        Self {
            max_shards_per_asn: max_shards_per_asn.max(1),
            assigned_asns: Vec::new(),
        }
    }

    pub fn is_asn_permitted(&self, shard_index: u8, candidate_asn: u32) -> bool {
        let count = self
            .assigned_asns
            .iter()
            .filter(|(idx, asn)| *idx != shard_index && *asn == candidate_asn)
            .count();
        count < self.max_shards_per_asn
    }

    pub fn assign_shard_asn(&mut self, shard_index: u8, asn: u32) -> bool {
        if self.is_asn_permitted(shard_index, asn) {
            self.assigned_asns.retain(|(idx, _)| *idx != shard_index);
            self.assigned_asns.push((shard_index, asn));
            true
        } else {
            false
        }
    }

    pub fn is_diverse(&self) -> bool {
        if self.assigned_asns.len() < 2 {
            return false;
        }
        let mut asns = std::collections::HashSet::new();
        for (_, asn) in &self.assigned_asns {
            if !asns.insert(*asn) && self.max_shards_per_asn == 1 {
                return false;
            }
        }
        true
    }
}
