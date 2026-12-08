//! Unreliable Multi-Hop VPN Relay (`GHOP1` / `GRET1`).
//!
//! Enables real multi-hop VPN paths (`Phone -> Laptop -> PC -> Exit Hub`)
//! without sacrificing end-to-end cryptography and without TCP-over-TCP
//! meltdown:
//!
//! - Every link between adjacent hops rides its own PQ-hybrid GTF session
//!   (`X25519 + ML-KEM` + `XChaCha20-Poly1305`).
//! - The inner `GVPN1` datagram remains end-to-end encrypted between client
//!   and exit hub; intermediate relays never see the inner IP packet.
//! - Forwarding is strictly unreliable (no `AckEngine`, no `RxState`, no
//!   retransmit) so inner TCP owns congestion control and recovery.
//! - Return-path state is a bounded LRU table (`MAX_VPN_CIRCUITS = 1024`,
//!   `CIRCUIT_TTL = 120s`).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use std::sync::OnceLock;

pub const VPN_HOP_MAGIC: &[u8; 5] = b"GHOP1";
pub const VPN_RET_MAGIC: &[u8; 5] = b"GRET1";
pub const MAX_VPN_HOPS: usize = 4;
pub const MAX_VPN_CIRCUITS: usize = 1024;
pub const CIRCUIT_TTL: Duration = Duration::from_secs(120);

/// Build a forward multi-hop VPN envelope (`GHOP1`) carrying an opaque
/// end-to-end sealed `GVPN1` payload across `hops` (ordered: next hop first,
/// exit hub last).
///
/// Wire format:
/// `[GHOP1: 5][circuit_id: 8 BE][hop_count: 1][hops: hop_count * (ipv4: 4 + port: 2 BE)][payload]`
pub fn build_hop_envelope(
    circuit_id: u64,
    hops: &[SocketAddrV4],
    inner_payload: &[u8],
) -> Option<Vec<u8>> {
    if hops.len() > MAX_VPN_HOPS || inner_payload.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(5 + 8 + 1 + hops.len() * 6 + inner_payload.len());
    out.extend_from_slice(VPN_HOP_MAGIC);
    out.extend_from_slice(&circuit_id.to_be_bytes());
    out.push(hops.len() as u8);
    for h in hops {
        out.extend_from_slice(&h.ip().octets());
        out.extend_from_slice(&h.port().to_be_bytes());
    }
    out.extend_from_slice(inner_payload);
    Some(out)
}

/// Build a return-path multi-hop VPN envelope (`GRET1`).
///
/// Wire format:
/// `[GRET1: 5][circuit_id: 8 BE][inner_payload]`
pub fn build_return_envelope(circuit_id: u64, inner_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 8 + inner_payload.len());
    out.extend_from_slice(VPN_RET_MAGIC);
    out.extend_from_slice(&circuit_id.to_be_bytes());
    out.extend_from_slice(inner_payload);
    out
}

/// Build an end-to-end multi-hop VPN envelope (`GHOP1`) carrying the exit
/// session's 4-byte `client_session_hash` followed by the `GVPN1` payload so
/// the exit hub can look up the client's E2E session key even when forwarded
/// through intermediate relays.
pub fn build_e2e_hop_envelope(
    circuit_id: u64,
    hops: &[SocketAddrV4],
    client_session_hash: [u8; 4],
    gvpn_payload: &[u8],
) -> Option<Vec<u8>> {
    if gvpn_payload.is_empty() {
        return None;
    }
    let mut inner = Vec::with_capacity(4 + gvpn_payload.len());
    inner.extend_from_slice(&client_session_hash);
    inner.extend_from_slice(gvpn_payload);
    build_hop_envelope(circuit_id, hops, &inner)
}

/// Split an E2E `DeliverExit` payload into `(client_session_hash, gvpn_payload)`.
pub fn split_e2e_inner(inner_payload: &[u8]) -> Option<([u8; 4], &[u8])> {
    if inner_payload.len() <= 9 {
        return None;
    }
    let rest = &inner_payload[4..];
    if rest.starts_with(super::hub::VPN_PAYLOAD_MAGIC)
        || rest.starts_with(super::hub::VPN_PAYLOAD_V2_MAGIC)
    {
        let sh: [u8; 4] = inner_payload[..4].try_into().ok()?;
        Some((sh, rest))
    } else {
        None
    }
}

/// Parsed `GHOP1` step.
#[derive(Debug, PartialEq, Eq)]
pub enum HopAction<'a> {
    /// Forward `next_envelope` to `next_hop` (either another relay or the exit hub).
    Forward {
        circuit_id: u64,
        next_hop: SocketAddr,
        remaining_hops: usize,
        next_envelope: Vec<u8>,
    },
    /// This node is the final exit hub (`hop_count == 0`); deliver `inner_payload`
    /// to `VpnHub` and tag return traffic with `circuit_id`.
    DeliverExit {
        circuit_id: u64,
        inner_payload: &'a [u8],
    },
}

/// Parse a `GHOP1` frame (with `VPN_HOP_MAGIC` prefix intact) and peel off
/// one hop if `hop_count > 0`.
pub fn peel_hop_envelope(frame: &[u8]) -> Option<HopAction<'_>> {
    if frame.len() < 14 || &frame[..5] != VPN_HOP_MAGIC {
        return None;
    }
    let circuit_id = u64::from_be_bytes(frame[5..13].try_into().ok()?);
    let hop_count = frame[13] as usize;
    if hop_count > MAX_VPN_HOPS {
        return None;
    }
    let hops_end = 14 + hop_count * 6;
    if frame.len() <= hops_end {
        return None;
    }
    let inner_payload = &frame[hops_end..];
    if hop_count == 0 {
        return Some(HopAction::DeliverExit {
            circuit_id,
            inner_payload,
        });
    }
    let ip = Ipv4Addr::new(frame[14], frame[15], frame[16], frame[17]);
    let port = u16::from_be_bytes([frame[18], frame[19]]);
    let next_hop = SocketAddr::V4(SocketAddrV4::new(ip, port));

    let remaining = hop_count - 1;
    let mut next_envelope = Vec::with_capacity(14 + remaining * 6 + inner_payload.len());
    next_envelope.extend_from_slice(VPN_HOP_MAGIC);
    next_envelope.extend_from_slice(&circuit_id.to_be_bytes());
    next_envelope.push(remaining as u8);
    next_envelope.extend_from_slice(&frame[20..hops_end]);
    next_envelope.extend_from_slice(inner_payload);

    Some(HopAction::Forward {
        circuit_id,
        next_hop,
        remaining_hops: remaining,
        next_envelope,
    })
}

/// Parse a `GRET1` frame (with `VPN_RET_MAGIC` prefix intact).
pub fn parse_return_envelope(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() <= 13 || &frame[..5] != VPN_RET_MAGIC {
        return None;
    }
    let circuit_id = u64::from_be_bytes(frame[5..13].try_into().ok()?);
    Some((circuit_id, &frame[13..]))
}

#[derive(Clone, Debug)]
pub struct ReturnRoute {
    pub prev_fp: String,
    pub prev_addr: SocketAddr,
    pub last_seen: Instant,
}

/// Bounded return-path table for intermediate VPN relay nodes and exit hubs.
pub struct VpnRelayTable {
    circuits: Mutex<HashMap<u64, ReturnRoute>>,
    exit_clients: Mutex<HashMap<String, (u64, String, SocketAddr, Instant)>>,
    fwd_packets: AtomicU64,
    ret_packets: AtomicU64,
}

static GLOBAL_RELAY_TABLE: OnceLock<VpnRelayTable> = OnceLock::new();

pub fn global_relay_table() -> &'static VpnRelayTable {
    GLOBAL_RELAY_TABLE.get_or_init(VpnRelayTable::new)
}

impl Default for VpnRelayTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnRelayTable {
    pub fn new() -> Self {
        Self {
            circuits: Mutex::new(HashMap::new()),
            exit_clients: Mutex::new(HashMap::new()),
            fwd_packets: AtomicU64::new(0),
            ret_packets: AtomicU64::new(0),
        }
    }

    pub fn record_exit_client(
        &self,
        client_fp: &str,
        circuit_id: u64,
        relay_fp: String,
        relay_addr: SocketAddr,
    ) {
        let now = Instant::now();
        let mut map = self.exit_clients.lock();
        if map.len() >= MAX_VPN_CIRCUITS && !map.contains_key(client_fp) {
            map.retain(|_, v| now.duration_since(v.3) < CIRCUIT_TTL);
        }
        map.insert(
            client_fp.to_string(),
            (circuit_id, relay_fp, relay_addr, now),
        );
    }

    pub fn lookup_exit_client(&self, client_fp: &str) -> Option<(u64, String, SocketAddr)> {
        let now = Instant::now();
        let mut map = self.exit_clients.lock();
        let entry = map.get(client_fp)?;
        if now.duration_since(entry.3) >= CIRCUIT_TTL {
            map.remove(client_fp);
            return None;
        }
        Some((entry.0, entry.1.clone(), entry.2))
    }

    /// Record or refresh the upstream return leg for `circuit_id`.
    /// Returns `true` if this is a newly created circuit entry.
    pub fn record_forward(&self, circuit_id: u64, prev_fp: String, prev_addr: SocketAddr) -> bool {
        self.fwd_packets.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut map = self.circuits.lock();
        if let Some(entry) = map.get_mut(&circuit_id) {
            entry.prev_fp = prev_fp;
            entry.prev_addr = prev_addr;
            entry.last_seen = now;
            return false;
        }
        if map.len() >= MAX_VPN_CIRCUITS {
            // Evict expired entries first, then oldest entry if still full.
            map.retain(|_, v| now.duration_since(v.last_seen) < CIRCUIT_TTL);
            if map.len() >= MAX_VPN_CIRCUITS {
                if let Some((&oldest_id, _)) = map.iter().min_by_key(|(_, v)| v.last_seen) {
                    map.remove(&oldest_id);
                }
            }
        }
        map.insert(
            circuit_id,
            ReturnRoute {
                prev_fp,
                prev_addr,
                last_seen: now,
            },
        );
        true
    }

    /// Resolve the upstream peer for a `GRET1` return packet.
    pub fn lookup_return(&self, circuit_id: u64) -> Option<(String, SocketAddr)> {
        let now = Instant::now();
        let mut map = self.circuits.lock();
        let entry = map.get_mut(&circuit_id)?;
        if now.duration_since(entry.last_seen) >= CIRCUIT_TTL {
            map.remove(&circuit_id);
            return None;
        }
        entry.last_seen = now;
        self.ret_packets.fetch_add(1, Ordering::Relaxed);
        Some((entry.prev_fp.clone(), entry.prev_addr))
    }

    pub fn stats(&self) -> (usize, u64, u64) {
        (
            self.circuits.lock().len(),
            self.fwd_packets.load(Ordering::Relaxed),
            self.ret_packets.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_hop_chain_peels_to_exit_and_returns() {
        // Phone -> Laptop (10.0.0.2:443) -> PC (10.0.0.3:443) -> Exit (94.237.84.133:443)
        let laptop = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443);
        let pc = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 443);
        let exit = SocketAddrV4::new(Ipv4Addr::new(94, 237, 84, 133), 443);
        let inner = b"GVPN1_opaque_e2e_sealed_bytes";

        // Client builds envelope with remaining hops after the first hop (Laptop): [PC, Exit]
        let env1 = build_hop_envelope(0x1122_3344_5566_7788, &[pc, exit], inner).unwrap();

        // Hop 1 (Laptop) peels PC as next hop
        let laptop_tbl = VpnRelayTable::new();
        let env2 = match peel_hop_envelope(&env1).unwrap() {
            HopAction::Forward {
                circuit_id,
                next_hop,
                remaining_hops,
                next_envelope,
            } => {
                assert_eq!(circuit_id, 0x1122_3344_5566_7788);
                assert_eq!(next_hop, SocketAddr::V4(pc));
                assert_eq!(remaining_hops, 1);
                assert!(laptop_tbl.record_forward(
                    circuit_id,
                    "phone-fp".into(),
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 55225)),
                ));
                next_envelope
            }
            _ => panic!("expected Forward at Laptop"),
        };

        // Hop 2 (PC) peels Exit as next hop
        let pc_tbl = VpnRelayTable::new();
        let env3 = match peel_hop_envelope(&env2).unwrap() {
            HopAction::Forward {
                circuit_id,
                next_hop,
                remaining_hops,
                next_envelope,
            } => {
                assert_eq!(next_hop, SocketAddr::V4(exit));
                assert_eq!(remaining_hops, 0);
                assert!(pc_tbl.record_forward(
                    circuit_id,
                    "laptop-fp".into(),
                    SocketAddr::V4(laptop)
                ));
                next_envelope
            }
            _ => panic!("expected Forward at PC"),
        };

        // Hop 3 (Exit) delivers opaque inner payload to VpnHub
        match peel_hop_envelope(&env3).unwrap() {
            HopAction::DeliverExit {
                circuit_id,
                inner_payload,
            } => {
                assert_eq!(circuit_id, 0x1122_3344_5566_7788);
                assert_eq!(inner_payload, inner);
            }
            _ => panic!("expected DeliverExit at Exit"),
        }

        // Return leg: Exit -> PC -> Laptop -> Phone
        let ret = build_return_envelope(0x1122_3344_5566_7788, b"GVPN1_reply");
        let (cid, payload) = parse_return_envelope(&ret).unwrap();
        assert_eq!(payload, b"GVPN1_reply");
        assert_eq!(pc_tbl.lookup_return(cid).unwrap().0, "laptop-fp");
        assert_eq!(laptop_tbl.lookup_return(cid).unwrap().0, "phone-fp");
    }

    #[test]
    fn relay_table_enforces_hard_circuit_cap() {
        let tbl = VpnRelayTable::new();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        for id in 0..(MAX_VPN_CIRCUITS as u64 + 25) {
            tbl.record_forward(id, format!("fp-{id}"), addr);
        }
        let (active, fwd, _) = tbl.stats();
        assert!(active <= MAX_VPN_CIRCUITS);
        assert_eq!(fwd, MAX_VPN_CIRCUITS as u64 + 25);
    }
}
