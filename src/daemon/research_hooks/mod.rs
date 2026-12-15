//! Live daemon wiring for the seven Tier 1 modules in `DEV/DORMANT_MODULES.md`.
//!
//! Each submodule owns the daemon-side state for one dormant primitive and has a
//! named hook in the running packet path. Nothing here re-implements a primitive:
//! the research module does the cryptography and this module only decides *when*
//! the daemon calls it and what the result means for traffic.
//!
//! | Primitive | Live hook |
//! |---|---|
//! | [`braid`] | every registered session braids a transition, persisted before it is published; the PDU is gossiped on auth and PEX beats; a fork proof revokes the peer |
//! | [`beacon_wire`] | every PEX beat contributes an entropy share; the threshold output drives the beacon grid epoch |
//! | [`vault`] | DTN bundles are stored as blind dead-drop chunks, erasure-coded and sealed under an erosion epoch |
//! | [`voucher`] | relay forwarding is charged against a presented bandwidth voucher |
//! | [`worlds`] | a bonded link probes its own surviving path subsets with a polysemic world code |
//!
//! The hooks are no-ops when their env toggle is off, except the vault (on by
//! default in a `research` build) and the braid (always on in a `research` build,
//! because it costs one 200-byte PDU per session).

use crate::*;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use vantablack::ghost::net::{
    braid_identity, dead_drop, energy_currency, entropy_beacon, mesh_archive, metabolic, polysemy,
    sharded_compute, sheaf,
};
use vantablack::ghost::v2::erosion;

fn now_secs() -> u64 {
    super::beacon::unix_now_secs() as u64
}

fn short(id: &[u8; 32]) -> String {
    hex::encode(&id[..8])
}

fn toggle(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => v == "1" || v.eq_ignore_ascii_case("true"),
        Err(_) => default,
    }
}

pub(crate) async fn deliver(
    nc: &Arc<GhostNode>,
    sock: &UdpSocket,
    src: &SocketAddr,
    fallback: Option<&Fallback>,
    peer_fp: &str,
    payload: &[u8],
) -> bool {
    let Some(sess) = nc.sessions.get(peer_fp) else {
        return false;
    };
    let ctx = SealCtx::from_session(&sess);
    drop(sess);
    let frame = seal_single(&ctx, payload);
    send_frame_to_peer(nc, sock, src, fallback, peer_fp, frame).await;
    true
}

pub(crate) fn handle_control(from_fp: &str, payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    if braid::handle_pdu(from_fp, payload)
        || beacon_wire::handle_pdu(from_fp, payload)
        || voucher::handle_pdu(from_fp, payload)
        || sheaf_monitor::handle_pdu(from_fp, payload)
        || repair_ledger::handle_pdu(from_fp, payload)
    {
        return Some(Vec::new());
    }
    vault::handle_pdu(from_fp, payload)
}

pub(crate) async fn session_established(
    nc: &Arc<GhostNode>,
    sock: &UdpSocket,
    src: &SocketAddr,
    fallback: Option<&Fallback>,
    peer_fp: &str,
) {
    if let Some(tip) = braid::tip_payload(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &tip).await;
    }
    if let Some(present) = voucher::present_payload(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &present).await;
    }
    let our_fp = nc.fingerprint();
    metabolic_guard::note_peer_pulse(src.ip(), now_secs());
    if let Some(obs) = sheaf_monitor::obs_payload(&our_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &obs).await;
    }
    for queued in vault::take_outbox(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &queued).await;
    }
}

pub(crate) async fn gossip_beat(
    nc: &Arc<GhostNode>,
    sock: &UdpSocket,
    src: &SocketAddr,
    fallback: Option<&Fallback>,
    peer_fp: &str,
) {
    if let Some(tip) = braid::tip_payload(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &tip).await;
    }
    let our_fp = nc.fingerprint();
    metabolic_guard::note_peer_pulse(src.ip(), now_secs());
    let share = beacon_wire::share_payload(&our_fp);
    deliver(nc, sock, src, fallback, peer_fp, &share).await;
    if let Some(obs) = sheaf_monitor::obs_payload(&our_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &obs).await;
    }
    for edge_pdu in sheaf_monitor::edge_gossip_payloads() {
        deliver(nc, sock, src, fallback, peer_fp, &edge_pdu).await;
    }
    if let Some(present) = voucher::present_payload(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &present).await;
    }
    for queued in vault::take_outbox(peer_fp) {
        deliver(nc, sock, src, fallback, peer_fp, &queued).await;
    }
}

pub(crate) fn status_json(active_sessions: usize) -> serde_json::Value {
    let (grid_epoch, grid_cycle, rounds_frozen) = beacon_wire::snapshot();
    let (tracked, revoked) = braid::stats();
    serde_json::json!({
        "entropy_beacon": {
            "threshold": beacon_wire::THRESHOLD,
            "participants": active_sessions,
            "peers_per_round": active_sessions / beacon_wire::THRESHOLD,
            "grid_epoch": grid_epoch,
            "grid_cycle": grid_cycle,
            "rounds_frozen": rounds_frozen,
        },
        "braid": {
            "tracked_peers": tracked,
            "revoked_peers": revoked,
            "quarantined_peers": braid::quarantined_count(),
        },
        "vault": vault::status(),
        "voucher": voucher::stats(),
        "sheaf": sheaf_monitor::status(),
        "metabolic": metabolic_guard::status(),
        "energy_currency": repair_ledger::status(),
        "sharded_compute": compute_offload::status(),
    })
}

pub(crate) mod beacon_wire;
pub(crate) mod braid;
pub(crate) mod compute_offload;
pub(crate) mod metabolic_guard;
pub(crate) mod repair_ledger;
pub(crate) mod sheaf_monitor;
pub(crate) mod vault;
pub(crate) mod voucher;
pub(crate) mod worlds;

#[cfg(test)]
mod tests;
