//! In-bin fixtures for the packet path.
//!
//! `GhostNode::new` is not usable from a test: it loads (or *generates*) the
//! node identity in the user's data directory and spawns four worker tasks.
//! Everything a test needs is public, so the node is built by literal instead —
//! a fresh in-memory identity, a loopback socket bound to an ephemeral port and
//! a single worker sink that drains and discards.
//!
//! `RxContext` likewise: the real construction site (`daemon::node`) wires in
//! a rotator, a relay, a NAT puncher and a descriptor map because the daemon
//! runs a whole mesh. None of those are needed to ask "what does the ingress do
//! with this datagram?", so they are left `None` here, exactly as
//! `daemon::ratchet`'s live harness leaves them.

use crate::*;
use std::time::Instant as StdInstant;

/// A node with a fresh identity, a real loopback socket and no background work.
pub(crate) async fn ghost_node() -> Arc<GhostNode> {
    node_with_identity(Arc::new(l0_identity::GhostIdentity::generate_fresh())).await
}

pub(crate) async fn node_with_identity(
    identity: Arc<l0_identity::GhostIdentity>,
) -> Arc<GhostNode> {
    let socket = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback socket for the test node"),
    );
    let local_addr = socket
        .local_addr()
        .expect("the loopback socket has a local address")
        .to_string();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    Arc::new(GhostNode {
        identity,
        sessions: Arc::new(SessionTable::new()),
        socket,
        contact_plan: tokio::sync::RwLock::new(ContactPlan::default()),
        created_at: StdInstant::now(),
        local_addr,
        flow_controller: Arc::new(net::FlowController::new(100)),
        stats: Arc::new(net::ThroughputStats::new()),
        running: std::sync::atomic::AtomicBool::new(true),
        workers: vec![tx],
        worker_idx: std::sync::atomic::AtomicUsize::new(0),
        beacon_enabled: std::sync::atomic::AtomicBool::new(false),
        keepalive_interval_secs: std::sync::atomic::AtomicU64::new(120),
    })
}

/// An ingest context for `node`, with `peers` as its address book.
pub(crate) fn rx_ctx(
    node: &Arc<GhostNode>,
    peers: Arc<DashMap<String, SocketAddr>>,
) -> Arc<RxContext> {
    let reputation = Arc::new(PoissonReputationMatrix::new());
    Arc::new(RxContext {
        node: Arc::clone(node),
        peers,
        spool: Arc::new(DashMap::new()),
        pending_hs: Arc::new(DashMap::new()),
        revocation_list: Arc::new(RevocationList::new()),
        reputation: Arc::clone(&reputation),
        vpn: None,
        exit_tunnels: Arc::new(DashMap::new()),
        sessions_rx: Arc::new(DashMap::new()),
        rx_state_map: Arc::new(DashMap::new()),
        connect_acks: Arc::new(DashMap::new()),
        connect_ok_ctrs: Arc::new(DashMap::new()),
        trusted_exits: Arc::new(std::sync::RwLock::new(std::collections::HashSet::new())),
        psk: None,
        tft: Arc::new(TitForTatEnforcer::new(
            node.fingerprint(),
            Arc::clone(&reputation),
        )),
        rotator: None,
        relay_role: None,
        fallback: None,
        dispatcher: Arc::new(net::dispatcher::LocklessDispatcher::new(1, 256)),
        socket: Arc::clone(&node.socket),
        connected: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        nat_puncher: None,
        known_descriptors: None,
    })
}

/// Run `handle_pkt` once, with every optional subsystem absent.
///
/// `handle_pkt` takes twenty-five arguments because the daemon hands it the
/// node's whole state. A test only cares about one or two of them, so this
/// passes empty tables for the rest: nothing is pre-registered, so any session
/// that exists afterwards was created by the handler from unauthenticated
/// input, which is exactly what these tests check for.
pub(crate) async fn run_handle_pkt(node: &Arc<GhostNode>, ctr: u64, data: &[u8]) {
    let peers: DashMap<String, SocketAddr> = DashMap::new();
    let pending_hs: PendingHandshakes = Arc::new(DashMap::new());
    let exit_tunnels: ExitTunnels = Arc::new(DashMap::new());
    let sessions_rx: SessionChannels = Arc::new(DashMap::new());
    let rx_state_map: RxStateMap = Arc::new(DashMap::new());
    let connect_acks: ConnectAcks = Arc::new(DashMap::new());
    let connect_ok_ctrs: ConnectOkCtrs = Arc::new(DashMap::new());
    let trusted_exits: Arc<std::sync::RwLock<std::collections::HashSet<String>>> =
        Arc::new(std::sync::RwLock::new(std::collections::HashSet::new()));
    let src: SocketAddr = "127.0.0.1:41234".parse().expect("test source address");

    handle_pkt(
        Arc::clone(node),
        &peers,
        &pending_hs,
        node.socket.as_ref(),
        ctr,
        data,
        None,
        None,
        &src,
        None,
        None,
        &exit_tunnels,
        &sessions_rx,
        &rx_state_map,
        &connect_acks,
        &connect_ok_ctrs,
        &trusted_exits,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await;
}
