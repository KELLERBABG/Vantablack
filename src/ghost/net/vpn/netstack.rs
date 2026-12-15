//! Hub-side userspace TCP stack (smoltcp) — the L4 endpoint for the VPN.
//!
//! Full-cone 5-tuple NAT in front of smoltcp, driven by ONE synchronous
//! thread (smoltcp's native model — no async interplay, no locks around
//! smoltcp state):
//!
//! ```text
//! phone packet:  src 10.66.0.x:p  dst 192.168.1.T:q     (raw IP via mesh)
//!      │ NAT ingress: tuple (C,p,T,q) → local port L
//!      ▼
//!                src 10.200.0.2:p  dst 10.200.0.1:L
//!      │ smoltcp socket (listening on L since SYN)
//!      ▼
//!      ESTABLISHED → proxy thread: std::net::TcpStream → 192.168.1.T:q
//!      │ bounded sync_channels both directions
//!      ▼
//! reply packet:  src 192.168.1.T:q  dst 10.66.0.x:p     (reverse-NAT)
//! ```
//!
//! UDP does NOT traverse this stack (UdpFlowTable handles it with real OS
//! sockets). ICMP echo to the hub is answered by the mesh layer.
//!
//! Invariants (PROTOTYPE.md rule 4 + audit round 3):
//! - Interface+SocketSet live in ONE thread.
//! - LAN readers pause at TX headroom < 25 %, resume > 75 %. Signalling is
//!   STATE-based (Condvar around the headroom value) — a reader that starts
//!   late always sees current truth, never a missed edge.
//! - The driver sleeps until `iface.poll_delay()`, capped at `POLL_CAP_MS`,
//!   and is woken by an edge ([`Wake`]) the moment a packet is fed or the
//!   node shuts down — there is no 1 ms polling loop in the packet path.
//! - A LAN reader blocked on a full `lan_in_tx` waits on [`Wake`], which the
//!   driver notifies as soon as it drains a chunk from that queue.
//! - Teardown wakes everything (done-flag Condvar).
//! - Every channel bounded (sync_channel). SocketSet fixed-size:
//!   SYN overflow → SYN dropped → client TCP retries (L4 backpressure).
//! - No unbounded_channel anywhere in the data path.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use super::OVERLAY_MSS;
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::wire::{IpAddress, IpCidr};

pub const HUB_ADDR: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
pub const NETSTACK_ADDR: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
pub const NAT_ADDR: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

/// C3: the IPv6 side of the same overlay. The Android TUN is given
/// `fd00:66::2/64` and the route `fd00:66::/64`, so a v6 packet addressed to
/// the hub reaches this stack instead of leaking around the tunnel.
pub const OVERLAY_V6_PREFIX: u16 = 0xfd00;
pub const HUB_ADDR_V6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 1);
pub const NETSTACK_ADDR_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0x0200, 0x0001);
/// C3: the v6 twin of [`NAT_ADDR`], the source address the NAT rewrites a v6
/// client packet to before smoltcp sees it.
pub const NAT_ADDR_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0x0200, 0x0002);

const LOCAL_PORT_END: u16 = 40000;

const MAX_TCP_SOCKETS: usize = 512;
// 1 MiB per direction is the ~152-Mbps bandwidth-delay product at the 54 ms
// Frankfurt round trip. 512 KiB capped every flow at ~76 Mbps — below the
// measured 75 Mbps 5G uplink, so the socket rings throttled real bulk
// transfers instead of the wire. Memory stays bounded: 512 sockets x 2 x 1 MiB
// is a hard ceiling, and a flow only gets the rings once it is created.
const SOCK_BUF: usize = 1024 * 1024;
const RX_QUEUE: usize = 2048;
const TX_QUEUE: usize = 2048;
const FLOW_QUEUE: usize = 512;
const S2C_PENDING_CAP: usize = 512;
const PAUSE_AT: f64 = 0.25;
const RESUME_AT: f64 = 0.75;
// The driver is edge-woken on every fed packet and on shutdown, so this only
// bounds how long a purely timer-driven poll (retransmit / delayed ACK) can
// wait. It used to be 2 ms with a 1 ms sleep loop underneath, which burned a
// core's worth of wakeups per second for latency the event already provides.
const POLL_CAP_MS: u64 = 50;
// Safety net for the channel-space event: if the driver never drains (stuck
// underneath), the reader re-checks instead of sleeping forever.
const SPACE_WAIT: Duration = Duration::from_millis(250);
const FLOW_IDLE: Duration = Duration::from_secs(300);

pub struct Headroom {
    v: Mutex<f64>,
    cv: Condvar,
}

impl Headroom {
    pub fn new(h: f64) -> Self {
        Self {
            v: Mutex::new(h),
            cv: Condvar::new(),
        }
    }
    pub fn set(&self, h: f64) {
        *self.v.lock() = h;
        self.cv.notify_all();
    }
    pub fn get(&self) -> f64 {
        *self.v.lock()
    }
    pub fn wait_resume(&self, min: f64, done: &Done) {
        let mut g = self.v.lock();
        while *g < min && !done.is_set() {
            self.cv.wait_for(&mut g, WAKE_LATENCY);
        }
    }
}

const WAKE_LATENCY: std::time::Duration = std::time::Duration::from_millis(10);

/// Edge-triggered wakeup for the single synchronous driver thread.
///
/// The driver has to sleep when smoltcp has nothing to do, but it must not
/// poll: every packet fed from the mesh, every drained chunk and every
/// shutdown notifies this edge, so the `Condvar` wait returns immediately
/// instead of after a fixed sleep. The flag is sticky (notify before wait is
/// never lost), which is what makes this safe without a generation counter.
pub struct Wake {
    pending: Mutex<bool>,
    cv: Condvar,
}

impl Default for Wake {
    fn default() -> Self {
        Self::new()
    }
}

impl Wake {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub fn notify(&self) {
        *self.pending.lock() = true;
        self.cv.notify_all();
    }

    /// Waits up to `max` for a notify or for teardown; `true` when woken by a
    /// notify (the flag is consumed), `false` on timeout or shutdown.
    pub fn wait(&self, max: Duration, done: &Done) -> bool {
        let mut g = self.pending.lock();
        if *g {
            *g = false;
            return true;
        }
        let deadline = Instant::now() + max;
        loop {
            if done.is_set() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            if self.cv.wait_for(&mut g, deadline - now).timed_out() && !*g {
                return false;
            }
            if *g {
                *g = false;
                return true;
            }
        }
    }
}

pub struct Done {
    v: Mutex<bool>,
    cv: Condvar,
}

impl Default for Done {
    fn default() -> Self {
        Self::new()
    }
}

impl Done {
    pub fn new() -> Self {
        Self {
            v: Mutex::new(false),
            cv: Condvar::new(),
        }
    }
    pub fn set(&self) {
        *self.v.lock() = true;
        self.cv.notify_all();
    }
    pub fn is_set(&self) -> bool {
        *self.v.lock()
    }
    pub fn wait(&self) {
        let mut g = self.v.lock();
        while !*g {
            self.cv.wait(&mut g);
        }
    }
}

#[derive(Debug)]
pub enum NetstackError {
    QueueFull,
    Stopped,
}

#[derive(Debug, Clone, Default)]
pub struct NetstackStats {
    pub tcp_flows: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub refused_syns: u64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
}

#[derive(Default)]
struct DriverStats {
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    refused_syns: AtomicU64,
    tcp_flows: AtomicU64,
    bytes_c2s: AtomicU64,
    bytes_s2c: AtomicU64,
}

pub struct Netstack {
    rx_tx: mpsc::SyncSender<Vec<u8>>,
    out_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    stats: Arc<DriverStats>,
    stop: Arc<Done>,
    wake: Arc<Wake>,
    join: std::thread::JoinHandle<()>,
}

impl Netstack {
    pub fn start() -> Self {
        Self::start_with_rotator(None)
    }

    pub fn start_with_rotator(
        rotator: Option<Arc<crate::ghost::net::mesh::ExitIpRotator>>,
    ) -> Self {
        let (rx_tx, rx_q) = mpsc::sync_channel::<Vec<u8>>(RX_QUEUE);
        let (tx_q, out_rx) = mpsc::sync_channel::<Vec<u8>>(TX_QUEUE);
        let stats = Arc::new(DriverStats::default());
        let stop = Arc::new(Done::new());
        let wake = Arc::new(Wake::new());
        let join = std::thread::Builder::new()
            .name("ggn-netstack".into())
            .spawn({
                let stats = Arc::clone(&stats);
                let stop = Arc::clone(&stop);
                let wake = Arc::clone(&wake);
                move || driver_loop(rx_q, tx_q, stats, stop, wake, rotator)
            })
            .expect("spawn netstack thread");
        Self {
            rx_tx,
            out_rx: Mutex::new(out_rx),
            stats,
            stop,
            wake,
            join,
        }
    }

    pub fn try_feed(&self, packet: Vec<u8>) -> Result<(), NetstackError> {
        if self.stop.is_set() {
            return Err(NetstackError::Stopped);
        }
        match self.rx_tx.try_send(packet) {
            Ok(()) => {
                self.stats.packets_in.fetch_add(1, Ordering::Relaxed);
                // Edge, not a poll: the driver may be asleep until its next
                // timer, and this packet must not wait for it.
                self.wake.notify();
                Ok(())
            }
            Err(mpsc::TrySendError::Full(_)) => Err(NetstackError::QueueFull),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(NetstackError::Stopped),
        }
    }

    pub fn poll_outgoing(&self) -> Option<Vec<u8>> {
        self.out_rx.lock().try_recv().ok()
    }

    pub fn stats(&self) -> NetstackStats {
        NetstackStats {
            tcp_flows: self.stats.tcp_flows.load(Ordering::Relaxed),
            packets_in: self.stats.packets_in.load(Ordering::Relaxed),
            packets_out: self.stats.packets_out.load(Ordering::Relaxed),
            refused_syns: self.stats.refused_syns.load(Ordering::Relaxed),
            bytes_c2s: self.stats.bytes_c2s.load(Ordering::Relaxed),
            bytes_s2c: self.stats.bytes_s2c.load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(self) {
        self.stop.set();
        self.wake.notify();
        let _ = self.join.join();
    }
}

/// One NAT tuple. C3: both families share the map and the local port pool, so a
/// v6 flow cannot collide with a v4 flow on the same port number.
type Tuple = (IpAddr, u16, IpAddr, u16);

struct Flow {
    handle: SocketHandle,
    tuple: Tuple,
    lan_in_rx: mpsc::Receiver<Vec<u8>>,
    lan_in_tx: mpsc::SyncSender<Vec<u8>>,
    stack_out_tx: mpsc::SyncSender<Vec<u8>>,
    stack_out_rx: Option<mpsc::Receiver<Vec<u8>>>,
    headroom: Arc<Headroom>,
    space: Arc<Wake>,
    done: Arc<Done>,
    spawned: bool,
    paused: bool,
    last_activity: Instant,
    bytes_c2s: u64,
    bytes_s2c: u64,
    c2s_pending: VecDeque<Vec<u8>>,
    s2c_pending: VecDeque<Vec<u8>>,
}

fn driver_loop(
    rx_q: mpsc::Receiver<Vec<u8>>,
    tx_q: mpsc::SyncSender<Vec<u8>>,
    stats: Arc<DriverStats>,
    stop: Arc<Done>,
    wake: Arc<Wake>,
    rotator: Option<Arc<crate::ghost::net::mesh::ExitIpRotator>>,
) {
    let reverse: Arc<Mutex<HashMap<u16, Tuple>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut device = VirtualDevice::new(Arc::clone(&reverse));
    device.attach_tx(tx_q.clone());
    let mut iface = smoltcp::iface::Interface::new(
        smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
        &mut device,
        smoltcp::time::Instant::from_millis(0),
    );
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(NETSTACK_ADDR), 30));
        // C3: a v6 address on the overlay interface, so smoltcp owns the v6
        // packets it is fed instead of rejecting them as foreign.
        let _ = a.push(IpCidr::new(IpAddress::Ipv6(NETSTACK_ADDR_V6), 64));
    });
    let mut sockets: SocketSet<'static> = SocketSet::new(Vec::new());

    let mut nat: HashMap<Tuple, u16> = HashMap::new();
    let mut flows: HashMap<u16, Flow> = HashMap::new();
    let mut next_port: u16 = 20000;
    let start_instant = Instant::now();
    let mut rx_buf = vec![0u8; 65536];

    while !stop.is_set() {
        let mut had_work = false;
        while let Ok(pkt) = rx_q.try_recv() {
            had_work = true;
            let ingress = if pkt.first().map(|b| b >> 4) == Some(6) {
                nat_ingress_v6(&pkt, &mut next_port, &mut nat)
            } else {
                nat_ingress(&pkt, &mut next_port, &mut nat)
            };
            let Some((rewritten, tuple, is_syn, local_port)) = ingress else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(local_port) {
                if !is_syn {
                    continue; // mid-flow packet for an unknown tuple
                }
                if sockets.iter().count() >= MAX_TCP_SOCKETS {
                    stats.refused_syns.fetch_add(1, Ordering::Relaxed);
                    continue; // SYN dropped → client TCP retries
                }
                let Some(h) = make_listen_socket(&mut sockets, local_port, tuple.0.is_ipv6())
                else {
                    continue;
                };
                let (lan_in_tx, lan_in_rx) = mpsc::sync_channel::<Vec<u8>>(FLOW_QUEUE);
                let (stack_out_tx, stack_out_rx) = mpsc::sync_channel::<Vec<u8>>(FLOW_QUEUE);
                let headroom = Arc::new(Headroom::new(1.0));
                let space = Arc::new(Wake::new());
                let done = Arc::new(Done::new());
                entry.insert(Flow {
                    handle: h,
                    tuple,
                    lan_in_rx,
                    lan_in_tx,
                    stack_out_tx,
                    stack_out_rx: Some(stack_out_rx),
                    headroom: Arc::clone(&headroom),
                    space: Arc::clone(&space),
                    done: Arc::clone(&done),
                    spawned: false,
                    paused: false,
                    last_activity: Instant::now(),
                    bytes_c2s: 0,
                    bytes_s2c: 0,
                    c2s_pending: VecDeque::new(),
                    s2c_pending: VecDeque::new(),
                });
                reverse.lock().insert(local_port, tuple);
                stats.tcp_flows.store(flows.len() as u64, Ordering::Relaxed);
            }
            device.rx_push(rewritten);
        }

        let ports: Vec<u16> = flows.keys().copied().collect();
        for local_port in ports {
            let Some(f) = flows.get_mut(&local_port) else {
                continue;
            };
            let sock = sockets.get_mut::<tcp::Socket>(f.handle);

            if !f.spawned && sock.state() == tcp::State::Established {
                f.spawned = true;
                if let Some(rx) = f.stack_out_rx.take() {
                    spawn_proxy(
                        f.tuple,
                        f.lan_in_tx.clone(),
                        rx,
                        Arc::clone(&f.headroom),
                        Arc::clone(&f.space),
                        Arc::clone(&f.done),
                        rotator.clone(),
                    );
                }
            }

            let mut lan_drained = false;
            while sock.can_send() {
                let data = if let Some(front) = f.c2s_pending.pop_front() {
                    front
                } else {
                    match f.lan_in_rx.try_recv() {
                        Ok(data) => {
                            lan_drained = true;
                            data
                        }
                        Err(_) => break,
                    }
                };
                had_work = true;
                let n = sock.send_slice(&data).unwrap_or(0);
                f.bytes_c2s = f.bytes_c2s.saturating_add(n as u64);
                f.last_activity = Instant::now();
                if n < data.len() {
                    f.c2s_pending.push_back(data[n..].to_vec());
                    break; // ring full — window throttles the phone
                }
            }
            if lan_drained {
                // A LAN reader parked on a full `lan_in_tx` waits for this
                // edge instead of retrying every millisecond.
                f.space.notify();
            }

            let cap = sock.send_capacity() as f64;
            if cap > 0.0 {
                let headroom = 1.0 - (sock.send_queue() as f64 / cap);
                if !f.paused && headroom < PAUSE_AT {
                    f.paused = true;
                } else if f.paused && headroom > RESUME_AT {
                    f.paused = false;
                }
                f.headroom.set(headroom);
            }

            loop {
                if f.s2c_pending.len() >= S2C_PENDING_CAP {
                    break; // proxy backed up: stop draining the ring — its
                }
                let chunk = if let Some(front) = f.s2c_pending.pop_front() {
                    front
                } else {
                    match sock.recv_slice(&mut rx_buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            had_work = true;
                            f.bytes_s2c = f.bytes_s2c.saturating_add(n as u64);
                            f.last_activity = Instant::now();
                            rx_buf[..n].to_vec()
                        }
                    }
                };
                match f.stack_out_tx.try_send(chunk) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(c)) => {
                        f.s2c_pending.push_back(c);
                        break;
                    }
                    Err(mpsc::TrySendError::Disconnected(c)) => {
                        drop(c);
                        f.done.set();
                        break;
                    }
                }
            }

            let st = sock.state();
            if st == tcp::State::Closed || st == tcp::State::TimeWait {
                f.done.set();
            }
        }

        let dead: Vec<u16> = flows
            .iter()
            .filter(|(_, f)| f.done.is_set() && f.last_activity.elapsed() > Duration::from_secs(2))
            .map(|(local_port, _)| *local_port)
            .collect();
        for local_port in dead {
            if let Some(f) = flows.remove(&local_port) {
                sockets.remove(f.handle);
                nat.remove(&f.tuple);
                reverse.lock().remove(&local_port);
                stats.bytes_c2s.fetch_add(f.bytes_c2s, Ordering::Relaxed);
                stats.bytes_s2c.fetch_add(f.bytes_s2c, Ordering::Relaxed);
            }
        }
        flows.retain(|local_port, f| {
            if f.last_activity.elapsed() > FLOW_IDLE {
                stats.bytes_c2s.fetch_add(f.bytes_c2s, Ordering::Relaxed);
                stats.bytes_s2c.fetch_add(f.bytes_s2c, Ordering::Relaxed);
                sockets.remove(f.handle);
                nat.remove(&f.tuple);
                reverse.lock().remove(local_port);
                f.done.set();
                return false;
            }
            true
        });
        stats.tcp_flows.store(flows.len() as u64, Ordering::Relaxed);

        let t_ms = start_instant.elapsed().as_millis() as i64;
        let ts = smoltcp::time::Instant::from_millis(t_ms);
        let prev_tx = device.tx_count.load(Ordering::Relaxed);
        iface.poll(ts, &mut device, &mut sockets);
        let now_tx = device.tx_count.load(Ordering::Relaxed);
        if now_tx > prev_tx {
            had_work = true;
        }
        stats.packets_out.store(now_tx, Ordering::Relaxed);

        let delay = iface.poll_delay(ts, &sockets);
        let sleep_for = match delay {
            Some(d) if d.total_millis() == 0 => Duration::ZERO,
            Some(d) => {
                Duration::from_millis(d.total_millis()).min(Duration::from_millis(POLL_CAP_MS))
            }
            None => Duration::from_millis(POLL_CAP_MS),
        };
        if sleep_for.is_zero() || had_work {
            std::thread::yield_now();
        } else {
            // Sleep until the timer is due or a packet arrives — whichever is
            // first. No 1 ms polling: an idle tunnel is actually idle.
            let _ = wake.wait(sleep_for, &stop);
        }
    }
}

fn make_listen_socket(
    sockets: &mut SocketSet<'static>,
    local_port: u16,
    ipv6: bool,
) -> Option<SocketHandle> {
    let rx_buf = vec![0u8; SOCK_BUF];
    let tx_buf = vec![0u8; SOCK_BUF];
    let mut sock = tcp::Socket::new(
        tcp::SocketBuffer::new(rx_buf),
        tcp::SocketBuffer::new(tx_buf),
    );
    // C3: a v6 flow listens on its own stack address, so a v4 and a v6 socket
    // may carry the same local port without shadowing each other.
    if ipv6 {
        sock.listen(std::net::SocketAddrV6::new(
            NETSTACK_ADDR_V6,
            local_port,
            0,
            0,
        ))
        .ok()?;
    } else {
        sock.listen(SocketAddrV4::new(NETSTACK_ADDR, local_port))
            .ok()?;
    }
    Some(sockets.add(sock))
}

fn bind_and_connect(
    target: SocketAddr,
    rotator: Option<&crate::ghost::net::mesh::ExitIpRotator>,
) -> std::io::Result<TcpStream> {
    if let Some(r) = rotator {
        if r.pool_size() > 0 {
            let egress_addr = r.get_next_socket_addr(0);
            let domain = if egress_addr.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            if let Ok(sock) =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
            {
                let _ = sock.set_reuse_address(true);
                if sock.bind(&socket2::SockAddr::from(egress_addr)).is_ok()
                    && sock
                        .connect_timeout(&socket2::SockAddr::from(target), Duration::from_secs(10))
                        .is_ok()
                {
                    let stream: TcpStream = sock.into();
                    return Ok(stream);
                }
            }
        }
    }
    TcpStream::connect_timeout(&target, Duration::from_secs(10))
        .or_else(|_| TcpStream::connect(target))
}

fn spawn_proxy(
    tuple: Tuple,
    lan_in_tx: mpsc::SyncSender<Vec<u8>>,
    stack_out_rx: mpsc::Receiver<Vec<u8>>,
    headroom: Arc<Headroom>,
    space: Arc<Wake>,
    done: Arc<Done>,
    rotator: Option<Arc<crate::ghost::net::mesh::ExitIpRotator>>,
) {
    let (_c, _cp, t, tp) = tuple;
    let target = SocketAddr::new(t, tp);
    let ok = std::thread::Builder::new()
        .name("ggn-flow".into())
        .spawn(move || {
            let lan = match bind_and_connect(target, rotator.as_deref()) {
                Ok(s) => s,
                Err(_) => {
                    done.set();
                    return;
                }
            };
            lan.set_nodelay(true).ok();
            let sock_ref = socket2::SockRef::from(&lan);
            let _ = sock_ref.set_recv_buffer_size(2 * 1024 * 1024);
            let _ = sock_ref.set_send_buffer_size(2 * 1024 * 1024);
            let rd = match lan.try_clone() {
                Ok(r) => r,
                Err(_) => {
                    done.set();
                    return;
                }
            };
            let done_r = Arc::clone(&done);
            let reader = std::thread::spawn(move || {
                use std::io::Read;
                let mut rd = rd;
                let mut buf = vec![0u8; 65536];
                loop {
                    if done_r.is_set() {
                        break;
                    }
                    if headroom.get() < PAUSE_AT {
                        headroom.wait_resume(RESUME_AT, &done_r);
                        if done_r.is_set() {
                            break;
                        }
                    }
                    match rd.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut chunk = buf[..n].to_vec();
                            let mut sent = false;
                            while !done_r.is_set() {
                                match lan_in_tx.try_send(chunk) {
                                    Ok(()) => {
                                        sent = true;
                                        break;
                                    }
                                    Err(mpsc::TrySendError::Full(c)) => {
                                        chunk = c;
                                        // The driver notifies `space` when it
                                        // drains this queue; wait for that edge
                                        // instead of retrying every 1 ms.
                                        let _ = space.wait(SPACE_WAIT, &done_r);
                                    }
                                    Err(mpsc::TrySendError::Disconnected(_)) => break,
                                }
                            }
                            if !sent {
                                break;
                            }
                        }
                    }
                }
                done_r.set();
            });
            {
                use std::io::Write;
                let mut wr = &lan;
                for chunk in stack_out_rx.iter() {
                    if wr.write_all(&chunk).is_err() {
                        break;
                    }
                }
                let _ = wr.flush();
            }
            done.set();
            let _ = reader.join();
        });
    drop(ok);
}

/// Reads a big-endian `u16` at `at`, with no add that can overflow.
fn be_u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let hi = *buf.get(at)?;
    let lo = *buf.get(at.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

fn clamp_mss(pkt: &mut [u8], ihl: usize) -> bool {
    let tcp_min = match ihl.checked_add(20) {
        Some(v) => v,
        None => return false,
    };
    if pkt.len() < tcp_min || pkt.get(9).copied() != Some(6) {
        return false;
    }
    let doff_byte = match ihl.checked_add(12).and_then(|at| pkt.get(at)) {
        Some(b) => *b,
        None => return false,
    };
    let doff = ((doff_byte >> 4) as usize) * 4;
    let end = match ihl.checked_add(doff) {
        Some(v) => v,
        None => return false,
    };
    if doff < 20 || pkt.len() < end {
        return false;
    }
    let mut off = tcp_min;
    while off.checked_add(1).is_some_and(|next| next < end) {
        let Some(&kind) = pkt.get(off) else {
            break;
        };
        if kind == 0 {
            break; // EOL
        }
        if kind == 1 {
            off = off.saturating_add(1);
            continue; // NOP
        }
        let len = match pkt.get(off.saturating_add(1)) {
            Some(&l) => l as usize,
            None => break,
        };
        let next_off = match off.checked_add(len) {
            Some(v) => v,
            None => break,
        };
        if len < 2 || next_off > end {
            break; // malformed — leave the packet alone
        }
        if kind == 2 && len == 4 {
            let Some(mss_at) = off.checked_add(2) else {
                return false;
            };
            let Some(mss_end) = off.checked_add(4) else {
                return false;
            };
            let Some(mss) = be_u16_at(pkt, mss_at) else {
                return false;
            };
            if mss > OVERLAY_MSS {
                if let Some(slot) = pkt.get_mut(mss_at..mss_end) {
                    slot.copy_from_slice(&OVERLAY_MSS.to_be_bytes());
                }
                fix_checksums(pkt, ihl, true);
                return true;
            }
            return false;
        }
        off = next_off;
    }
    false
}

fn nat_ingress(
    pkt: &[u8],
    next_port: &mut u16,
    nat: &mut HashMap<Tuple, u16>,
) -> Option<(Vec<u8>, Tuple, bool, u16)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if pkt.len() < ihl + 4 {
        return None;
    }
    let proto = pkt[9];
    if proto != 6 && proto != 17 {
        return None; // ICMP handled elsewhere
    }
    let src = std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = std::net::Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let tuple: Tuple = (IpAddr::V4(src), sport, IpAddr::V4(dst), dport);
    let is_syn = {
        let off = ihl + 13;
        pkt.len() > off && (pkt[off] & 0x12) == 0x02 && (pkt[off] & 0x10) == 0
    };
    let local_port = match nat.get(&tuple) {
        Some(&l) => l,
        None if is_syn => {
            if *next_port >= LOCAL_PORT_END {
                return None; // port space exhausted — SYN dropped, client retries
            }
            let l = *next_port;
            *next_port = next_port.saturating_add(1);
            nat.insert(tuple, l);
            l
        }
        None => return None,
    };
    let mut out = pkt.to_vec();
    out[12..16].copy_from_slice(&NAT_ADDR.octets()); // src addr → NAT alias
    out[16..20].copy_from_slice(&NETSTACK_ADDR.octets()); // dst addr → stack
    out[ihl + 2] = (local_port >> 8) as u8; // dst port → local port
    out[ihl + 3] = (local_port & 0xFF) as u8;
    fix_checksums(&mut out, ihl, proto == 6);
    if is_syn {
        clamp_mss(&mut out, ihl);
    }
    Some((out, tuple, is_syn, local_port))
}

/// Rewrites a stack reply back to the real target and client, for either family.
pub fn nat_egress(pkt: &[u8], reverse: &HashMap<u16, Tuple>) -> Option<Vec<u8>> {
    if pkt.first().map(|b| b >> 4) == Some(6) {
        return nat_egress_v6(pkt, reverse);
    }
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if pkt.len() < ihl + 4 {
        return None;
    }
    let proto = pkt[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let local_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let (c, cp, t, tp) = *reverse.get(&local_port)?;
    let (IpAddr::V4(c), IpAddr::V4(t)) = (c, t) else {
        return None;
    };
    let mut out = pkt.to_vec();
    out[12..16].copy_from_slice(&t.octets()); // src addr = real target
    out[16..20].copy_from_slice(&c.octets()); // dst addr = real client
    out[ihl] = (tp >> 8) as u8; // src port = target port
    out[ihl + 1] = (tp & 0xFF) as u8;
    out[ihl + 2] = (cp >> 8) as u8; // dst port = client port
    out[ihl + 3] = (cp & 0xFF) as u8;
    fix_checksums(&mut out, ihl, proto == 6);
    clamp_mss(&mut out, ihl);
    Some(out)
}

/// C3: the IPv6 half of the same full-cone NAT.
///
/// A plain IPv6/TCP packet is rewritten to `fd00:66::200:2` →
/// `fd00:66::200:1:L` and fed to the stack. Extension headers and fragments are
/// refused here, not misparsed: the hub rejects those before this point anyway.
fn nat_ingress_v6(
    pkt: &[u8],
    next_port: &mut u16,
    nat: &mut HashMap<Tuple, u16>,
) -> Option<(Vec<u8>, Tuple, bool, u16)> {
    if pkt.len() < 60 || pkt[0] >> 4 != 6 || pkt[6] != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if payload_len < 20 || pkt.len() < 40 + payload_len {
        return None;
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&pkt[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&pkt[24..40]);
    let src = Ipv6Addr::from(s);
    let dst = Ipv6Addr::from(d);
    let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
    let tuple: Tuple = (IpAddr::V6(src), sport, IpAddr::V6(dst), dport);
    let is_syn = (pkt[53] & 0x12) == 0x02 && (pkt[53] & 0x10) == 0;
    let local_port = match nat.get(&tuple) {
        Some(&l) => l,
        None if is_syn => {
            if *next_port >= LOCAL_PORT_END {
                return None; // port space exhausted — SYN dropped, client retries
            }
            let l = *next_port;
            *next_port = next_port.saturating_add(1);
            nat.insert(tuple, l);
            l
        }
        None => return None,
    };
    let mut out = pkt.to_vec();
    out[8..24].copy_from_slice(&NAT_ADDR_V6.octets()); // src → NAT alias
    out[24..40].copy_from_slice(&NETSTACK_ADDR_V6.octets()); // dst → stack
    out[42] = (local_port >> 8) as u8; // dst port → local port
    out[43] = (local_port & 0xFF) as u8;
    fix_checksums_v6(&mut out, 40, true);
    if is_syn {
        clamp_mss_v6(&mut out, 40);
    }
    Some((out, tuple, is_syn, local_port))
}

fn nat_egress_v6(pkt: &[u8], reverse: &HashMap<u16, Tuple>) -> Option<Vec<u8>> {
    if pkt.len() < 60 || pkt[0] >> 4 != 6 || pkt[6] != 6 {
        return None;
    }
    let local_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    let (c, cp, t, tp) = *reverse.get(&local_port)?;
    let (IpAddr::V6(c), IpAddr::V6(t)) = (c, t) else {
        return None;
    };
    let mut out = pkt.to_vec();
    out[8..24].copy_from_slice(&t.octets()); // src = real target
    out[24..40].copy_from_slice(&c.octets()); // dst = real client
    out[40] = (tp >> 8) as u8; // src port = target port
    out[41] = (tp & 0xFF) as u8;
    out[42] = (cp >> 8) as u8; // dst port = client port
    out[43] = (cp & 0xFF) as u8;
    fix_checksums_v6(&mut out, 40, true);
    clamp_mss_v6(&mut out, 40);
    Some(out)
}

/// IPv6 has no header checksum: only the L4 one is recomputed, over the RFC
/// 8200 pseudo-header instead of the IPv4 12-byte prefix.
fn fix_checksums_v6(pkt: &mut [u8], l4: usize, is_tcp: bool) {
    let Some(min_end) = l4.checked_add(20) else {
        return;
    };
    if l4 < 40 || pkt.len() < min_end {
        return;
    }
    let delta = if is_tcp { 16 } else { 6 };
    let Some(csum_off) = l4.checked_add(delta) else {
        return;
    };
    let Some(csum_end) = csum_off.checked_add(2) else {
        return;
    };
    let Some(field) = pkt.get_mut(csum_off..csum_end) else {
        return;
    };
    field.copy_from_slice(&[0, 0]);
    let l4_len = pkt.len().saturating_sub(l4);
    let mut buf = Vec::with_capacity(40 + l4_len);
    buf.extend_from_slice(&pkt[8..40]);
    buf.extend_from_slice(&(l4_len as u32).to_be_bytes());
    buf.extend_from_slice(&[0u8; 3]);
    buf.push(pkt[6]);
    buf.extend_from_slice(&pkt[l4..]);
    let sum = internet_checksum(&buf);
    if let Some(field) = pkt.get_mut(csum_off..csum_end) {
        field.copy_from_slice(&sum.to_be_bytes());
    }
}

/// MSS clamping for the v6 half; TCP always starts at offset 40.
fn clamp_mss_v6(pkt: &mut [u8], tcp: usize) -> bool {
    let Some(min_end) = tcp.checked_add(20) else {
        return false;
    };
    if pkt.len() < min_end {
        return false;
    }
    let Some(&doff_byte) = tcp.checked_add(12).and_then(|at| pkt.get(at)) else {
        return false;
    };
    let doff = ((doff_byte >> 4) as usize).saturating_mul(4);
    let Some(end) = tcp.checked_add(doff) else {
        return false;
    };
    if doff < 20 || pkt.len() < end {
        return false;
    }
    let mut off = min_end;
    while off.checked_add(1).is_some_and(|next| next < end) {
        let Some(&kind) = pkt.get(off) else {
            break;
        };
        if kind == 0 {
            break; // EOL
        }
        if kind == 1 {
            off = off.saturating_add(1);
            continue; // NOP
        }
        let Some(&raw_len) = off.checked_add(1).and_then(|at| pkt.get(at)) else {
            break;
        };
        let len = raw_len as usize;
        let Some(next_off) = off.checked_add(len) else {
            break;
        };
        if len < 2 || next_off > end {
            break; // malformed — leave the packet alone
        }
        if kind == 2 && len == 4 {
            let Some(mss_at) = off.checked_add(2) else {
                break;
            };
            let Some(mss_end) = off.checked_add(4) else {
                break;
            };
            let Some(mss) = be_u16_at(pkt, mss_at) else {
                break;
            };
            if mss > OVERLAY_MSS {
                if let Some(slot) = pkt.get_mut(mss_at..mss_end) {
                    slot.copy_from_slice(&OVERLAY_MSS.to_be_bytes());
                }
                fix_checksums_v6(pkt, tcp, true);
                return true;
            }
            return false;
        }
        off = next_off;
    }
    false
}

fn fix_checksums(pkt: &mut [u8], ihl: usize, is_tcp: bool) {
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    pkt[10] = 0;
    pkt[11] = 0;
    let sum = internet_checksum(&pkt[..ihl]);
    pkt[10] = (sum >> 8) as u8;
    pkt[11] = (sum & 0xFF) as u8;
    let delta = if is_tcp { 16 } else { 6 };
    let csum_off = match ihl.checked_add(delta) {
        Some(v) => v,
        None => return,
    };
    let csum_end = match csum_off.checked_add(2) {
        Some(v) => v,
        None => return,
    };
    if pkt.len() < csum_end {
        return;
    }
    pkt[csum_off] = 0;
    pkt[csum_off + 1] = 0;
    let l4_len = pkt.len().saturating_sub(ihl);
    let mut buf = Vec::with_capacity(12 + l4_len);
    buf.extend_from_slice(&pkt[12..20]);
    buf.push(0);
    buf.push(pkt[9]);
    buf.extend_from_slice(&(l4_len as u16).to_be_bytes());
    buf.extend_from_slice(&pkt[ihl..]);
    let sum = internet_checksum(&buf);
    pkt[csum_off] = (sum >> 8) as u8;
    pkt[csum_off + 1] = (sum & 0xFF) as u8;
}

fn internet_checksum(buf: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = buf.as_chunks::<2>();
    for chunk in chunks {
        sum = sum.saturating_add(u16::from_be_bytes(*chunk) as u32);
    }
    if let [odd] = remainder {
        sum = sum.saturating_add((*odd as u32) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF).saturating_add(sum >> 16);
    }
    !(sum as u16)
}

pub struct VirtualDevice {
    rx: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    reverse: Arc<Mutex<HashMap<u16, Tuple>>>,
    tx: Option<mpsc::SyncSender<Vec<u8>>>,
    pub tx_count: Arc<AtomicU64>,
}

impl VirtualDevice {
    pub fn new(reverse: Arc<Mutex<HashMap<u16, Tuple>>>) -> Self {
        Self {
            rx: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            reverse,
            tx: None,
            tx_count: Arc::new(AtomicU64::new(0)),
        }
    }
    pub fn rx_push(&mut self, pkt: Vec<u8>) {
        self.rx.lock().push_back(pkt);
    }
    pub fn attach_tx(&mut self, tx: mpsc::SyncSender<Vec<u8>>) {
        self.tx = Some(tx);
    }
    fn emit(&self, pkt: Vec<u8>) {
        self.tx_count.fetch_add(1, Ordering::Relaxed);
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(pkt);
        }
    }
}

impl std::fmt::Debug for VirtualDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VirtualDevice")
    }
}

impl smoltcp::phy::Device for VirtualDevice {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(
        &mut self,
        _ts: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.lock().pop_front()?;
        Some((
            RxTok { buf: pkt },
            TxTok {
                reverse: Arc::clone(&self.reverse),
                emit: Emit::Owned(self),
            },
        ))
    }

    fn transmit(&mut self, _ts: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTok {
            reverse: Arc::clone(&self.reverse),
            emit: Emit::Borrowed(self),
        })
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut c = smoltcp::phy::DeviceCapabilities::default();
        c.medium = smoltcp::phy::Medium::Ip;
        // Same overlay MTU the phone's TUN uses: the stack must never emit a
        // segment the tunnel framing would have to fragment.
        c.max_transmission_unit = crate::ghost::net::vpn::TUN_MTU as usize;
        c
    }
}

enum Emit<'a> {
    Owned(&'a VirtualDevice),
    Borrowed(&'a mut VirtualDevice),
}

impl Emit<'_> {
    fn send(&self, pkt: Vec<u8>) {
        match self {
            Emit::Owned(d) => d.emit(pkt),
            Emit::Borrowed(d) => d.emit(pkt),
        }
    }
}

pub struct RxTok {
    buf: Vec<u8>,
}

impl smoltcp::phy::RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buf)
    }
}

pub struct TxTok<'a> {
    reverse: Arc<Mutex<HashMap<u16, Tuple>>>,
    emit: Emit<'a>,
}

impl smoltcp::phy::TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let out = f(&mut buf);
        if let Some(pkt) = nat_egress(&buf, &self.reverse.lock()) {
            self.emit.send(pkt);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet(src: ([u8; 4], u16), dst: ([u8; 4], u16), flags: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 20];
        pkt[0] = 0x45;
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes()); // smoltcp validates this on ingest
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.0);
        pkt[16..20].copy_from_slice(&dst.0);
        pkt[20..22].copy_from_slice(&src.1.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.1.to_be_bytes());
        pkt[32] = 0x50; // data offset 5 (20-byte TCP header)
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&0xFFFFu16.to_be_bytes()); // advertised window — 0 blocks all sends
        fix_checksums(&mut pkt, 20, true);
        pkt
    }

    #[test]
    fn nat_ingress_egress_roundtrip() {
        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        let syn = tcp_packet(([10, 66, 0, 10], 51234), ([192, 168, 1, 50], 445), 0x02);
        let tuple = (
            IpAddr::V4(std::net::Ipv4Addr::new(10, 66, 0, 10)),
            51234,
            IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 50)),
            445,
        );
        let (rewritten, t2, is_syn, local_port) =
            nat_ingress(&syn, &mut next_port, &mut nat).unwrap();
        assert_eq!(t2, tuple);
        assert!(is_syn);
        assert_eq!(local_port, 20000);
        assert_eq!(nat.get(&tuple), Some(&20000));
        assert_eq!(internet_checksum(&rewritten[..20]), 0);
        assert_eq!(rewritten[12..16], NAT_ADDR.octets());
        assert_eq!(rewritten[16..20], NETSTACK_ADDR.octets());
        let mut reply = rewritten.clone();
        reply[12..16].copy_from_slice(&NETSTACK_ADDR.octets());
        reply[16..20].copy_from_slice(&NAT_ADDR.octets());
        reply[20..22].copy_from_slice(&20000u16.to_be_bytes());
        reply[22..24].copy_from_slice(&51234u16.to_be_bytes());
        fix_checksums(&mut reply, 20, true);
        let mut reverse = HashMap::new();
        reverse.insert(20000u16, tuple);
        let out = nat_egress(&reply, &reverse).unwrap();
        assert_eq!(&out[12..16], &[192, 168, 1, 50]); // src = target
        assert_eq!(&out[16..20], &[10, 66, 0, 10]); // dst = client
        assert_eq!(u16::from_be_bytes([out[20], out[21]]), 445);
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 51234);
        assert_eq!(internet_checksum(&out[..20]), 0);
    }

    #[test]
    fn nat_ingress_requires_registered_tuple() {
        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        let data = tcp_packet(([10, 66, 0, 10], 999), ([192, 168, 1, 1], 80), 0x18);
        assert!(nat_ingress(&data, &mut next_port, &mut nat).is_none());
        let syn = tcp_packet(([10, 66, 0, 10], 999), ([192, 168, 1, 1], 80), 0x02);
        let (_, _, is_syn, local_port) = nat_ingress(&syn, &mut next_port, &mut nat).unwrap();
        assert!(is_syn);
        assert_eq!(local_port, 20000);
        assert_eq!(next_port, 20001);
    }

    #[test]
    fn wake_is_edge_triggered_and_sticky() {
        let done = Arc::new(Done::new());
        let wake = Wake::new();

        // A notify that lands before the wait is never lost: the flag is
        // state, not an edge, so a fast producer cannot miss a foregone wake.
        wake.notify();
        assert!(wake.wait(Duration::from_millis(200), &done));

        // ... and it is consumed by exactly one wait, so the driver does not
        // spin on a stale edge.
        let start = Instant::now();
        assert!(!wake.wait(Duration::from_millis(20), &done));
        assert!(
            start.elapsed() >= Duration::from_millis(15),
            "consumed edge must let the wait block until its timeout"
        );
    }

    #[test]
    fn wake_releases_a_blocked_waiter_fast() {
        let done = Arc::new(Done::new());
        let wake = Arc::new(Wake::new());
        let waiter = {
            let wake = Arc::clone(&wake);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                let start = Instant::now();
                let woken = wake.wait(Duration::from_secs(5), &done);
                (woken, start.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        wake.notify();
        let (woken, elapsed) = waiter.join().unwrap();
        assert!(woken, "a fed packet must wake the driver");
        assert!(
            elapsed < Duration::from_secs(1),
            "driver must not sit out its 5 s timeout (waited {elapsed:?})"
        );
    }

    #[test]
    fn headroom_and_done_signalling() {
        let done = Arc::new(Done::new());
        let h = Arc::new(Headroom::new(0.1));
        let d2 = Arc::clone(&done);
        let h2 = Arc::clone(&h);
        let t = std::thread::spawn(move || {
            h2.wait_resume(0.75, &d2);
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t.is_finished());
        h.set(0.9); // state change wakes the waiter
        std::thread::sleep(Duration::from_millis(50));
        assert!(t.is_finished());
        t.join().unwrap();

        let t2 = {
            let d = Arc::clone(&done);
            std::thread::spawn(move || d.wait())
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t2.is_finished());
        done.set();
        t2.join().unwrap();
    }

    #[test]
    fn proxy_pump_end_to_end_localhost() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            use std::io::{Read, Write};
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });
        let (lan_in_tx, lan_in_rx) = mpsc::sync_channel::<Vec<u8>>(FLOW_QUEUE);
        let (stack_out_tx, stack_out_rx) = mpsc::sync_channel::<Vec<u8>>(FLOW_QUEUE);
        let headroom = Arc::new(Headroom::new(1.0));
        let done = Arc::new(Done::new());
        let t = (
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0,
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            addr.port(),
        );
        spawn_proxy(
            t,
            lan_in_tx,
            stack_out_rx,
            Arc::clone(&headroom),
            Arc::new(Wake::new()),
            Arc::clone(&done),
            None,
        );
        std::thread::sleep(Duration::from_millis(100));
        stack_out_tx.send(b"ping".to_vec()).unwrap();
        let echo = lan_in_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(echo, b"ping");
        drop(stack_out_tx); // writer side ends → done
        done.wait_timeout(Duration::from_secs(2));
        assert!(done.is_set());
    }

    #[test]
    fn netstack_syn_establish_echo() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let ns = Netstack::start();
        let target_ip = std::net::Ipv4Addr::new(127, 0, 0, 1);
        let client_ip = std::net::Ipv4Addr::new(10, 66, 0, 10);
        let cport = 40000u16;
        let cisn: u32 = 1000;

        let mut syn = tcp_packet(
            (client_ip.octets(), cport),
            (target_ip.octets(), addr.port()),
            0x02,
        );
        syn[24..28].copy_from_slice(&cisn.to_be_bytes()); // client ISN — helper leaves seq/ack zeroed
        fix_checksums(&mut syn, 20, true);
        ns.try_feed(syn).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut synack_seq: Option<u32> = None;
        while Instant::now() < deadline {
            if let Some(pkt) = ns.poll_outgoing() {
                let flags = pkt[33];
                if flags & 0x12 == 0x12 {
                    synack_seq = Some(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let sisn = synack_seq.expect("no SYN-ACK from netstack — flow creation broken");

        let mut ack = tcp_packet(
            (client_ip.octets(), cport),
            (target_ip.octets(), addr.port()),
            0x10,
        );
        ack[24..28].copy_from_slice(&(cisn + 1).to_be_bytes());
        ack[28..32].copy_from_slice(&sisn.wrapping_add(1).to_be_bytes());
        fix_checksums(&mut ack, 20, true);
        ns.try_feed(ack).unwrap();
        std::thread::sleep(Duration::from_millis(50));

        let mut data = tcp_packet(
            (client_ip.octets(), cport),
            (target_ip.octets(), addr.port()),
            0x18,
        );
        data[24..28].copy_from_slice(&(cisn + 1).to_be_bytes()); // SYN consumed cisn; bare ACK consumed none
        data[28..32].copy_from_slice(&sisn.wrapping_add(1).to_be_bytes());
        data.extend_from_slice(b"hello");
        let dl = data.len() as u16;
        data[2..4].copy_from_slice(&dl.to_be_bytes()); // total_len must cover the payload
        fix_checksums(&mut data, 20, true);
        ns.try_feed(data).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got: Option<Vec<u8>> = None;
        while Instant::now() < deadline {
            while let Some(pkt) = ns.poll_outgoing() {
                let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                if pkt.len() > ihl + 20 && pkt[ihl + 13] & 0x08 != 0 {
                    let off = ((pkt[ihl + 12] >> 4) as usize) * 4;
                    let payload = &pkt[ihl + off..];
                    if payload == b"hello" {
                        got = Some(payload.to_vec());
                        break;
                    }
                }
            }
            if got.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            got.as_deref(),
            Some(b"hello".as_slice()),
            "echo never returned — NAT egress / proxy path broken"
        );
        let st = ns.stats();
        assert!(st.tcp_flows >= 1);
        ns.shutdown();
    }

    fn syn_with_mss(src: ([u8; 4], u16), dst: ([u8; 4], u16), mss: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 24];
        pkt[0] = 0x45;
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.0);
        pkt[16..20].copy_from_slice(&dst.0);
        pkt[20..22].copy_from_slice(&src.1.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.1.to_be_bytes());
        pkt[32] = 0x60; // data offset 6 → 4 bytes of options
        pkt[33] = 0x02; // SYN
        pkt[34..36].copy_from_slice(&0xFFFFu16.to_be_bytes());
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&mss.to_be_bytes());
        fix_checksums(&mut pkt, 20, true);
        pkt
    }

    fn read_mss(pkt: &[u8]) -> u16 {
        u16::from_be_bytes([pkt[42], pkt[43]])
    }

    #[test]
    fn clamp_mss_shrinks_oversized_and_keeps_smaller() {
        let mut pkt = syn_with_mss(([10, 66, 0, 10], 500), ([192, 168, 1, 1], 80), 1460);
        assert!(clamp_mss(&mut pkt, 20));
        assert_eq!(read_mss(&pkt), OVERLAY_MSS);
        assert_eq!(internet_checksum(&pkt[..20]), 0, "IP checksum");
        let mut buf = Vec::new();
        buf.extend_from_slice(&pkt[12..20]);
        buf.extend_from_slice(&[0, 6]);
        buf.extend_from_slice(&((pkt.len() - 20) as u16).to_be_bytes()); // L4 segment len
        buf.extend_from_slice(&pkt[20..]);
        assert_eq!(internet_checksum(&buf), 0, "TCP checksum");

        let mut pkt = syn_with_mss(([10, 66, 0, 10], 500), ([192, 168, 1, 1], 80), 1000);
        assert!(!clamp_mss(&mut pkt, 20));
        assert_eq!(read_mss(&pkt), 1000);
    }

    #[test]
    fn clamp_mss_ignores_non_tcp_and_optionless() {
        let mut pkt = tcp_packet(([10, 66, 0, 10], 500), ([192, 168, 1, 1], 53), 0);
        pkt[9] = 17;
        assert!(!clamp_mss(&mut pkt, 20));
        let mut pkt = tcp_packet(([10, 66, 0, 10], 500), ([192, 168, 1, 1], 80), 0x02);
        assert!(!clamp_mss(&mut pkt, 20));
        let mut pkt = syn_with_mss(([10, 66, 0, 10], 500), ([192, 168, 1, 1], 80), 1460);
        pkt[41] = 1; // bogus len < 2
        assert!(!clamp_mss(&mut pkt, 20));
    }

    #[test]
    fn nat_ingress_clamps_client_syn_mss() {
        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        let syn = syn_with_mss(([10, 66, 0, 10], 51000), ([192, 168, 1, 50], 445), 1460);
        let (rewritten, _, is_syn, _) = nat_ingress(&syn, &mut next_port, &mut nat).unwrap();
        assert!(is_syn);
        assert_eq!(
            read_mss(&rewritten),
            OVERLAY_MSS,
            "client SYN must be clamped before smoltcp sees it"
        );
        assert_eq!(internet_checksum(&rewritten[..20]), 0);
    }

    fn tcp_packet_v6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, flags: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 20];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[52] = 0x50; // data offset 5 → no options
        pkt[53] = flags;
        fix_checksums_v6(&mut pkt, 40, true);
        pkt
    }

    #[test]
    fn an_ipv6_syn_is_natted_onto_the_stack_and_reverses() {
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let syn = tcp_packet_v6(client, 50000, target, 443, 0x02);
        assert_eq!(
            internet_checksum(&{
                let mut buf = Vec::new();
                buf.extend_from_slice(&syn[8..40]);
                buf.extend_from_slice(&(20u32).to_be_bytes());
                buf.extend_from_slice(&[0u8; 3]);
                buf.push(6);
                buf.extend_from_slice(&syn[40..]);
                buf
            }),
            0,
            "the helper builds a valid v6 TCP packet"
        );

        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        let (rewritten, tuple, is_syn, local_port) =
            nat_ingress_v6(&syn, &mut next_port, &mut nat).expect("v6 SYN is natted");
        assert!(is_syn);
        assert_eq!(&rewritten[8..24], &NAT_ADDR_V6.octets());
        assert_eq!(&rewritten[24..40], &NETSTACK_ADDR_V6.octets());
        assert_eq!(tuple.0, IpAddr::V6(client));
        assert_eq!(tuple.2, IpAddr::V6(target));

        // The stack's reply comes back from its own address and is reversed.
        let mut reply = tcp_packet_v6(NETSTACK_ADDR_V6, local_port, NAT_ADDR_V6, 50000, 0x12);
        fix_checksums_v6(&mut reply, 40, true);
        let reverse: HashMap<u16, Tuple> = [(local_port, tuple)].into_iter().collect();
        let out = nat_egress(&reply, &reverse).expect("v6 reply reverses");
        assert_eq!(&out[8..24], &target.octets(), "src = real target");
        assert_eq!(&out[24..40], &client.octets(), "dst = real client");
        assert_eq!(u16::from_be_bytes([out[40], out[41]]), 443);
        assert_eq!(u16::from_be_bytes([out[42], out[43]]), 50000);
        let pseudo = {
            let mut buf = Vec::new();
            buf.extend_from_slice(&out[8..40]);
            buf.extend_from_slice(&((out.len() - 40) as u32).to_be_bytes());
            buf.extend_from_slice(&[0u8; 3]);
            buf.push(6);
            buf.extend_from_slice(&out[40..]);
            buf
        };
        assert_eq!(internet_checksum(&pseudo), 0, "TCP checksum verifies");
    }

    #[test]
    fn a_v6_syn_mss_is_clamped_before_the_stack_sees_it() {
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let mut syn = vec![0u8; 40 + 24];
        syn[0] = 0x60;
        syn[4..6].copy_from_slice(&24u16.to_be_bytes());
        syn[6] = 6;
        syn[7] = 64;
        syn[8..24].copy_from_slice(&client.octets());
        syn[24..40].copy_from_slice(&target.octets());
        syn[40..42].copy_from_slice(&51000u16.to_be_bytes());
        syn[42..44].copy_from_slice(&80u16.to_be_bytes());
        syn[52] = 0x60; // data offset 6 → 4 bytes of options
        syn[53] = 0x02;
        syn[60] = 2;
        syn[61] = 4;
        syn[62..64].copy_from_slice(&1460u16.to_be_bytes());
        fix_checksums_v6(&mut syn, 40, true);

        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        let (rewritten, ..) = nat_ingress_v6(&syn, &mut next_port, &mut nat).expect("natted");
        assert_eq!(
            u16::from_be_bytes([rewritten[62], rewritten[63]]),
            OVERLAY_MSS
        );
    }

    #[test]
    fn a_v6_fragment_header_is_refused_not_reinterpreted() {
        let client = Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 2);
        let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let mut pkt = tcp_packet_v6(client, 50000, target, 443, 0x02);
        pkt[6] = 44; // fragment header instead of TCP
        let mut next_port = 20000u16;
        let mut nat = HashMap::new();
        assert!(nat_ingress_v6(&pkt, &mut next_port, &mut nat).is_none());
        assert!(nat_egress(&pkt, &HashMap::new()).is_none());
    }

    impl Done {
        fn wait_timeout(&self, d: Duration) {
            let deadline = Instant::now() + d;
            let mut g = self.v.lock();
            while !*g && Instant::now() < deadline {
                self.cv.wait_for(&mut g, Duration::from_millis(10));
            }
        }
    }
}
