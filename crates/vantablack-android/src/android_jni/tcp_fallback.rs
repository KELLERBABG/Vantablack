//! Android TCP/443 REALITY front fallback bridge.
//!
//! When a corporate/hotel Wi-Fi firewall blocks outbound UDP/443, Kotlin opens
//! and `VpnService.protect()`s a TCP socket to the exit hub's TCP/443 listener
//! and hands its raw fd to [`TcpFrontBridge::start_from_protected_fd`].
//!
//! The bridge wraps that TCP stream in TLS 1.3 via `ghost::v2::front::dial_stream`
//! (`[u32 BE len][GTF frame]` framing with `TCP_NODELAY`) and relays datagrams
//! transparently to/from a local `127.0.0.1:<port>` UDP socket so `pump_batch`,
//! `drain_batch`, `SessionRatchet`, and `VpnIngress` keep working unchanged.

use std::net::SocketAddr;
use std::os::unix::io::FromRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use vantablack_core::ghost::v2::{front, ws};

pub(crate) struct TcpFrontBridge {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

struct AliveGuard(Arc<AtomicBool>);
impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Optional WSS mode encoding in the existing `sni` parameter:
/// `"ws:<token>@<host>"` upgrades over RFC 6455 WebSocket (`/ws?token=<token>`).
/// Any other string keeps the direct REALITY TLS length-prefixed framing.
fn parse_ws_target(raw: &str) -> Option<(String, String)> {
    let rest = raw.strip_prefix("ws:")?;
    let (token, host) = rest.split_once('@')?;
    let token = token.trim();
    let host = host.trim();
    if token.is_empty() || host.is_empty() {
        return None;
    }
    Some((token.to_string(), host.to_string()))
}

impl TcpFrontBridge {
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(super) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.stop.load(Ordering::Relaxed)
    }

    pub(super) fn start_from_protected_fd(tcp_fd: i32, sni: String) -> Result<Self, String> {
        if tcp_fd < 0 {
            return Err("invalid tcp fd".to_string());
        }
        if sni.trim().is_empty() {
            return Err("empty sni".to_string());
        }
        let local_udp =
            std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp bind: {e}"))?;
        let local_addr = local_udp
            .local_addr()
            .map_err(|e| format!("udp local_addr: {e}"))?;
        let _ = local_udp.set_nonblocking(true);

        // Safety: Kotlin hands us a protected TCP socket fd whose lifetime is
        // owned by this bridge until `Drop`.
        let std_tcp = unsafe { std::net::TcpStream::from_raw_fd(tcp_fd) };
        let _ = std_tcp.set_nodelay(true);
        let _ = std_tcp.set_nonblocking(true);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let alive = Arc::new(AtomicBool::new(false));
        let alive_flag = Arc::clone(&alive);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let join = std::thread::Builder::new()
            .name("ggn-tcp-front".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("tokio rt: {e}")));
                        return;
                    }
                };
                rt.block_on(async move {
                    let tokio_tcp = match tokio::net::TcpStream::from_std(std_tcp) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("tcp from_std: {e}")));
                            return;
                        }
                    };
                    let udp = match tokio::net::UdpSocket::from_std(local_udp) {
                        Ok(u) => u,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("udp from_std: {e}")));
                            return;
                        }
                    };
                    let mut peer_udp: Option<SocketAddr> = None;
                    let mut buf = vec![0u8; front::FRONT_FRAME_MAX.min(4096)];
                    let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));

                    if let Some((token, host)) = parse_ws_target(&sni) {
                        let mut tls = match front::dial_stream(tokio_tcp, &host).await {
                            Ok(s) => s,
                            Err(e) => {
                                let _ = ready_tx.send(Err(format!("tls dial: {e}")));
                                return;
                            }
                        };
                        let path = format!("/ws?token={token}");
                        if let Err(e) = ws::client_upgrade(&mut tls, &host, &path).await {
                            let _ = ready_tx.send(Err(format!("ws upgrade: {e}")));
                            return;
                        }
                        alive_flag.store(true, Ordering::Release);
                        let _alive_guard = AliveGuard(Arc::clone(&alive_flag));
                        let _ = ready_tx.send(Ok(()));
                        let (mut rd, mut wr) = tokio::io::split(tls);
                        while !stop_flag.load(Ordering::Relaxed) {
                            tokio::select! {
                                recv = udp.recv_from(&mut buf) => {
                                    match recv {
                                        Ok((n, src)) if n > 0 => {
                                            peer_udp = Some(src);
                                            if ws::write_message(&mut wr, &buf[..n], true).await.is_err() {
                                                break;
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(_) => break,
                                    }
                                }
                                frame = ws::read_message(&mut rd) => {
                                    match frame {
                                        Ok(Some(bytes)) => {
                                            if let Some(dst) = peer_udp {
                                                let _ = udp.send_to(&bytes, dst).await;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                                _ = tick.tick() => {}
                            }
                        }
                        return;
                    }

                    let tls = match front::dial_stream(tokio_tcp, &sni).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("tls dial: {e}")));
                            return;
                        }
                    };
                    alive_flag.store(true, Ordering::Release);
                    let _alive_guard = AliveGuard(Arc::clone(&alive_flag));
                    let _ = ready_tx.send(Ok(()));
                    let (mut rd, mut wr) = tokio::io::split(tls);
                    while !stop_flag.load(Ordering::Relaxed) {
                        tokio::select! {
                            recv = udp.recv_from(&mut buf) => {
                                match recv {
                                    Ok((n, src)) if n > 0 => {
                                        peer_udp = Some(src);
                                        if front::write_frame(&mut wr, &buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                            frame = front::read_frame(&mut rd) => {
                                match frame {
                                    Ok(Some(bytes)) => {
                                        if let Some(dst) = peer_udp {
                                            let _ = udp.send_to(&bytes, dst).await;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            _ = tick.tick() => {}
                        }
                    }
                });
            })
            .map_err(|e| format!("spawn thread: {e}"))?;

        match ready_rx.recv_timeout(std::time::Duration::from_secs(8)) {
            Ok(Ok(())) => Ok(Self {
                local_addr,
                stop,
                alive,
                join: Some(join),
            }),
            Ok(Err(err)) => {
                stop.store(true, Ordering::Relaxed);
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                Err("handshake timeout (8s)".to_string())
            }
        }
    }

    pub(super) fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for TcpFrontBridge {
    fn drop(&mut self) {
        self.stop();
    }
}
