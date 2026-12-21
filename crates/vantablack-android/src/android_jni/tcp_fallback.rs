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
use std::sync::Arc;
use std::thread::JoinHandle;
use vantablack_core::ghost::v2::{front, ws};

pub(super) struct TcpFrontBridge {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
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

    pub(super) fn start_from_protected_fd(tcp_fd: i32, sni: String) -> Option<Self> {
        if tcp_fd < 0 || sni.trim().is_empty() {
            return None;
        }
        let local_udp = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
        let local_addr = local_udp.local_addr().ok()?;
        let _ = local_udp.set_nonblocking(true);

        // Safety: Kotlin hands us a protected TCP socket fd whose lifetime is
        // owned by this bridge until `Drop`.
        let std_tcp = unsafe { std::net::TcpStream::from_raw_fd(tcp_fd) };
        let _ = std_tcp.set_nodelay(true);
        let _ = std_tcp.set_nonblocking(true);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = std::thread::Builder::new()
            .name("ggn-tcp-front".to_string())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let Ok(tokio_tcp) = tokio::net::TcpStream::from_std(std_tcp) else {
                        return;
                    };
                    let Ok(udp) = tokio::net::UdpSocket::from_std(local_udp) else {
                        return;
                    };
                    let mut peer_udp: Option<SocketAddr> = None;
                    let mut buf = vec![0u8; front::FRONT_FRAME_MAX.min(4096)];
                    let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));

                    if let Some((token, host)) = parse_ws_target(&sni) {
                        let Ok(mut tls) = front::dial_stream(tokio_tcp, &host).await else {
                            return;
                        };
                        let path = format!("/ws?token={token}");
                        if ws::client_upgrade(&mut tls, &host, &path).await.is_err() {
                            return;
                        }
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

                    let Ok(tls) = front::dial_stream(tokio_tcp, &sni).await else {
                        return;
                    };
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
            .ok()?;

        Some(Self {
            local_addr,
            stop,
            join: Some(join),
        })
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
