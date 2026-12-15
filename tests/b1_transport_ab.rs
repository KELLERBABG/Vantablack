//! B1 A/B benchmarks: pooled slab sealing vs per-packet `Vec` sealing, and
//! Linux `UDP_SEGMENT` batches vs one `send_to` per frame.
//!
//! Run on Linux with:
//! `cargo test --profile bench-transport --no-default-features --features vpn \
//!  --test b1_transport_ab -- --ignored --nocapture`
//!
//! Throughput is reported as a measurement, not asserted: a shared CI runner
//! is not a benchmark rig.
#![cfg(feature = "vpn")]

use std::hint::black_box;
use std::time::Instant;

use vantablack::ghost::net::slab::SlabPool;
use vantablack::ghost::net::vpn::client::{seal_from_tun, seal_from_tun_slab, ClientState};
use vantablack::ghost::net::vpn::TUN_MTU;

const SAMPLES: usize = 5;

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    }
}

#[test]
#[ignore = "benchmark: cargo test --profile bench-transport --no-default-features --features vpn --test b1_transport_ab -- --ignored --nocapture"]
fn b1_slab_seal_versus_vec_seal() {
    const FRAMES: usize = 30_000;
    const WARMUP: usize = 1_000;
    let pkt = vec![0x45u8; TUN_MTU as usize];
    let key = [0xA5u8; 32];

    // Warm both paths and the slab free list. Every seal must actually run:
    // an oversized packet would make both functions return `None` instantly.
    let warm_state = ClientState::new("bench-warm", key);
    let warm_pool = SlabPool::new(64);
    for _ in 0..WARMUP {
        black_box(seal_from_tun(&warm_state, &pkt).expect("Vec seal"));
        black_box(seal_from_tun_slab(&warm_state, &pkt, &warm_pool).expect("slab seal"));
    }

    let mut vec_times = Vec::with_capacity(SAMPLES);
    let mut slab_times = Vec::with_capacity(SAMPLES);
    for sample in 0..SAMPLES {
        let state = ClientState::new("bench", key);
        let start = Instant::now();
        for _ in 0..FRAMES {
            black_box(seal_from_tun(&state, &pkt).expect("Vec seal"));
        }
        let secs = start.elapsed().as_secs_f64();
        vec_times.push(secs);
        drop(state);
        let state = ClientState::new("bench", key);
        let pool = SlabPool::new(64);
        let start = Instant::now();
        for _ in 0..FRAMES {
            black_box(seal_from_tun_slab(&state, &pkt, &pool).expect("slab seal"));
        }
        let secs = start.elapsed().as_secs_f64();
        slab_times.push(secs);
        println!(
            "slab-vs-vec sample {}: vec {:.4}s ({:.1} MiB/s), slab {:.4}s ({:.1} MiB/s)",
            sample + 1,
            vec_times[sample],
            (FRAMES * pkt.len()) as f64 / (1024.0 * 1024.0) / vec_times[sample],
            slab_times[sample],
            (FRAMES * pkt.len()) as f64 / (1024.0 * 1024.0) / slab_times[sample],
        );
    }
    let bytes = (FRAMES * pkt.len()) as f64 / (1024.0 * 1024.0);
    let vec_med = median(vec_times);
    let slab_med = median(slab_times);
    println!(
        "B1 slab seal vs Vec seal: vec {:.1} MiB/s, slab {:.1} MiB/s, ratio {:.2}x (median of {} samples)",
        bytes / vec_med,
        bytes / slab_med,
        vec_med / slab_med,
        SAMPLES
    );
    assert!(vec_med > 0.0 && slab_med > 0.0);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: cargo test --profile bench-transport --no-default-features --features vpn --test b1_transport_ab -- --ignored --nocapture"]
async fn b1_gso_batch_versus_single_send() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use vantablack::ghost::net::gso;
    use vantablack::ghost::net::GTF_BULK_SIZE;

    const SEGMENT: usize = GTF_BULK_SIZE;
    const BATCH: usize = 16;
    const BATCHES_PER_SAMPLE: usize = 1_000;
    // Wait for the receiver after every batch so the loopback receive buffer
    // cannot overflow; only the send calls are timed.
    const WINDOW_BATCHES: usize = 1;

    async fn send_sample(
        single: bool,
        seg: usize,
        batch: usize,
        batches: usize,
    ) -> (f64, u64, u64, bool) {
        let rx = UdpSocket::bind("127.0.0.1:0").await.expect("bind rx");
        let addr = rx.local_addr().expect("rx addr");
        let tx = UdpSocket::bind("127.0.0.1:0").await.expect("bind tx");
        let frames: Vec<Vec<u8>> = (0..batch)
            .map(|i| vec![(i as u8).wrapping_add(1); seg])
            .collect();
        let slices: Vec<&[u8]> = frames.iter().map(|f| f.as_slice()).collect();
        let received_bytes = Arc::new(AtomicU64::new(0));
        let received_datagrams = Arc::new(AtomicU64::new(0));
        let reader = {
            let received_bytes = Arc::clone(&received_bytes);
            let received_datagrams = Arc::clone(&received_datagrams);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok((n, _)) = rx.recv_from(&mut buf).await {
                    received_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    received_datagrams.fetch_add(1, Ordering::Relaxed);
                }
            })
        };

        let mut send_secs = 0.0;
        let window = WINDOW_BATCHES.min(batches);
        let mut expected = 0u64;
        let mut complete = true;
        let mut left = batches;
        while left > 0 {
            let n = window.min(left);
            let start = Instant::now();
            for _ in 0..n {
                if single {
                    for frame in &slices {
                        tx.send_to(frame, addr).await.expect("send_to");
                    }
                } else {
                    gso::send_udp_gso_batch(&tx, addr, &slices, seg)
                        .await
                        .expect("UDP_SEGMENT batch");
                }
            }
            send_secs += start.elapsed().as_secs_f64();
            expected += (n * batch * seg) as u64;
            let deadline = Instant::now() + Duration::from_secs(2);
            while received_bytes.load(Ordering::Relaxed) < expected && Instant::now() < deadline {
                tokio::task::yield_now().await;
            }
            if received_bytes.load(Ordering::Relaxed) < expected {
                complete = false;
                break;
            }
            left -= n;
        }
        let got = received_bytes.load(Ordering::Relaxed);
        let datagrams = received_datagrams.load(Ordering::Relaxed);
        reader.abort();
        (send_secs, got, datagrams, complete)
    }

    // Warm both socket paths.
    let _ = send_sample(true, SEGMENT, BATCH, 16).await;
    let _ = send_sample(false, SEGMENT, BATCH, 16).await;

    let mut single_send = Vec::with_capacity(SAMPLES);
    let mut gso_send = Vec::with_capacity(SAMPLES);
    let expected_bytes = (BATCHES_PER_SAMPLE * BATCH * SEGMENT) as u64;
    for sample in 0..SAMPLES {
        let (s, got, datagrams, complete) =
            send_sample(true, SEGMENT, BATCH, BATCHES_PER_SAMPLE).await;
        single_send.push(s);
        println!(
            "gso-vs-single sample {} single: send {:.4}s, received {:.2} MiB in {} datagrams (complete={complete})",
            sample + 1,
            s,
            got as f64 / (1024.0 * 1024.0),
            datagrams
        );
        assert!(
            complete && got == expected_bytes,
            "single sample dropped frames"
        );
        let (s, got, datagrams, complete) =
            send_sample(false, SEGMENT, BATCH, BATCHES_PER_SAMPLE).await;
        gso_send.push(s);
        println!(
            "gso-vs-single sample {} gso:    send {:.4}s, received {:.2} MiB in {} datagrams (complete={complete})",
            sample + 1,
            s,
            got as f64 / (1024.0 * 1024.0),
            datagrams
        );
        assert!(
            complete && got == expected_bytes,
            "gso sample dropped frames"
        );
    }
    let sent_mib = expected_bytes as f64 / (1024.0 * 1024.0);
    let ss = median(single_send);
    let gs = median(gso_send);
    println!(
        "B1 GSO vs single send ({SEGMENT} B x {BATCH}, {:.2} MiB/sample, median of {SAMPLES}):\n  single: {:.1} MiB/s ({:.4}s)\n  gso:    {:.1} MiB/s ({:.4}s)\n  ratio:  {:.2}x",
        sent_mib,
        sent_mib / ss,
        ss,
        sent_mib / gs,
        gs,
        ss / gs,
    );
    assert!(ss > 0.0 && gs > 0.0);
}
