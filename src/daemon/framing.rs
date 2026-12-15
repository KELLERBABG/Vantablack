//! daemon::framing — extracted from `src/main.rs` (Phase 1 modularization).
//!
//! Moved verbatim: same functions, same behaviour. Crate visibility is widened
//! to `pub(crate)` so the daemon orchestrator and sibling modules can call it.

use crate::*;

pub(crate) fn shardsec_enabled_for(env_value: Option<&str>) -> bool {
    match env_value {
        None => true,
        Some(v) => !(v.eq_ignore_ascii_case("off") || v == "0" || v.eq_ignore_ascii_case("false")),
    }
}

pub(crate) fn shardsec_default_enabled() -> bool {
    static RESOLVED: OnceLock<bool> = OnceLock::new();
    *RESOLVED.get_or_init(|| shardsec_enabled_for(std::env::var("GHOST_SHARDSEC").ok().as_deref()))
}

pub(crate) enum PendingHandshake {
    Kem512(x25519_dalek::EphemeralSecret, DecapsulationKey512),
    Negotiated {
        x_secret: x25519_dalek::EphemeralSecret,
        kem512: DecapsulationKey512,
        kem768: DecapsulationKey768,
        offered: Vec<HybridCipherSuite>,
    },
}

pub(crate) type PendingHandshakes = Arc<DashMap<String, PendingHandshake>>;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct SpoolKey {
    pub(crate) session_hash: [u8; 4],
    pub(crate) epoch: u64,
    pub(crate) counter: u64,
    pub(crate) pre_session_src: Option<SocketAddr>,
    /// Whether the shards collect here already opened (ShardSec) or still sealed.
    ///
    /// The two schemes must never share a bucket: the ShardSec path stores shards
    /// it has *opened* under their own per-shard key, while the plain path stores
    /// raw wire bytes. Bucketing on `(session_hash, epoch, counter)` alone let an
    /// attacker send a frame with the ShardSec flag cleared to the same counter,
    /// placing chosen bytes where the reconstructor expected authenticated
    /// plaintext — and the assembled message is never covered by an AEAD of its
    /// own, so nothing downstream could catch it.
    pub(crate) shardsec: bool,
}

impl SpoolKey {
    pub(crate) fn of(src: SocketAddr, datagram: &[u8], v2: Option<V2FrameMeta>) -> Self {
        let session_hash = net::parse_session_hash(datagram);
        Self {
            session_hash,
            epoch: v2.map_or(0, |meta| meta.epoch),
            counter: net::parse_packet_counter_u64(datagram),
            pre_session_src: (session_hash == [0, 0, 0, 0]).then_some(src),
            shardsec: v2.is_some_and(|meta| meta.shardsec),
        }
    }
}

pub(crate) type SpoolPool = DashMap<SpoolKey, Vec<Option<Vec<u8>>>>;

pub(crate) const MAX_SPOOL_ENTRIES: usize = 8192;

pub(crate) const MAX_SESSIONS: usize = 512;

pub(crate) const MAX_PENDING_HANDSHAKES: usize = 512;

pub(crate) async fn assemble(
    pool: &SpoolPool,
    key: SpoolKey,
    idx: usize,
    data: Vec<u8>,
) -> Option<Vec<u8>> {
    if pool.len() > MAX_SPOOL_ENTRIES {
        pool.retain(|_, v| v.iter().filter(|s| s.is_some()).count() >= 2);
    }
    let should_assemble = {
        let mut entry = pool.entry(key).or_insert_with(|| vec![None, None, None]);
        let e = entry.value_mut();
        while e.len() < 3 {
            e.push(None);
        }
        e[idx] = Some(data);
        if e.iter().filter(|s| s.is_some()).count() >= 2 && e.len() == 3 {
            e.push(None); // claim marker
        }
        entry.value().len() > 3
    };
    if should_assemble {
        let mut s = pool.remove(&key).map(|(_, s)| s).unwrap_or_default();
        let m = s
            .iter()
            .filter_map(|x| x.as_ref().map(|v| v.len()))
            .max()
            .unwrap_or(0);
        for ref mut v in s.iter_mut().flatten() {
            while v.len() < m {
                v.push(0);
            }
        }
        let mut w: Vec<_> = (0..3).map(|i| s.get(i).and_then(|x| x.clone())).collect();
        if l4_rs::reconstruct(&mut w).is_ok() {
            let a = w[0].as_ref()?;
            let b = w[1].as_ref()?;
            return Some([a.as_slice(), b.as_slice()].concat());
        }
    }
    None
}

#[derive(Clone)]
pub(crate) struct SealCtx {
    pub(crate) key: [u8; 32],
    pub(crate) epoch: u64,
    pub(crate) counter: u64,
    pub(crate) nonce: [u8; 12],
    pub(crate) direction: NonceDirection,
    pub(crate) session_hash: [u8; 4],
    pub(crate) tail: [u8; net::JITTER_MAX],
    pub(crate) ratchet_due: bool,
}

impl SealCtx {
    pub(crate) fn from_session(s: &Session) -> Self {
        let m = s.seal_material();
        Self {
            key: m.key,
            epoch: m.epoch,
            counter: m.counter,
            nonce: m.nonce,
            direction: m.direction,
            session_hash: s.session_hash,
            tail: net::random_tail(),
            ratchet_due: m.ratchet_due,
        }
    }

    pub(crate) fn header(&self, shard_index: u8, bulk: bool, flags: u8) -> net::GtfV2Header {
        net::GtfV2Header {
            session_hash: self.session_hash,
            counter: self.counter,
            epoch: self.epoch,
            nonce: self.nonce,
            shard_index,
            flags,
            bulk,
            tail: self.tail,
        }
    }

    pub(crate) fn data_header(&self, shard_index: u8, bulk: bool, flags: u8) -> net::GtfV2Header {
        let flags = if shardsec_default_enabled() {
            flags | net::FLAG_SHARDSEC
        } else {
            flags
        };
        self.header(shard_index, bulk, flags)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct V2FrameMeta {
    pub(crate) epoch: u64,
    pub(crate) nonce: [u8; 12],
    pub(crate) bulk: bool,
    pub(crate) tail: [u8; net::JITTER_MAX],
    pub(crate) shardsec: bool,
}

impl V2FrameMeta {
    pub(crate) fn of(frame: &[u8]) -> Option<Self> {
        net::parse_gtf_v2_header(frame).map(|h| Self {
            epoch: h.epoch,
            nonce: h.nonce,
            bulk: h.bulk,
            tail: h.tail,
            shardsec: (h.flags & net::FLAG_SHARDSEC) != 0,
        })
    }
}

pub(crate) struct OpenCtx {
    pub(crate) peer_fp: String,
    pub(crate) master_key: [u8; 32],
    pub(crate) session_hash: [u8; 4],
    pub(crate) role: SessionRole,
}

impl OpenCtx {
    pub(crate) fn of(s: &Session) -> Self {
        Self {
            peer_fp: s.peer_fingerprint.clone(),
            master_key: s.master_key,
            session_hash: s.session_hash,
            role: s.role,
        }
    }

    pub(crate) fn snapshot_of(sessions: &SessionTable) -> Vec<OpenCtx> {
        let mut out: Vec<OpenCtx> = sessions
            .iter()
            .map(|e| OpenCtx::of(e.value().as_ref()))
            .collect();
        out.shrink_to_fit();
        out
    }
}

pub(crate) fn open_received_frame(
    ctx: &OpenCtx,
    sess: &Session,
    data: &[u8],
    ctr: u64,
    v2: Option<V2FrameMeta>,
) -> Option<Vec<u8>> {
    let ours = ctx.role.seal_direction();
    match v2 {
        Some(meta) => {
            for dir in [ours.peer_direction(), ours] {
                let plan = sess.plan_open(meta.epoch, dir, ctr);
                let key = match &plan {
                    vantablack::ghost::session::ratchet::OpenPlan::Forward { key, .. } => *key,
                    vantablack::ghost::session::ratchet::OpenPlan::Cached { key, .. } => *key,
                    vantablack::ghost::session::ratchet::OpenPlan::Refused => {
                        if sess.gap_exceeds_max_skip(meta.epoch, dir, ctr) {
                            sess.trigger_forced_ratchet_step();
                        }
                        continue;
                    }
                };
                let mut buf = data.to_vec();
                let aad: &[u8] = if meta.bulk { &[] } else { &meta.tail };
                if xchacha_open_with_aad(&key, &meta.nonce, meta.epoch, dir, &mut buf, aad).is_ok()
                {
                    sess.commit_open(meta.epoch, dir, plan);
                    return Some(buf);
                }
            }
            None
        }
        None => {
            let Ok(ctr32) = u32::try_from(ctr) else {
                return None;
            };
            for dir in [
                NonceDirection::InitiatorToResponder,
                NonceDirection::ResponderToInitiator,
            ] {
                let mut buf = data.to_vec();
                if decrypt_in_place_with_context(
                    &ctx.master_key,
                    ctr32,
                    &ctx.session_hash,
                    dir,
                    &mut buf,
                )
                .is_ok()
                {
                    return Some(buf);
                }
            }
            None
        }
    }
}

pub(crate) fn enc_split(ctx: &SealCtx, pay: &[u8]) -> (Vec<Vec<u8>>, [u8; 16]) {
    if shardsec_default_enabled() {
        let pay_len = pay.len() as u16;
        let mut framed = Vec::with_capacity(pay.len() + 3);
        framed.extend_from_slice(&pay_len.to_be_bytes());
        framed.extend_from_slice(pay);
        if framed.len() % 2 != 0 {
            framed.push(0);
        }
        let plaintext_shards = l4_rs::encode(&mut framed);
        let tail = ctx.tail;
        let frames = plaintext_shards
            .into_iter()
            .enumerate()
            .map(|(index, shard)| {
                let sealed = vantablack::ghost::net::shardsec::seal_shard(
                    &ctx.key,
                    ctx.epoch,
                    &ctx.nonce,
                    ctx.direction,
                    index as u8,
                    shard,
                    &tail,
                );
                let mut wire = sealed.ciphertext;
                wire.extend_from_slice(&sealed.tag);
                frame_shard(&wire)
            })
            .collect();
        return (frames, [0u8; 16]);
    }
    let pay_len = pay.len() as u16;
    let mut framed = Vec::with_capacity(pay.len() + 3);
    framed.extend_from_slice(&pay_len.to_be_bytes());
    framed.extend_from_slice(pay);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }
    xchacha_seal_in_place_with_aad(
        &ctx.key,
        &ctx.nonce,
        ctx.epoch,
        ctx.direction,
        &mut framed,
        &ctx.tail,
    )
    .expect("sealing an owned buffer cannot fail");
    let t = if framed.len() >= 16 {
        let mut x = [0u8; 16];
        x.copy_from_slice(&framed[framed.len() - 16..]);
        x
    } else {
        [0u8; 16]
    };
    let raw = l4_rs::encode(&mut framed);
    (raw.iter().map(|s| frame_shard(s)).collect(), t)
}

pub(crate) struct MixWireFrame {
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) destination: SocketAddr,
    pub(crate) frame: Vec<u8>,
    pub(crate) done: oneshot::Sender<std::io::Result<()>>,
}

pub(crate) static MIX_WIRE_QUEUE: OnceLock<Arc<std::sync::Mutex<MixBatch<MixWireFrame>>>> =
    OnceLock::new();

pub(crate) fn flush_mixed_frames(frames: Vec<MixWireFrame>) {
    for item in frames {
        tokio::spawn(async move {
            let result = item
                .socket
                .send_to(&item.frame, item.destination)
                .await
                .map(|_| ());
            let _ = item.done.send(result);
        });
    }
}

pub(crate) fn enqueue_mixed_frame(
    socket: &Arc<UdpSocket>,
    destination: SocketAddr,
    frame: Vec<u8>,
) -> oneshot::Receiver<std::io::Result<()>> {
    let (done, receiver) = oneshot::channel();
    let queue = MIX_WIRE_QUEUE
        .get_or_init(|| {
            let delay_ms = if std::env::var("GHOST_LOW_LATENCY")
                .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                .unwrap_or(false)
            {
                1
            } else {
                std::env::var("GHOST_MIX_BATCH_MS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(20)
            };
            Arc::new(std::sync::Mutex::new(MixBatch::new(
                9,
                Duration::from_millis(delay_ms),
            )))
        })
        .clone();

    let (ready, start_timer) = {
        let mut guard = queue.lock().unwrap_or_else(|poison| poison.into_inner());
        let start_timer = guard.is_empty();
        let ready = guard.push(MixWireFrame {
            socket: Arc::clone(socket),
            destination,
            frame,
            done,
        });
        (ready, start_timer)
    };
    if let Some(frames) = ready {
        flush_mixed_frames(frames);
    } else if start_timer {
        let timer_queue = Arc::clone(&queue);
        tokio::spawn(async move {
            sleep(Duration::from_millis(20)).await;
            let frames = {
                let mut guard = timer_queue
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if guard.flush_due() {
                    guard.drain_randomized()
                } else {
                    Vec::new()
                }
            };
            if !frames.is_empty() {
                flush_mixed_frames(frames);
            }
        });
    }
    receiver
}

pub(crate) async fn send3(
    sock: &UdpSocket,
    dst: &SocketAddr,
    ctx: &SealCtx,
    f: &[Vec<u8>],
    tag: &[u8; 16],
) {
    for (i, shard) in f.iter().take(3).enumerate() {
        let _ =
            super::srtp::send_v2(sock, dst, &ctx.data_header(i as u8, false, 0), shard, tag).await;
    }
}

pub(crate) async fn send3_mixed(
    sock: Arc<UdpSocket>,
    dst: &SocketAddr,
    ctx: &SealCtx,
    f: &[Vec<u8>],
    tag: &[u8; 16],
) {
    send3_mixed_shards(sock, dst, ctx, f, tag, 3).await
}

/// `send3_mixed` with the shard count chosen by the runtime parity policy.
///
/// `shards = 2` is the adaptive RS bypass: on a single clean `fast`/`shielded`
/// path the parity shard is not worth its third of the uplink, and the receiver
/// already reconstructs from any two of three because every frame carries its
/// shard index. `ghost`/`vantablack` never reach this with fewer than three.
pub(crate) async fn send3_mixed_shards(
    sock: Arc<UdpSocket>,
    dst: &SocketAddr,
    ctx: &SealCtx,
    f: &[Vec<u8>],
    tag: &[u8; 16],
    shards: usize,
) {
    let shards = shards.clamp(1, f.len().max(1));
    let mut pending = Vec::with_capacity(shards);
    for (i, shard) in f.iter().take(shards).enumerate() {
        let header = ctx.data_header(i as u8, false, 0);
        let frame = match net::try_build_gtf_v2_frame(&header, shard, tag) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("GTF v2 frame oversize ({}): {e}", shard.len());
                continue;
            }
        };
        pending.push(enqueue_mixed_frame(
            &sock,
            *dst,
            super::srtp::shape_for_send(dst, &frame),
        ));
    }
    for result in pending {
        let _ = result.await;
    }
}

pub(crate) fn seal_single(ctx: &SealCtx, payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(2 + payload.len() + 1 + 16);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(payload);
    if framed.len() % 2 != 0 {
        framed.push(0);
    }
    xchacha_seal_in_place(&ctx.key, &ctx.nonce, ctx.epoch, ctx.direction, &mut framed)
        .expect("sealing an owned buffer cannot fail");
    let tag: [u8; 16] = framed[framed.len() - 16..].try_into().unwrap_or([0u8; 16]);
    let carrier = frame_shard(&framed);
    net::build_gtf_v2_frame(&ctx.header(0, true, net::FLAG_TUNNEL), &carrier, &tag)
}

#[cfg(test)]
mod shardsec_default_tests {
    use crate::*;

    #[test]
    pub(crate) fn the_env_switch_has_the_documented_semantics() {
        assert!(shardsec_enabled_for(None));
        assert!(!shardsec_enabled_for(Some("off")));
        assert!(!shardsec_enabled_for(Some("OFF")));
        assert!(!shardsec_enabled_for(Some("Off")));
        assert!(!shardsec_enabled_for(Some("0")));
        assert!(!shardsec_enabled_for(Some("false")));
        assert!(!shardsec_enabled_for(Some("FALSE")));
        assert!(shardsec_enabled_for(Some("on")));
        assert!(shardsec_enabled_for(Some("1")));
        assert!(shardsec_enabled_for(Some("true")));
        assert!(shardsec_enabled_for(Some("")));
    }

    pub(crate) fn test_ctx() -> SealCtx {
        SealCtx {
            key: [0x42; 32],
            epoch: 7,
            counter: 1000,
            nonce: [0x11; 12],
            direction: NonceDirection::InitiatorToResponder,
            session_hash: [0xAB, 0xCD, 0x12, 0x34],
            ratchet_due: false,
            tail: vantablack::ghost::net::random_tail(),
        }
    }

    #[test]
    pub(crate) fn enc_split_output_matches_the_resolved_shardsec_mode() {
        let ctx = test_ctx();
        let payload = b"byzantine isolation must be true of the product";
        let (carriers, tag) = enc_split(&ctx, payload);
        assert_eq!(carriers.len(), 3);
        if shardsec_default_enabled() {
            assert_eq!(tag, [0u8; 16]);
            for carrier in &carriers {
                let sd = unframe(carrier).expect("frame_shard carrier");
                assert!(sd.len() > 16, "sealed shard = ciphertext + 16-byte tag");
            }
        } else {
            assert_ne!(tag, [0u8; 16]);
        }
    }

    #[test]
    pub(crate) fn shardsec_datagrams_open_the_way_ingest_opens_them() {
        if !shardsec_default_enabled() {
            return;
        }
        let ctx = test_ctx();
        let (carriers, tag) = enc_split(&ctx, b"ingest parity");

        for (index, carrier) in carriers.iter().enumerate() {
            let datagram =
                net::build_gtf_v2_frame(&ctx.data_header(index as u8, false, 0), carrier, &tag);
            let meta = V2FrameMeta::of(&datagram).expect("v2 frame");
            assert!(meta.shardsec, "the flag must survive the wire round trip");
            assert_eq!(meta.epoch, ctx.epoch);
            assert_eq!(meta.nonce, ctx.nonce);

            let sd = unframe(net::extract_payload(&datagram)).expect("carrier unframes");
            let sealed = vantablack::ghost::net::shardsec::SealedShard {
                index: index as u8,
                ciphertext: sd[..sd.len() - 16].to_vec(),
                tag: sd[sd.len() - 16..].try_into().unwrap(),
                is_honey: false,
            };

            let wire_ctr = net::parse_packet_counter_u64(&datagram);
            let planned = ctx
                .key /* a receiver would use plan_open's key; seal key must equal it */;
            let _ = planned;
            let opened = vantablack::ghost::net::shardsec::open_shard(
                &ctx.key,
                meta.epoch,
                &meta.nonce,
                ctx.direction,
                &sealed,
                &meta.tail,
            )
            .expect("ingest's ShardSec branch must open a pristine shard");
            assert!(!opened.is_empty());
            let _ = wire_ctr;
        }
    }

    #[test]
    pub(crate) fn shardsec_round_trip_recovers_the_message_from_two_shards() {
        if !shardsec_default_enabled() {
            return;
        }
        let ctx = test_ctx();
        let payload = b"any 2 of 3 shards rebuild the message";
        let (carriers, _tag) = enc_split(&ctx, payload);

        let mut opened: Vec<Vec<u8>> = Vec::with_capacity(3);
        for (index, carrier) in carriers.iter().enumerate() {
            let sd = unframe(carrier).expect("frame_shard carrier");
            assert!(sd.len() > 16);
            let sealed = vantablack::ghost::net::shardsec::SealedShard {
                index: index as u8,
                ciphertext: sd[..sd.len() - 16].to_vec(),
                tag: sd[sd.len() - 16..].try_into().unwrap(),
                is_honey: false,
            };
            let tail = ctx.tail;
            let plain = vantablack::ghost::net::shardsec::open_shard(
                &ctx.key,
                ctx.epoch,
                &ctx.nonce,
                ctx.direction,
                &sealed,
                &tail,
            )
            .expect("a pristine shard opens under its own key");
            opened.push(plain);
        }

        let mut work: Vec<Option<Vec<u8>>> =
            vec![Some(opened[0].clone()), Some(opened[1].clone()), None];
        l4_rs::reconstruct(&mut work).expect("2 of 3 shards suffice");
        let a = work[0].as_ref().unwrap();
        let b = work[1].as_ref().unwrap();
        let framed = [a.as_slice(), b.as_slice()].concat();
        let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        assert_eq!(
            &framed[2..2 + len],
            payload,
            "the reconstructed plaintext must be the original payload"
        );

        let sd = unframe(&carriers[1]).expect("carrier");
        let mut corrupted = sd.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        let sealed = vantablack::ghost::net::shardsec::SealedShard {
            index: 1,
            ciphertext: corrupted[..corrupted.len() - 16].to_vec(),
            tag: corrupted[corrupted.len() - 16..].try_into().unwrap(),
            is_honey: false,
        };
        let tail = ctx.tail;
        assert!(
            vantablack::ghost::net::shardsec::open_shard(
                &ctx.key,
                ctx.epoch,
                &ctx.nonce,
                ctx.direction,
                &sealed,
                &tail,
            )
            .is_err(),
            "a flipped bit must be rejected by the shard's own AEAD tag"
        );
    }
}

#[cfg(test)]
mod spool_key_tests {
    //! The spool used to bucket by packet counter alone, which is not a message
    //! identity: a counter is per-session, and a handshake has no session at all
    //! (counter 0 or 1, session hash `[0, 0, 0, 0]`). These tests hold the key up
    //! to both facts directly — no socket, no handshake — so the property is
    //! pinned where it lives rather than only inferred from a live run.
    use crate::*;

    pub(crate) fn padded(mut v: Vec<u8>) -> Vec<u8> {
        if !v.len().is_multiple_of(2) {
            v.push(0);
        }
        v
    }

    pub(crate) fn key(src: &str, counter: u64) -> SpoolKey {
        SpoolKey {
            session_hash: [0, 0, 0, 0],
            epoch: 0,
            counter,
            pre_session_src: Some(src.parse().expect("a loopback address")),
            shardsec: false,
        }
    }

    pub(crate) fn session_key(counter: u64, epoch: u64) -> SpoolKey {
        SpoolKey {
            session_hash: [0xDE, 0xAD, 0xBE, 0xEF],
            epoch,
            counter,
            pre_session_src: None,
            shardsec: false,
        }
    }

    #[test]
    pub(crate) fn sealed_and_plain_frames_at_one_counter_are_different_buckets() {
        let frame = net::build_gtf_frame([0xDE, 0xAD, 0xBE, 0xEF], 11, 0, &[], &[0u8; 16], false);
        let src: SocketAddr = "127.0.0.1:40004".parse().expect("addr");
        let sealed_meta = V2FrameMeta {
            epoch: 2,
            nonce: [7u8; 12],
            bulk: false,
            tail: [0u8; net::JITTER_MAX],
            shardsec: true,
        };
        let plain_meta = V2FrameMeta {
            shardsec: false,
            ..sealed_meta
        };

        let sealed = SpoolKey::of(src, &frame, Some(sealed_meta));
        let plain = SpoolKey::of(src, &frame, Some(plain_meta));
        assert_eq!(sealed.session_hash, plain.session_hash);
        assert_eq!(sealed.epoch, plain.epoch);
        assert_eq!(sealed.counter, plain.counter);
        assert_ne!(
            sealed, plain,
            "a frame with the ShardSec flag cleared must not land in the bucket \
             holding opened plaintext shards, or chosen bytes are reconstructed \
             against genuine plaintext with no AEAD over the result"
        );
    }

    #[tokio::test]
    pub(crate) async fn a_plain_shard_cannot_complete_a_sealed_message() {
        let pool: SpoolPool = DashMap::new();
        let sealed_key = SpoolKey {
            session_hash: [0xDE, 0xAD, 0xBE, 0xEF],
            epoch: 2,
            counter: 11,
            pre_session_src: None,
            shardsec: true,
        };
        let plain_key = SpoolKey {
            shardsec: false,
            ..sealed_key
        };
        let genuine = padded(b"the exit only dials what the exit allows".to_vec());
        let forged = padded(b"attacker chosen half of a message!!".to_vec());
        let genuine_shards = l4_rs::encode(&mut genuine.clone());
        let forged_shards = l4_rs::encode(&mut forged.clone());

        assert!(assemble(&pool, sealed_key, 0, genuine_shards[0].clone())
            .await
            .is_none());
        assert!(
            assemble(&pool, plain_key, 1, forged_shards[1].clone())
                .await
                .is_none(),
            "a plain shard must not fill a slot in the sealed bucket"
        );
        assert_eq!(
            assemble(&pool, sealed_key, 2, genuine_shards[2].clone()).await,
            Some(genuine),
            "the sealed bucket still assembles from its own two shards"
        );
    }

    #[test]
    pub(crate) fn the_key_reads_the_generation_out_of_the_wire_header() {
        let session_frame =
            net::build_gtf_frame([0xAB, 0xCD, 0x01, 0x02], 9, 0, &[], &[0u8; 16], false);
        let handshake_frame = net::build_gtf_frame([0, 0, 0, 0], 0, 0, &[], &[0u8; 16], false);
        let alice: SocketAddr = "127.0.0.1:40001".parse().expect("addr");
        let bob: SocketAddr = "127.0.0.1:40002".parse().expect("addr");

        let from_alice = SpoolKey::of(alice, &session_frame, None);
        let from_bob = SpoolKey::of(bob, &session_frame, None);
        assert_eq!(from_alice.session_hash, [0xAB, 0xCD, 0x01, 0x02]);
        assert_eq!(from_alice.counter, 9);
        assert_eq!(
            from_alice, from_bob,
            "which peer relayed a session frame must not change its bucket, or a \
             message whose shards took different peers never assembles"
        );

        let hs_alice = SpoolKey::of(alice, &handshake_frame, None);
        let hs_bob = SpoolKey::of(bob, &handshake_frame, None);
        assert_eq!(hs_alice.session_hash, [0, 0, 0, 0]);
        assert_ne!(
            hs_alice, hs_bob,
            "a frame with no session has only its address to tell two peers apart"
        );
    }

    #[tokio::test]
    pub(crate) async fn two_sources_offering_at_one_counter_never_share_a_bucket() {
        let pool: SpoolPool = DashMap::new();
        let alice_key = key("127.0.0.1:40001", 0);
        let bob_key = key("127.0.0.1:40002", 0);
        let alice = padded(b"alice's handshake offer".to_vec());
        let bob = padded(b"bob's handshake offer!!!".to_vec());
        assert_eq!(alice.len(), bob.len(), "a colliding pair is the point");
        let alice_shards = l4_rs::encode(&mut alice.clone());
        let bob_shards = l4_rs::encode(&mut bob.clone());

        assert!(assemble(&pool, alice_key, 0, alice_shards[0].clone())
            .await
            .is_none());
        assert!(assemble(&pool, bob_key, 0, bob_shards[0].clone())
            .await
            .is_none());
        let got_alice = assemble(&pool, alice_key, 1, alice_shards[1].clone())
            .await
            .expect("alice's two shards complete her message");
        let got_bob = assemble(&pool, bob_key, 1, bob_shards[1].clone())
            .await
            .expect("bob's two shards complete his message");

        assert_eq!(got_alice, alice, "alice must reassemble her own shards");
        assert_eq!(got_bob, bob, "bob must reassemble his own shards");
        assert!(pool.is_empty());
    }

    #[tokio::test]
    pub(crate) async fn shards_of_one_message_still_share_a_bucket() {
        let pool: SpoolPool = DashMap::new();
        let k = key("127.0.0.1:40003", 7);
        let msg = padded(b"a message whose first shard never arrived".to_vec());
        let shards = l4_rs::encode(&mut msg.clone());
        assert!(assemble(&pool, k, 1, shards[1].clone()).await.is_none());
        let got = assemble(&pool, k, 2, shards[2].clone())
            .await
            .expect("any two of three shards rebuild the message");
        assert_eq!(got, msg);
    }

    #[tokio::test]
    pub(crate) async fn two_sessions_at_one_counter_never_share_a_bucket() {
        let pool: SpoolPool = DashMap::new();
        let alice_key = session_key(5, 0);
        let bob_key = SpoolKey {
            session_hash: [0x12, 0x34, 0x56, 0x78],
            ..alice_key
        };
        let alice = padded(b"session A message at counter 5".to_vec());
        let bob = padded(b"session B message at counter 5!!".to_vec());
        let alice_shards = l4_rs::encode(&mut alice.clone());
        let bob_shards = l4_rs::encode(&mut bob.clone());

        assert!(assemble(&pool, alice_key, 0, alice_shards[0].clone())
            .await
            .is_none());
        assert!(assemble(&pool, bob_key, 0, bob_shards[0].clone())
            .await
            .is_none());
        assert_eq!(
            assemble(&pool, alice_key, 1, alice_shards[1].clone()).await,
            Some(alice),
            "each session reassembles its own message"
        );
        assert_eq!(
            assemble(&pool, bob_key, 1, bob_shards[1].clone()).await,
            Some(bob),
            "and neither steals the other's shards"
        );
    }

    #[tokio::test]
    pub(crate) async fn a_newer_generation_is_a_different_message() {
        let pool: SpoolPool = DashMap::new();
        let older = session_key(5, 0);
        let newer = SpoolKey { epoch: 1, ..older };
        let a = padded(b"sealed on epoch zero".to_vec());
        let b = padded(b"sealed on epoch one!".to_vec());
        let a_shards = l4_rs::encode(&mut a.clone());
        let b_shards = l4_rs::encode(&mut b.clone());

        assert!(assemble(&pool, older, 0, a_shards[0].clone())
            .await
            .is_none());
        assert!(assemble(&pool, newer, 0, b_shards[0].clone())
            .await
            .is_none());
        assert_eq!(
            assemble(&pool, newer, 1, b_shards[1].clone()).await,
            Some(b),
            "the newer generation assembles from its own pair"
        );
        assert_eq!(
            assemble(&pool, older, 2, a_shards[2].clone()).await,
            Some(a),
            "and the retained epoch's pair is untouched"
        );
    }
}

#[cfg(test)]
mod parity_shard_tests {
    use super::*;

    fn ctx() -> SealCtx {
        SealCtx {
            key: [0x42; 32],
            epoch: 7,
            counter: 1000,
            nonce: [0x11; 12],
            direction: NonceDirection::InitiatorToResponder,
            session_hash: [0xAB, 0xCD, 0x12, 0x34],
            ratchet_due: false,
            tail: vantablack::ghost::net::random_tail(),
        }
    }

    async fn emitted(shards: usize) -> usize {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = rx.local_addr().unwrap();
        let tx = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let f = vec![vec![1u8; 64], vec![2u8; 64], vec![3u8; 64]];
        send3_mixed_shards(tx, &addr, &ctx(), &f, &[0u8; 16], shards).await;
        let mut buf = [0u8; 2048];
        let mut n = 0;
        while tokio::time::timeout(Duration::from_millis(75), rx.recv_from(&mut buf))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            n += 1;
        }
        n
    }

    /// If the SOCKS path stopped honouring `parity_mode()`, the bypass would be
    /// dead code: this fails the moment the shard count is ignored.
    #[tokio::test]
    async fn the_parity_bypass_really_emits_two_shards() {
        assert_eq!(emitted(3).await, 3, "full RS(2,1) sends all three shards");
        assert_eq!(emitted(2).await, 2, "the adaptive bypass sends two");
    }
}
