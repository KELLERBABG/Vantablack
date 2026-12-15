//! B1 — a zero-copy, fixed-size slab pool for the packet path.
//!
//! The packet path currently allocates a fresh `Vec<u8>` for every frame it
//! sends: one for the plaintext, one for the sealed copy, and one more if a
//! header is prepended after encryption. At a few hundred thousand frames per
//! second that is the dominant cost in the allocator, and it is the reason the
//! TX path cannot use `encrypt_in_place_detached` today.
//!
//! The TUN uplink pump in `src/daemon/vpn_pumps.rs` seals its drained batch
//! through [`crate::ghost::net::vpn::client::seal_from_tun_slab`] into these
//! buffers; an exhausted pool falls back to the owned seal path.
//!
//! * [`SlabPool`] hands out whole 64 KiB blocks from a bounded free list.
//!   After the pool is warm, [`SlabPool::acquire`] is a `Vec::pop` and the
//!   `FrameBuf` that comes back has no allocation of its own.
//! * [`FrameBuf`] is a writable window over one block with a movable start, so
//!   a header can be written *in front of* a payload that was already sealed
//!   (`push_front`) without copying the payload again.
//! * [`FrameBuf::seal_in_place`] uses `encrypt_in_place_detached`, so the
//!   ciphertext replaces the plaintext in the same memory and the tag travels
//!   separately. There is no second buffer.
//!
//! The pool is bounded twice: `depth` blocks are preallocated, and at most
//! `2 * depth` buffers may be outstanding. A path that forgets to drop a buffer
//! therefore fails visibly (the pool runs dry and [`SlabPool::acquire`] returns
//! `None`) instead of growing until the process runs out of memory. A buffer
//! that returns after the free list is full is dropped, not pushed, so the pool
//! cannot grow past its size.
//!
//! Sizing: one block per in-flight frame is enough for the TUN loop, which
//! batches 16 frames per wakeup and holds at most one batch at a time.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{generic_array::GenericArray, AeadInPlace};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

/// Bytes per block. One block holds the largest bulk frame
/// (`TUN_MTU` + header + tag) with headroom to spare, and 64 KiB is also the
/// largest GSO aggregate, so a block can be handed to the kernel as one write.
pub const SLAB_BLOCK_BYTES: usize = 64 * 1024;

/// Blocks a pool preallocates when the caller does not say otherwise.
pub const DEFAULT_SLAB_DEPTH: usize = 64;

const TAG_BYTES: usize = 16;

/// One cache-line-aligned block. The alignment keeps the start of the packet
/// on a 64-byte boundary, which is what the vectorised AEAD paths want and what
/// stops two buffers from sharing a line.
#[repr(align(64))]
struct Block([u8; SLAB_BLOCK_BYTES]);

/// The buffer was already full. Returned as a value, never a panic: a full
/// frame at the edge of a block is a routing decision, not a bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabError {
    /// The write did not fit in the remaining capacity (or the headroom).
    Full,
}

impl fmt::Display for SlabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the frame buffer has no room for that write")
    }
}

impl std::error::Error for SlabError {}

/// The AEAD tag did not verify (only [`FrameBuf::open_in_place`] returns this).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The detached tag did not match the ciphertext and associated data.
    Rejected,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the frame did not authenticate")
    }
}

impl std::error::Error for OpenError {}

struct PoolInner {
    free: Mutex<Vec<Box<Block>>>,
    depth: usize,
    max_outstanding: usize,
    outstanding: std::sync::atomic::AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    recycled: AtomicU64,
    dropped: AtomicU64,
}

/// A bounded free list of 64 KiB blocks.
///
/// Cheap to clone (`Arc`); every clone shares the same blocks and counters.
#[derive(Clone)]
pub struct SlabPool {
    inner: Arc<PoolInner>,
}

impl fmt::Debug for SlabPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabPool")
            .field("depth", &self.inner.depth)
            .field("available", &self.available())
            .field("hits", &self.hits())
            .field("misses", &self.misses())
            .finish()
    }
}

impl SlabPool {
    /// Preallocates `depth` blocks (at least one) and allows at most
    /// `2 * depth` buffers to be outstanding at once.
    pub fn new(depth: usize) -> Self {
        let depth = depth.max(1);
        let mut free = Vec::with_capacity(depth);
        for _ in 0..depth {
            free.push(Box::new(Block([0u8; SLAB_BLOCK_BYTES])));
        }
        Self {
            inner: Arc::new(PoolInner {
                free: Mutex::new(free),
                depth,
                max_outstanding: depth.saturating_mul(2),
                outstanding: std::sync::atomic::AtomicUsize::new(0),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
                recycled: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
            }),
        }
    }

    /// A pool with [`DEFAULT_SLAB_DEPTH`] blocks.
    pub fn default_sized() -> Self {
        Self::new(DEFAULT_SLAB_DEPTH)
    }

    /// Takes one block. Returns `None` when `2 * depth` buffers are already
    /// outstanding — the caller must treat that as backpressure, not retry in a
    /// tight loop.
    pub fn acquire(&self) -> Option<FrameBuf> {
        // Bounded claim on an outstanding slot. A compare-exchange loop keeps
        // this available on the pinned toolchain (newer ones rename
        // `fetch_update`) and never blocks.
        let mut current = self.inner.outstanding.load(Ordering::Acquire);
        loop {
            if current >= self.inner.max_outstanding {
                return None;
            }
            match self.inner.outstanding.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        let pooled = {
            let mut free = self.inner.free.lock().unwrap_or_else(|e| e.into_inner());
            free.pop()
        };
        let block = match pooled {
            Some(block) => {
                self.inner.hits.fetch_add(1, Ordering::Relaxed);
                block
            }
            None => {
                // Only reachable while more than `depth` buffers are in flight
                // at the same time. Counted so a test can prove the steady
                // state does not come here.
                self.inner.misses.fetch_add(1, Ordering::Relaxed);
                Box::new(Block([0u8; SLAB_BLOCK_BYTES]))
            }
        };
        Some(FrameBuf {
            block: Some(block),
            start: 0,
            len: 0,
            pool: Arc::clone(&self.inner),
        })
    }

    /// Blocks currently sitting in the free list.
    pub fn available(&self) -> usize {
        self.inner
            .free
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Buffers handed out from the free list (`Vec::pop`, no allocation).
    pub fn hits(&self) -> u64 {
        self.inner.hits.load(Ordering::Relaxed)
    }

    /// Buffers that had to be allocated because the free list was empty.
    pub fn misses(&self) -> u64 {
        self.inner.misses.load(Ordering::Relaxed)
    }

    /// Buffers that came back to the free list.
    pub fn recycled(&self) -> u64 {
        self.inner.recycled.load(Ordering::Relaxed)
    }

    /// Buffers dropped because the free list was already full.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Buffers currently checked out.
    pub fn outstanding(&self) -> usize {
        self.inner.outstanding.load(Ordering::Acquire)
    }

    /// Configured depth (preallocated blocks).
    pub fn depth(&self) -> usize {
        self.inner.depth
    }

    /// Hard cap on outstanding buffers.
    pub fn max_outstanding(&self) -> usize {
        self.inner.max_outstanding
    }
}

/// A writable window over one pooled block.
///
/// The window is `[start, start + len)`. `push_front` moves `start` back, which
/// is how a header is prepended without moving the payload.
pub struct FrameBuf {
    block: Option<Box<Block>>,
    start: usize,
    len: usize,
    pool: Arc<PoolInner>,
}

impl fmt::Debug for FrameBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBuf")
            .field("len", &self.len)
            .field("headroom", &self.start)
            .finish()
    }
}

impl FrameBuf {
    /// Bytes written (or sealed) in the window.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes still available after the current end.
    pub fn spare(&self) -> usize {
        SLAB_BLOCK_BYTES.saturating_sub(self.start.saturating_add(self.len))
    }

    /// Bytes reserved in front of the window (`push_front` grows this).
    pub fn headroom(&self) -> usize {
        self.start
    }

    pub fn as_slice(&self) -> &[u8] {
        let block = self.block.as_ref().expect("block present until Drop");
        &block.0[self.start..self.start.saturating_add(self.len)]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let start = self.start;
        let end = self.start.saturating_add(self.len);
        let block = self.block.as_mut().expect("block present until Drop");
        &mut block.0[start..end]
    }

    /// Drops the contents but keeps the block and its headroom.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends `data` at the end of the window.
    pub fn extend_from_slice(&mut self, data: &[u8]) -> Result<(), SlabError> {
        if data.len() > self.spare() {
            return Err(SlabError::Full);
        }
        let start = self.start.saturating_add(self.len);
        let end = start.saturating_add(data.len());
        let block = self.block.as_mut().expect("block present until Drop");
        block.0[start..end].copy_from_slice(data);
        self.len = self.len.saturating_add(data.len());
        Ok(())
    }

    /// Reserves `bytes` of headroom in front of the window.
    ///
    /// Only valid on an empty buffer: the header slot is created before the
    /// payload is written, and filled with [`FrameBuf::push_front`] afterwards.
    /// That is the order the TX path needs, because the payload is sealed while
    /// the header is still unknown.
    pub fn reserve_head(&mut self, bytes: usize) -> Result<(), SlabError> {
        if self.len != 0 || bytes > SLAB_BLOCK_BYTES {
            return Err(SlabError::Full);
        }
        self.start = bytes;
        Ok(())
    }

    /// Writes `head` immediately before the window. Nothing already written
    /// moves, so a header can be added after the payload was sealed in place.
    pub fn push_front(&mut self, head: &[u8]) -> Result<(), SlabError> {
        if head.len() > self.start {
            return Err(SlabError::Full);
        }
        self.start = self.start.saturating_sub(head.len());
        let start = self.start;
        let end = start.saturating_add(head.len());
        let block = self.block.as_mut().expect("block present until Drop");
        block.0[start..end].copy_from_slice(head);
        self.len = self.len.saturating_add(head.len());
        Ok(())
    }

    /// Encrypts the window in place and returns the detached tag.
    ///
    /// The ciphertext replaces the plaintext; `len` does not change, and no
    /// second buffer is touched.
    pub fn seal_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
    ) -> Result<[u8; TAG_BYTES], OpenError> {
        let cipher = XChaCha20Poly1305::new(key.into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, self.as_mut_slice())
            .map_err(|_| OpenError::Rejected)?;
        let mut out = [0u8; TAG_BYTES];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Verifies and decrypts the window in place. Used by tests today; the
    /// receive path keeps its existing two-stage guard and calls the same AEAD.
    pub fn open_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        tag: &[u8; TAG_BYTES],
    ) -> Result<(), OpenError> {
        let cipher = XChaCha20Poly1305::new(key.into());
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                aad,
                self.as_mut_slice(),
                GenericArray::from_slice(tag),
            )
            .map_err(|_| OpenError::Rejected)
    }

    /// Address of the backing block. Stable while a block is reused, which is
    /// how the reuse test proves no copy happened.
    pub fn block_id(&self) -> usize {
        self.block
            .as_ref()
            .map(|b| b.as_ref() as *const Block as usize)
            .unwrap_or(0)
    }
}

impl AsRef<[u8]> for FrameBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for FrameBuf {
    fn drop(&mut self) {
        if let Some(block) = self.block.take() {
            let mut free = self.pool.free.lock().unwrap_or_else(|e| e.into_inner());
            if free.len() < self.pool.depth {
                free.push(block);
                self.pool.recycled.fetch_add(1, Ordering::Relaxed);
            } else {
                // The pool is already full: drop the block rather than grow
                // past `depth`. Counted so the test can see it.
                self.pool.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.pool.outstanding.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [0x42; 32]
    }

    fn nonce() -> [u8; 24] {
        [0x07; 24]
    }

    #[test]
    fn the_pool_reuses_the_same_block_in_the_steady_state() {
        let pool = SlabPool::new(2);
        assert_eq!(pool.available(), 2);
        let mut first_block = None;
        for i in 0..8 {
            let mut buf = pool.acquire().expect("a warm pool hands out a block");
            if let Some(id) = first_block {
                assert_eq!(buf.block_id(), id, "same block every round");
            }
            first_block = Some(buf.block_id());
            buf.extend_from_slice(&[i as u8; 32]).expect("fits");
            drop(buf);
            assert_eq!(pool.available(), 2, "the block came back");
        }
        assert_eq!(pool.misses(), 0, "no allocation after warmup");
        assert_eq!(pool.hits(), 8);
        assert_eq!(pool.recycled(), 8);
        assert_eq!(pool.outstanding(), 0);
    }

    #[test]
    fn a_full_pool_refuses_a_new_buffer_instead_of_allocating() {
        let pool = SlabPool::new(1);
        assert_eq!(pool.max_outstanding(), 2);
        let _a = pool.acquire().expect("first");
        let _b = pool.acquire().expect("second");
        assert!(
            pool.acquire().is_none(),
            "over the cap: refuse, do not grow"
        );
        assert_eq!(pool.outstanding(), 2);
    }

    #[test]
    fn drop_returns_each_block_exactly_once() {
        let pool = SlabPool::new(3);
        let a = pool.acquire().expect("a");
        let b = pool.acquire().expect("b");
        drop(a);
        assert_eq!(pool.available(), 2);
        drop(b);
        assert_eq!(pool.available(), 3);
        assert_eq!(pool.outstanding(), 0);
        assert_eq!(pool.dropped(), 0);
    }

    #[test]
    fn an_extra_block_is_dropped_not_pushed_past_the_depth() {
        let pool = SlabPool::new(1);
        let a = pool.acquire().expect("a");
        let b = pool.acquire().expect("b");
        drop(a);
        assert_eq!(pool.available(), 1);
        drop(b);
        assert_eq!(pool.available(), 1, "the free list never grows past depth");
        assert_eq!(pool.dropped(), 1);
    }

    #[test]
    fn detached_seal_replaces_the_plaintext_in_place() {
        let pool = SlabPool::new(1);
        let mut buf = pool.acquire().expect("block");
        let plaintext = b"the quick brown fox jumps over the lazy dog";
        buf.extend_from_slice(plaintext).expect("fits");
        let block_before = buf.block_id();

        let tag = buf.seal_in_place(&key(), &nonce(), b"hdr").expect("seals");
        assert_eq!(
            buf.len(),
            plaintext.len(),
            "the tag is detached, not appended"
        );
        assert_eq!(buf.block_id(), block_before, "no second buffer");
        assert_ne!(buf.as_slice(), plaintext, "the plaintext is gone");

        buf.open_in_place(&key(), &nonce(), b"hdr", &tag)
            .expect("roundtrip");
        assert_eq!(buf.as_slice(), plaintext);
    }

    #[test]
    fn a_tampered_ciphertext_or_tag_does_not_open() {
        let pool = SlabPool::new(1);
        let mut buf = pool.acquire().expect("block");
        buf.extend_from_slice(b"payload").expect("fits");
        let tag = buf.seal_in_place(&key(), &nonce(), b"").expect("seals");
        buf.as_mut_slice()[0] ^= 0x01;
        assert_eq!(
            buf.open_in_place(&key(), &nonce(), b"", &tag),
            Err(OpenError::Rejected)
        );

        let mut buf = pool.acquire().expect("block");
        buf.extend_from_slice(b"payload").expect("fits");
        let _tag = buf.seal_in_place(&key(), &nonce(), b"").expect("seals");
        let bad = [0xFFu8; TAG_BYTES];
        assert_eq!(
            buf.open_in_place(&key(), &nonce(), b"", &bad),
            Err(OpenError::Rejected)
        );
    }

    #[test]
    fn headroom_lets_a_header_go_in_front_without_a_copy() {
        let pool = SlabPool::new(1);
        let mut buf = pool.acquire().expect("block");
        let id = buf.block_id();
        buf.reserve_head(4)
            .expect("empty buffer can reserve a header slot");
        assert_eq!(buf.headroom(), 4);
        buf.extend_from_slice(b"body").expect("fits");
        assert_eq!(buf.as_slice(), b"body");
        buf.push_front(b"GHDR").expect("headroom");
        assert_eq!(buf.block_id(), id, "the payload never moved");
        assert_eq!(buf.as_slice(), b"GHDRbody");
        assert_eq!(buf.headroom(), 0);
        assert_eq!(buf.len(), 8);
    }

    #[test]
    fn push_front_without_reserved_headroom_is_refused() {
        let pool = SlabPool::new(1);
        let mut buf = pool.acquire().expect("block");
        buf.extend_from_slice(b"body").expect("fits");
        assert_eq!(buf.push_front(b"H"), Err(SlabError::Full));
        assert_eq!(buf.as_slice(), b"body", "a refused header changes nothing");
        assert_eq!(
            buf.reserve_head(1),
            Err(SlabError::Full),
            "not while non-empty"
        );
    }

    #[test]
    fn a_write_past_the_block_is_refused() {
        let pool = SlabPool::new(1);
        let mut buf = pool.acquire().expect("block");
        assert_eq!(
            buf.extend_from_slice(&vec![0u8; SLAB_BLOCK_BYTES + 1]),
            Err(SlabError::Full)
        );
        assert_eq!(buf.len(), 0, "a refused write leaves the window untouched");
        buf.extend_from_slice(&vec![0u8; SLAB_BLOCK_BYTES])
            .expect("the whole block fits");
        assert_eq!(buf.push_front(b"x"), Err(SlabError::Full));
    }
}
