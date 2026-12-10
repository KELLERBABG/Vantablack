//! Ephemeral KEM key pool (Track B2).
//!
//! A handshake needs three fresh ephemeral keys: X25519, ML-KEM-512 and
//! ML-KEM-768. `initiate_handshake` can be reached from the UDP pump thread
//! (mesh beacon, PEX, invite), so generating them there stalls every other
//! packet in the queue for as long as two KEM key generations take.
//!
//! This pool keeps a small stock of ready key sets: the packet thread pops
//! one, and a background thread that owns the generation cost refills the
//! stock.
//!
//! Invariants:
//! - A bundle is handed out at most once. The pool never re-uses a key.
//! - `take()` never blocks. If the stock is empty the caller generates one
//!   inline (the old behaviour), so a cold pool cannot stall a handshake.
//! - The stock never grows past the configured depth.
//! - `GHOST_KEYPOOL_DEPTH=0` disables the pool and the background thread; the
//!   default depth is [`DEFAULT_DEPTH`].

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use super::l1_kem::{
    generate_kyber768_keypair, generate_kyber_keypair, generate_x25519_keypair,
    DecapsulationKey512, DecapsulationKey768, EncapsulationKey512, EncapsulationKey768,
};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey};

/// Default number of ready key sets kept in the process-wide pool.
pub const DEFAULT_DEPTH: usize = 4;

/// How long the refill thread sleeps when the stock is full.
const REFILL_IDLE: Duration = Duration::from_millis(250);

/// One complete ephemeral key set for a single handshake.
///
/// Every field is used once and then dropped; secrets wipe themselves on drop.
pub struct KeyBundle {
    pub x_secret: EphemeralSecret,
    pub x_public: XPublicKey,
    pub kem512_public: EncapsulationKey512,
    pub kem512_secret: DecapsulationKey512,
    pub kem768_public: EncapsulationKey768,
    pub kem768_secret: DecapsulationKey768,
}

impl KeyBundle {
    /// Generate one bundle on the calling thread.
    pub fn generate() -> Self {
        let (x_secret, x_public) = generate_x25519_keypair();
        let (kem512_public, kem512_secret) = generate_kyber_keypair();
        let (kem768_public, kem768_secret) = generate_kyber768_keypair();
        Self {
            x_secret,
            x_public,
            kem512_public,
            kem512_secret,
            kem768_public,
            kem768_secret,
        }
    }
}

/// A bounded stock of pre-generated [`KeyBundle`]s.
pub struct KeyPool {
    stock: Mutex<VecDeque<KeyBundle>>,
    refilled: Condvar,
    depth: usize,
    stopping: AtomicBool,
    handed_out: AtomicUsize,
    generated: AtomicUsize,
}

impl KeyPool {
    /// A pool of `depth` key sets plus its background refill thread.
    ///
    /// A depth of 0 disables the pool: every `take()` generates inline and no
    /// thread is started.
    pub fn spawn(depth: usize) -> Arc<Self> {
        let pool = Self::manual(depth);
        let pool = Arc::new(pool);
        if depth > 0 {
            // One set up front keeps the first handshake off the slow path.
            pool.refill_once();
            spawn_refill_thread(&pool);
        }
        pool
    }

    /// A pool without a refill thread. Every `take()` past the stock generates
    /// inline. Used by tests and by the depth-0 path.
    fn manual(depth: usize) -> Self {
        Self {
            stock: Mutex::new(VecDeque::with_capacity(depth)),
            refilled: Condvar::new(),
            depth,
            stopping: AtomicBool::new(false),
            handed_out: AtomicUsize::new(0),
            generated: AtomicUsize::new(0),
        }
    }

    /// Pop one bundle. Never blocks: an empty stock generates inline.
    pub fn take(&self) -> KeyBundle {
        self.handed_out.fetch_add(1, Ordering::Relaxed);
        let mut stock = self.lock_stock();
        let popped = stock.pop_front();
        drop(stock);
        // Wake the refill thread; it re-checks the depth under the lock.
        self.refilled.notify_one();
        match popped {
            Some(bundle) => bundle,
            None => {
                self.generated.fetch_add(1, Ordering::Relaxed);
                KeyBundle::generate()
            }
        }
    }

    /// Generate one bundle if the stock is below depth. Returns whether one was
    /// added. Generation runs outside the lock, so taker and refiller do not
    /// block each other for the cost of a keygen.
    pub fn refill_once(&self) -> bool {
        if self.len() >= self.depth {
            return false;
        }
        let bundle = KeyBundle::generate();
        self.generated.fetch_add(1, Ordering::Relaxed);
        let mut stock = self.lock_stock();
        if stock.len() >= self.depth {
            return false;
        }
        stock.push_back(bundle);
        true
    }

    /// Number of key sets ready right now.
    pub fn len(&self) -> usize {
        self.lock_stock().len()
    }

    /// True when the stock is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured maximum stock.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Bundles handed out since start.
    pub fn handed_out(&self) -> usize {
        self.handed_out.load(Ordering::Relaxed)
    }

    /// Bundles generated (refilled or inline) since start.
    pub fn generated(&self) -> usize {
        self.generated.load(Ordering::Relaxed)
    }

    /// Stop the refill thread after its current wait.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.refilled.notify_all();
    }

    fn lock_stock(&self) -> MutexGuard<'_, VecDeque<KeyBundle>> {
        // A panic in a taker must not poison the stock: the pool holds no
        // invariant that a panic could break, only whole keys.
        self.stock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for KeyPool {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_refill_thread(pool: &Arc<KeyPool>) {
    let weak: Weak<KeyPool> = Arc::downgrade(pool);
    let _ = std::thread::Builder::new()
        .name("ggn-keypool".to_string())
        .spawn(move || {
            while let Some(pool) = weak.upgrade() {
                if pool.stopping.load(Ordering::Relaxed) {
                    break;
                }
                if !pool.refill_once() {
                    let stock = pool.lock_stock();
                    let _ = pool
                        .refilled
                        .wait_timeout(stock, REFILL_IDLE)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
        });
}

/// The process-wide pool used by the handshake path.
pub fn global() -> &'static Arc<KeyPool> {
    static POOL: OnceLock<Arc<KeyPool>> = OnceLock::new();
    POOL.get_or_init(|| KeyPool::spawn(depth_from_env()))
}

/// Take one bundle from the process-wide pool.
pub fn take() -> KeyBundle {
    global().take()
}

/// Depth from `GHOST_KEYPOOL_DEPTH`, or [`DEFAULT_DEPTH`] when unset or invalid.
fn depth_from_env() -> usize {
    std::env::var("GHOST_KEYPOOL_DEPTH")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_DEPTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};

    #[test]
    fn a_fresh_bundle_round_trips_both_kem_sizes() {
        let bundle = KeyBundle::generate();

        let (ct512, sent512) = bundle.kem512_public.encapsulate();
        let got512 = bundle.kem512_secret.decapsulate(&ct512);
        assert_eq!(sent512.as_slice(), got512.as_slice());

        let (ct768, sent768) = bundle.kem768_public.encapsulate();
        let got768 = bundle.kem768_secret.decapsulate(&ct768);
        assert_eq!(sent768.as_slice(), got768.as_slice());
    }

    #[test]
    fn the_pool_hands_each_bundle_out_once() {
        let pool = KeyPool::manual(2);
        assert!(pool.refill_once());
        assert!(pool.refill_once());
        assert!(!pool.refill_once());

        let first = pool.take();
        let second = pool.take();
        assert_ne!(first.x_public.as_bytes(), second.x_public.as_bytes());
        assert_ne!(
            first.kem512_public.to_bytes(),
            second.kem512_public.to_bytes()
        );
        assert_ne!(
            first.kem768_public.to_bytes(),
            second.kem768_public.to_bytes()
        );
        assert!(pool.is_empty());
        assert_eq!(pool.handed_out(), 2);
    }

    #[test]
    fn an_empty_pool_falls_back_to_an_inline_bundle() {
        let pool = KeyPool::manual(0);
        assert!(pool.is_empty());
        let bundle = pool.take();
        assert!(pool.is_empty());
        assert_eq!(pool.handed_out(), 1);
        assert_eq!(pool.generated(), 1);

        let (ct, sent) = bundle.kem768_public.encapsulate();
        assert_eq!(
            bundle.kem768_secret.decapsulate(&ct).as_slice(),
            sent.as_slice()
        );
    }

    #[test]
    fn the_stock_never_grows_past_its_depth() {
        let pool = KeyPool::manual(3);
        for _ in 0..10 {
            pool.refill_once();
        }
        assert_eq!(pool.len(), pool.depth());
        assert_eq!(pool.len(), 3);
    }

    #[test]
    fn a_take_makes_room_and_the_refill_fills_it() {
        let pool = KeyPool::manual(2);
        pool.refill_once();
        pool.refill_once();
        assert_eq!(pool.len(), 2);

        let _bundle = pool.take();
        assert_eq!(pool.len(), 1);
        assert!(pool.refill_once());
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.generated(), 3);
    }

    #[test]
    fn the_global_pool_can_be_taken_from() {
        let first = take();
        let second = take();
        assert_ne!(first.x_public.as_bytes(), second.x_public.as_bytes());
    }
}
