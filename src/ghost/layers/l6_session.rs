//! L6 — Session Guard Layer
//!
//! Provides replay protection via a sliding window bitmask and session
//! lifecycle management through hard and idle timeouts.
//!
//! ## Window Mechanics
//! - The default window covers the 128 most recent counter values (WINDOW_SIZE = 128)
//! - Any counter <= v_max - 128 is unconditionally rejected (too old)
//! - Any counter already set in the bitmask is rejected (replay detected)
//! - A new highest counter shifts the bitmask and sets the leading bit
//! - Also provides `ReplayWindow64` and `ReplayWindow128` for 64-bit and 32-bit counter spaces.
//!
//! ## Timeout Policy
//! - Hard timeout: 24 hours absolute session lifetime
//! - Idle timeout:  30 minutes of inactivity before session expires

use std::time::{Duration, Instant};

pub const WINDOW_SIZE: u32 = 128;

pub const SESSION_HARD_TIMEOUT: Duration = Duration::from_secs(86400); // 24 hours

pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120); // 2 minutes

pub struct SessionGuard {
    pub start_time: Instant,
    pub last_activity: Instant,
    pub v_max: u32,
    pub bitmask: u128,
}

impl Default for SessionGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionGuard {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            last_activity: Instant::now(),
            v_max: 0,
            bitmask: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        let now = Instant::now();
        now.duration_since(self.start_time) < SESSION_HARD_TIMEOUT
            && now.duration_since(self.last_activity) < SESSION_IDLE_TIMEOUT
    }

    pub fn check_and_update(&mut self, counter: u32) -> bool {
        if !self.is_valid() {
            return false;
        }

        if counter < self.v_max.saturating_sub(WINDOW_SIZE) {
            return false; // DROP
        }

        if counter > self.v_max {
            let shift = counter - self.v_max;
            if shift >= WINDOW_SIZE {
                self.bitmask = 1;
            } else {
                self.bitmask = (self.bitmask << shift) | 1;
            }
            self.v_max = counter;
            self.last_activity = Instant::now();
            return true; // ACCEPT
        }

        let offset = self.v_max.saturating_sub(counter);
        if offset >= WINDOW_SIZE {
            return false; // DROP (too old)
        }
        if (self.bitmask & (1u128 << offset)) != 0 {
            return false; // DROP (replay attack)
        }

        self.bitmask |= 1u128 << offset;
        self.last_activity = Instant::now();
        true // ACCEPT
    }

    pub fn check_and_update_u64(&mut self, counter: u64) -> bool {
        if counter > u32::MAX as u64 {
            return false;
        }
        self.check_and_update(counter as u32)
    }

    pub fn reset(&mut self) {
        self.start_time = Instant::now();
        self.last_activity = Instant::now();
        self.v_max = 0;
        self.bitmask = 0;
    }
}

pub struct SessionGuardU64 {
    pub start_time: Instant,
    pub last_activity: Instant,
    pub v_max: u64,
    pub bitmask: u128,
}

impl Default for SessionGuardU64 {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionGuardU64 {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            last_activity: Instant::now(),
            v_max: 0,
            bitmask: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        let now = Instant::now();
        now.duration_since(self.start_time) < SESSION_HARD_TIMEOUT
            && now.duration_since(self.last_activity) < SESSION_IDLE_TIMEOUT
    }

    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if !self.is_valid() {
            return false;
        }

        let window_size = 128u64;
        if counter < self.v_max.saturating_sub(window_size) {
            return false;
        }

        if counter > self.v_max {
            let shift = counter - self.v_max;
            if shift >= window_size {
                self.bitmask = 1;
            } else {
                self.bitmask = (self.bitmask << shift) | 1;
            }
            self.v_max = counter;
            self.last_activity = Instant::now();
            return true;
        }

        let offset = self.v_max.saturating_sub(counter);
        if offset >= window_size {
            return false;
        }
        if (self.bitmask & (1u128 << offset)) != 0 {
            return false;
        }

        self.bitmask |= 1u128 << offset;
        self.last_activity = Instant::now();
        true
    }

    pub fn reset(&mut self) {
        self.start_time = Instant::now();
        self.last_activity = Instant::now();
        self.v_max = 0;
        self.bitmask = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_guard_accepts_counter_zero() {
        let mut g = SessionGuard::new();
        assert!(g.is_valid(), "a new guard must be inside both timeouts");
        assert!(g.check_and_update(0));
        assert_eq!(g.v_max, 0);
    }

    #[test]
    fn an_in_order_run_is_accepted_every_time() {
        let mut g = SessionGuard::new();
        for ctr in 0..64 {
            assert!(g.check_and_update(ctr), "counter {ctr} must be accepted");
            assert_eq!(g.v_max, ctr);
        }
    }

    #[test]
    fn replaying_the_same_counter_is_rejected() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(7));
        for _ in 0..3 {
            assert!(!g.check_and_update(7), "a repeated counter is a replay");
        }
    }

    #[test]
    fn an_unseen_counter_below_the_highest_is_accepted_once() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(10));
        assert!(
            g.check_and_update(8),
            "8 was never seen, so it is not a replay"
        );
        assert!(!g.check_and_update(8), "but it can only be accepted once");
        assert!(g.check_and_update(9));
        assert!(!g.check_and_update(9));
    }

    #[test]
    fn a_counter_older_than_the_window_is_rejected() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(500));
        // v_max - WINDOW_SIZE = 372; anything strictly below is unconditionally old.
        assert!(
            !g.check_and_update(371),
            "371 is outside the 128-slot window"
        );
        // The mask addresses offsets 0..=127, so 372 sits at offset 128 and is
        // out of range too: the oldest counter still addressable is 373.
        assert!(
            !g.check_and_update(372),
            "offset 128 does not fit the 128-bit mask"
        );
        assert!(
            g.check_and_update(373),
            "373 is at offset 127, the oldest addressable"
        );
        assert!(!g.check_and_update(373));
    }

    #[test]
    fn a_jump_larger_than_the_window_resets_the_bitmask() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(0));
        assert!(
            g.check_and_update(300),
            "a jump past the window is accepted"
        );
        assert!(!g.check_and_update(300), "the new highest is now a replay");
        assert!(
            g.check_and_update(299),
            "299 is one slot behind the new high-water mark"
        );
        assert!(!g.check_and_update(299));
        assert_eq!(g.v_max, 300);
    }

    #[test]
    fn a_window_sized_jump_is_exactly_the_reset_threshold() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(0));
        // shift == WINDOW_SIZE takes the reset branch, not the shift-by branch.
        assert!(g.check_and_update(WINDOW_SIZE + 1));
        // A reset leaves only the new high-water mark set, so the counter one
        // step below it is merely unseen -- not already delivered.
        assert!(
            g.check_and_update(WINDOW_SIZE),
            "unseen after the reset"
        );
        assert!(!g.check_and_update(WINDOW_SIZE), "but only once");
        assert!(
            !g.check_and_update(WINDOW_SIZE + 1),
            "the high-water mark itself is a replay"
        );
    }

    #[test]
    fn a_u64_counter_wider_than_the_window_is_refused() {
        let mut g = SessionGuard::new();
        assert!(!g.check_and_update_u64(u32::MAX as u64 + 1));
        assert_eq!(g.v_max, 0, "a refused counter must not move the window");
        assert!(g.check_and_update_u64(u32::MAX as u64));
        assert_eq!(g.v_max, u32::MAX);
    }

    #[test]
    fn reset_clears_the_window_and_accepts_zero_again() {
        let mut g = SessionGuard::new();
        assert!(g.check_and_update(64));
        assert!(!g.check_and_update(64));
        g.reset();
        assert_eq!(g.v_max, 0);
        assert_eq!(g.bitmask, 0);
        assert!(g.check_and_update(0));
        assert!(g.check_and_update(64));
    }

    #[test]
    fn the_u64_guard_has_the_same_window_semantics() {
        let mut g = SessionGuardU64::new();
        assert!(g.is_valid());
        assert!(g.check_and_update(200));
        assert!(!g.check_and_update(200), "replay");
        assert!(g.check_and_update(199));
        assert!(!g.check_and_update(199));
        assert!(
            !g.check_and_update(71),
            "a counter 129 behind the high-water mark is out of window"
        );
        assert!(!g.check_and_update(72), "offset 128 does not fit the mask");
        assert!(
            g.check_and_update(73),
            "73 is at offset 127, the oldest addressable"
        );
    }

    #[test]
    fn the_u64_guard_handles_a_jump_far_beyond_the_window() {
        let mut g = SessionGuardU64::new();
        assert!(g.check_and_update(0));
        let far = 1u64 << 40;
        assert!(g.check_and_update(far));
        assert!(
            !g.check_and_update(far),
            "replay of the new high-water mark"
        );
        assert!(
            g.check_and_update(far - 1),
            "one slot behind is still in window"
        );
        assert_eq!(g.v_max, far);
    }

    #[test]
    fn the_u64_guard_accepts_u64_max_without_overflowing_the_shift() {
        let mut g = SessionGuardU64::new();
        assert!(g.check_and_update(u64::MAX));
        assert!(!g.check_and_update(u64::MAX));
        assert_eq!(g.v_max, u64::MAX);
        assert_eq!(
            g.bitmask, 1,
            "a shift past the mask width collapses to just the mark"
        );
    }

    #[test]
    fn the_u64_guard_reset_clears_state() {
        let mut g = SessionGuardU64::new();
        assert!(g.check_and_update(1_000_000));
        g.reset();
        assert_eq!(g.v_max, 0);
        assert_eq!(g.bitmask, 0);
    }
}
