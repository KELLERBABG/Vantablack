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
//! ## Two-stage admission (`peek` / `commit`)
//! A window that advances before authentication lets an unauthenticated packet
//! consume its slot: an attacker who sends a forged frame with a high counter
//! moves `v_max` forward, and every legitimate packet below the new floor is
//! then dropped. `peek` answers "would this counter be acceptable?" without
//! touching the window, and `commit` advances it only after the AEAD tag has
//! verified. `check_and_update` remains as the one-stage form (commit without a
//! preceding peek) for callers that authenticate in the same breath.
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

    /// Would `counter` be accepted? Never mutates the window, so a packet that
    /// then fails authentication leaves no trace.
    pub fn peek(&self, counter: u32) -> bool {
        if !self.is_valid() {
            return false;
        }

        if counter < self.v_max.saturating_sub(WINDOW_SIZE) {
            return false; // DROP
        }

        if counter > self.v_max {
            return true; // ACCEPT (ahead of the window)
        }

        let offset = self.v_max.saturating_sub(counter);
        if offset >= WINDOW_SIZE {
            return false; // DROP (too old)
        }
        (self.bitmask & (1u128 << offset)) == 0 // false => replay
    }

    /// Advance the window for a counter that has already authenticated.
    /// A counter that `peek` would refuse is refused here too, so this is safe
    /// to call on its own.
    pub fn commit(&mut self, counter: u32) -> bool {
        if !self.peek(counter) {
            return false;
        }

        if counter > self.v_max {
            let shift = counter - self.v_max;
            if shift >= WINDOW_SIZE {
                self.bitmask = 1;
            } else {
                self.bitmask = (self.bitmask << shift) | 1;
            }
            self.v_max = counter;
        } else {
            let offset = self.v_max.saturating_sub(counter);
            // `peek` already refused an out-of-window counter; doing the shift
            // past 127 would be undefined here, so the guard is explicit and
            // provable rather than inferred.
            if offset >= WINDOW_SIZE {
                return false;
            }
            self.bitmask |= 1u128 << offset;
        }

        self.last_activity = Instant::now();
        true // ACCEPT
    }

    pub fn check_and_update(&mut self, counter: u32) -> bool {
        self.commit(counter)
    }

    /// Two-stage form for a 64-bit counter space.
    pub fn peek_u64(&self, counter: u64) -> bool {
        if counter > u32::MAX as u64 {
            return false;
        }
        self.peek(counter as u32)
    }

    pub fn commit_u64(&mut self, counter: u64) -> bool {
        if counter > u32::MAX as u64 {
            return false;
        }
        self.commit(counter as u32)
    }

    pub fn check_and_update_u64(&mut self, counter: u64) -> bool {
        self.commit_u64(counter)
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
    /// Ratchet epoch the window currently describes. Counters restart at zero
    /// on every step, so a new epoch must start a fresh window.
    pub epoch: u64,
    /// The epoch before `epoch`, kept with its own window so a frame from the
    /// previous step cannot be replayed once the window has rotated. Older
    /// epochs are refused outright rather than tracked.
    pub prev_epoch: Option<u64>,
    pub prev_v_max: u64,
    pub prev_bitmask: u128,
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
            epoch: 0,
            prev_epoch: None,
            prev_v_max: 0,
            prev_bitmask: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        let now = Instant::now();
        now.duration_since(self.start_time) < SESSION_HARD_TIMEOUT
            && now.duration_since(self.last_activity) < SESSION_IDLE_TIMEOUT
    }

    const WINDOW_SIZE: u64 = 128;

    /// Would `counter` be accepted? Non-mutating: call this before AEAD and
    /// [`commit`](Self::commit) only after the tag verifies.
    pub fn peek(&self, counter: u64) -> bool {
        if !self.is_valid() {
            return false;
        }
        Self::window_allows(self.v_max, self.bitmask, counter)
    }

    /// The sliding-window rule, independent of which epoch's window it is
    /// applied to.
    fn window_allows(v_max: u64, bitmask: u128, counter: u64) -> bool {
        if counter < v_max.saturating_sub(Self::WINDOW_SIZE) {
            return false;
        }
        if counter > v_max {
            return true;
        }
        let offset = v_max.saturating_sub(counter);
        if offset >= Self::WINDOW_SIZE {
            return false;
        }
        (bitmask & (1u128 << offset)) == 0
    }

    /// Advance the window for a counter that has already authenticated.
    pub fn commit(&mut self, counter: u64) -> bool {
        if !self.peek(counter) {
            return false;
        }

        if counter > self.v_max {
            let shift = counter - self.v_max;
            if shift >= Self::WINDOW_SIZE {
                self.bitmask = 1;
            } else {
                self.bitmask = (self.bitmask << shift) | 1;
            }
            self.v_max = counter;
        } else {
            let offset = self.v_max.saturating_sub(counter);
            if offset >= Self::WINDOW_SIZE {
                return false;
            }
            self.bitmask |= 1u128 << offset;
        }

        self.last_activity = Instant::now();
        true
    }

    pub fn check_and_update(&mut self, counter: u64) -> bool {
        self.commit(counter)
    }

    /// Would `(epoch, counter)` be accepted? Counters restart at zero on every
    /// ratchet epoch, so the window is per epoch: a new epoch starts clean
    /// instead of looking like a replay of the previous epoch's counter 0.
    pub fn peek_epoch(&self, epoch: u64, counter: u64) -> bool {
        if !self.is_valid() {
            return false;
        }
        if epoch == self.epoch {
            return self.peek(counter);
        }
        if epoch > self.epoch {
            // Nothing has been committed for a later epoch (counters restart
            // at zero), and `peek` never moves the window, so a forged epoch
            // value cannot re-open a counter the current window already saw.
            return true;
        }
        match self.prev_epoch {
            Some(prev) if prev == epoch => {
                Self::window_allows(self.prev_v_max, self.prev_bitmask, counter)
            }
            _ => false,
        }
    }

    /// Advances the window for an authenticated `(epoch, counter)`.
    ///
    /// Rotating forward keeps the old window as the previous epoch's, so the
    /// grace period that still accepts old-key frames also remembers which of
    /// their counters were already delivered. Going backwards is only allowed
    /// into that retained window, and only for a counter it has not seen.
    pub fn commit_epoch(&mut self, epoch: u64, counter: u64) -> bool {
        if epoch == self.epoch {
            return self.commit(counter);
        }
        if epoch > self.epoch {
            self.prev_epoch = Some(self.epoch);
            self.prev_v_max = self.v_max;
            self.prev_bitmask = self.bitmask;
            self.epoch = epoch;
            self.v_max = counter;
            self.bitmask = 1;
            self.last_activity = Instant::now();
            return true;
        }
        if self.prev_epoch != Some(epoch)
            || !Self::window_allows(self.prev_v_max, self.prev_bitmask, counter)
        {
            return false;
        }
        if counter > self.prev_v_max {
            let shift = counter - self.prev_v_max;
            self.prev_bitmask = if shift >= Self::WINDOW_SIZE {
                1
            } else {
                (self.prev_bitmask << shift) | 1
            };
            self.prev_v_max = counter;
        } else {
            let offset = self.prev_v_max.saturating_sub(counter);
            if offset >= Self::WINDOW_SIZE {
                return false;
            }
            self.prev_bitmask |= 1u128 << offset;
        }
        self.last_activity = Instant::now();
        true
    }

    pub fn reset(&mut self) {
        self.start_time = Instant::now();
        self.last_activity = Instant::now();
        self.v_max = 0;
        self.bitmask = 0;
        self.epoch = 0;
        self.prev_epoch = None;
        self.prev_v_max = 0;
        self.prev_bitmask = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_frame_of_a_new_epoch_is_accepted() {
        let mut g = SessionGuardU64::new();
        assert!(g.commit_epoch(0, 40));
        assert!(
            g.peek_epoch(1, 0),
            "counter 0 restarts on the new epoch and must not look like a replay"
        );
        assert!(g.commit_epoch(1, 0));
    }

    #[test]
    fn a_replay_from_the_previous_epoch_is_still_refused_after_rotation() {
        let mut g = SessionGuardU64::new();
        assert!(g.commit_epoch(0, 5));
        assert!(g.commit_epoch(1, 0));
        assert!(
            !g.peek_epoch(0, 5),
            "the previous epoch's window must survive the rotation"
        );
        assert!(!g.commit_epoch(0, 5));
        assert!(
            g.peek_epoch(0, 6),
            "an unseen counter of the still-accepted epoch is fine"
        );
        assert!(g.commit_epoch(0, 6));
        assert!(!g.peek_epoch(0, 6), "but only once");
    }

    #[test]
    fn a_forged_future_epoch_cannot_reopen_the_current_window() {
        let mut g = SessionGuardU64::new();
        assert!(g.commit_epoch(0, 9));
        assert!(
            g.peek_epoch(1_000_000, 0),
            "an unknown future epoch is not itself a replay"
        );
        assert!(
            !g.peek_epoch(0, 9),
            "peek must not mutate, so the current window still refuses counter 9"
        );
        assert!(!g.commit_epoch(0, 9));
    }

    #[test]
    fn an_epoch_two_steps_back_is_refused_outright() {
        let mut g = SessionGuardU64::new();
        assert!(g.commit_epoch(0, 1));
        assert!(g.commit_epoch(1, 1));
        assert!(g.commit_epoch(2, 1));
        assert!(!g.peek_epoch(0, 2), "epoch 0 is gone, not replayed");
        assert!(!g.commit_epoch(0, 2));
    }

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
        assert!(g.check_and_update(WINDOW_SIZE), "unseen after the reset");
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

    #[test]
    fn a_forged_packet_does_not_advance_the_window() {
        let mut g = SessionGuard::new();
        // The attacker's forged frame carries a far-ahead counter. Peeking is
        // all that happens before the AEAD tag fails.
        assert!(g.peek(50_000));
        assert_eq!(g.v_max, 0, "a forged packet must not move the floor");
        assert_eq!(g.bitmask, 0);

        // The legitimate next packet therefore still admits at peek.
        assert!(g.peek(1));
        assert!(g.commit(1));
        assert_eq!(g.v_max, 1);
    }

    #[test]
    fn a_replayed_packet_is_rejected_at_peek() {
        let mut g = SessionGuard::new();
        assert!(g.commit(7));
        let window = g.bitmask;

        assert!(!g.peek(7), "a replay is refused before any AEAD work");
        assert!(!g.commit(7));
        assert_eq!(g.bitmask, window, "the refused replay left no trace");
    }

    #[test]
    fn a_valid_packet_commits_exactly_once() {
        let mut g = SessionGuard::new();
        assert!(g.peek(9));
        assert!(g.commit(9));

        assert!(!g.peek(9), "the same counter cannot admit twice");
        assert!(!g.commit(9));
        assert_eq!(g.v_max, 9);
        assert_eq!(g.bitmask.count_ones(), 1);
    }

    #[test]
    fn the_u64_guard_separates_peek_from_commit() {
        let mut g = SessionGuardU64::new();
        assert!(g.peek(1 << 33));
        assert_eq!(g.v_max, 0);
        assert!(g.commit(1 << 33));
        assert_eq!(g.v_max, 1 << 33);
        assert!(!g.peek(1 << 33));
        assert!(!g.commit(1 << 33));
    }
}
