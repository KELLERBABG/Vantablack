//! A5 — make-before-break path handover.
//!
//! The old Android service tore the socket down and rebuilt it on every Wi-Fi ↔
//! LTE change: `stopPumps()`, close the channel, close the TUN, establish both
//! again. Every packet in flight was lost, and a mid-handover DNS query could
//! stall for seconds.
//!
//! Make-before-break keeps the *working* path alive until a candidate path has
//! proved that it can carry traffic:
//!
//! ```text
//! primary = old socket            (still carrying data)
//! begin(candidate)                (new socket created and protected)
//! candidate probe echoed  ───────▶ commit: primary = candidate, old socket closes
//! deadline passed, no echo ──────▶ rollback: candidate closes, primary unchanged
//! ```
//!
//! [`HandoverLadder`] is the state machine. It holds no sockets, so it is tested
//! on the host; the Android core owns the file descriptors.
//!
//! The validation signal is an ICMP echo reply delivered *through the tunnel* on
//! the candidate socket ([`PmtuSearch`](crate::ghost::net::pmtud::PmtuSearch)
//! supplies the probe). A path that cannot return a 1200-byte packet is a path
//! that would blackhole the tunnel, so it must not be promoted.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long a staged candidate may take to prove itself.
pub const DEFAULT_HANDOVER_WINDOW: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoverState {
    /// No candidate staged; the primary path carries everything.
    Stable,
    /// A candidate is staged and the primary is still in use.
    Validating,
}

#[derive(Debug)]
pub struct HandoverLadder {
    primary: Option<SocketAddr>,
    candidate: Option<SocketAddr>,
    staged_at: Option<Instant>,
    window: Duration,
    promotions: u64,
    rollbacks: u64,
}

impl Default for HandoverLadder {
    fn default() -> Self {
        Self::new(DEFAULT_HANDOVER_WINDOW)
    }
}

impl HandoverLadder {
    pub fn new(window: Duration) -> Self {
        Self {
            primary: None,
            candidate: None,
            staged_at: None,
            window,
            promotions: 0,
            rollbacks: 0,
        }
    }

    /// Adopt the first working path without a handover.
    pub fn set_primary(&mut self, path: Option<SocketAddr>) {
        if self.primary.is_none() {
            self.primary = path;
        }
    }

    /// Stage a candidate. The primary keeps carrying traffic until [`commit`].
    ///
    /// Returns false when a candidate is already staged (the older one is kept,
    /// so two network callbacks cannot race each other into a half-swap).
    pub fn begin(&mut self, candidate: Option<SocketAddr>, now: Instant) -> bool {
        if self.state() == HandoverState::Validating {
            return false;
        }
        self.candidate = candidate;
        self.staged_at = Some(now);
        true
    }

    pub fn state(&self) -> HandoverState {
        if self.candidate.is_some() || self.staged_at.is_some() {
            HandoverState::Validating
        } else {
            HandoverState::Stable
        }
    }

    /// The candidate proved it can carry traffic. Returns the new primary.
    pub fn commit(&mut self) -> Option<SocketAddr> {
        if self.staged_at.is_none() && self.candidate.is_none() {
            return None;
        }
        if let Some(candidate) = self.candidate.take() {
            self.primary = Some(candidate);
        }
        self.staged_at = None;
        self.promotions = self.promotions.saturating_add(1);
        self.primary
    }

    /// The candidate did not prove itself in time: drop it, keep the primary.
    ///
    /// Returns true when something was actually rolled back.
    pub fn rollback(&mut self) -> bool {
        if self.staged_at.is_none() && self.candidate.is_none() {
            return false;
        }
        self.candidate = None;
        self.staged_at = None;
        self.rollbacks = self.rollbacks.saturating_add(1);
        true
    }

    /// Expire a candidate whose window has passed. Returns true on rollback.
    pub fn expire(&mut self, now: Instant) -> bool {
        match self.staged_at {
            Some(at) if now.saturating_duration_since(at) >= self.window => self.rollback(),
            _ => false,
        }
    }

    pub fn active(&self) -> Option<SocketAddr> {
        self.primary
    }

    pub fn candidate(&self) -> Option<SocketAddr> {
        self.candidate
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// `(promotions, rollbacks)` — the numbers the Android UI shows.
    pub fn stats(&self) -> (u64, u64) {
        (self.promotions, self.rollbacks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 66, 0, 2], port))
    }

    #[test]
    fn the_old_path_keeps_carrying_traffic_while_the_candidate_validates() {
        let t0 = Instant::now();
        let mut h = HandoverLadder::new(Duration::from_millis(100));
        h.set_primary(Some(addr(55225)));
        assert_eq!(h.state(), HandoverState::Stable);

        assert!(h.begin(Some(addr(40000)), t0));
        assert_eq!(h.state(), HandoverState::Validating);
        assert_eq!(
            h.active(),
            Some(addr(55225)),
            "the primary must not change before the commit"
        );

        assert_eq!(h.commit(), Some(addr(40000)));
        assert_eq!(h.active(), Some(addr(40000)));
        assert_eq!(h.state(), HandoverState::Stable);
        assert_eq!(h.stats(), (1, 0));
    }

    #[test]
    fn a_candidate_that_never_answers_rolls_back_and_the_primary_survives() {
        let t0 = Instant::now();
        let mut h = HandoverLadder::new(Duration::from_millis(100));
        h.set_primary(Some(addr(55225)));
        h.begin(Some(addr(40000)), t0);

        assert!(!h.expire(t0 + Duration::from_millis(50)), "still in window");
        assert!(h.expire(t0 + Duration::from_millis(100)));
        assert_eq!(h.active(), Some(addr(55225)), "primary untouched");
        assert_eq!(h.state(), HandoverState::Stable);
        assert_eq!(h.stats(), (0, 1));
        assert!(!h.rollback(), "nothing left to roll back");
    }

    #[test]
    fn a_second_callback_cannot_stage_over_a_candidate_already_in_flight() {
        let t0 = Instant::now();
        let mut h = HandoverLadder::new(Duration::from_millis(100));
        h.begin(Some(addr(1)), t0);
        assert!(!h.begin(Some(addr(2)), t0));
        assert_eq!(h.candidate(), Some(addr(1)));
        assert_eq!(h.commit(), Some(addr(1)));
    }

    #[test]
    fn commit_and_rollback_are_noops_when_nothing_is_staged() {
        let mut h = HandoverLadder::new(Duration::from_millis(10));
        assert_eq!(h.commit(), None);
        assert!(!h.rollback());
        assert_eq!(h.stats(), (0, 0));
    }

    #[test]
    fn many_handovers_keep_one_primary_and_count_each_attempt() {
        let t0 = Instant::now();
        let mut h = HandoverLadder::new(Duration::from_millis(100));
        h.set_primary(Some(addr(0)));
        for i in 1..=5u16 {
            assert!(h.begin(Some(addr(i)), t0));
            assert_eq!(h.commit(), Some(addr(i)));
        }
        assert_eq!(h.active(), Some(addr(5)));
        assert_eq!(h.stats(), (5, 0));
        assert_eq!(h.state(), HandoverState::Stable);
    }
}
