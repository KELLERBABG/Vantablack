//! daemon::peer_loop — extracted from `src/main.rs` (Phase 1 modularization).
//!
//! Moved verbatim: same functions, same behaviour. Crate visibility is widened
//! to `pub(crate)` so the daemon orchestrator and sibling modules can call it.

use crate::*;

mod dispatch;
mod exit_connect;
mod handshake;

pub(crate) use dispatch::handle_pkt;
pub(crate) use exit_connect::handle_exit_connect;

#[cfg(test)]
mod tests {
    //! `handle_pkt` is the one function every inbound datagram reaches, and it
    //! had no direct test. These drive it with the fixture node: no optional
    //! subsystem is wired in, so anything it creates can only have come from
    //! the bytes the test handed it.
    use super::*;
    use crate::daemon::test_support;

    #[tokio::test]
    async fn a_datagram_for_an_unknown_session_creates_no_state() {
        let node = test_support::ghost_node().await;
        test_support::run_handle_pkt(&node, 7, b"not a frame anyone has keyed").await;
        assert_eq!(
            node.sessions.len(),
            0,
            "a data frame no session can open must not create a session"
        );
    }

    #[tokio::test]
    async fn a_suite_handshake_with_a_bad_signature_registers_no_session() {
        let node = test_support::ghost_node().await;
        let mut data = HANDSHAKE_NEGOTIATION_MAGIC.to_vec();
        data.extend_from_slice(&[0xABu8; 700]);

        test_support::run_handle_pkt(&node, 0, &data).await;

        assert_eq!(
            node.sessions.len(),
            0,
            "a suite-list handshake whose signature does not verify must not \
             register a session"
        );
    }

    #[tokio::test]
    async fn a_beacon_with_a_bad_signature_registers_no_session() {
        let node = test_support::ghost_node().await;
        let mut data = BEACON_PREFIX.to_vec();
        data.extend_from_slice(&[0x11u8; 32]); // claimed identity key
        data.extend_from_slice(&[0u8; 64]); // signature over it
        data.extend_from_slice(&[0u8; 128]); // would-be sections

        test_support::run_handle_pkt(&node, 0, &data).await;

        assert_eq!(
            node.sessions.len(),
            0,
            "a beacon with an invalid signature must not register a session"
        );
    }

    #[tokio::test]
    async fn an_empty_datagram_is_survivable() {
        let node = test_support::ghost_node().await;
        test_support::run_handle_pkt(&node, 0, &[]).await;
        assert_eq!(node.sessions.len(), 0);
    }

    #[tokio::test]
    async fn a_truncated_beacon_is_survivable() {
        let node = test_support::ghost_node().await;
        // Long enough to enter the beacon branch, too short to carry one.
        let mut data = BEACON_PREFIX.to_vec();
        data.extend_from_slice(&[0u8; 20]);
        test_support::run_handle_pkt(&node, 0, &data).await;
        assert_eq!(node.sessions.len(), 0);
    }
}
