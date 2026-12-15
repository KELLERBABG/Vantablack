# Module note: ephemeral KEM key pool (`layers::keypool`)

**Code:** `src/ghost/layers/keypool.rs` (`KeyPool`, `KeyBundle`, `global`, `take`),
used by `src/daemon/auth.rs` (`initiate_handshake`).
**Introduced for:** v3.8.28 (Track B2, "ML-KEM key pool").
**Track:** B2 — the last software item of the B2 crypto list.

## What it is

A bounded stock of ready-made ephemeral handshake key sets. One `KeyBundle`
holds the three keys a handshake needs:

- X25519 `EphemeralSecret` + public key,
- ML-KEM-512 encapsulation/decapsulation pair,
- ML-KEM-768 encapsulation/decapsulation pair.

A background thread (`ggn-keypool`) generates new sets while the stock is
below its depth. The packet thread only pops a set.

## Why it exists

`initiate_handshake` is reached from the UDP pump thread: a mesh beacon
(`peer_loop`), a PEX-learned peer, a discovery descriptor, or an invite from
the control center all lead to it. Before this module the pump thread ran
`generate_x25519_keypair`, `generate_kyber_keypair` (ML-KEM-512) and
`generate_kyber768_keypair` (ML-KEM-768) inline, so every handshake burst
stopped packet processing for the length of two KEM key generations.

## Invariants

- **One use per key.** `take()` removes the bundle from the stock; nothing puts
  it back. The pool never re-uses a key set.
- **A take never blocks.** An empty stock falls back to generating inline,
  which is exactly the old behaviour. A cold process, or
  `GHOST_KEYPOOL_DEPTH=0`, cannot make a handshake slower than before.
- **Bounded.** `refill_once()` re-checks the depth under the lock after
  generating outside it, so concurrent takes and refills cannot overshoot.
- **No lock held across generation.** Generation happens before the lock is
  taken; `take` and the refill thread do not wait on each other's keygen.
- **Secrets wipe themselves.** All key material is dropped by
  `zeroize`-implementing types; the pool keeps no copy after a take.
- **Shutdown.** `stop()` sets the stop flag and wakes the thread; `Drop` calls
  it. The worker holds a `Weak<KeyPool>`, so it exits when the last external
  `Arc` is gone.

## Configuration

`GHOST_KEYPOOL_DEPTH` (default `DEFAULT_DEPTH = 4`). `0` disables the pool and
starts no thread. Counters: `KeyPool::handed_out()` and
`KeyPool::generated()`.

## Tests

Unit tests in `src/ghost/layers/keypool.rs`:

- `a_fresh_bundle_round_trips_both_kem_sizes`
- `the_pool_hands_each_bundle_out_once`
- `an_empty_pool_falls_back_to_an_inline_bundle`
- `the_stock_never_grows_past_its_depth`
- `a_take_makes_room_and_the_refill_fills_it`
- `the_global_pool_can_be_taken_from`

The handshake path itself is covered by the existing handshake and interop
tests (`tests/handshake_interop.rs`, `tests/layer_tests.rs`), which still drive
`initiate_handshake` end to end.
