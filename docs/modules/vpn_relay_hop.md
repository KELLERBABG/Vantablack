# Module note: multi-hop VPN relay (`GHOP1` / `GRET1`)

**Code:** `src/ghost/net/vpn/relay_hop.rs` (envelopes, `VpnRelayTable`,
`global_relay_table()`), consumed by `src/daemon/peer_loop.rs` and
`src/daemon/node.rs`.

## What it is

A real multi-hop VPN path — `Phone → Laptop → PC → Exit hub` — that keeps the
payload end-to-end encrypted between client and exit hub:

- every *link* between adjacent hops is its own post-quantum hybrid GTF session
  (`X25519 + ML-KEM`, `XChaCha20-Poly1305`),
- the inner `GVPN1` datagram stays sealed for the exit hub, so an intermediate
  relay never sees an inner IP packet,
- forwarding is **unreliable**: no `AckEngine`, no `RxState`, no retransmit —
  inner TCP owns congestion control and recovery,
- return-path state is a bounded table, not per-circuit threads.

## Wire shape

Forward (`build_hop_envelope`, `build_e2e_hop_envelope`):

```
[ "GHOP1" 5 ][ circuit_id 8 BE ][ hop_count 1 ][ hops: hop_count × (ipv4 4 + port 2 BE) ][ payload ]
```

`hops` is ordered **next hop first, exit hub last**. The exit is the node that
receives `hop_count == 0`, i.e. an envelope whose hop list has been peeled down
to empty.

End-to-end variant: the payload is

```
[ client_session_hash 4 ][ "GVPN1" … sealed datagram ]
```

`split_e2e_inner` accepts it only when the payload is longer than 9 bytes *and*
the remainder starts with `VPN_PAYLOAD_MAGIC` or `VPN_PAYLOAD_V2_MAGIC`; anything
else is treated as a direct one-hop payload addressed to the sending peer.

Return (`build_return_envelope`):

```
[ "GRET1" 5 ][ circuit_id 8 BE ][ "GVPN1" … ]
```

## State and bounds

`VpnRelayTable` (`global_relay_table()` is the process-wide instance):

| item | value | meaning |
| :-- | :-- | :-- |
| `MAX_VPN_HOPS` | 4 | longer envelopes are refused (`None`), not clamped |
| `MAX_VPN_CIRCUITS` | 1024 | hard cap on both tables |
| `CIRCUIT_TTL` | 120 s | idle circuits expire on lookup |

- `record_forward(circuit_id, prev_fp, prev_addr)` — upstream leg for a relay;
  refreshes on each packet, evicts expired entries then the oldest when full.
- `record_exit_client(client_fp, circuit_id, relay_fp, relay_addr)` /
  `lookup_exit_client(client_fp)` — lets the **exit hub** tag replies with the
  circuit and send them to the relay that carried the request, without the hub
  knowing the client's address.
- `lookup_return(circuit_id)` — used by intermediate relays to send `GRET1`
  back down the chain; the last relay (a VPN client) strips the magic and
  `open_to_tun`s the inner datagram.

`VpnRelayTable::stats()` returns `(live_circuits, forward_packets, return_packets)`.

## Where it is wired

- **Relay / exit ingress** (`src/daemon/peer_loop.rs`, after the VPN payload
  match): a frame starting with `VPN_HOP_MAGIC` is peeled with
  `peel_hop_envelope`.
  - `HopAction::Forward` → `record_forward`, next hop resolved from the peer
    table (exact address, then same IP), delivered with
    `send_raw_tunnel_envelope`.
  - `HopAction::DeliverExit` → `record_forward`, E2E session resolved by
    `client_session_hash` against `node.sessions` (falling back to the sending
    peer), `record_exit_client`, then `VpnHub::handle_tunnel_payload` /
    `handle_tunnel_payload_v2`.
- **Return ingress**: a frame starting with `VPN_RET_MAGIC` is parsed and sent to
  `lookup_return(circuit_id)`; on the client the payload is opened into the TUN.
- **Exit egress** (`src/daemon/node.rs`, hub egress loop): each packet for a
  fingerprinted client is checked with `lookup_exit_client`; when a circuit
  exists it is wrapped in `GRET1` and sent to the relay, otherwise the normal
  `send_tunnel_frame` path is used.

## Configuration

There is **no** environment variable for hops. `GHOP1` envelopes are built by the
client that chooses a chain — currently the Android pump
(`crates/vantablack-android/src/android_jni/pump.rs`, `build_e2e_hop_envelope` with
`circuit_id`, relay addresses from the peer table and the hub as the final hop).
The desktop client sends single-hop tunnel frames only. Relaying is passive:
a node forwards a `GHOP1` it receives when it has a session to the named next
hop, so no setting is needed on intermediate nodes.

## Tests

Unit tests in `src/ghost/net/vpn/relay_hop.rs`:

- `three_hop_chain_peels_to_exit_and_returns` — builds a two-hop-forward
  envelope, peels it hop by hop to `DeliverExit`, then walks the `GRET1` return
  path through both relay tables.
- `relay_table_enforces_hard_circuit_cap` — 1049 circuits, cap holds at 1024.

**Gap worth knowing:** there is no daemon-level integration test that drives a
`GHOP1` through `peer_loop.rs` into `VpnHub` and back out through the `GRET1`
egress path. `tests/multi_nat_e2e.rs::multi_hop_onion_circuit_with_rs21_reconstruction`
and `tests/p1_relay.rs::a_multi_hop_onion_and_a_blind_envelope_are_never_confused`
cover the *onion* path (`src/ghost/net/relay.rs`), which is a different
mechanism, so neither is evidence for this one.
