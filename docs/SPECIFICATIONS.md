# Vantablack — Technical Specifications

This document defines the low-level protocols, cryptographic guarantees, frame formats, and multi-hop routing specifications implemented in Vantablack.

---

## 1. Cryptographic Suite

Vantablack uses a dual classical and post-quantum hybrid cryptographic design:

- **Identity Layer (L0):** **hybrid** identity — Ed25519 *and* ML-DSA-65 (FIPS 204, security category 3) — generated on first run and stored locally (`identity.key`). Used for authenticating identity beacons, capability vouchers, and peer exchange. The two keys are independent secrets: the ML-DSA seed is drawn from its own entropy, never derived from the Ed25519 seed, because a post-quantum key derived from the classical secret is recovered by whoever breaks the classical secret — precisely the event it exists to survive. The **fingerprint stays the first 8 bytes of the Ed25519 public key**, so every peer table, `GHOST_VPN_CLIENTS` entry and cached pairing survives the upgrade. Where a proof has room, both keys sign (`HybridSignature`, §11.2); where it does not (a beacon datagram), the classical half alone is carried and that is stated rather than implied (see §2.4).

### 1.1 Identity File Format

| Version | Bytes | Layout |
| :-- | --: | :-- |
| v1 (≤ v0.4.1) | 32 | Ed25519 seed |
| v2 (this) | 73 | `GGNIDENT`(8) \| version = 2 (1) \| Ed25519 seed (32) \| ML-DSA-65 seed (32) |

A v1 file is upgraded **in place** on first load: the Ed25519 key is read from the same 32 bytes (so the fingerprint, and every pairing, is unchanged), a fresh ML-DSA-65 key is drawn from new entropy, and the file is rewritten as v2 so the post-quantum half is stable across restarts. A file that is neither size (or whose magic/version is unrecognised) is treated as absent and replaced by a fresh identity, reported on stderr — the pre-existing behaviour. Both seeds are held in one buffer that is zeroized after the write, and the private keys zeroize on drop (`ml-dsa` with its `zeroize` feature).
- **Key Agreement (L1):** Hybrid Ephemeral Key Exchange:
  - Classical: X25519 ECDH.
  - Post-Quantum: ML-KEM-768 (Kyber / FIPS 203) Key Encapsulation Mechanism, negotiated per session; the legacy ML-KEM-512 construction is still accepted from peers that only speak it.
  - Salt & Pre-Shared Key: HKDF-SHA256 mixes both shared secrets with an optional 32-byte pre-shared key (`GHOST_PSK`).
- **Authenticated Encryption (L2):** **XChaCha20-Poly1305** with a 256-bit symmetric key and a **transmitted 96-bit random nonce** (GTF v2). The 24-byte XChaCha nonce is assembled as `[12 transmitted random bytes \| 8-byte ratchet epoch BE \| 1-byte direction \| 3 reserved]`, so uniqueness comes from the random half while the derived half binds the nonce to the key generation and the direction — a frame's epoch field cannot be rewritten into another epoch's namespace and still authenticate. XChaCha20 is chosen because HChaCha20 mixes the first 16 nonce bytes into the key, which makes a *random* nonce safe; RFC 8439 ChaCha20-Poly1305 wants a guaranteed-unique 96-bit nonce and would be at the birthday bound after $2^{48}$ frames under one key.
  - **Session ratchet.** Every AEAD key comes from a **hybrid DH ratchet** (`src/ghost/session/ratchet.rs`): two directional chain keys, each advanced by a one-way `kdf_ck` step per epoch, reseeded by `kdf_rk_hybrid` — HKDF-SHA256 salted with the previous root key over a fresh X25519 shared secret *and* a fresh ML-KEM-768 shared secret. The symmetric steps give **forward secrecy** (the chain only moves forward, and a retired epoch's keys are zeroized), the DH step gives **break-in recovery** (an attacker holding the whole state at epoch $n$ is locked out at $n+1$, because the secrets that produced $n+1$ did not exist when they took their copy). Both halves are mixed because the classical half alone is what a quantum adversary walks through.
  - **How a step travels.** A step is due when an epoch has carried `RATCHET_INTERVAL` = 1M datagrams, and a 5 s maintenance tick starts one for every session in that state — traffic keeps flowing on the current key until the step completes, because a rotation that stalled the data path would be an outage. The step is a signed control PDU (`REKEY_MAGIC` on the initiating side, `REKEY_RESPONSE_MAGIC` on the answering side) carried in **one bulk v2 frame each way**, sealed on the epoch the peer still holds, and dispatched by the receive path *before* any application magic is examined. The **Ed25519 signature is checked against the identity key the handshake pinned**, so a session with no pin refuses the step outright. The responder **prepares** the new epoch and installs it only when a frame actually authenticates under it (`epoch > current` → `activate_epoch`), an answer is verified by the confirmation tag before the initiator commits, and a step unanswered for 30 s is abandoned and retried on the next tick.
  - **Crossed steps.** Both peers can become due in the same interval, and that is not a duplicate: each side finishing *its own* step would install epoch $n+1$ over different root keys — one epoch number, two keys, nothing opens again and no later step can repair it. The tie-break is the fingerprint order (`Session::admit_peer_step`): the side with the lower fingerprint keeps its step, the other abandons its own and answers the arriving one. Both sides compute the same comparison with the labels swapped, so exactly one yields and no extra message is needed.
  - **Epochs.** An epoch key seals at most `RATCHET_INTERVAL` = 1,000,000 datagrams before a step is due; the session keeps the current epoch plus `RATCHET_RETAINED_EPOCHS` = 2 retired epochs so frames in flight across a step still open, and every frame names the epoch that sealed it (GTF v2 field `18..25`). A step is a fresh hybrid exchange; the responder returns a **confirmation tag** derived from the new epoch key (never the key itself), and the initiator verifies it before the epoch advances — X25519 returns a shared secret for a wrong or low-order peer key rather than an error, so without that check a step could "succeed" on both sides with different keys and only surface later as traffic nobody can open.
  - The v1 construction (`nonce = session_hash[0..2] \| direction \| counter`, 32-bit counter, seed key) is still **accepted** on receive and still used by the non-VPN inner layers; §2.1 documents both formats.
- **Threshold Secret Sharing (L3):** Shamir's Secret Sharing over $\text{GF}(256)$ with a $(2,3)$ threshold scheme (`src/ghost/layers/l3_shamir.rs`). Generates 3 shares from a 32-byte secret (e.g., `GHOST_PSK` or identity backup keys); any 2 shares reconstruct the exact secret, while any single share reveals mathematically zero information (Shannon perfect secrecy). Distinct from L4 transport erasure coding: L3 shares provide threshold confidentiality for root secrets and key escrow, whereas L4 RS(2,1) provides packet-level availability and multipath diversity across lossy links while datagram confidentiality rests on L2 AEAD encryption.
- **Erasure Coding (L4):** Reed-Solomon RS(2,1) over Galois Field $\text{GF}(2^8)$. Plaintexts are split into two primary data shards and one parity shard. Any 2 of 3 shards reconstruct the original payload. Because the split is into two *equal* halves, an odd-length payload is padded with a single zero byte before encoding: a receiver of an odd-sized PDU therefore sees it with one trailing byte, and any parser that demands an exact length — or that assumes the last 64 bytes of a datagram are a signature — has to account for that pad. The asymmetry is not hypothetical: the negotiated handshake *offer* carries an explicit reserved byte that makes it even-length, while its *response* is odd for ML-KEM-768 (1265) and even for ML-KEM-512 (945). The response parser now tolerates the pad, and the signature is checked over the PDU rather than over the datagram's tail, because at an odd length those are not the same bytes (`tests/handshake_interop.rs`).
- **Memory Hardening (L8):** Ephemeral session keys and decrypted memory buffers are wiped using volatile zeroization on drop and protected with AES-256-XTS memory encryption.

---

## 2. Wire Formats & Frame Encodings

### 2.1 Ghost Transport Frame (GTF) Format

All standard mesh datagrams travel encapsulated in uniform UDP datagrams.

#### Privacy Mode Frame — v2 (576 Bytes) — **current**
In privacy mode, every datagram is a **constant 576 bytes** — 512 bytes of authenticated frame plus a full-length 64-byte tail — so packet length carries no information to analyse. (Before that the tail was `0..64` bytes, which made the *length itself* the fingerprint.) `GTF_VERSION = 2`:

| Byte Range | Field | Type | Description |
|---|---|---|---|
| `00..03` | Session Hash | `[u8; 4]` | Truncated session identifier for fast lookup |
| `04..07` | Reserved | `[u8; 4]` | Zero. Holds v1's counter, kept zero so bytes `00..10` stay v1-shaped |
| `08` | Shard Index | `u8` | Shard indicator (`0`, `1`, or `2` for RS parity) |
| `09` | Flags | `u8` | `0x80` = **v2 marker**, `0x01` bulk, `0x02` self-contained datagram |
| `10..17` | Packet Counter | `u64` (BE) | Monotone sequence number for replay protection — **no longer a nonce** |
| `18..25` | Ratchet Epoch | `u64` (BE) | The key generation that sealed this frame |
| `26..37` | Nonce | `[u8; 12]` | Random 96-bit nonce, carried verbatim |
| `38..495` | Encrypted Shard | `[u8; 458]` | XChaCha20-Poly1305 ciphertext with the canonical 2-byte length prefix (`[len u16 BE][shard]`), padded up to byte 496 |
| `496..511`| Auth Tag | `[u8; 16]` | Poly1305 authentication tag (also carried with the ciphertext, for retransmit bookkeeping) |
| `512..575`| Jitter Padding | `[u8; 64]` | **Fixed-length, and authenticated**. Its length is a constant, so the frame size is not a signal — and it rides as AEAD **associated data**, so Poly1305 covers it without encrypting it. A rewritten tail now fails the tag instead of being silently ignored |

The 22 bytes the v2 header costs come out of the payload region: the 512-byte authenticated frame is unchanged (that region is where the header lives, not a coincidence) and the Reed-Solomon shard that rides in it shrinks from 486 to 458. RS(2,1) is size-agnostic, so nothing else had to change to pay for it.

What P3-1 changed is only the *tail*, and it changed it twice. First the **length** stopped varying: `512..576` is always present rather than `0..64` bytes long, which closes the length channel — and because 576 B was already the accepted maximum, no parser or receiver change was needed for that. Then the tail became **authenticated**: it is passed to the AEAD as associated data, so the receiver checks the bytes that actually arrived rather than a value it recomputed, and a single flipped byte makes the frame fail to open.

Two consequences worth stating, because they are the reason the tail is *derived* rather than drawn:

* the three shards of one message share **one** AEAD tag, so they must share one tail — a per-shard random tail could not be authenticated by a single tag;
* the sealer and the frame-builder are separate functions that never see each other's value, so it is recomputed from the seal metadata (`tail_for` = a keyed HMAC-SHA256 of key ‖ nonce ‖ epoch ‖ direction) rather than threaded through every call site.

Because the tail is inside the tag's input but *outside* the ciphertext, the frame layout, every offset and the 576-byte size are all unchanged — this is a change of tag *input*, not of wire format, and it needs no version marker.

##### Version discrimination
The two versions cannot be told apart by inspecting a counter field — a v1 counter of 2 would look exactly like a version byte. They are distinguished by the **flags byte at offset 9**: a v1 sender only ever writes `0x00`, `0x01`, `0x02` or `0x03` there, so bit 7 is free, and v2 sets it (`FLAG_V2`). Both versions keep the session hash at `0..4`, the shard index at `8` and the flags byte at `9`, so one parser reads the prefix of either and the marker decides the rest.

#### Privacy Mode Frame — v1 (512 Bytes) — **accepted, not sent**
The pre-P2-2 layout. A v2 node still opens these frames: the counter-derived nonce and the seed key are kept for exactly this acceptance path (§1, and `tests/simulation.rs` which pins v1 end to end).

| Byte Range | Field | Type | Description |
|---|---|---|---|
| `00..03` | Session Hash | `[u8; 4]` | Truncated session identifier for fast lookup |
| `04..07` | Packet Counter | `u32` (BE) | Monotonic counter, and the source of the AEAD nonce |
| `08` | Shard Index | `u8` | Shard indicator (`0`, `1`, or `2` for RS parity) |
| `09` | Flags | `u8` | Bit flags (`0x00`: privacy, `0x01`: bulk transfer, `0x02`: self-contained datagram) |
| `10..495` | Encrypted Shard | `[u8; 486]` | ChaCha20-Poly1305 ciphertext payload with canonical 2-byte big-endian length prefix (`[len u16 BE][shard]`), padded up to byte 496 |
| `496..511`| Auth Tag | `[u8; 16]` | Poly1305 authentication MAC tag |
| `512..576`| Jitter Padding | `[u8; 0..64]` | Variable pseudorandom noise bytes |

**Why v2 exists** (each change was forced, not stylistic): the v1 nonce is derived from the counter, so the counter's *width* is a security parameter — a repeated nonce in ChaCha20-Poly1305 loses both confidentiality and the Poly1305 one-time key — and a 32-bit counter under one key is a real ceiling. Carrying a random 96-bit nonce and naming the ratchet epoch removes both problems at once, and the counter becomes a pure sequence number, which is why the 64-bit width is now affordable and the near-exhaustion watchdog v1 needed is unnecessary.

#### Shard Length-Prefix Invariant
To ensure binary-safe extraction across variable-size application datagrams packed into fixed GTF payload slices (458 bytes of shard region in v2, 486 in v1), every shard is framed via `frame_shard()` (`[len: u16 BE][shard]`) before GTF encapsulation and restored via `unframe()` upon reception before Reed-Solomon inversion. The extractors (`extract_payload`/`extract_auth_tag`) branch on the v2 marker, so one receive path reads both versions.

#### Bulk Mode Frame (1472 Bytes)
For high-bandwidth file transfers and TUN VPN traffic across verified links, MTU-aligned 1472-byte frames maximize payload throughput without IP fragmentation. The header is identical to the privacy frame's (same fields, same offsets, same v2 marker); only the payload region and tag position differ — `38..1455` for the ciphertext (1 418 bytes in v2, 1 446 in v1) and `1456..1471` for the tag. A bulk frame carries no jitter tail, which is what makes it MTU-aligned.

---

### 2.2 Level 2 Multi-Hop Mesh Frame Format

In the multi-hop WAN carrier network, packets route through intermediary relay nodes without requiring intermediate nodes to decrypt payload data.

#### Hop Routing Header
Carrier packets carry an outer forwarding header:

```mermaid
flowchart LR
    H["hops_remaining (1 Byte)"] --- IP["next_ipv4 (4 Bytes BE)"] --- Port["next_port (2 Bytes BE)"] --- Pay["payload (Variable Length)"]
```

| Field | Length | Description |
| :--- | :--- | :--- |
| `hops_remaining` | 1 byte | Monotonically decremented at each intermediary node. When `hops_remaining > 1`, packet is forwarded to `next_ipv4:next_port`. When `hops_remaining == 1`, payload is delivered to the final endpoint. |
| `next_ipv4` | 4 bytes | IPv4 address of the next intermediary hop or destination node. |
| `next_port` | 2 bytes | UDP port of the next recipient (big-endian). |
| `payload` | Variable | The inner payload, containing nested hop headers or the end-to-end shard datagram. |

#### Chained Multi-Hop Nesting
When multiple hops are chained (e.g., Client $\rightarrow$ Carrier 1 $\rightarrow$ Carrier 4 $\rightarrow$ Exit):
1. **At Ingress (Client):**
   ```text
   [hops_remaining = 2] [IP: Carrier 4] [Port: 8000] [IP: Exit] [Port: 8000] [Cycle u64] [Shard u8] [Shaped Shard...]
   ```
2. **At Hop 1 (Carrier 1):** Decrements `hops_remaining` to 1, reads `Carrier 4` address, and forwards the remainder:
   ```text
   [hops_remaining = 1] [IP: Exit] [Port: 8000] [Cycle u64] [Shard u8] [Shaped Shard...]
   ```
3. **At Hop 2 (Carrier 4):** Observes `hops_remaining == 1`, extracts `Exit` address, and delivers the unnested payload directly to the final endpoint:
   ```text
   [Cycle u64] [Shard u8] [Shaped Shard...]
   ```

---

### 2.3 Layer 5 Traffic Shaping & Jitter Format

Two mechanisms remove the wire signals (packet length, packet silence) that passive DPI and timing correlation feed on:

**Production daemon (default).** Privacy frames are a **constant 576 bytes**: a 512-byte authenticated GTF body plus a fixed 64-byte **jitter tail**. The tail is not random padding — it is *derived, keyed, and authenticated*:

1. **Tail derivation (`net::tail_for`):** the sender computes the tail as an HMAC-SHA256 keyed PRF over the session key and the message's own seal metadata (nonce, epoch, AEAD direction), expanded to 64 bytes in 32-byte blocks. Deriving rather than drawing it means all three shards of one message share one tail — they are pieces of one AEAD ciphertext — and the frame builder can recompute what the sealer authenticated.
2. **Authentication:** the tail travels *after* the authenticated region and is fed to `xchacha_open_with_aad` as **associated data** on receive. The receiver does not recompute it; it authenticates the exact bytes on the wire. A rewritten tail breaks the Poly1305 tag.
3. **Cover traffic (`spawn_cover_task`):** every established session emits dummy messages (real RS(2,1) groups carrying `DUMMY_MAGIC`) at a constant mean rate of 2 frames/s with **exponentially distributed inter-arrival gaps** — a Poisson stream, so the gaps themselves are not a signature. Cover rides the real data path and is dropped by the receiver on the decrypted marker, never on the forgeable header flag.

**Level 2 simulation.** The `wan_mesh` demo binary demonstrates the *variable-length* variant of this defense: `apply_l5_jitter_padding` prepends a 2-byte length prefix and appends `UniformRandom(16, 64)` cryptographic random bytes, producing wire lengths of 528–576 B. The shipped daemon deliberately fixed the frame length instead (constant size removes the length channel entirely and keeps every path uniform); the variable-length mechanism remains a documented simulation behavior.

---

### 2.4 Identity Beacon Format & Extension Sections

Discovery beacons are the only datagrams accepted from an unauthenticated source, so their layout is versioned in a way that never breaks older peers.

#### Signed prefix (fixed, 112 bytes)

| Byte Range | Field | Type | Description |
|---|---|---|---|
| `00..15` | Magic | `[u8; 16]` | `GHOST_BEACON____` (`net::BEACON_PREFIX`) |
| `16..47` | Public key | `[u8; 32]` | Full Ed25519 public key |
| `48..111` | Signature | `[u8; 64]` | Ed25519 signature over bytes `16..47` |

**Signed with the classical half only, deliberately.** A beacon is a 512–1472-byte datagram and a hybrid proof is 5362 bytes (§11.2: 1952-byte ML-DSA-65 key plus a 3309-byte signature), so it cannot travel here. What fits is a 32-byte **commitment** (`PQK!`, above): the beacon names the sender's post-quantum key without being able to prove possession of it, and the proof travels where there is room — the QUIC carrier's channel binding (§11.2). A receiver that remembers the commitment pins it (`Carrier::pin_commitment`, trust on first use) and then **refuses any later session presenting a different post-quantum key**, which is what stops a forger who has the classical private key from substituting one.

That is not the same as making discovery quantum-safe, and the gap is stated rather than glossed: a beacon is verified by the classical half alone, so an adversary who can forge Ed25519 can also publish a commitment of their own to a receiver that has never seen this node before. The pin only protects a receiver that has seen the node once (which is exactly the shape of the today's fingerprint trust — first contact is trust on first use). Closing it properly means proving possession of the committed key inside the handshake, so the commitment is bound into the session's own authentication; that exchange is *not* built.

One legacy layout extends this without any section metadata and remains accepted verbatim: the bare 112-byte beacon. The 208-byte layout that carried a 32-byte ZK block at `112..143` and a 64-byte proof at `144..207` is **no longer read and no longer emitted** — see the `ZKPR` note below — and a datagram of that shape is treated as a bare, identity-only beacon.

#### Extension sections (optional, appended)

Every section is `[magic: 4][len: u16 BE][payload: len]`, appended immediately after the 112-byte signed prefix and tiled in order:

| Magic | Payload | Description |
|---|---|---|
| `ZKPR` | `context[32] \|\| proof[64]` (`len = 96`) | Zero-knowledge membership proof (below) |
| `ICEO` | UTF-8 text, see below | Sender's ICE offer |
| `RLYC` | empty (`len = 0`) | This node will relay for others (`GHOST_RELAY=1`) |
| `PQK!` | `commitment[32]` (`len = 32`) | SHA-256 commitment to the sender's ML-DSA-65 public key (P2-1) |

`RLYC` is a *capability*, not an address: a relay is reached at the address its beacon arrived from — the same socket it forwards on — so carrying an address would let a peer advertise someone else's. Its presence is the whole message, which is why a non-empty payload is a parse error. A node that advertises it leaves the bare 112-byte layout behind (see the tiling note below), which is what keeps `GHOST_RELAY` opt-in rather than a silent compatibility break.

**Tiling rule.** A datagram is interpreted as *sectioned* only when the sections consume it exactly: every section header must be fully present, every declared length must fit inside the datagram, every magic must be known, and the `ZKPR` payload must be exactly 96 bytes. Any violation makes the parser fall back to the 112-byte interpretation rather than reject the beacon: the trailing bytes of a datagram that is not a tiling of known sections are not the message they might otherwise be read as.

Sections are emitted in the order of the table above. A node with nothing to carry but a membership proof still uses the sectioned layout — there is no fixed-offset form of this block left to stay compatible with.

#### Membership proof payload (`ZKPR`)

A non-interactive Schnorr proof of knowledge over Ristretto255 (RFC 9496) with Fiat–Shamir, on the statement that the sender knows the mesh **membership secret** for the identity its beacon carries:

```
x = HKDF-SHA256(salt = "GGN_ZK_MEMBERSHIP_v1", ikm = GHOST_PSK ‖ ed25519_pk) → Scalar
X = x·B                      (derived by the verifier; never transmitted)
r ← random; R = r·B
c = SHA-256("GGN_ZK_SCHNORR_CHALLENGE_v1" ‖ pk ‖ R ‖ X ‖ ts)
z = r + c·x  (mod ℓ)
proof = R ‖ z                context = ts_be ‖ 0^24
```

| Byte Range | Field | Description |
|---|---|---|
| `00..07` | `ts` | Big-endian Unix seconds the proof is bound to |
| `08..31` | reserved | Zero |
| `32..63` | `R` | Compressed Ristretto point `r·B` |
| `64..95` | `z` | Scalar `r + c·x`, canonical 32-byte encoding |

Verification derives `X` from the PSK and the beacon's public key, recomputes `c`, and accepts only if `z·B = R + c·X`, the reserved bytes are zero, and `|now − ts| ≤ 300 s`. A verifier without the PSK cannot derive `X` and therefore cannot verify at all — that is the point, and it fails closed: `GHOST_ZK_DISCOVERY=1` without `GHOST_PSK` means no beacon can carry a verifiable proof and discovery accepts nothing.

Three things are stated rather than implied. **The identity is not hidden**: the Ed25519 key that owns the beacon is in the clear and signed, so this proves membership, it does not make the sender anonymous. **A proof alone does not assert an identity**: any holder of the PSK can compute `x` for any public key, so what binds a beacon to its sender is the prefix signature over `pk` — `ZKPR` is the membership claim, the prefix is the identity claim, and a receiver must require both. **Freshness is a window, not a nonce**: a beacon is a broadcast and there is no verifier to hand out a challenge, so replay is bounded to ±300 s rather than prevented outright.

This block replaced a signature over the SHA-256 of a discarded nonce, which committed to nothing, was not zero-knowledge, and could be lifted out of one beacon and presented in another. The replacement is a **hard switch**: the old block is neither emitted nor accepted, so a peer still sending the legacy 208-byte shape is read as a bare identity-only beacon and never credited with a proof.

#### ICE offer payload (`ICEO`)

A line-oriented `key=value` text encoding produced by `ice::IceOffer::encode` and parsed by `IceOffer::decode`. `decode` is strict — an unknown key, a missing key, or a line that is not exactly `key=value` is an error, so a truncated or corrupted offer is never silently half-applied:

| Key | Required | Description |
|---|---|---|
| `ufrag` | yes | ICE username fragment (the receiver authenticates with its own password) |
| `pwd` | yes | ICE password, at least 22 characters (RFC 8445 §5.3) |
| `role` | yes | `controlling` or `controlled` (affects nomination) |
| `cand` | yes, ≥ 1 | One line per candidate: `type,address,port,priority,foundation` |

#### NAT traversal (STUN/TURN/ICE — Phase 1 P1-1)

`net::stun` implements the RFC 8489 message codec: header/type interleaving (class bits are split *around* the method bits, so a success response to Binding is `0x0101`, not `0x0081`), attribute TLV framing with 4-byte padding, `XOR-MAPPED-ADDRESS` (v4 and v6), `PRIORITY`, `USE-CANDIDATE`, `ICE-CONTROLLED`/`ICE-CONTROLLING`, `ERROR-CODE`, `FINGERPRINT` (CRC-32/ISO-HDLC) and `MESSAGE-INTEGRITY` (HMAC-SHA1). The integrity key is the password belonging to the ufrag that appears **first** in `USERNAME` — i.e. the receiver's own password for requests, so both agents verify with their own secret without disclosing it.

`net::ice` implements the RFC 8445 agent: candidate types and type preferences (`host` 126, `peer-reflexive` 110, `server-reflexive` 100, `relay` 0), the pair-priority formula, foundation grouping, a check list ordered by pair priority with foundation siblings held frozen until their predecessor fails, `Nmax`-bounded retransmission, role conflict resolved by tie-breaker, peer-reflexive discovery and explicit nomination. A pair is only reported usable after a **nominated** pair completes a round trip.

`net::turn` implements the TURN client side plus a `RelayServer` state machine: `ALLOCATE` yields `XOR-RELAYED-ADDRESS`/`LIFETIME`, `CREATE-PERMISSION` installs a peer permission, `CHANNEL-BIND` installs a channel binding, and `SEND`/`DATA` carry the relayed datagrams. Long-term credentials are keyed by `MD5(username:realm:password)` as RFC 8489 §9.2.2 specifies. The relay's own behaviour is a pure state machine, so it is exercised without any sockets.

`net::relay` adds a DERP-style **blind** relay, and `net::fallback` is what connects it to a failed punch rather than leaving it as an unused capability.

**The envelope.** A frame that cannot travel directly is wrapped for one relay hop:

```
[0..4]   BLND  ("BLND", the blind-envelope magic)
[4..8]   hop count, u32 BE — always 0; a non-zero count is the onion path (RLY!)
[8..40]  target fingerprint, 32 bytes, null-padded
[40..]   opaque region: the complete GTF datagram the target must parse
```

The two magics are deliberately different. The onion's last hop re-wraps with `remaining_hops - 1`, so a legitimate onion arrives with a hop count of **zero** and is otherwise structurally identical to a blind forward; a shared magic would make the two indistinguishable on the wire, and a receiver that guessed wrong would either re-encrypt someone else's ciphertext or hand an onion body to the tunnel as a frame.

**What the relay emits.** The *opaque region*, not the envelope. The target has to parse the datagram out of it exactly as it would off the wire, so the relay drops the addressing header it routed on and nothing else. The region it carries — the target's own AEAD ciphertext — travels verbatim; that unchanged region is the property that makes the forward blind, and it is asserted at the byte level.

**Framing on the hop.** An envelope is 40 bytes plus a whole GTF frame (552-616 B for a privacy frame, 1512 B for a bulk one), which does not fit a privacy frame's 486-byte payload region. The hop therefore uses one of two framings, chosen by size: a single **bulk frame with the tunnel bit (0x02)** when the envelope fits its 1 446-byte region, otherwise the envelope is Reed-Solomon split across three bulk frames — the same convention `relay.rs` already uses to re-wrap an onion hop. Both are ordinary receive-path framings; there is no relay-specific wire format.

**The ladder.** `fallback::choose_fallback` walks *direct → a mesh peer that advertises relay capability → TURN*, deterministically so two nodes in the same topology agree. Mesh first because it needs no infrastructure and is repaid through the tit-for-tat ledger; TURN last because it is the operator's own. A candidate that is us or the target is never chosen, and a TURN route is refused outright when this node holds no allocation — recording one would black-hole every send to that peer.

**Both directions are independent.** Forwarding is one-way and stateless: the relay remembers nothing about the sender, so the target's reply travels through a relay *it* chooses (possibly a different one). That is what keeps the relay unable to correlate the two directions, and why both ends run the ladder on their own.

**The pinhole.** A relay forwards to the address it observed, and a NAT admits that datagram only if the target has already sent something *there*. `NatHolePuncher::send_relay_keepalives` sends a STUN binding indication to every advertised relay on the beacon tick for exactly this reason: without it the fallback is filtered before it can arrive, which is a silent failure otherwise.

**Admission.** A relay forwards only for an identity it has verified (a signed beacon, or a completed handshake), never for itself, never back to the sender, and never beyond its transit quota — the same `FlowController` that bounds its own transit traffic. An open relay is a reflection and amplification vector, so each of those refusals is counted rather than merely logged.

**TURN.** When configured (`GHOST_TURN_SERVER` + credentials), an allocation is taken at startup on a socket of its own — an allocation is bound to the 5-tuple that created it — and its `XOR-RELAYED-ADDRESS` is advertised as a relay candidate in our own offer, so a peer that cannot reach us directly can reach *that*. Datagrams the server relays to us are sealed for us exactly as a direct send would be and enter the same receive pipeline; the socket carries only TURN traffic, so nothing races the mesh socket. Allocation lifetime is refreshed at half the granted value, and permissions/channels are re-armed alongside it. The ladder's TURN rung sends to the *peer's* advertised relayed address: ours is the transport, theirs is the destination.

`net::upnp` is the *opportunistic* path, and the cheapest one when the gateway cooperates: rather than work around the NAT, ask it for a mapping. Two protocols are spoken — UPnP-IGD (SSDP `M-SEARCH` to `239.255.255.250:1900`, then SOAP `AddPortMapping` on the `WANIPConnection`/`WANPPPConnection` service of the device description) and NAT-PMP (RFC 6886; a 12-byte binary request to the default gateway on `:5351`, retried three times with a doubling wait). A granted mapping is added to our offered candidates as a server-reflexive address — it *is* our public address, however it was learned — and renewed at half the granted lifetime, because a lease that quietly expires leaves a candidate no peer can reach.

Nothing here is required for connectivity: disabled UPnP, an enterprise gateway or a CGNAT in the path are all ordinary outcomes, so the attempt runs under a short deadline and its failure is a log line. One parsing note that matters for review: `upnp::find_wan_control` takes the first WAN connection service whose `controlURL` resolves to the **same origin** as the description it came from; a control URL naming a different host is refused, because on a shared local link that is exactly what an attacker would supply.

---

## 3. SessionGuard: Anti-Replay Sliding Window Bitmask

Session security operates at Layer 6 via `SessionGuard` (32-bit counter) and `SessionGuardU64` (64-bit counter).

### Bitmask Architecture
- **Window Size:** $W = 128$ positions (or $W = 64$).
- **State Variables:**
  - $V_{\text{max}}$: The highest valid sequence counter observed.
  - $\text{Bitmask}$: `u128` integer tracking received packet arrivals in $[V_{\text{max}} - (W - 1), V_{\text{max}}]$.
  - $T_{\text{start}}$: Session creation timestamp.
  - $T_{\text{last}}$: Timestamp of the most recent valid packet.

### Validation Algorithm (`check_and_update`)

Given incoming counter $C$:
1. **Timeout Check:** If $T - T_{\text{start}} \ge 24\text{ hours}$ or $T - T_{\text{last}} \ge 30\text{ minutes}$, reject packet (session expired).
2. **Old Packet Check:** If $C < V_{\text{max}} \mathbin{\dot{-}} W$, packet is outside the window $\rightarrow$ **DROP** (stale).
3. **Advance Window Check ($C > V_{\text{max}}$):**
   - Let $\Delta = C - V_{\text{max}}$.
   - If $\Delta \ge W$, reset $\text{Bitmask} \leftarrow 1$.
   - Else, shift $\text{Bitmask} \leftarrow (\text{Bitmask} \ll \Delta) \mid 1$.
   - Update $V_{\text{max}} \leftarrow C$ and $T_{\text{last}} \leftarrow \text{now}()$.
   - Return **ACCEPT**.
4. **In-Window Duplicate Check ($C \le V_{\text{max}}$):**
   - Let $\text{offset} = V_{\text{max}} - C$.
   - If $(\text{Bitmask} \ \& \ (1 \ll \text{offset})) \ne 0 \rightarrow$ **DROP** (replay detected).
   - Else, register packet: $\text{Bitmask} \leftarrow \text{Bitmask} \mid (1 \ll \text{offset})$.
   - Update $T_{\text{last}} \leftarrow \text{now}()$.
   - Return **ACCEPT**.

---

## 4. Adaptive Shard Router & Failover Mechanics

The `AdaptiveShardRouter` dynamically selects path candidates using empirical latency and loss observations.

### 4.1 Path Fitness Function

Each peer path tracks round-trip latency, packet loss, and delivered bytes, and keeps them
**apart** — a loss is not a round trip, and a rate is not a constant:

| Field | Source | Update |
| :-- | :-- | :-- |
| `srtt_us` | a completed round trip (ICE check, `record_success`) | EMA, $\alpha = 0.125$ (RFC 6298 §2.3) |
| `min_rtt_us` | the same samples | running minimum |
| `loss_rate` | a failed delivery (`record_loss`) | EMA down on delivery ($\beta = 0.1$), up on loss |
| `cwnd` | bytes delivered / lost | additive increase on delivery, halved on loss (RFC 5681 §3.1) |
| `delivery_bps` | `record_delivery(bytes, elapsed)` | EMA of measured bytes/second ($\alpha = 0.25$) |

A path's rate estimate is the smaller of what its window allows and what it was observed
delivering:

$$\text{Rate} = \min\left(\frac{\text{cwnd}}{\text{srtt}},\; 2 \cdot \text{delivery\_bps}\right)$$

and the score deliberately weights the three signals rather than multiplying two of them:

$$\text{Fitness} = 0.4 \cdot \underbrace{\min\left(\frac{100{,}000}{\text{RTT}_{\mu\text{s}}}, 2\right)}_{\text{latency}} + 0.3 \cdot (1 - \text{LossRate})^{2} + 0.3 \cdot \min\left(\frac{\text{Rate}}{10^6}, 10\right) / 10$$

- Loss rate increments upon unacknowledged transmissions and decays upon successful deliveries.
- Minimum acceptable fitness threshold: $\text{min\_fitness} = 0.3$.
- A path with no fresh measurement ($< 30$ s, `PathMetrics::STALE_AFTER`) scores the neutral
  prior $0.5$ — an unmeasured path must not outrank a measured good one, and a stale estimate
  is not evidence that a path is still fast. A path losing more than half of its traffic
  scores $0.0$ and stops being selected.

### 4.1.1 Congestion control and the transit shaper

`FlowController` is a **policy** ceiling: a token bucket at the rate the operator configured
against a path the node trusts less than its own. It reads nothing from the network.
`net::cc::TransitGovernor` is the **control** half that closes the loop. At each beacon tick
(`nc.keepalive_interval_secs`, 1–300 s) the node:

1. takes the RTT of every connected peer from the completed ICE check
   (`NatHolePuncher::selected_rtt`) and records it as a path sample;
2. takes the transit bytes actually forwarded for that peer from the tit-for-tat ledger and
   records the delta as a delivered-byte measurement over the tick interval;
3. shapes to the **weakest live path**: $\text{rate} = \min_i(\text{Rate}_i)$ clamped to
   $[\text{MIN\_SHAPED\_RATE\_BPS},\ \text{ceiling}]$ — the floor is 8,000 B/s, i.e. **64 kbps**
   (`cc::MIN_SHAPED_RATE_BPS`) — and pushed into the shaper with
   `FlowController::set_transit_rate_bps`.

The floor exists so one collapsing path cannot drive the node's shaper to zero while other
paths are healthy: a path measured below it is a path the shard router should stop using, not
one to forward at. The ceiling is never exceeded, because measurement may only pull the
effective rate **down** from the operator's policy. With no live estimate at all the shaper is
left exactly as configured — a node that has just started, or whose peers have all gone quiet,
has no evidence to justify re-shaping. The same tick refreshes each peer's `ContactPlan`
contact with the measured RTT and rate, so CGR routes age with the links they were learned
from instead of keeping their first measurement forever.

### 4.2 Autonomous Failover Execution
1. **Loss Observation:** When a link fails (e.g. Carrier 3 severed by Chaos Monkey), `router.record_loss("carrier-3")` drops its fitness score below the threshold.
2. **Candidate Rescoring:** `select_shard_targets(&peers)` sorts available paths descending by fitness:
   ```text
   Rank 1: Carrier 1 (45ms, 1% loss) -> Fitness: 0.683
   Rank 2: Carrier 2 (85ms, 3% loss) -> Fitness: 0.525
   Rank 3: Carrier 5 (55ms, 1% loss) -> Fitness: 0.638  [Promoted from Standby]
   ```
3. **Route Reassignment:** The failed carrier is immediately swapped with hot-reserve Carrier 5. Shard 2 is re-routed without session teardown. Convergence latency is bounded by the standby carrier link RTT ($\le 55\text{ ms}$).

---

## 5. Byzantine Tamper Isolation: ShardSec Per-Shard AEAD

When an adversarial carrier corrupts in-flight data, standard error-correction decoding fails. The production daemon's defense is **ShardSec (default-on since 0.7.7)**: after Reed-Solomon encoding, *each shard is sealed under its own key* — HKDF-derived from the session secret, epoch, message nonce, and shard index (`ghost::net::shardsec`) — and carries its own Poly1305 tag.

### Production mechanism (ShardSec)
1. Each arriving shard is opened **before reconstruction** under its own derived key (`RxContext::ingest`).
2. A tampered shard fails its own tag and is discarded; the remaining pristine shards (any 2 of 3) reconstruct the message. Tampering is *rejected at the shard*, not propagated to the message.
3. All shards of one message share one wire counter and are opened with the chain's key for that counter; the chain position is committed exactly once per assembled message. Receivers accept legacy (message-level AEAD) frames in the same stream — the per-frame `FLAG_SHARDSEC` bit decides how a frame is opened, so mixed fleets interoperate. `GHOST_SHARDSEC=off` emits legacy frames for diagnosis against pre-0.7.7 peers.

### Simulation mechanism (combinatorial pairwise)
The Level 2 WAN simulation additionally demonstrates a **combinatorial pairwise evaluation** on the assembled ciphertext (`dec_join_tamper_resistant` in `src/bin/wan_mesh.rs`). For received shards $S = [S_0, S_1, S_2]$:
1. When 3 shards arrive, form all 2-shard combinations:
   - **Pair $(0, 1)$:** Reconstruct with $S_0, S_1$, verify ChaCha20-Poly1305 MAC.
   - **Pair $(0, 2)$:** Reconstruct with $S_0, S_2$, verify ChaCha20-Poly1305 MAC.
   - **Pair $(1, 2)$:** Reconstruct with $S_1, S_2$, verify ChaCha20-Poly1305 MAC.
2. **Isolation Truth Table:**
   - If all 3 pairs succeed $\rightarrow$ All shards clean.
   - If Pair $(0, 2)$ succeeds, while $(0, 1)$ and $(1, 2)$ fail $\rightarrow$ **Shard 1 is Byzantine Corrupted**.
   - If Pair $(1, 2)$ succeeds, while $(0, 1)$ and $(0, 2)$ fail $\rightarrow$ **Shard 0 is Byzantine Corrupted**.
   - If Pair $(0, 1)$ succeeds, while $(0, 2)$ and $(1, 2)$ fail $\rightarrow$ **Shard 2 is Byzantine Corrupted**.
3. **Defense Action:** The receiver authenticates and delivers the payload from the valid pair, discards the tampered shard, and raises a security event alerting the mesh.

---

## 6. Peer Discovery Protocols

- **Cloudflare DNS Seed Resolution:** The daemon queries `GHOST_DNS_SEED`, extracting all associated `A` and `AAAA` records.
- **Local Cache Persistence:** Peer socket addresses are stored in `peers.cache`. During cold boots without WAN access, the cache is read first.
- **Local Subnet Multicast:** LAN nodes announce themselves on `239.255.0.1:2270` using Ed25519-signed beacons containing timestamp, port, and public key. Expired or invalid beacons are silently dropped.

---

## 7. Autonomous SOCKS5 Proxy & Public WAN Egress

Vantablack implements an integrated SOCKS5 proxy engine listening locally on `127.0.0.1:1080`:

1. **Local Ingress:** Client applications (browsers, CLI utilities, cURL) establish a standard RFC 1928 SOCKS5 handshake over `127.0.0.1:1080` without authentication (`0x00`).
2. **Mesh Encapsulation:** SOCKS5 CONNECT targets (`host:port` or `ipv4:port`) are framed and dispatched across the multi-hop carrier mesh using ephemeral post-quantum session keys and Reed-Solomon RS(2,1) sharding.
3. **Exit Node Relay:** The Exit Node (`172.28.1.20`) reassembles shards, verifies Poly1305 MAC authenticity, connects to the target destination, and proxies streams back across the carrier fleet.
4. **Egress IP Rotation:** The exit node dynamically rotates outbound egress IP addresses (`198.51.100.x`) across successive requests to protect client privacy against destination tracking.

---

## 8. Level 2 Multi-Hop Mesh WAN Architecture (7-Node Carrier Simulation)

Vantablack includes a complete, containerized Level 2 multi-hop WAN carrier simulation topology executed under Docker Compose and shaped using Linux `tc netem`.

### 8.1 7-Node Carrier Simulation Topology

| Node Name | Container / Subnet IP | Listening Port | Simulated WAN Network Profile (`tc netem`) | Role & Path Assignment |
|---|---|---|---|---|
| `mesh-client` | `172.28.1.10` | `8000`, `1080` (SOCKS5), `8080` (HTTP) | Local / Endpoint | Mesh Initiator, SOCKS5 Ingress, Telemetry Server |
| `vantablack-carrier-1` | `172.28.1.11` | `8000` | 45ms delay ±5ms jitter, 1% packet loss | Transatlantic Fiber: Hop 1 of Path 0 (Client $\rightarrow$ C1 $\rightarrow$ C4 $\rightarrow$ Exit) |
| `vantablack-carrier-2` | `172.28.1.12` | `8000` | 85ms delay ±15ms jitter, 3% packet loss | Transpacific Edge: Direct 1-Hop Path 1; Byzantine adversary target |
| `vantablack-carrier-3` | `172.28.1.13` | `8000` | 160ms delay ±25ms jitter, 8% packet loss | Satellite Uplink: Direct 1-Hop Path 2; Autonomous Chaos Monkey target |
| `vantablack-carrier-4` | `172.28.1.14` | `8000` | 25ms delay ±3ms jitter, 0.5% packet loss | Continental Core: Hop 2 of Path 0 (C1 $\rightarrow$ C4 $\rightarrow$ Exit) |
| `vantablack-carrier-5` | `172.28.1.15` | `8000` | 55ms delay ±8ms jitter, 1% packet loss | Dynamic Failover Reserve: Hot Standby for Path 2 |
| `mesh-exit` | `172.28.1.20` | `8000` | Local / Internet Gateway | Egress Gateway, Poly1305 Verifier, IP Rotator (`198.51.100.x`) |

---

## 9. The Four Active Validation Scenarios

The carrier simulation runs four continuous autonomous test scenarios verifying the fault-tolerance, cryptographic integrity, and privacy guarantees of the protocol stack:

### Scenario 1: Byzantine Tamper Resistance
- **Threat Model:** Carrier 2 (`172.28.1.12`) acts as an active in-path adversary, mutating 4 bytes of encrypted payload in transit (`payload[len - 4..len] ^= [0x33, 0x55, 0xAA, 0xFF]`) on every 3rd packet.
- **Defense Mechanism:** The daemon rejects corrupted shards via ShardSec per-shard AEAD (default-on): each shard carries its own Poly1305 tag, so the mutated shard fails its own tag and is discarded before reconstruction, and the honest pair rebuilds the payload. The simulation additionally demonstrates pairwise combinatorial Reed-Solomon evaluation in `dec_join_tamper_resistant()`, testing pairs $(0,1)$, $(0,2)$, and $(1,2)$ against Poly1305 MAC tags.
- **Result:** Pairs containing the corrupted shard fail Poly1305 authentication. The honest pair $(0,2)$ succeeds, perfectly reconstructing the original payload without retransmission. Carrier 2 is marked `TAMPER REJECTED (Poly1305 Tag Failed)`.

### Scenario 2: Layer 6 Anti-Replay Defense
- **Threat Model:** Every 4 flight cycles, an adversarial observer captures and re-injects a duplicate clone of Shard 0 with a stale sequence counter.
- **Defense Mechanism:** `SessionGuard` maintains a 64-bit / 128-bit sliding window bitmask. Stale counters falling behind the window bound ($V_{\text{max}} - W$) or matching previously set bits in the mask are immediately rejected before cryptographic processing.
- **Result:** Replayed frames are logged and discarded with zero CPU overhead for decryption (`REPLAY ATTACK BLOCKED (Counter N)`).

### Scenario 3: Layer 5 Traffic Shaping & Analysis Resistance
- **Threat Model:** Adversaries use passive Deep Packet Inspection (DPI) to identify application protocols by examining packet length distributions and timing intervals.
- **Defense Mechanism:** The daemon emits constant-size 576 B privacy frames with a fixed 64-byte keyed jitter tail (HMAC-derived, authenticated as AEAD associated data — see §2.3) plus Poisson cover traffic. The simulation demonstrates the variable-length variant: `apply_l5_jitter_padding()` prepends a 2-byte length prefix and appends a uniform random byte buffer of 16 to 64 bytes (`rand::thread_rng().gen_range(16..=64)`) to each 512-byte canonical GTF frame.
- **Result (simulation):** Outbound datagram lengths vary continuously across time ($528\text{ B} \dots 576\text{ B}$), preventing traffic fingerprinting and correlation. The production daemon holds length constant instead and removes the silence channel with cover traffic.

### Scenario 4: Real-time Convergence Latency Measurement (Chaos Monkey)
- **Threat Model:** Physical infrastructure outage or link severing. Every 10 flight cycles, the autonomous Chaos Monkey severs Carrier 3 (`172.28.1.13`), simulating a total satellite uplink blackout.
- **Defense Mechanism:** `AdaptiveShardRouter` registers unacknowledged loss on Carrier 3 (`record_loss`), updates its path fitness score, and dynamically promotes hot-standby Carrier 5 (`172.28.1.15`).
- **Result:** Shard 2 routes over Carrier 5 with instantaneous convergence latency ($\le 55\text{ ms}$). The mesh survives uninterrupted with 0% data loss.

---

## 10. Desktop Application, Control Center & Live Telemetry Dashboard Architecture

### 10.1 Delivery model

Vantablack ships as a **desktop application**. The default cargo feature set is
`webview`, so `cargo build --release` produces a single executable that:

- opens a **frameless native window** (tao + `wry`, i.e. WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux) hosting the control center — no browser tab is involved;
- adds a **system-tray icon** whose menu can re-show the window, toggle beacon discovery, or quit;
- treats **closing the window as "hide to tray"**, so the tunnel survives the close button (tao only reports `WM_CLOSE`; we never destroy the window);
- supports a **drag strip** inside the page (`window.ipc.postMessage("drag")` → `Window::drag_window()`), because a frameless window has no title bar to grab;
- runs as a **GUI-subsystem process on Windows** (`windows_subsystem = "windows"`), so no console window appears, and mirrors its log to `ghost.log` (`GHOST_LOG=<path>` / `GHOST_LOG=off`) because there is no console left to read;
- carries a **real application icon**, so Explorer, the taskbar, Alt-Tab and the tray all show the product mark rather than the generic `.exe` glyph. Two distinct pieces make that work, and both are needed: the multi-resolution `assets/icon.ico` (16/24/32/48/64/128/256 px) is compiled into the PE image's `RT_ICON` / `RT_GROUP_ICON` resources by `build.rs` via `embed-resource`, and the *running* window is given an `HICON` at construction time (`WindowBuilder::with_window_icon`), because Windows resolves a window's taskbar icon from `WM_SETICON` — falling back to the executable's resources only if the window never asks. The window/tray pixels come from `assets/icon-ui.ico` (32 and 64 px) through a small dependency-free ICO decoder in `src/ghost/icon.rs` — classic DIB entries only, PNG-compressed entries are rejected with a log line rather than half-parsed. Regenerate both files with `python scripts/make_icon.py`.

### 10.1.1 Where the app keeps its files

All persistent state lives in **one per-user application-data directory**, so the location of
the executable — or the shell's current working directory — has no effect on the node's
identity:

| Platform | Directory |
|---|---|
| Windows | `%APPDATA%\GlobalGhostNet` (falls back to `%LOCALAPPDATA%`, then `%USERPROFILE%\AppData\Roaming`) |
| macOS | `~/Library/Application Support/GlobalGhostNet` |
| Linux | `$XDG_DATA_HOME/global-ghost-net` (or `~/.local/share/global-ghost-net`) |

The files are `identity.key` (the hybrid Ed25519 + ML-DSA-65 node key — see §1.1),
`peers.cache`, `ghost-consumer.json`
(device names, egress mode, bypass list), `ghost-topology.json` and `ghost.log`.

`GHOST_DATA_DIR` overrides the whole directory; the older per-file overrides
(`GHOST_IDENTITY_FILE`, `GHOST_CONSUMER_CONFIG`, `GHOST_LOG`, `GHOST_PEERS_CACHE`) still
win over the default, so existing service units and harnesses are unaffected.

Earlier builds resolved these names against the *current working directory*, which made the
binary behave differently depending on where it was launched from: **double-clicking a copy
of the executable somewhere else silently generated a brand-new identity**, so the node
"forgot" its fingerprint and every existing pairing the moment the file moved — and
launching from a read-only directory such as `C:\Program Files` could not persist anything
at all. A bare filename is now placed in the data directory; a path the caller spelled out
(absolute, or containing a separator) is returned untouched. On first use, if a legacy file
is still sitting in the working directory and no data-directory copy exists, it is **copied**
(never moved, so a failed migration cannot destroy an identity key) and the migration is
logged.

Headless deployments keep working unchanged: `cargo build --release --no-default-features`
compiles out the window, the tray and the WebKit dependency entirely, and `GHOST_NO_GUI=1`
disables the window at runtime while still starting the HTTP control center. That HTTP
interface — the "sidenote" path used by servers and by phones on the LAN — is what the
rest of this section documents. The dashboard HTML is compiled into the binary with
`include_str!`, so editing it requires a rebuild.

### 10.1.2 Packaging

Windows users get a real application install rather than an archive. `installer/ggn.iss`
(Inno Setup) compiles to `ggn-<version>-windows-setup.exe`, built by
`scripts/build_installer.ps1`, which stages the payload in `dist/staging` and reads the
version out of the compiled binary's own version resource — so the executable, the
installer and Add/Remove Programs cannot disagree.

Specific behavioural contracts, each of which the CI job `windows-installer` exercises by
performing a real install, assertion and uninstall cycle:

- **Per-user, never elevated.** `PrivilegesRequired=lowest` installs to
  `%LOCALAPPDATA%\Programs\GlobalGhostNet` and writes the Add/Remove Programs entry under
  `HKCU`. No UAC prompt appears, and the app id in the script is the product's permanent
  identity for upgrades and uninstalls — changing it would orphan every existing install.
- **The version resource must be findable by the shell.** Windows fetches `RT_VERSION`
  with `FindResourceW(h, MAKEINTRESOURCE(1), RT_VERSION)`, so the block has to be compiled
  under ordinal `1`. Writing the symbol `VS_VERSION_INFO` without `windows.h` silently
  registers it under a *string* name instead, and then every shell API — Explorer's
  Details tab, the installer, Add/Remove Programs — reports empty version fields. The
  unit test `ghost::icon::version_resource_is_readable_by_the_shell` pins this.
- **Regenerable data stays out of the install directory.** WebView2 otherwise drops its
  user-data folder beside the executable, which leaves ~10 MB the uninstaller knows nothing
  about and breaks outright in a non-writable directory. The window now points it at
  [`cache_dir`](#1011-where-the-app-keeps-its-files) via `wry::WebContext::new`, and the
  uninstaller removes both that location and the legacy one.
- **Uninstalling never loses an identity key by default.** Setup removes what it installed;
  the identity and settings live in the per-user data directory, which only the explicit
  "also delete my data?" prompt touches — and an unattended uninstall (`/VERYSILENT`, where
  `UninstallSilent` is true) skips even that, so a scripted removal can never destroy a key.

### 10.2 Control center and telemetry API

A real-time observability and remote control engine is embedded directly within the node daemon, exposing metrics via JSON REST APIs and a high-contrast cyber-minimalist single-page dashboard:

- **HTTP Server:** Default port `2270` (configurable via `GHOST_WEB_PORT` or `GHOST_METRICS_PORT`; port `8080` in `wan_mesh` Docker simulation).
- **Interface Modes:**
  - **Consumer Connect View:** A single-column card layout that mirrors the landing page's visual language (Space Grotesk for prose, JetBrains Mono reserved for values). A connection card carries the one-click connect/disconnect action and the mesh mode switch ("Open mesh" vs "Only my devices"), followed by a this-device card (friendly name, platform icon, reachable address) and the device list — friendly names, platform icons, presence, in-place renaming. Measured counters are deliberately *not* on the default screen: paths in use, per-packet overhead, fault tolerance and bytes sent/received live inside a collapsed **Mesh details** disclosure. The pairing modal renders a genuine ISO/IEC 18004 encoder (ECC level **L**, versions **1–22**, byte mode, GF(256) Reed–Solomon parity, penalty-scored data masks, BCH format/version information) encoding the `vb://` `PeerDescriptorV2` invite URI, capped at **1003 bytes** — `fleet::qr_symbol_parameters()` returns those values and a test pins them. The `ggn://pair?nid=…&fp=…&host=…` string is a separate `pair_uri` text field, not the QR payload. Console PIN protection is enforced (not merely reported).
  - **Settings View:** Egress-mode picker (`system_vpn` vs `app_socks`) with an explicit "selected but not in effect" state, a split-tunnel bypass list (hosts, `*.wildcard`, IPv4, CIDR) enforced by the SOCKS5 initiator, and a multi-path speedtest that measures the real per-packet pipeline (see `POST /api/speedtest`).
  - **Level 2 Carrier WAN Simulation View:** Real-time 7-node carrier fleet topology monitor, active route latency bars, autonomous Chaos Monkey failover metrics, Byzantine tamper isolation alert banner, and live public WAN egress header ingestion logs.
- **REST Endpoints:**
  - `GET /`, `GET /?…` and `GET /dashboard`: Serves the single-file reactive HTML dashboard ([`assets/wan_dashboard.html`](file:///g:/Global-Ghost-Net-main/assets/wan_dashboard.html)) supporting tabbed switching between **Connect**, **Settings** (egress mode, split-tunnel bypass list, speed test, console PIN) and **Simulation** (the seven-node carrier WAN viewer). The HTML is compiled into the binary with `include_str!`, so editing the dashboard requires a rebuild. `?native=1` adds the `native` body class: the top row becomes the window drag strip and Hide/Quit appear beside the status pill, which is the chrome the frameless desktop window relies on.
  - `GET /api/status`: Returns JSON status:
    ```json
    {
      "connected": true,
      "mode": "public",
      "network_id": "<fingerprint>",
      "device_name": "amber-otter-457d",
      "device_os": "linux",
      "host": "192.168.1.42:2270",
      "pair_uri": "ggn://pair?nid=<fingerprint>&fp=<fingerprint>&host=192.168.1.42:2270",
      "route_mode": "app_socks",
      "route_mode_active": true,
      "bypass_count": 1,
      "socks_listening": true,
      "socks_port": 1080,
      "vpn_available": false,
      "pin_protected": false,
      "uptime_seconds": 124,
      "peers_count": 2,
      "active_sessions": 2,
      "latency_ms": null,
      "active_carrier_paths": 3,
      "reed_solomon_active": true,
      "throughput": { "bytes_sent": 4096, "bytes_recv": 8192, "packets_sent": 8, "packets_recv": 16 },
      "peers": [...]
    }
    ```
    Honesty invariant: every numeric field is measured on this node, and anything this build does not measure is `null` rather than a plausible-looking constant. `latency_ms` is `null` (no per-peer RTT probe runs) and `active_carrier_paths` is derived from live session count, not hard-coded. The `carrier` object reports the optional transport as it actually is (`enabled`, `label`, `local_paths`, `links`, `peers`) — counted from live registry entries — so a multipath host can be seen to hold two links to one peer instead of being taken on trust.
  - `POST /api/connect`: Toggles or updates mesh connection status (`{"connected": true|false}`).
  - `POST /api/mode`: Sets operating mode (`{"mode": "public"|"private"}`).
  - `GET /api/peers`: Returns array of discovered and connected peer objects, each carrying `name`, `custom_name`, `os` and `status` (`online` if a session is established, `idle` if only discovered, `offline` otherwise).
  - `POST /api/peers/rename`: Sets or clears a friendly device name (`{"fingerprint": "…", "name": "LivingRoom-PC", "os": "linux"}`). Names are capped at 253 chars with control characters stripped; an empty name restores the deterministic `adjective-noun-hex` default derived from the fingerprint (FNV-1a, so every node agrees).
  - `GET /api/settings` / `POST /api/settings`: Reads and mutates the persisted consumer control plane — `route_mode` (`system_vpn` | `app_socks`), `bypass` rules, plus `route_mode_active`, `socks_listening`, `vpn_available` so the UI can distinguish "selected" from "in effect". Mutations accept `route_mode`, `bypass_add`, `bypass_remove` or a whole `bypass` array. Rules are normalised (schemes, paths and ports stripped) and validated: a rule that could never match a host or network is rejected with HTTP 400 instead of being stored as a silent no-op. State is persisted to `ghost-consumer.json` (`GHOST_CONSUMER_CONFIG`) via temp-file + rename.
  - `POST /api/speedtest`: Runs the real data path in process — `enc_split` (XChaCha-style AEAD with direction-bound nonces) → `l4_rs::encode` (3 shards) → per-carrier unframe → RS reconstruct from **two** shards with one data shard deliberately dropped → decrypt → payload compare — and reports measured `upload_mbps`, `download_mbps`, `shard_jitter_ms`, `shard_transport_p95_ms`, `reconstruction_ms`, `mesh_overhead_ms`, and `recovered_chunks`. It also samples this node's real byte counters over 1 s for `live.tx_mbps` / `live.rx_mbps`. `{"isp_probe": true}` (opt-in, off by default) measures the internet round-trip via a TCP connect to `1.1.1.1:443`. These are pipeline/CPU figures for this node, explicitly not a broadband speed measurement.
  - `POST /api/pin`-less PIN model: `GHOST_PIN=<pin>` is enforced, not advisory — any `POST` without a matching `X-Pin` header gets HTTP 401 `{"success": false, "error": "PIN required", "pin_required": true}`. The dashboard prompts once per session and resends the header.
  - Split-tunnel enforcement: the SOCKS5 initiator consults the bypass list for every `CONNECT`. Matching destinations are dialed directly (local DNS + local ISP socket) and relayed, so banking apps and geo-checked streaming keep working; everything else is tunnelled through the mesh.
  - `GET /api/telemetry`: Returns full JSON status object (`TelemetryState`), including cycle count, active routes, carrier latency/loss matrix, security alerts (Byzantine tamper isolation events, replay attacks blocked), traffic shaping jitter stats, and convergence latency.
  - `GET /healthz`: Health check endpoint returning HTTP 200 JSON with node version, fingerprint, and uptime.
  - `GET /metrics`: Prometheus-compatible exposition format for integration with Grafana / Prometheus scrapers.
  - `OPTIONS *`: CORS preflight responding with HTTP 204 and standard permissive access-control headers.

---

## 11. Optional Transport: QUIC under GTF

QUIC is a **carrier**, not a second protocol. The frames are the GTF frames of §2.1, built by the
same `build_gtf_frame`, sealed by the same L2 AEAD, and authenticated by the same session layer;
the transport replaces only what moves them. It is off unless `GHOST_QUIC=1` and only compiles
under `--features quic` (`quinn` + `rustls-ring`), so a default build has no QUIC code and no
QUIC port at all.

### 11.1 Which framing a frame takes

| GTF framing | Size | Carrier | Why |
| :-- | --: | :-- | :-- |
| Privacy shard | ≤ 486 B payload | QUIC **datagram** (RFC 9221) | Unreliable and unordered by design, which is what a Reed-Solomon (2,1) shard expects: a lost shard is reconstructable, and a retransmission would only add latency to bytes the peer does not need. |
| Bulk frame | 1472 B fixed | QUIC **stream** | A 1472-byte frame does not fit a QUIC datagram (path-MTU bounded, ≈1200 in practice). Streams have no such limit and give the bulk path the reliable, in-order delivery it wants. |

The split is `QuicLink::send_frame`'s decision, reported back as `CarrierPath::Datagram | Stream`
so a caller — and the transport bench — can see which route a frame took instead of
guessing. `send_frame_as` forces a framing when a caller has an opinion.

A datagram that finds no room waits for the connection's own send window to open
(`send_datagram_wait`) — there is no fixed 50 ms deadline any more — and the frame is then
reported as *not carried* if the carrier refuses it. It deliberately does **not** use quinn's `send_datagram`, which
frees space by discarding the oldest *queued* datagrams: silently dropping a shard would turn
this carrier back into the lossy one it was chosen to improve on. "Not carried" lets the egress
fall through to UDP with the frame intact.

### 11.2 What authenticates what

The certificate is **self-signed and is deliberately not the trust anchor**: there is no PKI in a
mesh, and inventing one to carry traffic the mesh already authenticates would be theatre. Both
ends run a rustls verifier that accepts a self-signed chain. What binds the connection to an
identity is a **channel binding** (RFC 5705):

1. both ends derive 32 bytes of keying material from the TLS session itself
   (`Connection::export_keying_material`, label `ggn-quic-identity-binding`);
2. each end sends `[version = 2 (1 B)][Ed25519 pk (32 B)][ML-DSA-65 pk (1952 B)]`
   `[Ed25519 sig (64 B)][ML-DSA-65 sig (3309 B)]` — 5362 bytes, `BINDING_LEN_V2` — on a
   bidirectional stream the peer reads before any data flows. Both signatures are over
   `keying_material ‖ ML-DSA-65 pk`, so the two keys are bound *to each other* and to this
   session, not merely presented together;
3. each end verifies **both** signatures **and** that the classical key belongs to the
   fingerprint the mesh already authenticated (dialling end against its expected peer, accepting
   end against its admission rule).

The proof is large because the PQ half has to be: this is the one place in the stack with room
for it (a beacon is ≤ 1472 bytes, a handshake PDU ≈ 880).

### 11.2a The self-contained datagram bit (`0x02`)

A frame with `0x02` set carries **one whole message in one datagram**: its payload region holds
`[len u16][ciphertext][tag]`, not one third of a Reed-Solomon group. The receive path therefore
delivers it straight to the handler and never puts it in the 2-of-3 shard spool — where a lone
shard can never assemble and would be dropped without a trace.

**How a shard group is identified.** The spool cannot be keyed by the packet counter alone, because
the counter is not a message identity: every handshake is sent with session hash `[0, 0, 0, 0]` and
counter `0` (offer) or `1` (response), since no session exists yet to number the message with. A
boot LAN sweep that reaches several seeds at once would then drop every peer's shards into one
bucket, and any interleaving of their arrivals reconstructs a single PDU out of two messages that
authenticates as neither — an outage no tag or signature can catch, because every shard was genuine
and only the grouping was wrong. The same failure hits ordinary traffic from the other side: a
counter is a *per-session* sequence number, so two sessions both sending counter 5 shared a bucket.

A bucket is keyed by the frame's own **generation** — its session hash, the ratchet epoch that
sealed it, and its counter — which is what the shards of one message share and what no two messages
do. A frame that has no session hash yet (a handshake) has no generation to name, so the source
address `recv_from` reported stands in for it, and that is what keeps two peers' simultaneous
handshakes apart. The address is deliberately *not* part of the key for a session frame: the
multi-hop shard router sends the three shards of one message through different peers, so they
arrive from different addresses and must still meet in one bucket. `spool_key_tests` and the
interleaved-handshake case in `ratchet_live_tests` pin all of this.

That bypass is **not** feature-gated, and that is a correction rather than a detail: it used to sit
behind `#[cfg(feature = "vpn")]`, which was wrong twice over. The bit describes *framing*, so it has
nothing to do with whether a build has the VPN feature; and the messages that rely on it are not
VPN messages — the ratchet step PDU (`§1`, `REKEY_MAGIC`) and a relay hop's blind envelope (`§10`)
both travel as single datagrams. The effect of the gate was that a **default build** spooled every
one of them as an unrecoverable shard and dropped it silently, while `--features vpn` worked: a
split-brain behaviour that no test could see while the only way to reach the ingress was to run the
binary. `ratchet_live_tests` now drives a datagram through `RxContext::ingest` and fails if the
bypass is ever gated again. A **version-1 binding —
`[Ed25519 pk][Ed25519 sig]`, 96 bytes — is refused** with `ClassicalOnlyBinding` rather than
accepted: honoring it would let anyone strip the post-quantum half and hand a peer back the
Ed25519-only identity P2-1 exists to replace. That is a downgrade, not a compatibility win, so it
is an error the caller sees. A migration window would need an explicit policy flag; this build has
none.

A man in the middle who terminates TLS on both sides gets a **different** channel binding on each
side, so the two signatures cannot both be valid. That is the property a self-signed certificate
alone cannot provide: accepting the certificate skips X.509 trust, not authentication. A peer
whose signature fails, or whose identity the admission rule does not know, is refused with the
session closed.

### 11.3 Where the carrier sits in the live path

`net::carrier::Carrier` is a registry of established links keyed by **`(peer fingerprint, local
address)`** — never by address alone: the fingerprint is the identity the mesh authenticated, so a
peer that reconnects from a new address replaces its own entry, and no address change can inherit
someone else's link. A link that has already closed is evicted on lookup, so the tunnel cannot be
handed a dead carrier.

Egress consults it in `send3_adaptive`, *after* the fallback decision and *before* the shard
router: a carrier link rides the address ICE already measured, so it is only usable where a
direct path exists, and it is preferred there because QUIC's own loss recovery beats three UDP
shards on a lossy path. A frame that the carrier did not take leaves the shards to UDP unchanged.
The whole sequence is `route?` → carrier → CGR/fitness shard dispatch → UDP.

### 11.4 Multipath: one shard per local path (B23)

A link's local address is its **path**, and that is what makes multipath possible: a host with two
local addresses holds two links to the same peer, and `Carrier::send_shards` gives shard *i* to
path `i mod n` — one shard per path before any path carries a second — retrying a shard a path
refuses on the next live path. With a single path this reduces to the whole set on that one link,
which is the pre-multipath behaviour exactly.

| Variable | Effect |
| :-- | :-- |
| `GHOST_QUIC=1` | Enables the carrier at all (requires `--features quic`). |
| `GHOST_QUIC_PORT` | Bind port of the single listening endpoint (default `2271`, on `0.0.0.0`). |
| `GHOST_QUIC_MULTIPATH=1` | Enables spreading shards across local paths. |
| `GHOST_QUIC_LOCAL_ADDRS` | Comma-separated local addresses, one outbound endpoint each (e.g. `192.168.1.5,10.4.3.2`). |

The address set is **named, not discovered**: this crate enumerates no interfaces and adds no
dependency to do it, so an unset or unparsable list means one path (a warning is logged). The
listener needs no second port — it already accepts on every interface — but a connection's local
address is the address the *peer* dialled, so two sessions to one of our addresses are one path,
and both ends must name their addresses for both directions of a transfer to be spread.

Two limits are stated here rather than implied away. **Dispersal needs three paths:** three shards
over two paths split only as 2 + 1, so a single observer on the path carrying two shards holds a
reconstructable (2,1) pair — two paths buy resilience (a dead path costs at most one shard), not
the "any single path reveals nothing" property of §3. And **a path must be nameable**: the local
half of a link's key comes from the endpoint's bound address, falling back to the connection's
reported local IP, falling back to `0.0.0.0` — an honest "unknown path" kept distinct from every
named one, because quinn reports `local_ip()` as `None` for client connections on the platforms
this has been tested on.

Ingress is the same pipeline a UDP datagram enters: a frame read from a link goes to
`RxContext::ingest`, so a carrier frame is indistinguishable downstream from one that arrived on
the socket. Address-keyed tunnel bookkeeping uses the link's remote address.

Links are established in both directions:

* **Accept:** an inbound session is admitted only if `nc.sessions` or the beacon-verified peer
  table already knows the claimed fingerprint — the same rule the DERP relay uses — so a stranger
  cannot open a carrier link just by reaching the port.
* **Dial:** every 5 s, each peer in the NAT puncher's connected set with no link yet is dialled at
  the address ICE verified. Failures are expected (the peer may have no transport, or a middlebox
  may drop the second port) and are logged at debug; the UDP path is unaffected.

### 11.4 Verification

`tests/p1_quic.rs` (loopback, no privileges): a frame crosses intact and the identity is proven;
a wrong fingerprint is refused; an unknown identity cannot open a session; and the registry sends
only for peers it holds a link to, evicting a closed one. The transport bench runs
`tests/bench_transport.rs`, which carries the same GTF frames over UDP and over QUIC with the
framing held fixed and prints payload/wire MiB and MiB/s per row. The bench runs over loopback —
the one path where UDP is at its best and where loss recovery cannot show up — so it measures what
the framing costs, not which carrier is faster on a real path.

**Multipath (B23, built).** The registry keys links by `(peer fingerprint, local address)`, so a
multi-homed host holds one link per path and `Carrier::send_shards` gives shard *i* to path
`i mod n` — one RS shard per path before any path carries a second, with a shard a path refuses
retried on the next live path. Paths are named by the operator (`GHOST_QUIC_MULTIPATH=1`,
`GHOST_QUIC_LOCAL_ADDRS`), each an endpoint bound to that address; see §11.4 for the rules and the
limits, which are load-bearing: three paths are needed for the whitepaper's dispersal claim (three
shards over two paths split 2 + 1), the address set is named rather than discovered, and the gate
is loopback-only.


### 11.5 HPEB bonding in the live path (§Phase 5)

`ghost::v2::hpeb` owns the scheduler and handover state; `daemon::bonding` supplies the platform
binder and the live sockets, so a multi-homed node sends **one GTFv2 carrier per physical
interface** instead of three carriers down one route.

The three carriers of a message are already RS(2,1) shards of one ciphertext, so bonding is applied
at that level rather than by running a second AONT/RS stage over them: the peer's spool rebuilds
from any two, and each shard leaves by a socket pinned to a different interface. `HpebScheduler`
chooses the assignment (cost-ordered, round-robin), `HandoverState` owns preference and the
anti-flap cooldown, and a failed send marks the path unavailable for 30 s before retrying it. The
standalone `ggn hpeb` multipath client keeps using `HpebScheduler::bond` for arbitrary payloads.

Wire shape of one bonded shard: `[GBND 4][version 1][carrier index 1][sender mesh port 2][GTFv2
carrier …]`. The sender's mesh port travels with the shard because the datagram arrives on the
*bond* port while every reply the daemon builds must go to the peer's mesh address. The carrier
inside is unchanged, so a shard that arrives this way enters `RxContext::ingest` exactly like a
plain UDP datagram.

| Variable | Effect |
| :-- | :-- |
| `GHOST_BOND=1` | Enables bonded sending and the bond listeners. |
| `GHOST_BOND_PATHS` | `interface=local_ip` entries, comma separated (e.g. `wlan0=192.168.1.42`). |
| `GHOST_BOND_INDEX` | `interface=index` map for Windows/macOS, whose binders take an index. |
| `GHOST_BOND_PORT` | Port the peer's bond listener uses (default `2272`). |
| `GHOST_BOND_COOLDOWN_MS` | Handover cooldown (default `500`). |

Binders: Linux/Android `SO_BINDTODEVICE` (socket2), macOS/iOS `IP_BOUND_IF`, Windows
`IP_UNICAST_IF` (Winsock directly — socket2 0.5 exposes no Windows binding for it). Android's
`Network.bindSocket()` has no Rust entry point, so that target refuses with an explicit error
rather than claiming a path is pinned. Fewer than two bound paths is **not** a bond: the daemon
logs it and keeps the ordinary UDP send.

### 11.6 MASQUE (HTTP/3 CONNECT-UDP) in the live path (§Phase 4)

`ghost::v2::masque` implements HTTP/3 SETTINGS, extended CONNECT, capsules and datagrams;
`daemon::masque` admits a peer by **post-quantum session binding** and carries ordinary GTFv2
frames as datagram capsules.

Admission is no longer a string. The CONNECT request carries `ghost-identity` (the peer's mesh
fingerprint) and `ghost-proof`: a signature over `GGN_MASQUE_V1 ‖ connection exporter ‖ fingerprint`,
using the TLS exporter value from RFC 5705 (`EXPORT-Vantablack-Masque`). The server verifies it
against `Session::peer_identity_pk()` — the key the hybrid handshake pinned — so a peer that holds
no session cannot be admitted, and a proof captured on one connection does not transfer to another.
Label admission remains for the standalone `ggn masque` endpoint, where it authenticates a name and
nothing else.

| Variable | Effect |
| :-- | :-- |
| `GHOST_MASQUE=1` | Runs the HTTP/3 endpoint (requires `--features quic`). |
| `GHOST_MASQUE_LISTEN` | Bind address (default `0.0.0.0:8444`). |
| `GHOST_MASQUE_DIAL=1` | Dial a peer's endpoint when its UDP path fails. |
| `GHOST_MASQUE_PORT` | Port a peer's endpoint listens on (default `8444`). |
| `GHOST_MASQUE_SNI` | SNI presented when dialing (default `masque.origin.test`). |

A dialed or admitted stream is registered under the peer's mesh address and under every session
hash seen on it, so `srtp::send_v2`/`send_raw` and the fallback ladder find it without knowing a
QUIC connection exists. `send3_adaptive` skips a relay route for a peer a MASQUE stream already
reaches, for the same reason it skips one for a REALITY front: the stream goes to the peer itself.

---

## Appendix A — Cryptographic Deep Dive

> **Companion to §1, §2.3, §3, §5 and §9.** This appendix sets out the mathematical and
algorithmic foundations of the cryptographic suite: hybrid key exchange, authenticated data
transport, ShardSec per-shard Byzantine tamper resistance, and anti-replay session mechanics.
Where its wording differs from a numbered section above, that section is normative.

### A.1 Threat Model & Post-Quantum Transition

Classical public-key cryptography (RSA, ECDH, Diffie-Hellman) relies on mathematical problems such as prime factorization and discrete logarithms. These problems can be solved in polynomial time by Shor’s algorithm running on a cryptographically relevant quantum computer (CRQC).

Mass-surveillance adversaries frequently engage in **"Store Now, Decrypt Later"** attacks: capturing and archiving encrypted network traffic today with the objective of decrypting it once quantum computing hardware matures.

To neutralize this threat, Vantablack employs a **hybrid post-quantum cryptographic architecture**:
1. **Classical Hard Problem:** Elliptic curve discrete logarithm over Curve25519 (128-bit classical security).
2. **Post-Quantum Hard Problem:** Module Learning with Errors (MLWE) over polynomial rings via ML-KEM-768 (Kyber / FIPS 203).

### A.2 Ephemeral Hybrid Key Encapsulation (L1)

Every peer session negotiates an ephemeral symmetric key using a dual-primitive key exchange:

#### Step 1: Ephemeral Key Generation
Both the initiator (Node A) and responder (Node B) generate fresh, ephemeral key pairs per session:
- **Node A:** Generates an ephemeral X25519 scalar key pair.
- **Node B:** Generates an ephemeral ML-KEM-768 key pair (encapsulation key `ek`, decapsulation key `dk`) and an ephemeral X25519 key pair.

#### Step 2: Encapsulation & Exchange
1. Node A encapsulates a 32-byte post-quantum shared secret against Node B's encapsulation key:
   ```text
   (ciphertext_kem, shared_secret_kem) = ML-KEM-768_Encapsulate(ek_B)
   ```
2. Node A computes the classical Diffie-Hellman shared secret:
   ```text
   shared_secret_ecdh = X25519(sk_A, pk_B)
   ```

#### Step 3: Key Derivation Function (HKDF-SHA256)
The master session key is derived by concatenating both shared secrets and feeding them into an HKDF extract-and-expand pipeline:

```text
PRK = HKDF-Extract(Salt: SessionSalt XOR PSK, shared_secret_ecdh || shared_secret_kem)
MasterKey = HKDF-Expand(PRK, Info: "vantablack-v1-hybrid-master", Length: 32 bytes)
```

**Security Guarantee:** If a quantum computer solves X25519, the master key remains secret due to the lattice-based ML-KEM-768 secret. Conversely, if an unforeseen algebraic shortcut weakens lattice cryptography, the proven security of X25519 protects the tunnel.

### A.3 Authenticated Data Transport (L2)

Payload frames are authenticated and encrypted using **ChaCha20-Poly1305** (RFC 8439):
- **Symmetric Cipher:** 256-bit key from the hybrid derivation.
- **Directional Nonce Generation:**
  Nonce reuse in ChaCha20-Poly1305 catastrophically destroys authenticity. To make nonce collision impossible:
  ```text
  Nonce = [4-byte SessionHash] + [1-byte Direction] + [8-byte MonotonicCounter]
  ```
  - `Direction`: `0x00` for initiator-to-responder, `0x01` for responder-to-initiator.
  - `MonotonicCounter`: Atomic 64-bit integer advancing per packet across the session.

### A.4 Byzantine Tamper Isolation: ShardSec + Combinatorial RS(2,1) / Poly1305

When operating over untrusted carrier networks, adversarial nodes may alter encrypted bytes in flight without knowledge of the decryption key. The production daemon's defense is **ShardSec (default-on since 0.8.0)**: after RS(2,1) encoding, each shard is sealed under its own HKDF-derived key (session secret, epoch, message nonce, shard index) with its own Poly1305 tag (`ghost::net::shardsec`). A tampered shard therefore fails *its own* tag during receive — before reconstruction — and is discarded; the remaining pristine shards (any 2 of 3) rebuild the message. Tampering is rejected at the shard and never propagates.

Underneath, Reed-Solomon RS(2,1) erasure coding mathematically enables payload recovery from any 2 of 3 shards, while Poly1305 provides cryptographic integrity verification:

```mermaid
flowchart TD
    Payload["Outbound Plaintext Payload"] --> Encrypt["RS(2,1) Erasure Split + XChaCha20-Poly1305 AEAD + ShardSec Tags"]
    Encrypt --> S0["Shard 0 — Data Low<br/>(Path A: Intact ✓)"]
    Encrypt --> S1["Shard 1 — Data High<br/>(Carrier B: Byzantine Corrupted ✗)"]
    Encrypt --> S2["Shard 2 — GF(2⁸) Parity<br/>(Path C: Intact ✓)"]
    S0 --> Rec["Receiver Combinatorial / ShardSec Verifier"]
    S1 -.->|"Rejected by Poly1305 Tag"| Rec
    S2 --> Rec
    Rec --> Out["Reconstructed Plaintext (Zero Retransmission)"]
```

#### Pairwise Combinatorial Verification Algorithm (Level 2 simulation mechanism)
The pairwise evaluation below is the demonstration mechanism exercised by the Level 2 WAN simulation (`dec_join_tamper_resistant`); the shipped daemon relies on ShardSec's per-shard tags, which make the pairing unnecessary — a bad shard is already excluded before any pair is formed. When the receiver gathers $\ge 2$ shards, it attempts pair reconstruction:
1. **Pair $(0, 1)$:** Reconstruct with $S_0, S_1 \rightarrow$ Compute Poly1305 tag $\rightarrow$ **Tag mismatch (rejected)**.
2. **Pair $(1, 2)$:** Reconstruct with $S_1, S_2 \rightarrow$ Compute Poly1305 tag $\rightarrow$ **Tag mismatch (rejected)**.
3. **Pair $(0, 2)$:** Reconstruct with $S_0, S_2 \rightarrow$ Compute Poly1305 tag $\rightarrow$ **Tag valid (ACCEPTED)**.

Through this combinatorial elimination:
- The tampered shard ($S_1$) is mathematically and cryptographically identified.
- The carrier path is flagged as Byzantine (`TAMPER REJECTED`).
- Plaintext payload is reconstructed without corruption and without requesting retransmission.

### A.5 Layer 6 SessionGuard: Replay Sliding Window Mechanics

Session freshness is enforced via `SessionGuard` using an atomic bitmask window covering 128 sequence numbers:
- **Leading Bit Progression:** When counter $C > V_{\text{max}}$, the bitmask is shifted left by $(C - V_{\text{max}})$ and the lowest bit is set.
- **In-Window Verification:** When $C \le V_{\text{max}}$, the offset $(V_{\text{max}} - C)$ is checked against the bitmask. If the bit is already set, the packet is an active replay attack and is dropped immediately before decryption.
- **Trailing Window Bounds:** Counters lagging behind $(V_{\text{max}} - 128)$ are immediately discarded.

### A.6 Layer 5 Traffic Shaping & Wire Jitter

To prevent passive network observers from inferring packet contents via size or inter-arrival timing:
- Payloads are prepended with a 2-byte big-endian length prefix.
- $16..64$ cryptographically secure pseudorandom bytes are appended to every frame.
- Receivers parse the true length prefix and slice off the padding, rendering wire packet lengths unpredictable and uncorrelated with payload size.

### A.7 In-Memory Security & Zeroization (L8)

- **Volatile Zeroization on Drop:** Sensitive cryptographic keys implement `Zeroize` and `ZeroizeOnDrop`. When a session terminates or a key is rotated, the operating system memory addresses are wiped with zero bytes through compiler-barrier memory fences.
- **AES-256-XTS In-Memory Protection:** High-security session rings use AES-XTS memory encryption to protect transit frames while buffered in system RAM against unauthorized DMA reads or host memory dump exploits.

### A.8 Multi-Hop Mesh Validation & Observability

The cryptographic invariants are continually benchmarked across a 7-node Level 2 carrier mesh simulation topology under four explicit flight test scenarios:

1. **Scenario 1 (Byzantine Tamper Resistance):** In-flight corrupted shards are isolated from compromised carriers without retransmission — in the daemon via ShardSec per-shard Poly1305 tags (default-on), and in the simulation additionally via pairwise combinatorial RS(2,1) evaluation.
2. **Scenario 2 (L6 Anti-Replay Defense):** Monotonic sequence tracking through `SessionGuard`'s sliding window rejects cloned packets and injected replay counters.
3. **Scenario 3 (L5 Traffic Shaping & Analysis Resistance):** The daemon's constant-size 576-byte frames (fixed keyed jitter tail, AEAD-associated) plus Poisson cover traffic frustrate passive statistical timing and size analysis; the simulation additionally demonstrates the variable-length variant — trailing 16–64B of randomized noise padding canonical 512-byte GTF frames.
4. **Scenario 4 (Real-time Convergence Latency):** Autonomous Chaos Monkey severing triggers sub-55ms failover to hot-standby carrier routes.
5. **Telemetry Surface:** Real-time state metrics are exposed via JSON at `/api/telemetry` and displayed on the reactive dashboard (`assets/wan_dashboard.html`) on port 8080.
