# Security Policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| `3.8.x` (current release line) | Yes — fixes are made on the default branch and shipped in the next `3.8.x` tag |
| `<= 3.7` | No |
| Untagged builds from a fork or a local branch | No |

Only the current release line receives security fixes. If you run a build older
than `3.8.28`, reproduce the issue on the current tag before you report it.

## Report a vulnerability privately

Use **GitHub Security Advisories** for this repository:

<https://github.com/KELLERBABG/Vantablack/security/advisories/new>

That channel is private between you and the maintainer until an advisory is
published. Do **not** open a public issue for a suspected vulnerability.

There is **no published email address and no PGP key for security reports yet**.
If the advisory form is unavailable, open a public issue that says only "I have
a security report, please enable a private channel" — no details, no steps to
reproduce, no affected file names.

The project has no bug-bounty programme and cannot pay for reports. It does not
publish a hall of fame.

## What to include

- Version or commit you tested (`git rev-parse HEAD`, or the release tag).
- The component: daemon, Android client, cryptographic layer, control-plane API,
  the self-updater, or the bootstrap path.
- Steps to reproduce, ideally with the environment variables you set. Do not send
  a live `identity.key`, a keystore, a password, or a private key.
- What an attacker gains, and what they must already control (a relay, an
  on-path position, a local account, physical access).
- Logs with secrets removed. Session keys, vouchers and fingerprints of other
  nodes are not needed to make a report actionable.

## What to expect

These are targets for a small project with one maintainer, not contractual
promises:

| Stage | Target |
| :--- | :--- |
| Acknowledgement of the report | 3 working days |
| Triage: severity, affected versions, whether it is in scope | 10 working days |
| Fix or a documented mitigation for Critical and High | 30 days |
| Fix for Medium and Low | next minor release |
| Public advisory | after a fixed release is available, coordinated with you |

You will be credited in the advisory unless you ask not to be.

## Scope

In scope:

- `src/ghost/` — the cryptographic layers (`l0_identity`, `l1_kem`, `l2_aead`,
  `l4_rs`, `shardsec`), sessions, onion routing, discovery and the network stack.
- `src/daemon/` — the peer loop, the capture and ingress paths, the VPN transport,
  the control centre and its HTTP API.
- `src/control.rs` and `src/update_verify.rs` — the self-update path.
- `android/` — the Kotlin service and the JNI surface.
- `deploy/` — the bootstrap worker and the compose files, as shipped.

Out of scope, unless you can show a concrete impact on the above:

- The generated documentation portal and the static marketing page.
- `src/bin/wan_mesh.rs` and `src/bin/scale_mesh.rs` — simulation harnesses.
- Third-party crates. Report those upstream; tell us if a dependency advisory
  affects a shipped build.
- The Docker WAN testbed as a deployment target.

## What is not a vulnerability

These are known, deliberate or documented limits. A report based on one of them
will be closed as "working as intended" unless you show something beyond it.

- **A relay's advertised capability is a self-declaration.** `CAP_RELAY` in a
  signed descriptor says the operator claims to forward traffic. It is not a
  forwarding test, and no code treats it as one. A relay that advertises and does
  not forward is a bad relay, not a broken security property.
- **The bootstrap peer list is not signed.** Peer *descriptors* are signature
  verified on install, so a hostile tracker cannot inject a node under a
  fingerprint it does not hold. What remains is enumeration and bootstrap denial.
  The fetch is HTTPS by default; plain `http://` is refused unless
  `GHOST_BOOTSTRAP_ALLOW_HTTP=1` is set.
- **ABOS and QEL are bounded by simulation.** The SDR drivers in `abos/` are
  stubs and QEL's default backend is a constant-seed simulator. No antenna and
  no optical hardware were used. Claims that "the radio path is unverified" or
  "QEL does not entangle anything" are correct and already stated.
- **A legacy peer is refused application traffic.** Since the fail-closed PQ gate,
  a session with no post-quantum commitment carries no traffic unless the operator
  sets `GHOST_ALLOW_LEGACY_V1=1`. That is the intended behaviour, not a
  denial-of-service defect.
- **Self-update refuses without a signing key.** A build made without
  `VANTABLACK_UPDATE_PUBKEY` will not install an update. That is the intended
  fail-closed behaviour; install manually.
- **A mismatch between a document and the code.** Documentation drift is a bug
  and is tracked in `WHITEPAPER.md` §13. Open a normal issue. It is a security
  report only if the text hides a behaviour that an attacker can use.
- **Local privilege on your own machine.** Anything that needs the ability to
  write your binary, your keystore or your environment is out of scope: such an
  attacker already has your account.

## Good-faith research

Test only on nodes and devices you own or have written permission to use. Do not
attack other operators' relays, do not exfiltrate other users' traffic, and do not
degrade the network. Tell us before you publish. We will not pursue legal action
for research that follows this policy and does not harm third parties.

## What this project already assumes

The threat model and the non-goals are in `WHITEPAPER.md` §2. Read it before you
report a design-level issue: an attack outside that model is a feature request,
not a vulnerability.
