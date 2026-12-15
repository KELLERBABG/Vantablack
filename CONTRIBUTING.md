# Contributing

This project ships its own cryptography and its own claim ledger. A change is
accepted when it builds, when its gate passes, and when every claim it adds can
be reproduced from a file in the repository.

## Before you start

- Read `WHITEPAPER.md` §2 (threat model) and §13 (the unticked-box register).
  §13 is the list of known gaps. A patch that closes one keeps its number and
  gains a **Resolution** paragraph.
- Read `docs/BUILDING.md` for the toolchain. On Windows the compiler choice
  decides whether the build works at all.

## Build

Pick one toolchain and stay with it.

```powershell
# Windows, MSVC (Visual Studio with "Desktop development with C++" AND the Windows SDK)
& .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb check --all-targets
& .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb test --lib -- --test-threads=1
```

```bash
# Linux, WSL, or a Windows checkout built from Git Bash
./scripts/build-gate.sh check  --all-targets --no-default-features --features vpn
./scripts/build-gate.sh test   --all-targets --no-default-features --features vpn
./scripts/build-gate.sh clippy --all-targets --no-default-features --features vpn -- -D warnings
```

`--features vpn` is what makes the `vpn_*` tests run instead of compiling to an
empty harness. The default feature set is the desktop application (`webview` +
`vpn`); `--no-default-features` removes GTK, WebKit and the tray.

## Gates

A pull request is ready when all of these pass on your machine:

```bash
cargo fmt -- --check                                   # formatting (enforced)
cargo clippy --all-targets -- -D warnings              # no warnings allowed
cargo test --lib -- --test-threads=1                   # unit suite, single-threaded
cargo test --test handshake_interop                    # handshake wire compatibility
cargo test --test control_center_api                   # HTTP surface
cargo test --test update_signature                     # updater signature gate
```

The unit suite runs single-threaded because some tests share global state
(`threat_shield::tests`). Integration targets that need containers
(`vpn_resilience`, the Docker WAN testbed) are optional locally and required in
CI; say in the pull request what you could not run.

Two gates are deliberately strict and must not be weakened to make a change land:
`cargo fmt -- --check` and `cargo clippy -- -D warnings`. Fix the cause. Do not
add `#[allow(...)]` without a comment that says why the lint is wrong here.

## Local testing switches

These exist so a test or a LAN rig can run without the shipped defaults. Never
turn them on in a release build:

| Variable | Effect |
| :--- | :--- |
| `GHOST_ALLOW_LEGACY_V1=1` | Let a peer with no post-quantum commitment carry application traffic. Off by default; a failed PQ check is never covered. |
| `GHOST_BOOTSTRAP_ALLOW_HTTP=1` | Permit a plain-`http://` bootstrap URL. Off by default; the shipped default is HTTPS. |
| `GHOST_VPN_FAKE_TUN=1` | Run the VPN path without a real TUN device (CI). |

## Adding a claim

The claim ledger is the product. A claim without evidence is a defect.

1. **Write the claim with a file anchor.** It goes in `WHITEPAPER.md` §12, in the
   table that matches its kind (wire, delivery, privacy). State what it claims,
   the file that implements it, and one of: `Verified`, `Implemented`,
   `Partial`, `Simulated`, `Absent` or `Deferred`.
2. **Give it a test or a measurement.** A unit test, an integration target or a
   benchmark in `DEV/`. If the only evidence is a simulation binary
   (`wan_mesh`, `scale_mesh`) or the Docker testbed, the claim is `Simulated`
   and must say so in the same sentence.
3. **Do not round up.** "Implemented" means the code path exists and runs.
   "Verified" means a test or measurement exercises it. A documented feature with
   no code is `Absent` and belongs in §13 with an ID.
4. **Closing a gap.** Keep the §13 ID and the original finding. Add a
   **Resolution** paragraph naming the file, the new rule, and the test that
   proves it. Use "unreleased" until a tag carries it.
5. **Update `CHANGELOG.md`** under `## [Unreleased]`. One entry per behaviour
   change. Mention the §13 ID when you close one, and say plainly when a change
   is breaking.

## Signing keys never enter the tree

- No keystore, no private key, no password. `*.keystore`, `*.jks`, `identity.key`
  and `identity_*.key` are ignored; keep it that way.
- Android release signing comes from `ANDROID_KEYSTORE_PATH`,
  `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`.
  A release build fails when they are missing. There is no fallback password.
- The Windows self-updater verifies an Ed25519 signature. The public key is baked
  in at build time with `VANTABLACK_UPDATE_PUBKEY`; the signature is published as
  `<installer>.exe.sig`. See `docs/BUILDING.md`, "Signing a release".
- If you find a key in the tree, treat it as burnt and tell the maintainer
  privately (`SECURITY.md`). Do not rotate it in a public pull request.

## Pull requests

- One behaviour change per pull request. Keep formatting-only changes separate.
- Say what you measured, not what you expect. "792 tests pass" is useful; "should
  work" is not.
- Do not add a dependency unless the standard library or a crate already in
  `Cargo.toml` cannot do the job. Say why in the description.
- Do not reformat unrelated files. `cargo fmt` on a clean tree touches nothing.
- New public behaviour needs a line in `README.md` **and** in the matching
  `docs/*.md`. If the two disagree, the pull request is not finished.

## Reporting a security issue

Do not open a public issue. Use the channel in `SECURITY.md`.

## Code of conduct

By taking part you agree to `CODE_OF_CONDUCT.md`.
