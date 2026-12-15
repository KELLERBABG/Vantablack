# Building and verifying on Windows

The repository pins `channel = "stable"` in `rust-toolchain.toml`. That is not the
whole story on Windows, where the compiler choice decides whether the build works
at all.

## Why the choice matters

`reqwest` reaches `ring`, and `ring` compiles C. So a Rust toolchain is not enough;
there has to be a working C compiler and linker behind it.

- **`x86_64-pc-windows-gnu` (the rustup default on many machines).** Needs a gcc
  that can build `ring`'s `curve25519.c`. A broken or mismatched mingw install
  fails this with `cc-rs` reporting `Compiler family detection failed`, or with a
  bare `gcc -c` that exits non-zero and writes nothing. The error text names
  `ring`, which makes it read like a project defect.
- **`x86_64-pc-windows-msvc`.** Needs `link.exe` from a Visual Studio developer
  environment and the Windows SDK import libraries (`kernel32.lib` and friends).
  A Visual Studio install with the C++ workload but without the Windows SDK
  component fails at link time with `LNK1181: cannot open input file
  'kernel32.lib'`, which is the confusing one: the compiler ran fine.

Either install is a supported path. Pick one and check it before blaming the code.

## MSVC

```powershell
# Visual Studio must have "Desktop development with C++" AND the Windows SDK component.
& .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb check --all-targets
& .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb test --no-default-features --lib
```

The script locates Visual Studio with `vswhere` and runs cargo inside `vcvars64`,
because cargo cannot link on its own. It also verifies that the Windows SDK import
libraries are present before starting cargo, and tells you so if they are not.

### When the Windows SDK component is absent

Both halves of the SDK are on NuGet, and together they are enough to build the
project on a machine whose Visual Studio install lacks the SDK component. This
was verified on such a machine: `check --all-targets` with the default features
compiles the desktop stack (`tray-icon`, `tao`, `webview2-com`) and the tests.

```powershell
# Import libraries (kernel32.lib, ucrt.lib, msvcrt.lib's siblings and the rest)
$x = '10.0.26100.4188'
Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.cpp.x64/$x/microsoft.windows.sdk.cpp.x64.$x.nupkg" -OutFile libs.zip
Expand-Archive libs.zip -DestinationPath C:\build\sdkx64

# C headers (ucrt stddef.h and friends), which the x64 package does not carry
$v = '10.0.28000.2705'
Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.cpp/$v/microsoft.windows.sdk.cpp.$v.nupkg" -OutFile sdk.zip
Expand-Archive sdk.zip -DestinationPath C:\build\sdk

& .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb `
    -SdkLibDir C:\build\sdkx64\pkg `
    -SdkIncludeDir C:\build\sdk\pkg\c\Include `
    check --all-targets
```

The x64 package holds the import libraries under `c\um\x64` and `c\ucrt\x64`;
`-SdkLibDir` adds both to `LIB`. The metapackage holds the headers under
`c\Include\<version>\{ucrt,um,shared,winrt}`; `-SdkIncludeDir` finds the newest
version directory and adds those four to `INCLUDE`. Without the headers the C
compiler stops at `fatal error C1083: Cannot open include file: 'stddef.h'`
while building `ring`, and without the libraries the link stops at
`LNK1104: cannot open file 'msvcrt.lib'`.

If running a downloaded `.ps1` is refused with an `UnauthorizedAccess` error, the
machine's execution policy is Restricted (the Windows default). Either invoke it
through a process-scoped bypass:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\cargo-msvc.ps1 -TargetDir C:\build\vb check
```

or unblock the file once with `Unblock-File .\scripts\cargo-msvc.ps1`. The script
itself checks for `kernel32.lib` on `LIB` before starting cargo, so a Visual
Studio install that lacks the Windows SDK component is reported as that, rather
than as a link failure minutes later.

## Linux, including WSL

```bash
./scripts/build-gate.sh check --lib --no-default-features
./scripts/build-gate.sh test --no-default-features
```

Linux needs no Windows SDK, and `ring`'s C builds with the system gcc. Under WSL,
give cargo a target directory inside the Linux filesystem (`/tmp/...`), which the
script does, rather than writing every object file across the 9p mount.

Building the desktop features (`webview`, `tray`) additionally needs GTK and
WebKit development headers; `--no-default-features` is the server and library
build and needs none of them:

```
Debian / Ubuntu  sudo apt install pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev \
                     libayatana-appindicator3-dev librsvg2-dev
Fedora           sudo dnf install pkgconf webkit2gtk4.1-devel gtk3-devel \
                     libappindicator-gtk3-devel librsvg2-devel
```

Assembling that closure without root is not worth attempting: `apt-cache depends`
walks 498 packages for those four `-dev` packages plus `pkgconf`, and each one has
to be downloaded, extracted into a prefix, and have its `.pc` files rewritten to
point at that prefix instead of `/usr`. The desktop build is verified on Windows
(the section above) and in CI; `--no-default-features` covers everything that
does not touch GTK.

## What CI runs, and what that covers

`.github/workflows/ci.yml` installs the GTK/WebKit headers on Ubuntu and builds
the default features, so the desktop path is compiled somewhere even when a
contributor only builds `--no-default-features` locally. The per-platform jobs
(Windows installer, Windows Wintun, Android APK, Docker netem) are the only places
those paths are exercised; none of them is reproducible on a Linux workstation,
and none is a substitute for running the Rust test suite yourself.

Both build scripts take any cargo subcommand, so the gates above are one command
each:

```bash
./scripts/build-gate.sh check --all-targets --no-default-features --features vpn
./scripts/build-gate.sh test  --all-targets --no-default-features --features vpn
./scripts/build-gate.sh clippy --all-targets --no-default-features --features vpn -- -D warnings
```

`--features vpn` is what makes the `vpn_*` tests run rather than compile to an
empty harness; without it they report `0 passed` and prove nothing.

## Signing a release (installer and APK)

Neither key is in the repository. Both are build inputs, and both builds fail
without them (WHITEPAPER §13 G11 and G17).

**Windows installer.** The self-updater runs an installer only after it checks
an Ed25519 signature over the exact bytes. Two steps, once per release:

1. Sign the installer and publish the signature as a release asset named
   `<installer-name>.exe.sig`. Ed25519 is a signing-only key, so `pkeyutl`
   signs the file itself:

   ```bash
   openssl pkeyutl -sign -rawin -inkey update_key.pem \
       -in "$INSTALLER" -out sig.bin
   xxd -p -c 256 sig.bin > "${INSTALLER}.sig"       # hex; base64 also accepted
   ```

2. Bake the matching public key into the binary at build time:

   ```bash
   VANTABLACK_UPDATE_PUBKEY=<32-byte hex or base64> cargo build --release
   ```

   `VANTABLACK_UPDATE_PUBKEY` is read with `option_env!`, so it must be set for
the build that ships, not at run time. `GHOST_UPDATE_PUBKEY` overrides it per
process for testing. With neither set, the updater refuses and tells the user
to install manually — that is the intended fail-closed behaviour, not a bug.

**Android APK.** Export `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`,
`ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`. A release build throws when any
is missing. Debug builds sign with the standard local debug keystore
(`~/.android/debug.keystore`), never with the release key.

## Release profile

`cargo build --release` is the shipped configuration and is not meant to be
retuned casually:

| Setting | Value | Why |
| :-- | :-- | :-- |
| `lto` | `"thin"` | Cross-crate inlining without one giant module. Measured on the MSVC host: pipeline AEAD+RS+GTFv2 182.2 → 189.5 MiB/s, ShardSec 61.7 → 65.5 MiB/s, at the cost of +8 % binary size and +24 % crate rebuild time (`DEV/UPGRADE_TRACKS.md`, B4a). |
| `codegen-units` | `1` | One unit per crate, so the optimiser sees the whole crate. |
| `opt-level` | `3` | Throughput, auto-vectorisation. |
| `strip` | `"symbols"` | No release symbols in the shipped artefact. |
| `panic` | `"abort"` | No unwind tables; a panic is a crash, not a recoverable state. |

The release build stays generic on purpose (baseline `x86-64`). Nothing below
changes the artefact that is distributed; each is an opt-in path for a machine
you own.

### x86-64-v3 (opt-in)

`-C target-cpu=x86-64-v3` enables AVX2, FMA and BMI2. Either form works:

```bash
cargo build-v3 --bin ggn            # alias in .cargo/config.toml
./scripts/build-v3.sh --bin ggn     # same build, composes with existing RUSTFLAGS
```

Use the script when your shell already exports `RUSTFLAGS` (a native `-L` path,
a coverage run, a distro wrapper): cargo lets the environment variable override
`build.rustflags` from config, so the alias is silently a plain release build in
that case, while the script appends the flag. Both run exactly
`cargo build --release` with the extra `-C` argument.

**Do not distribute the result.** A v3 binary executes instructions that do not
exist before Haswell (2013) / Excavator and dies with `SIGILL` there. It is a
build for a node you know the CPU of.

### Profile-guided optimisation (opt-in)

```bash
rustup component add llvm-tools-preview   # the llvm-profdata that matches rustc
scripts/pgo.sh
```

The script builds a baseline, then instruments (`-Cprofile-generate`), trains on
the library's own test suite (`cargo test --release --lib` — 750+ gates over the
RS codec, GTF framing, the AEAD+RS pipeline, the coalescer, reassembly,
SessionGuard and every hybrid primitive), merges the `.profraw` files with
`llvm-profdata`, rebuilds with `-Cprofile-use` and re-runs the benchmark. Logs
and artefacts land in `target/pgo/`, so the normal `target/` build is untouched.
`PGO_WORKLOAD` overrides the training command; the suite has to be green, because
a red run is a red build.

#### What this host measured

`lto = "off"` for both sides (see below), same workload, medians of the SOTA
benchmark:

| Row | Baseline | PGO |
| :-- | --: | --: |
| Pipeline AEAD+RS+GTFv2 | 182.2 MiB/s | 181.6 MiB/s |
| ShardSec Default | 64.5 MiB/s | 62.5 MiB/s |
| SessionGuard accept | 57.1 ns/pkt | 57.9 ns/pkt |
| `ggn.exe` | 7,503,360 B | 8,334,336 B (+11 %) |

**PGO bought nothing measurable here and costs 11 % binary size**, so it is not
part of the release path. The training suite is not the traffic the daemon
serves, and the hot loops it does exercise are already inlined at
`opt-level = 3`; a profile from real captured traffic would be the only honest
way to revisit this.

#### Why `lto = "off"` for the PGO build

PGO codegen flags break the link in this package on MSVC:

- `lto = "thin"` (the shipped profile): `ggn` fails to link with ~1026
  unresolved Rust symbols from dependency rlibs (`tracing_core`, `http`, …),
  in both the instrumented and the profile-use build.
- `lto = "fat"`: the library links, but the other binaries do not —
  `wan_mesh.exe` fails with 28 unresolved externals.
- `lto = "off"`: every target links, both stages.

The core package now builds only an `rlib` + three binaries; the Android
`cdylib` was split into the `crates/vantablack-android` workspace member
(track B4.2), so PGO and thin LTO can be configured independently. `scripts/pgo.sh`
still uses `lto = "off"` and says so until the PGO profile is re-measured.

PGO and `x86-64-v3` compose: `RUSTFLAGS='-C target-cpu=x86-64-v3' scripts/pgo.sh`.
On MSVC, `-Cprofile-use` also needs an absolute path free of spaces (rustc
resolves it per crate and `RUSTFLAGS` is whitespace-split); the script stages the
profile in a temp directory and converts it with `cygpath -m`.

### Allocator: `mimalloc` — decision

The track list calls `mimalloc` optional. **Recommendation: do not adopt it.**

- It is a C library: the `mimalloc` crate pulls `libmimalloc-sys`, whose
  `build.rs` compiles mimalloc's sources through `cc`. The project already needs
  a C compiler for `ring` (see above), so this is not a new *kind* of
  requirement — but it is a second native component in a binary whose own
  description is "pure Rust", on every one of the four target families this repo
  cross-builds (MSVC, Linux, macOS, Android NDK).
- There is no measured case for it here. The packet path allocates a handful of
  buffers per frame, while the measured ceilings (`1.38 Gbps` GTF bulk UDP,
  `1.09 Gbps` AEAD+RS+GTFv2 single-threaded) are far above the live 36–74 Mbps
  transport bottleneck and are not allocator-bound.
- It replaces the global allocator process-wide, which is a behavioural change
  with its own failure modes (heap growth, fragmentation, secure-mode leak
  semantics that `panic = "abort"` already interacts with) for an unproven win.

Revisit only with an A/B on `--profile bench-transport` showing a material
improvement on the pipeline row. Until then the win would be a guess, and the
cost — a second native dependency in every build matrix cell — is real.

## Running the formal models

`formal/*.pv` needs ProVerif. CI builds it from source; without OCaml installed,
the Windows binary package is the shorter route:

```powershell
Invoke-WebRequest https://bblanche.gitlabpages.inria.fr/proverif/proverifbin2.05.tar.gz -OutFile pv.tar.gz
tar -xzf pv.tar.gz
.\proverif2.05\proverif.exe formal\ghost_session.pv
.\proverif2.05\proverif.exe formal\shardsec_space_time.pv
```
