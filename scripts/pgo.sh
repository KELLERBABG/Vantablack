#!/usr/bin/env bash
# Two-stage profile-guided optimisation (PGO) build, measured against a
# same-profile baseline.
#
# What it does:
#   1. Baseline: `--release`, no PGO, same LTO mode as the PGO build, and the
#      benchmark number for it.
#   2. Instrument (`-Cprofile-generate`), train on `tests/sota_benchmarks` (the
#      RS codec, GTF framing, the AEAD+RS pipeline, the coalescer, reassembly,
#      SessionGuard and every hybrid primitive), and collect the `.profraw`
#      files the instrumented processes write on exit.
#   3. Merge with the toolchain's `llvm-profdata`, rebuild with
#      `-Cprofile-use`, and re-run the same benchmark.
#
# Two things this host taught the script:
#
#   * **No LTO for the PGO build.** With `lto = "thin"` (the shipped profile)
#     the PGO codegen flags make the `ggn` link fail with ~1026 unresolved Rust
#     symbols from dependency rlibs (`tracing_core`, `http`, …), in both the
#     instrumented and the profile-use build. `lto = "fat"` links the library
#     but then fails the *other* binaries: `wan_mesh.exe` (28 unresolved
#     externals) — the multi-target collision the release profile's old comment
#     blamed thin LTO for. `lto = false` is the only mode where the whole
#     workspace links under PGO, so that is what this script uses.
#
#     Consequence, stated plainly: this measures what PGO contributes, not the
#     shipped artefact. The shipped build stays `lto = "thin"`; the `cdylib`
#     now lives in `crates/vantablack-android` (track B4.2), but the PGO path
#     has not been re-measured with thin LTO yet.
#   * **Absolute, space-free paths.** `-Cprofile-use` is resolved by rustc
#     relative to each crate's own directory, and `RUSTFLAGS` is split on
#     whitespace, so the profile is staged in a temp directory and passed as a
#     native path (`cygpath -m` on Windows).
#
# A third, subtler rule shaped the stage order: a single `cargo test` that has to
# build the `ggn` binary *and* a test target under PGO codegen flags fails the
# same link. So stage 3 builds the binary first, then links only the benchmark
# against an already up-to-date binary.
#
# This is a release-candidate tool, not the default build: three builds, and the
# profile only describes the workload it was trained on.
#
# Requirements: the `llvm-tools-preview` rustup component (it ships the
# `llvm-profdata` matching rustc's LLVM version).
#
# Usage:
#   scripts/pgo.sh
#   PGO_TARGET_DIR=/tmp/pgo scripts/pgo.sh
#   PGO_WORKLOAD='cargo test --release --lib' scripts/pgo.sh
#
# Exit status: 0 only when every build, the merge and both measurements succeed.
set -euo pipefail

cd "$(dirname "$0")/.."
CARGO="${CARGO:-cargo}"
RUSTC="${RUSTC:-rustc}"
TARGET_DIR="${PGO_TARGET_DIR:-target/pgo}"
LOG_DIR="$TARGET_DIR/logs"
# The training workload runs the library's own test suite: 700+ gates that walk
# the RS codec, GTF framing, the AEAD+RS pipeline, the coalescer, reassembly,
# SessionGuard and every hybrid primitive. It deliberately does NOT build the
# `ggn` binary — see the note on stage 3.
# LTO off by default (`"off"`, the string form cargo accepts): it is the only
# mode where every target links under PGO on this host. See the header.
LTO_MODE="${PGO_LTO:-off}"
LTO_OVERRIDE="profile.release.lto=\"$LTO_MODE\""
if [ -n "${PGO_WORKLOAD:-}" ]; then
    WORKLOAD="$PGO_WORKLOAD"
else
    WORKLOAD="$CARGO test --release --lib --config profile.release.lto=\"$LTO_MODE\""
fi

mkdir -p "$TARGET_DIR" "$LOG_DIR"

# ── llvm-profdata matching this toolchain ─────────────────────────────────────
HOST=$("$CARGO" -vV | sed -n 's/^host: //p')
SYSROOT=$($RUSTC --print sysroot)
find_profdata() {
    for candidate in \
        "$SYSROOT/lib/rustlib/$HOST/bin/llvm-profdata" \
        "$SYSROOT/lib/rustlib/$HOST/bin/llvm-profdata.exe" \
        "$(command -v llvm-profdata 2>/dev/null || true)" \
        "$(command -v llvm-profdata.exe 2>/dev/null || true)"
    do
        [ -n "$candidate" ] && [ -x "$candidate" ] && { printf '%s\n' "$candidate"; return 0; }
    done
    return 1
}
if ! PROFDATA=$(find_profdata); then
    cat >&2 <<'EOF'
error: llvm-profdata was not found.

PGO needs the LLVM tools that match this Rust toolchain. Install them with:

    rustup component add llvm-tools-preview

then re-run scripts/pgo.sh. A system LLVM with a different version is not a
substitute: rustc rejects a profile file written by a mismatched LLVM.
EOF
    exit 1
fi

native_path() {
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) cygpath -m "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}
STAGE=$(mktemp -d 2>/dev/null || mktemp -d -t vb-pgo)
trap 'rm -rf "$STAGE"' EXIT
PROF_DIR="$STAGE/profiles"
MERGED="$STAGE/merged.profdata"
mkdir -p "$PROF_DIR"
PROF_DIR_ARG=$(native_path "$PROF_DIR")
MERGED_ARG=$(native_path "$MERGED")
case "$PROF_DIR_ARG" in
    *" "*)
        echo "error: the profile staging path contains a space ($PROF_DIR_ARG);" >&2
        echo "       RUSTFLAGS cannot carry it. Point TMPDIR at a space-free directory." >&2
        exit 1
        ;;
esac

EXE=""
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) EXE=".exe" ;; esac

echo "llvm-profdata: $PROFDATA"
echo "target dir:    $TARGET_DIR"
echo "lto:           $LTO_MODE (PGO cannot use thin in this package shape)"
echo "workload:      $WORKLOAD"

# ── stage 0: baseline with the same LTO mode, no PGO ──────────────────────────
echo
echo "=== stage 0/3: baseline build + benchmark (no PGO) ==="
BASE_DIR="$TARGET_DIR/baseline"
# shellcheck disable=SC2086
RUSTFLAGS="${RUSTFLAGS:-}" CARGO_TARGET_DIR="$BASE_DIR" \
    "$CARGO" build --release --config "$LTO_OVERRIDE" --bin ggn \
    > "$LOG_DIR/baseline-build.log" 2>&1 || {
        echo "error: the baseline build failed; see $LOG_DIR/baseline-build.log" >&2
        tail -n 20 "$LOG_DIR/baseline-build.log" >&2
        exit 1
    }
# shellcheck disable=SC2086
RUSTFLAGS="${RUSTFLAGS:-}" CARGO_TARGET_DIR="$BASE_DIR" \
    "$CARGO" test --release --config "$LTO_OVERRIDE" --test sota_benchmarks -- --nocapture \
    > "$LOG_DIR/bench-baseline.log" 2>&1 || {
        echo "error: the baseline benchmark failed; see $LOG_DIR/bench-baseline.log" >&2
        tail -n 20 "$LOG_DIR/bench-baseline.log" >&2
        exit 1
    }
BASE_BIN="$BASE_DIR/release/ggn$EXE"

# ── stage 1: instrument and train ─────────────────────────────────────────────
echo
echo "=== stage 1/3: instrumented build + training run ==="
GEN_FLAGS="${RUSTFLAGS:-} -Cprofile-generate=$PROF_DIR_ARG"
# shellcheck disable=SC2086
RUSTFLAGS="$GEN_FLAGS" CARGO_TARGET_DIR="$TARGET_DIR/instr" \
    $WORKLOAD > "$LOG_DIR/train.log" 2>&1 || {
        echo "error: the training workload failed; see $LOG_DIR/train.log" >&2
        tail -n 20 "$LOG_DIR/train.log" >&2
        exit 1
    }

shopt -s nullglob
PROFRAW=("$PROF_DIR"/*.profraw)
shopt -u nullglob
if [ "${#PROFRAW[@]}" -eq 0 ]; then
    echo "error: the instrumented run produced no .profraw files in $PROF_DIR." >&2
    echo "       (an instrumented process that did not exit cleanly writes nothing)" >&2
    exit 1
fi
echo "collected ${#PROFRAW[@]} raw profile file(s)"

# ── stage 2: merge ────────────────────────────────────────────────────────────
echo
echo "=== stage 2/3: merging profiles ==="
"$PROFDATA" merge -o "$MERGED" "${PROFRAW[@]}"
[ -s "$MERGED" ] || { echo "error: merged profile is empty" >&2; exit 1; }
echo "merged profile: $(wc -c < "$MERGED") bytes"

# ── stage 3: rebuild with the profile and measure ─────────────────────────────
echo
echo "=== stage 3/3: profile-use rebuild + measurement ==="
USE_FLAGS="${RUSTFLAGS:-} -Cprofile-use=$MERGED_ARG"
# shellcheck disable=SC2086
RUSTFLAGS="$USE_FLAGS" CARGO_TARGET_DIR="$TARGET_DIR/use" \
    "$CARGO" build --release --config "$LTO_OVERRIDE" --bin ggn \
    > "$LOG_DIR/build.log" 2>&1 || {
        echo "error: the profile-use build failed; see $LOG_DIR/build.log" >&2
        tail -n 20 "$LOG_DIR/build.log" >&2
        exit 1
    }
# shellcheck disable=SC2086
RUSTFLAGS="$USE_FLAGS" CARGO_TARGET_DIR="$TARGET_DIR/use" \
    "$CARGO" test --release --config "$LTO_OVERRIDE" --test sota_benchmarks -- --nocapture \
    > "$LOG_DIR/bench-pgo.log" 2>&1 || {
        echo "error: the PGO benchmark failed; see $LOG_DIR/bench-pgo.log" >&2
        tail -n 20 "$LOG_DIR/bench-pgo.log" >&2
        exit 1
    }
PGO_BIN="$TARGET_DIR/use/release/ggn$EXE"
[ -f "$PGO_BIN" ] || { echo "error: $PGO_BIN was not produced" >&2; exit 1; }

echo
echo "=== result (lto = $LTO_MODE, same workload, same host) ==="
printf 'binary  baseline: %s bytes\n' "$(wc -c < "$BASE_BIN" 2>/dev/null || echo '?')"
printf 'binary  pgo:      %s bytes\n' "$(wc -c < "$PGO_BIN")"
echo
echo "baseline:"
grep -E "Pipeline \(AEAD|ShardSec Default|SessionGuard Sequential|MiB/s|µs/op" "$LOG_DIR/bench-baseline.log" || true
echo
echo "profile-use:"
grep -E "Pipeline \(AEAD|ShardSec Default|SessionGuard Sequential|MiB/s|µs/op" "$LOG_DIR/bench-pgo.log" || true
echo
echo "artefacts: $LOG_DIR/{baseline-build,bench-baseline,train,build,bench-pgo}.log"
