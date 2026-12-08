#!/usr/bin/env bash
# Release build tuned for x86-64-v3 (AVX2 / FMA / BMI2 — Haswell 2013 and newer).
#
# `cargo build-v3` (the alias in `.cargo/config.toml`) is the short form. This
# script is the form that always works: cargo lets `RUSTFLAGS` override
# `build.rustflags` from config, so on a machine that already exports RUSTFLAGS
# (a native library search path, a coverage build, a distro wrapper) the alias'
# flags would be silently dropped. Appending here composes with whatever is
# already set instead of being ignored.
#
# This is OPT-IN and must never become the default: the distributed binaries
# have to run on baseline x86-64, and a v3 binary faults with SIGILL on anything
# older than Haswell/Excavator. Build it for a node you own, measure it, ship the
# default.
#
# Usage:
#   scripts/build-v3.sh                # release build, default features
#   scripts/build-v3.sh --bin ggn      # one target, same as `cargo build -p`
set -euo pipefail

cd "$(dirname "$0")/.."
CARGO="${CARGO:-cargo}"

case "$(uname -m)" in
    x86_64 | amd64) ;;
    *)
        echo "error: x86-64-v3 is an x86-64 CPU level; this host is $(uname -m)." >&2
        exit 2
        ;;
esac

export RUSTFLAGS="${RUSTFLAGS:-} -C target-cpu=x86-64-v3"
echo "RUSTFLAGS=$RUSTFLAGS"
exec "$CARGO" build --release "$@"
