#!/usr/bin/env bash
# G14: a physical-layer claim must carry its simulation bound.
#
# ABOS SDR drivers are stubs and QEL's default backend is a seeded simulator; no
# antenna or optical hardware was used. A sentence that mentions that hardware
# without "simulat..." in the same line overstates the system, so this check
# fails on it.
#
# Usage:
#   bash scripts/check_claims.sh                  # README.md and docs/SOTA.md
#   bash scripts/check_claims.sh path/to/file.md  # explicit files (used by tests)
#
# Exit 0 when every such line is qualified, 1 otherwise.
# Not wired into CI on purpose: that decision belongs to a human.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$#" -gt 0 ]; then
    files=("$@")
else
    files=("$ROOT/README.md" "$ROOT/docs/SOTA.md")
fi

# Hardware nouns that only make sense with a simulation qualifier.
pattern='\b(SDR|software[ -]defined radio|antenna|antennae|aerial|optical|radio)\b'

fail=0
checked=0

for file in "${files[@]}"; do
    if [ ! -f "$file" ]; then
        printf 'SKIP: %s does not exist\n' "$file"
        continue
    fi
    checked=$((checked + 1))
    while IFS= read -r hit; do
        [ -z "$hit" ] && continue
        line_no="${hit%%:*}"
        text="${hit#*:}"
        # Inline code spans hold identifiers (feature names, module paths, CLI
        # flags) such as `sdr_bridge` or `--features sdr`. Those are not hardware
        # claims, so match on the prose only.
        prose="$(printf '%s' "$text" | sed -E 's/`[^`]*`//g')"
        printf '%s' "$prose" | grep -qiE "$pattern" || continue
        # A bound is either the word itself or an explicit denial ("no antenna",
        # "not measured", "without hardware"). A denial is a bound: it stops the
        # reader from believing the claim.
        if printf '%s' "$prose" | grep -qiE 'simulat|stub|mock|(^|[^[:alnum:]])(no|not|without|never|none)([^[:alnum:]]|$)'; then
            continue
        fi
        printf 'FAIL: %s:%s physical-layer claim without a simulation bound: %s\n' \
            "$file" "$line_no" "$(printf '%s' "$prose" | cut -c1-160)"
        fail=1
    done < <(grep -nEi "$pattern" "$file" || true)
done

if [ "$checked" -eq 0 ]; then
    echo "FAIL: none of the requested files exist"
    exit 1
fi

if [ "$fail" -ne 0 ]; then
    echo "RESULT: at least one physical-layer claim is unqualified."
    exit 1
fi
echo "RESULT: every physical-layer mention carries a simulation bound."
