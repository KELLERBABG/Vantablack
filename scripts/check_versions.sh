#!/usr/bin/env bash
# G9: one version, one place, generated.
#
# Nothing here bumps a version. It only reports when two sources disagree, so a
# human fixes the source rather than a release note going out with the wrong
# number. Rules:
#
#   1. CHANGELOG.md — the newest released `## [x.y.z]` heading may sit below the
#      crate version only if the single `## [Unreleased]` section names that
#      crate version. Otherwise the gap is undocumented.
#   2. packaging/** — a manifest must not hardcode a concrete version; it must
#      take a placeholder (`pkgver=<version>`, `version "<version>"`, ...).
#      Version numbers inside release URLs are not flagged: they follow the
#      manifest's own value.
#   3. android/app/build.gradle.kts — no literal fallback version.
#   4. README.md — an installer filename must carry the crate version.
#
# Exit 0 when every source agrees, 1 (with one FAIL line per reason) otherwise.
# Not wired into CI on purpose: that decision belongs to a human.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || { echo "FAIL: cannot enter repository root"; exit 2; }

fail=0
fail_msg() { printf 'FAIL: %s\n' "$*"; fail=1; }
note() { printf '     %s\n' "$*"; }

# --- Source of truth -------------------------------------------------------
if [ ! -f Cargo.toml ]; then
    echo "FAIL: no Cargo.toml in $ROOT"
    exit 2
fi
crate_version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -n1)"
if [ -z "$crate_version" ]; then
    echo "FAIL: Cargo.toml has no version = \"...\" line"
    exit 1
fi
echo "Cargo.toml version: $crate_version"
echo

# --- 1. CHANGELOG ----------------------------------------------------------
if [ ! -f CHANGELOG.md ]; then
    fail_msg "CHANGELOG.md is missing"
else
    top_released="$(grep -m1 -oE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' CHANGELOG.md | tr -d '#[] ')"
    if [ -z "$top_released" ]; then
        fail_msg "CHANGELOG.md has no released '## [x.y.z]' heading"
    elif [ "$crate_version" = "$top_released" ]; then
        echo "ok: CHANGELOG newest release is $top_released, same as the crate"
    else
        unreleased_block="$(awk '/^## \[Unreleased\]/{f=1;next} /^## \[/{f=0} f' CHANGELOG.md)"
        if [ -z "$unreleased_block" ] && ! grep -qE '^## \[Unreleased\]' CHANGELOG.md; then
            fail_msg "CHANGELOG newest release is $top_released but the crate is $crate_version, and there is no [Unreleased] section to carry the difference"
        elif ! printf '%s' "$unreleased_block" | grep -qF "$crate_version"; then
            fail_msg "CHANGELOG newest release is $top_released but the crate is $crate_version, and the [Unreleased] section never names $crate_version ($top_released..$crate_version is undocumented)"
        else
            echo "ok: [Unreleased] names $crate_version above $top_released"
        fi
    fi
fi
echo

# --- 2. packaging manifests ------------------------------------------------
if [ -d packaging ]; then
    hits="$(grep -rnE '^[[:space:]]*(pkgver=|version[[:space:]]+"|PackageVersion:|\$Version[[:space:]]*=)' packaging 2>/dev/null |
        grep -vE '<version>|\$\{version\}|\$version|#\{version\}' || true)"
    if [ -n "$hits" ]; then
        while IFS= read -r hit; do
            fail_msg "packaging manifest hardcodes a version: $hit"
        done <<< "$hits"
    fi
    # PowerShell helpers keep a default value in a parameter declaration.
    while IFS= read -r hit; do
        [ -n "$hit" ] && fail_msg "packaging manifest hardcodes a version: $hit"
    done < <(grep -rnE '\$[A-Za-z_]*[Vv]ersion[[:space:]]*=[[:space:]]*"[0-9]+\.[0-9]+' packaging 2>/dev/null || true)
    # Info.plist states the bundle version on the line after the key.
    while IFS= read -r hit; do
        [ -n "$hit" ] && fail_msg "packaging manifest hardcodes a bundle version: $hit"
    done < <(grep -rn -A1 'CFBundleShortVersionString' packaging 2>/dev/null |
        grep -E '<string>[0-9]+\.[0-9]+' || true)
    [ -z "$hits" ] && echo "ok: packaging/ has no hardcoded version assignment"
else
    note "no packaging/ directory, skipped"
fi
echo

# --- 3. Android fallback ---------------------------------------------------
if [ -f android/app/build.gradle.kts ]; then
    android_fallback="$(grep -nE '\?:[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+"' android/app/build.gradle.kts || true)"
    if [ -n "$android_fallback" ]; then
        fail_msg "android/app/build.gradle.kts falls back to a literal version: $android_fallback"
    else
        echo "ok: android/ derives its version from Cargo.toml with no literal fallback"
    fi
fi
echo

# --- 4. README installer filename -----------------------------------------
if [ -f README.md ]; then
    readme_versions="$(grep -oE 'ggn-[0-9]+\.[0-9]+\.[0-9]+' README.md | sed 's/^ggn-//' | sort -u)"
    if [ -z "$readme_versions" ]; then
        echo "ok: README names no versioned installer filename"
    else
        while IFS= read -r v; do
            if [ "$v" != "$crate_version" ]; then
                fail_msg "README.md names installer ggn-$v-... while the crate is $crate_version"
            fi
        done <<< "$readme_versions"
    fi
fi
echo

if [ "$fail" -ne 0 ]; then
    echo "RESULT: at least one version source disagrees (see FAIL lines above)."
    exit 1
fi
echo "RESULT: every version source agrees on $crate_version."
