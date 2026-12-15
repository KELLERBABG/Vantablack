#!/usr/bin/env bash
# Vantablack exit hub — kernel-side tuning for the kernel-TUN datapath.
#
# This is the A1 half of DEV/UPGRADE_TRACKS.md: an exit hub that runs with
# `GHOST_VPN_KERNEL_TUN=1` (interface `vbhub0`, see
# src/ghost/net/vpn/hub.rs) forwards packets through the Linux kernel instead
# of the single-threaded userspace smoltcp stack. The kernel socket is only
# fast if the host's congestion control and queue discipline are, so this
# script sets, idempotently:
#
#   net.ipv4.tcp_congestion_control = bbr
#   net.core.default_qdisc          = fq
#   net.core.rmem_max               = 16777216
#   net.core.wmem_max               = 16777216
#
# It does NOT restart, reload or reconfigure any service, interface or
# firewall rule: it writes one sysctl.d file and applies it. A running
# `ggn` keeps the qdisc it already has; the new default applies to qdiscs
# created afterwards (see docs/exit-hub-tuning.md for how to switch the
# current uplink without a reboot).
#
# Usage:
#   sudo deploy/vps-exit-tune.sh           # write + apply + verify
#        deploy/vps-exit-tune.sh --check   # read-only: report drift, change nothing
#
# Exit status: 0 when the wanted values are in effect (or already are),
# 1 when bbr is unavailable or a value could not be applied, 2 on usage error.
set -euo pipefail

SYSCTL_FILE="/etc/sysctl.d/99-vantablack-exit.conf"
AVAILABLE_CC="/proc/sys/net/ipv4/tcp_available_congestion_control"

MODE="apply"
case "${1:-}" in
    "") MODE="apply" ;;
    --check) MODE="check" ;;
    -h | --help)
        sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 2
        ;;
esac

fail() {
    echo "vps-exit-tune: error: $*" >&2
    exit 1
}

[[ -r $AVAILABLE_CC ]] || fail "this is not a Linux host with /proc/sys/net/ipv4 (found none at $AVAILABLE_CC)"

if [[ $MODE == "apply" ]]; then
    [[ $(id -u) -eq 0 ]] || fail "must run as root (it writes $SYSCTL_FILE and sysctls)"
fi

# --- congestion control: bbr must really be available -----------------------
# `net.ipv4.tcp_congestion_control=bbr` on a kernel without tcp_bbr does not
# fall back: the write fails and every later `sysctl -p` line is skipped, which
# would leave the hub half-tuned. Check (and, when applying, try to load the
# module) before writing anything.
bbr_available() {
    tr ' ' '\n' <"$AVAILABLE_CC" | grep -qx bbr
}

if ! bbr_available; then
    if [[ $MODE == "apply" ]] && command -v modprobe >/dev/null 2>&1; then
        modprobe tcp_bbr 2>/dev/null || true
    fi
    bbr_available || fail "tcp_bbr is not available on this kernel (available: $(tr '\n' ' ' <"$AVAILABLE_CC")). Install/enable the module, then re-run; bbr was NOT enabled and nothing was written."
fi

DESIRED=(
    "net.ipv4.tcp_congestion_control=bbr"
    "net.core.default_qdisc=fq"
    "net.core.rmem_max=16777216"
    "net.core.wmem_max=16777216"
)

read_value() {
    # net.core.rmem_max -> /proc/sys/net/core/rmem_max
    local path="/proc/sys/${1//.//}"
    [[ -r $path ]] && tr -d ' \n' <"$path"
}

if [[ $MODE == "check" ]]; then
    drift=0
    for line in "${DESIRED[@]}"; do
        key=${line%%=*}
        want=${line#*=}
        have=$(read_value "$key" || true)
        if [[ $have == "$want" ]]; then
            printf 'ok       %-34s %s\n' "$key" "$have"
        else
            printf 'DRIFTED  %-34s %s (want %s)\n' "$key" "${have:-<unreadable>}" "$want"
            drift=1
        fi
    done
    if [[ -f $SYSCTL_FILE ]]; then
        echo "config:  $SYSCTL_FILE exists"
    else
        echo "config:  $SYSCTL_FILE missing (run without --check to write it)"
    fi
    exit "$drift"
fi

# --- write, apply, verify ---------------------------------------------------
CONTENT="# Vantablack exit hub (GHOST_VPN_KERNEL_TUN=1, vbhub0) — written by
# deploy/vps-exit-tune.sh. Remove this file and run 'sysctl --system' (or
# reboot) to fall back to the distribution defaults.
$(printf '%s\n' "${DESIRED[@]}")
"

if [[ -f $SYSCTL_FILE ]] && [[ "$(cat "$SYSCTL_FILE")" == "$CONTENT" ]]; then
    echo "config:  $SYSCTL_FILE is already current"
else
    tmp=$(mktemp "${SYSCTL_FILE}.XXXXXX")
    printf '%s' "$CONTENT" >"$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$SYSCTL_FILE"
    echo "config:  wrote $SYSCTL_FILE"
fi

sysctl -p "$SYSCTL_FILE" >/dev/null || fail "sysctl could not apply $SYSCTL_FILE (is sch_fq available?)"

for line in "${DESIRED[@]}"; do
    key=${line%%=*}
    want=${line#*=}
    have=$(read_value "$key" || true)
    [[ $have == "$want" ]] || fail "$key is '$have' after apply, expected '$want'"
    printf 'applied  %-34s %s\n' "$key" "$have"
done

cat <<'EOF'

Note: net.core.default_qdisc applies to qdiscs created from now on. A running
uplink keeps its current qdisc until it is re-created or replaced:
    tc qdisc replace dev <uplink> root fq
No service was restarted by this script.
EOF
