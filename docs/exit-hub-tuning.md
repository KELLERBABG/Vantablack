# Exit-hub tuning: kernel TUN, BBR and `fq`

This is the operator side of **A1** in [`DEV/UPGRADE_TRACKS.md`](../DEV/UPGRADE_TRACKS.md):
running the Frankfurt-class exit hub (`VB-S [DE-FR]`, see
[`directory.md`](modules/directory.md)) on the **kernel-TUN datapath** with BBR
and `fq` instead of the default userspace stack.

Everything below was checked against the source; the file and symbol names are
given so a claim can be re-checked after an upgrade.

## Two datapaths

| | userspace (`smoltcp`) | kernel TUN |
| :-- | :-- | :-- |
| Where | `src/ghost/net/vpn/netstack.rs` | `src/ghost/net/vpn/hub.rs` (`kernel_tun`) |
| TCP termination | one thread inside `ggn`, 1 MiB per-direction rings, 25 %/75 % pause/resume | the Linux kernel |
| Congestion control | the userspace engine in `src/ghost/net/cc.rs` | the host's (`bbr` once this guide is applied) |
| Queueing | none (userspace writes) | the host's qdisc (`fq`) |
| Platform | every target | Linux only (`#[cfg(all(target_os = "linux", not(target_os = "android")))]`) |
| Enable | default | `GHOST_VPN_KERNEL_TUN=1` |

The kernel path exists because a single userspace TCP stack is the ceiling on a
busy VPS: one thread, no BBR, no pacing. With the kernel stack the hub only
moves IP packets, so the host's congestion control and qdisc decide throughput
and bufferbloat.

## What the hub actually creates

From `VpnHub::start_with_flows_and_rotator` in `src/ghost/net/vpn/hub.rs`:

- Env gate: `kernel_tun_requested()` accepts `GHOST_VPN_KERNEL_TUN` =
  `1`, `true`, `yes` or `on` (trimmed, case-insensitive).
- Device: `UnixTun::new_with_addr("vbhub0", cfg.hub_overlay, 24, TUN_MTU)`
  (`src/ghost/net/vpn/tun/mod.rs`). That is:
  - name **`vbhub0`**,
  - address **`10.66.0.1/24`** (`VpnConfig::default().hub_overlay` =
    `OVERLAY_PREFIX.OVERLAY_SECOND_OCTET.0.OVERLAY_HUB_HOST` = `10.66.0.1`),
  - MTU **1280** (`TUN_MTU` in `src/ghost/net/vpn/mod.rs`; the frame budget
    comment there is the reason, not a guess),
  - `txqueuelen 2048`, link set `up`, via `ip addr replace` / `ip link set`
    run by the binary itself.
- Privilege: `/dev/net/tun` + `CAP_NET_ADMIN` (root on a VPS). A failure is
  **not** fatal — the hub logs
  `GHOST_VPN_KERNEL_TUN=1 failed to open vbhub0 — falling back to smoltcp`
  and keeps running on the userspace stack.
- Scope: the kernel reader only accepts IPv4 (`(buf[0] >> 4) == 4`). IPv6
  tunnelling is not implemented on either path yet (track C3).

Whether the fastpath is live is reported, not guessed:
`/api/status` → `vpn` is `"hub"` and `vpn_stats.datapath` is `"kernel_tun"` or
`"smoltcp"` (`src/vpn/daemon.rs::vpn_export`, surfaced in `src/control.rs`).

## Running the hub

The hub branch is the fallback of the VPN mode match in
`src/vpn/daemon.rs::init_vpn_mode_with_rotator`: `GHOST_VPN=client` selects the
client, a disable value (`0|false|off|none|disabled`) disables the VPN, and
**anything else — including unset — runs the hub**. Set it explicitly anyway.

```bash
# Exit hub, kernel datapath. Run as root (or with CAP_NET_ADMIN on /dev/net/tun).
export GHOST_VPN=hub
export GHOST_EXIT=1                     # or pass --exit
export GHOST_VPN_CLIENTS=<fp1>,<fp2>    # allowlist; default is "any"
export GHOST_VPN_KERNEL_TUN=1           # vbhub0 instead of smoltcp
export GHOST_VPN_DNS=1.1.1.1            # resolver the hub forwards DNS to
# export GHOST_VPN_LAN_SUBNET=192.168.1.0/24   # only used by the smoltcp path
./ggn
```

`GHOST_VPN_CLIENTS` unset means `["any"]` (`allowed_fingerprints` in
`src/vpn/daemon.rs`), i.e. any peer that completes a handshake is leased an
overlay IP. On a public VPS that is the setting to change first.

### Prerequisites the binary does not set up

In kernel mode the host does the routing, so forwarding and NAT must already
work. The binary assigns `10.66.0.1/24` to `vbhub0` (which creates the route for
the overlay), but it never touches `ip_forward` or the firewall:

```bash
sysctl -w net.ipv4.ip_forward=1
# nftables
nft add table ip vantablack
nft add chain ip vantablack postrouting '{ type nat hook postrouting priority srcnat; }'
nft add rule  ip vantablack postrouting oifname "<uplink>" masquerade
# or iptables
iptables -t nat -A POSTROUTING -o <uplink> -j MASQUERADE
```

Persist those with the distribution's mechanism (`/etc/sysctl.d/`,
`nft list ruleset > /etc/nftables.conf`). `deploy/vps-exit-tune.sh` deliberately
does **not** set them: it only tunes congestion control and socket ceilings, and
it never restarts or reconfigures a service.

## Applying the tuning

```bash
sudo deploy/vps-exit-tune.sh          # write /etc/sysctl.d/99-vantablack-exit.conf, apply, verify
deploy/vps-exit-tune.sh --check       # read-only drift report, exit 1 if anything differs
```

The script:

1. refuses to run unless `tcp_bbr` is really in
   `/proc/sys/net/ipv4/tcp_available_congestion_control` (trying `modprobe
   tcp_bbr` first when applying), because a failed
   `net.ipv4.tcp_congestion_control=bbr` write aborts the rest of `sysctl -p`
   and leaves the hub half-tuned;
2. writes one file, `/etc/sysctl.d/99-vantablack-exit.conf`, atomically and only
   when its content differs (so re-running is a no-op);
3. applies it with `sysctl -p` and re-reads every value, failing loudly if one
   did not take;
4. prints a reminder that `net.core.default_qdisc` affects qdiscs created from
   now on — a running uplink keeps its current qdisc.

`rmem_max`/`wmem_max` are *ceilings*, not per-socket sizes. The mesh UDP socket
already asks for 4 MiB in `src/ghost/mod.rs`; without these ceilings the kernel
would cap that request.

## Verifying

```bash
sysctl net.ipv4.tcp_congestion_control        # net.ipv4.tcp_congestion_control = bbr
sysctl net.core.default_qdisc                 # net.core.default_qdisc = fq
tc qdisc show dev <uplink>                    # root ... fq  (after replace/reboot, see below)
ip link show vbhub0                           # state UNKNOWN/UP, mtu 1280, qlen 2048
ip addr show vbhub0                           # inet 10.66.0.1/24
curl -s 127.0.0.1:2270/api/status | grep -o '"datapath":"[a-z_]*"'
```

If `tc qdisc show` still reports `fq_codel`/`pfifo_fast` on the live uplink,
that device's qdisc predates the change. Replace it in place (no restart):

```bash
tc qdisc replace dev <uplink> root fq
```

`vbhub0` only exists while the hub holds it: if `ip link show vbhub0` says the
device does not exist, the process is not running the kernel path — check the
`kernel-TUN fastpath ACTIVE` / `falling back to smoltcp` log line.

## Rollback

```bash
sudo rm /etc/sysctl.d/99-vantablack-exit.conf
sudo sysctl --system                       # reload the remaining config
sudo sysctl -w net.ipv4.tcp_congestion_control=cubic   # if nothing else set it
sudo tc qdisc replace dev <uplink> root fq_codel
```

To leave the kernel datapath (back to `smoltcp`), unset `GHOST_VPN_KERNEL_TUN`
and restart the daemon. That is a process restart, which this kit does not do
for you.
