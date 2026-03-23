#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 1: Kernel & Network Stack Hardening
# ═══════════════════════════════════════════════════════════════
#
# This runs BEFORE any firewall rules. It tunes the Linux kernel
# to resist floods at the lowest level possible.
#
# Run: sudo bash 01-kernel-harden.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Kernel Hardening            ║"
echo "╚══════════════════════════════════════════╝"

SYSCTL_CONF="/etc/sysctl.d/99-mc-shield.conf"

cat > "$SYSCTL_CONF" << 'SYSCTL'
# ══════════════════════════════════════════
# MC-SHIELD KERNEL HARDENING
# ══════════════════════════════════════════

# ── SYN Flood Protection ──
# Enable SYN cookies — the #1 defense against SYN floods.
# Server doesn't allocate resources until 3-way handshake completes.
net.ipv4.tcp_syncookies = 1

# Reduce SYN-ACK retries (default 5 = 180s wait, 2 = 15s)
net.ipv4.tcp_synack_retries = 2

# Reduce SYN retries for outgoing connections
net.ipv4.tcp_syn_retries = 2

# Increase SYN backlog (how many half-open connections to hold)
net.ipv4.tcp_max_syn_backlog = 65535

# ── Connection Flood Protection ──
# Increase max connections tracked by conntrack
net.netfilter.nf_conntrack_max = 1000000

# Reduce TIME_WAIT timeout (default 60s, we use 15s)
net.ipv4.tcp_fin_timeout = 15

# Allow reuse of TIME_WAIT sockets
net.ipv4.tcp_tw_reuse = 1

# Max orphaned connections (connections not attached to a socket)
net.ipv4.tcp_max_orphans = 65535

# Max number of sockets in TIME_WAIT state
net.ipv4.tcp_max_tw_buckets = 400000

# ── Keep-Alive Tuning ──
# Send keepalive after 60s idle (default 7200s)
net.ipv4.tcp_keepalive_time = 60

# Keepalive probe interval
net.ipv4.tcp_keepalive_intvl = 10

# Number of keepalive probes before dropping
net.ipv4.tcp_keepalive_probes = 6

# ── Memory / Buffer Tuning ──
# TCP memory limits (min, pressure, max) in pages
net.ipv4.tcp_mem = 786432 1048576 1572864

# TCP read buffer (min, default, max) in bytes
net.ipv4.tcp_rmem = 4096 87380 16777216

# TCP write buffer
net.ipv4.tcp_wmem = 4096 65536 16777216

# Max receive/send buffer
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 262144
net.core.wmem_default = 262144

# Increase socket backlog
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535

# ── Anti-Spoofing ──
# Enable reverse path filtering (drop packets from spoofed IPs)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Ignore ICMP redirects (prevent MITM)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Don't accept source-routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Log martians (packets from impossible addresses)
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# ── ICMP Hardening ──
# Ignore ICMP echo broadcasts (prevent Smurf attacks)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore bogus ICMP error responses
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Rate limit ICMP responses
net.ipv4.icmp_ratelimit = 100
net.ipv4.icmp_ratemask = 88089

# ── IPv6 Hardening ──
# Disable IPv6 if you don't use it (reduces attack surface)
# Uncomment these if you don't need IPv6:
# net.ipv6.conf.all.disable_ipv6 = 1
# net.ipv6.conf.default.disable_ipv6 = 1

# ── File Descriptor Limits ──
fs.file-max = 2097152
fs.nr_open = 2097152

# ── Swap (reduce swap usage, keep things in RAM) ──
vm.swappiness = 10

# ── ARP Protection ──
net.ipv4.neigh.default.gc_thresh1 = 1024
net.ipv4.neigh.default.gc_thresh2 = 4096
net.ipv4.neigh.default.gc_thresh3 = 8192
SYSCTL

# Apply immediately
sysctl --system > /dev/null 2>&1

# ── Raise file descriptor limits for the server user ──
LIMITS_CONF="/etc/security/limits.d/99-mc-shield.conf"
cat > "$LIMITS_CONF" << 'LIMITS'
# MC-Shield — raise file descriptor limits
*    soft    nofile    1048576
*    hard    nofile    1048576
root soft    nofile    1048576
root hard    nofile    1048576
*    soft    nproc     65535
*    hard    nproc     65535
LIMITS

echo ""
echo "  [+] Kernel hardening applied: $SYSCTL_CONF"
echo "  [+] File descriptor limits:   $LIMITS_CONF"
echo "  [+] SYN cookies:              ENABLED"
echo "  [+] Reverse path filtering:   ENABLED"
echo "  [+] ICMP broadcast ignore:    ENABLED"
echo "  [+] Connection tracking max:  1,000,000"
echo "  [+] Max open files:           2,097,152"
echo "  [+] Socket backlog:           65,535"
echo ""
echo "  Kernel is now hardened against:"
echo "    - SYN floods"
echo "    - IP spoofing"
echo "    - Smurf attacks"
echo "    - Connection exhaustion"
echo "    - ICMP floods"
echo "    - Source routing attacks"
echo ""
