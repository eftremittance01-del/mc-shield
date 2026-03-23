#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 4: Fail2Ban for All Services
# ═══════════════════════════════════════════════════════════════
#
# Monitors logs and auto-bans IPs that show attack patterns.
# Covers: SSH, Minecraft, HTTP, port scans, and recidivists.
#
# Run: sudo bash 04-fail2ban.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Fail2Ban Setup              ║"
echo "╚══════════════════════════════════════════╝"

# ── Install fail2ban ──
if ! command -v fail2ban-client &> /dev/null; then
  echo "  [*] Installing fail2ban..."
  apt-get update -qq && apt-get install -y -qq fail2ban
fi

# ── Main config ──
cat > /etc/fail2ban/jail.local << 'F2B'
# MC-Shield Fail2Ban Configuration

[DEFAULT]
# Ban for 1 hour, permanent for recidivists
bantime  = 3600
findtime = 600
maxretry = 3
banaction = iptables-multiport
backend = systemd
ignoreip = 127.0.0.1/8

# ═══ SSH ═══
[sshd]
enabled  = true
port     = ssh
filter   = sshd
logpath  = /var/log/auth.log
maxretry = 3
bantime  = 7200

# Aggressive SSH — catch brute force bots
[sshd-aggressive]
enabled  = true
port     = ssh
filter   = sshd[mode=aggressive]
logpath  = /var/log/auth.log
maxretry = 2
bantime  = 86400
findtime = 3600

# ═══ HTTP/NGINX ═══
[nginx-http-auth]
enabled  = true
port     = http,https
filter   = nginx-http-auth
logpath  = /var/log/nginx/error.log
maxretry = 3
bantime  = 3600

[nginx-botsearch]
enabled  = true
port     = http,https
filter   = nginx-botsearch
logpath  = /var/log/nginx/access.log
maxretry = 5
bantime  = 7200

[nginx-req-limit]
enabled  = true
port     = http,https
filter   = nginx-limit-req
logpath  = /var/log/nginx/error.log
maxretry = 5
bantime  = 3600

# ═══ Port Scan Detection ═══
[portscan]
enabled  = true
filter   = portscan
logpath  = /var/log/kern.log
maxretry = 3
bantime  = 86400
findtime = 300

# ═══ Recidivists — repeat offenders get longer bans ═══
[recidive]
enabled  = true
filter   = recidive
logpath  = /var/log/fail2ban.log
bantime  = 604800
findtime = 86400
maxretry = 3
banaction = iptables-allports

# ═══ MC-Shield Custom — catches proxy-level blocks ═══
[mc-shield]
enabled  = true
port     = 25565
filter   = mc-shield
logpath  = /var/log/mc-shield.log
maxretry = 10
bantime  = 3600
findtime = 60
F2B

# ── Custom filter: port scan detection ──
cat > /etc/fail2ban/filter.d/portscan.conf << 'FILTER'
[Definition]
failregex = MC-SHIELD-DROP:.* SRC=<HOST>
ignoreregex =
FILTER

# ── Custom filter: MC-Shield proxy blocks ──
cat > /etc/fail2ban/filter.d/mc-shield.conf << 'FILTER'
[Definition]
failregex = "ip":"<HOST>".*"blocked"
            "ip":"<HOST>".*"banned"
            "ip":"<HOST>".*"invalid handshake"
            "ip":"<HOST>".*"rate_limit"
ignoreregex =
FILTER

# ── Custom filter: nginx rate limit ──
if [ ! -f /etc/fail2ban/filter.d/nginx-limit-req.conf ]; then
cat > /etc/fail2ban/filter.d/nginx-limit-req.conf << 'FILTER'
[Definition]
failregex = limiting requests, excess:.* by zone.*client: <HOST>
ignoreregex =
FILTER
fi

# ── Restart fail2ban ──
systemctl enable fail2ban
systemctl restart fail2ban

echo ""
echo "  [+] Fail2Ban configured and started"
echo ""
echo "  Jails active:"
echo "    sshd              — 3 fails → 2h ban"
echo "    sshd-aggressive   — 2 fails → 24h ban"
echo "    nginx-http-auth   — 3 fails → 1h ban"
echo "    nginx-botsearch   — 5 fails → 2h ban"
echo "    nginx-req-limit   — 5 fails → 1h ban"
echo "    portscan          — 3 scans → 24h ban"
echo "    recidive          — 3 bans  → 7-day ban"
echo "    mc-shield         — 10 blocks → 1h ban (iptables level)"
echo ""
echo "  Commands:"
echo "    fail2ban-client status                 # Overview"
echo "    fail2ban-client status sshd            # SSH jail status"
echo "    fail2ban-client set sshd unbanip IP    # Unban an IP"
echo "    fail2ban-client set sshd banip IP      # Manual ban"
echo ""
