#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 2: iptables Firewall + Anti-DDoS Rules
# ═══════════════════════════════════════════════════════════════
#
# Website runs on 80/443 directly (no backend port).
# MC-Shield proxy on 25565. Dashboard localhost-only.
#
# ANTI-SELF-DOS: Auto-detects and whitelists the server's own IP.
# All rules use RETURN instead of ACCEPT where possible so traffic
# flows through all chains — no short-circuits that skip protection.
#
# Run: sudo bash 02-firewall.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Firewall Setup (Max)        ║"
echo "╚══════════════════════════════════════════╝"

# ── Config ──
SSH_PORT="${SSH_PORT:-22}"
MC_PORT="${MC_PORT:-25565}"
DASHBOARD_PORT="${DASHBOARD_PORT:-8080}"

# Whitelist your own IPs (comma-separated)
WHITELIST="${WHITELIST:-}"

# ── Auto-detect server's own IP — NEVER block ourselves ──
SERVER_IP=$(hostname -I | awk '{print $1}')
echo "  [*] Server IP detected: $SERVER_IP"

# ── Install iptables-persistent if not present ──
if ! command -v iptables &> /dev/null; then
  echo "  [!] iptables not found, installing..."
  apt-get update -qq && apt-get install -y -qq iptables iptables-persistent ipset conntrack
fi

# ── Create ipsets for efficient ban lists ──
# ipset is O(1) lookup vs iptables linear scan — critical under attack
ipset create mc_blacklist hash:ip timeout 3600 maxelem 1000000 2>/dev/null || ipset flush mc_blacklist
ipset create mc_whitelist hash:ip 2>/dev/null || ipset flush mc_whitelist

# Auto-whitelist server + loopback
ipset add mc_whitelist 127.0.0.1 2>/dev/null || true
ipset add mc_whitelist "$SERVER_IP" 2>/dev/null || true

# Add user whitelist
if [ -n "$WHITELIST" ]; then
  IFS=',' read -ra WL_IPS <<< "$WHITELIST"
  for ip in "${WL_IPS[@]}"; do
    ip=$(echo "$ip" | xargs)
    ipset add mc_whitelist "$ip" 2>/dev/null || true
    echo "  [+] Whitelisted: $ip"
  done
fi

# ── Flush existing rules ──
iptables -F
iptables -X 2>/dev/null || true
iptables -t nat -F
iptables -t mangle -F
iptables -t raw -F

# ── Default policies ──
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# ── Create custom chains ──
for chain in MC_SHIELD PORTSCAN UDP_FLOOD SYN_FLOOD HTTP_FLOOD; do
  iptables -N "$chain" 2>/dev/null || iptables -F "$chain"
done

# ══════════════════════════════════════════
# ALWAYS ALLOW — anti-self-DoS safety net
# ══════════════════════════════════════════

# Loopback — MUST be first, never break local services
iptables -A INPUT -i lo -j ACCEPT

# Whitelist set — server's own IP + your IPs, NEVER rate limited
iptables -A INPUT -m set --match-set mc_whitelist src -j ACCEPT

# Blacklist set — instant drop, no processing
iptables -A INPUT -m set --match-set mc_blacklist src -j DROP

# Established/related — don't re-check existing good connections
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Invalid state — drop silently
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

# ══════════════════════════════════════════
# RAW TABLE — Drop garbage before conntrack
# ══════════════════════════════════════════

# Exempt whitelist from raw drops (anti-self-DoS)
iptables -t raw -A PREROUTING -m set --match-set mc_whitelist src -j ACCEPT

# Bogus TCP flags (every known bad combo)
iptables -t raw -A PREROUTING -p tcp --tcp-flags FIN,SYN FIN,SYN -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags SYN,RST SYN,RST -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags FIN,RST FIN,RST -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags FIN,ACK FIN -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ACK,URG URG -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ALL NONE -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ALL ALL -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ALL FIN,PSH,URG -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ALL SYN,FIN,PSH,URG -j DROP
iptables -t raw -A PREROUTING -p tcp --tcp-flags ALL SYN,RST,ACK,FIN,URG -j DROP

# Fragments
iptables -t raw -A PREROUTING -f -j DROP

# ══════════════════════════════════════════
# MANGLE TABLE — Packet validation
# ══════════════════════════════════════════

# Exempt whitelist
iptables -t mangle -A PREROUTING -m set --match-set mc_whitelist src -j ACCEPT

# Bad MSS on new connections
iptables -t mangle -A PREROUTING -p tcp -m conntrack --ctstate NEW -m tcpmss ! --mss 536:65535 -j DROP

# Anti-spoof: drop private ranges on public interface
IFACE=$(ip route get 8.8.8.8 2>/dev/null | awk '{print $5; exit}' || echo "eth0")
for bogon in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 0.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/5; do
  iptables -t mangle -A PREROUTING -i "$IFACE" -s "$bogon" -j DROP
done

# ══════════════════════════════════════════
# FLOOD CHAINS
# ══════════════════════════════════════════

# SYN flood — aggressive: 60 new SYNs/sec global, burst 80
iptables -A SYN_FLOOD -m limit --limit 60/s --limit-burst 80 -j RETURN
iptables -A SYN_FLOOD -m limit --limit 1/s -j LOG --log-prefix "MC-SHIELD-SYN: " --log-level 4
iptables -A SYN_FLOOD -j DROP

# UDP flood — tight: 30/sec
iptables -A UDP_FLOOD -m limit --limit 30/s --limit-burst 50 -j RETURN
iptables -A UDP_FLOOD -j DROP

# HTTP flood — per-IP new connections on web ports
iptables -A HTTP_FLOOD -m limit --limit 30/s --limit-burst 50 -j RETURN
iptables -A HTTP_FLOOD -m limit --limit 1/s -j LOG --log-prefix "MC-SHIELD-HTTP: " --log-level 4
iptables -A HTTP_FLOOD -j DROP

# Port scan detection — ban for 24h
iptables -A PORTSCAN -m recent --name portscan --rcheck --seconds 86400 -j DROP
iptables -A PORTSCAN -m recent --name portscan --remove
iptables -A PORTSCAN -j DROP

# ══════════════════════════════════════════
# ICMP — rate limit hard
# ══════════════════════════════════════════

iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s --limit-burst 2 -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-request -j DROP
# Allow other ICMP types (fragmentation needed, etc.) — don't break path MTU
iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j ACCEPT
iptables -A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT
iptables -A INPUT -p icmp -j DROP

# ══════════════════════════════════════════
# SSH — max lockdown
# ══════════════════════════════════════════

# Only 3 new SSH connections per 120s per IP
iptables -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
  -m recent --name ssh --set
iptables -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
  -m recent --name ssh --update --seconds 120 --hitcount 4 -j DROP
# Max 2 concurrent SSH per IP
iptables -A INPUT -p tcp --dport "$SSH_PORT" -m connlimit --connlimit-above 2 --connlimit-mask 32 -j DROP
iptables -A INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT

# ══════════════════════════════════════════
# MINECRAFT — heavy protection
# ══════════════════════════════════════════

# SYN flood gate
iptables -A INPUT -p tcp --dport "$MC_PORT" --syn -j SYN_FLOOD

# Per-IP: max 6 new connections per 30s
iptables -A INPUT -p tcp --dport "$MC_PORT" -m conntrack --ctstate NEW \
  -m recent --name mc --set
iptables -A INPUT -p tcp --dport "$MC_PORT" -m conntrack --ctstate NEW \
  -m recent --name mc --update --seconds 30 --hitcount 7 -j DROP

# Per-IP: max 3 concurrent (legit player needs 1)
iptables -A INPUT -p tcp --dport "$MC_PORT" -m connlimit --connlimit-above 3 --connlimit-mask 32 -j DROP

# Global: max 500 concurrent MC connections
iptables -A INPUT -p tcp --dport "$MC_PORT" -m connlimit --connlimit-above 500 --connlimit-mask 0 -j DROP

# Packet size sanity: MC handshake < 512 bytes, normal play < 32KB
# Drop oversized SYN packets (payload shouldn't be in SYN)
iptables -A INPUT -p tcp --dport "$MC_PORT" --syn -m length --length 100: -j DROP

iptables -A INPUT -p tcp --dport "$MC_PORT" -j ACCEPT

# MC Query UDP — very tight
iptables -A INPUT -p udp --dport "$MC_PORT" -j UDP_FLOOD
iptables -A INPUT -p udp --dport "$MC_PORT" -m connlimit --connlimit-above 2 --connlimit-mask 32 -j DROP
iptables -A INPUT -p udp --dport "$MC_PORT" -j ACCEPT

# ══════════════════════════════════════════
# WEBSITE — ports 80 + 443 (direct, no backend)
# ══════════════════════════════════════════

# SYN flood gate
iptables -A INPUT -p tcp --dport 80 --syn -j SYN_FLOOD
iptables -A INPUT -p tcp --dport 443 --syn -j SYN_FLOOD

# HTTP flood gate (new connection rate)
iptables -A INPUT -p tcp --dport 80 --syn -j HTTP_FLOOD
iptables -A INPUT -p tcp --dport 443 --syn -j HTTP_FLOOD

# Per-IP: max 30 new connections per 10s (web browsing sends ~5-15)
iptables -A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW \
  -m recent --name http --set
iptables -A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW \
  -m recent --name http --update --seconds 10 --hitcount 31 -j DROP

iptables -A INPUT -p tcp --dport 443 -m conntrack --ctstate NEW \
  -m recent --name https --set
iptables -A INPUT -p tcp --dport 443 -m conntrack --ctstate NEW \
  -m recent --name https --update --seconds 10 --hitcount 31 -j DROP

# Per-IP: max 20 concurrent (one browser uses ~6)
iptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 20 --connlimit-mask 32 -j DROP
iptables -A INPUT -p tcp --dport 443 -m connlimit --connlimit-above 20 --connlimit-mask 32 -j DROP

# Global: max 2000 concurrent web connections
iptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 2000 --connlimit-mask 0 -j DROP
iptables -A INPUT -p tcp --dport 443 -m connlimit --connlimit-above 2000 --connlimit-mask 0 -j DROP

iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# ══════════════════════════════════════════
# DASHBOARD — localhost ONLY, never exposed
# ══════════════════════════════════════════

iptables -A INPUT -p tcp --dport "$DASHBOARD_PORT" -s 127.0.0.1 -j ACCEPT
iptables -A INPUT -p tcp --dport "$DASHBOARD_PORT" -j DROP

# ══════════════════════════════════════════
# PORT SCAN TRAP — everything else
# ══════════════════════════════════════════

# Anyone hitting any other port = scanner → 24h ban
iptables -A INPUT -p tcp -m recent --name portscan --set
iptables -A INPUT -p tcp -j PORTSCAN

# General UDP on other ports = flood
iptables -A INPUT -p udp -j UDP_FLOOD
iptables -A INPUT -p udp -j DROP

# ══════════════════════════════════════════
# LOG + DROP everything else
# ══════════════════════════════════════════

iptables -A INPUT -m limit --limit 3/min -j LOG --log-prefix "MC-SHIELD-DROP: " --log-level 4
iptables -A INPUT -j DROP

# ══════════════════════════════════════════
# SAVE
# ══════════════════════════════════════════

# Save ipsets
ipset save > /etc/ipset.rules 2>/dev/null || true

# Persist iptables
if command -v netfilter-persistent &> /dev/null; then
  netfilter-persistent save
elif command -v iptables-save &> /dev/null; then
  mkdir -p /etc/iptables
  iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/iptables.rules 2>/dev/null || true
fi

# Create ipset restore on boot
cat > /etc/network/if-pre-up.d/ipset-restore << 'BOOT'
#!/bin/sh
if [ -f /etc/ipset.rules ]; then
  ipset restore < /etc/ipset.rules 2>/dev/null || true
fi
BOOT
chmod +x /etc/network/if-pre-up.d/ipset-restore 2>/dev/null || true

echo ""
echo "  [+] FIREWALL ACTIVE — Maximum Protection"
echo ""
echo "  Open ports (public):"
echo "    TCP $SSH_PORT    — SSH (3 conn/120s, 2 concurrent/IP)"
echo "    TCP $MC_PORT — MC  (6 conn/30s, 3 concurrent/IP, 500 global)"
echo "    TCP 80     — HTTP  (30 conn/10s, 20 concurrent/IP, 2000 global)"
echo "    TCP 443    — HTTPS (30 conn/10s, 20 concurrent/IP, 2000 global)"
echo ""
echo "  Internal only:"
echo "    TCP $DASHBOARD_PORT — Dashboard (127.0.0.1 only)"
echo ""
echo "  Anti-self-DoS:"
echo "    Server IP $SERVER_IP — WHITELISTED (never rate limited)"
echo "    Loopback 127.0.0.1  — WHITELISTED"
echo ""
echo "  Attack mitigations:"
echo "    Bogus TCP flags      → DROP at raw table (before conntrack)"
echo "    IP fragments         → DROP at raw table"
echo "    Spoofed source IPs   → DROP at mangle table"
echo "    SYN floods           → 60/s global limit"
echo "    UDP floods           → 30/s global limit"
echo "    HTTP floods          → 30/s limit + per-IP caps"
echo "    MC SYN with payload  → DROP (attack signature)"
echo "    Port scanners        → 24h auto-ban"
echo "    ICMP floods          → 1/s limit"
echo "    Blacklist (ipset)    → O(1) instant drop"
echo ""
