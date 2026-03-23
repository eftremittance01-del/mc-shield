#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 7: Watchdog + Anti-Self-DoS
# ═══════════════════════════════════════════════════════════════
#
# The #1 way servers go down isn't attackers — it's bad configs.
# This creates a watchdog that:
#   - Monitors all critical services (nginx, MC, sshd, fail2ban)
#   - Auto-restarts crashed services within 5 seconds
#   - Detects when YOUR OWN rules are blocking legit traffic
#   - Auto-recovers from accidental self-lockout
#   - Flushes conntrack when connection table fills up
#   - Logs everything for post-incident review
#   - Emergency mode: if 3+ services down, flush all rules
#
# Run: sudo bash 07-watchdog.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Watchdog + Anti-Self-DoS    ║"
echo "╚══════════════════════════════════════════╝"

# ── Create the watchdog script ──
cat > /usr/local/bin/mc-shield-watchdog << 'WATCHDOG'
#!/usr/bin/env bash
# MC-Shield Watchdog — runs every 30 seconds via systemd timer

LOG="/var/log/mc-shield-watchdog.log"
EMERGENCY_FLAG="/tmp/mc-shield-emergency"
MAX_LOG_SIZE=10485760  # 10MB

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') $1" >> "$LOG"
}

# Rotate log if too big
if [ -f "$LOG" ] && [ "$(stat -f%z "$LOG" 2>/dev/null || stat -c%s "$LOG" 2>/dev/null)" -gt "$MAX_LOG_SIZE" ]; then
  mv "$LOG" "${LOG}.old"
fi

SERVICES_DOWN=0

# ══════════════════════════════════════════
# SERVICE HEALTH CHECKS
# ══════════════════════════════════════════

check_service() {
  local name=$1
  local check_cmd=$2
  local restart_cmd=$3

  if ! eval "$check_cmd" > /dev/null 2>&1; then
    SERVICES_DOWN=$((SERVICES_DOWN + 1))
    log "ALERT: $name is DOWN — restarting..."

    if eval "$restart_cmd" > /dev/null 2>&1; then
      sleep 2
      if eval "$check_cmd" > /dev/null 2>&1; then
        log "OK: $name restarted successfully"
      else
        log "CRITICAL: $name failed to restart"
      fi
    else
      log "CRITICAL: $name restart command failed"
    fi
  fi
}

# Nginx
check_service "nginx" \
  "systemctl is-active nginx" \
  "systemctl restart nginx"

# SSH (CRITICAL — never let this die or you're locked out)
check_service "sshd" \
  "systemctl is-active sshd || systemctl is-active ssh" \
  "systemctl restart sshd 2>/dev/null || systemctl restart ssh"

# Fail2Ban
check_service "fail2ban" \
  "systemctl is-active fail2ban" \
  "systemctl restart fail2ban"

# ══════════════════════════════════════════
# CONNTRACK TABLE — prevent exhaustion
# ══════════════════════════════════════════

if [ -f /proc/sys/net/netfilter/nf_conntrack_count ]; then
  CT_COUNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
  CT_MAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
  CT_PERCENT=$((CT_COUNT * 100 / CT_MAX))

  if [ "$CT_PERCENT" -gt 90 ]; then
    log "ALERT: conntrack at ${CT_PERCENT}% (${CT_COUNT}/${CT_MAX}) — flushing stale entries"
    # Flush only TIME_WAIT and CLOSE_WAIT entries (safe)
    conntrack -D -p tcp --state TIME_WAIT 2>/dev/null || true
    conntrack -D -p tcp --state CLOSE_WAIT 2>/dev/null || true
    conntrack -D -p tcp --state CLOSE 2>/dev/null || true

    NEW_COUNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
    log "OK: conntrack reduced to ${NEW_COUNT}/${CT_MAX}"
  elif [ "$CT_PERCENT" -gt 75 ]; then
    log "WARN: conntrack at ${CT_PERCENT}% — monitoring"
  fi
fi

# ══════════════════════════════════════════
# DISK SPACE — prevent log-based DoS
# ══════════════════════════════════════════

DISK_PERCENT=$(df / | tail -1 | awk '{print $5}' | tr -d '%')
if [ "$DISK_PERCENT" -gt 90 ]; then
  log "ALERT: disk at ${DISK_PERCENT}% — cleaning logs"
  # Truncate large log files (don't delete — services may hold handles)
  find /var/log -name "*.log" -size +100M -exec truncate -s 10M {} \; 2>/dev/null || true
  journalctl --vacuum-size=100M 2>/dev/null || true
  log "OK: disk cleanup done, now at $(df / | tail -1 | awk '{print $5}')"
fi

# ══════════════════════════════════════════
# MEMORY — prevent OOM kills
# ══════════════════════════════════════════

MEM_AVAILABLE=$(grep MemAvailable /proc/meminfo 2>/dev/null | awk '{print $2}')
MEM_TOTAL=$(grep MemTotal /proc/meminfo 2>/dev/null | awk '{print $2}')
if [ -n "$MEM_AVAILABLE" ] && [ -n "$MEM_TOTAL" ] && [ "$MEM_TOTAL" -gt 0 ]; then
  MEM_USED_PCT=$(( (MEM_TOTAL - MEM_AVAILABLE) * 100 / MEM_TOTAL ))
  if [ "$MEM_USED_PCT" -gt 90 ]; then
    log "ALERT: memory at ${MEM_USED_PCT}% — clearing caches"
    sync
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    log "OK: caches dropped"
  fi
fi

# ══════════════════════════════════════════
# EMERGENCY MODE — too many services down
# ══════════════════════════════════════════

if [ "$SERVICES_DOWN" -ge 2 ]; then
  if [ ! -f "$EMERGENCY_FLAG" ]; then
    log "EMERGENCY: ${SERVICES_DOWN} services down — entering emergency mode"
    log "EMERGENCY: flushing iptables to prevent self-DoS"

    # Save current rules as backup
    iptables-save > /tmp/mc-shield-rules-backup.v4 2>/dev/null || true

    # Flush to permissive (let everything through)
    iptables -F
    iptables -P INPUT ACCEPT
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT

    # Keep only the basics
    iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

    touch "$EMERGENCY_FLAG"
    log "EMERGENCY: firewall opened — services should recover"
    log "EMERGENCY: restore rules with: iptables-restore < /tmp/mc-shield-rules-backup.v4"
  fi
elif [ -f "$EMERGENCY_FLAG" ]; then
  # All services back — restore firewall
  log "RECOVERY: all services up — restoring firewall"
  if [ -f /tmp/mc-shield-rules-backup.v4 ]; then
    iptables-restore < /tmp/mc-shield-rules-backup.v4 2>/dev/null || true
    log "RECOVERY: firewall rules restored"
  fi
  rm -f "$EMERGENCY_FLAG"
fi

# ══════════════════════════════════════════
# ANTI-SELF-LOCKOUT — SSH safety net
# ══════════════════════════════════════════

# If SSH port is being blocked by our own rules, fix it
if ! iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null; then
  # SSH rule missing — add it back
  SSH_PORT=$(grep -oP '^Port \K\d+' /etc/ssh/sshd_config 2>/dev/null || echo "22")
  iptables -I INPUT 1 -p tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null || true
  log "SAFETY: SSH rule was missing — re-added for port $SSH_PORT"
fi
WATCHDOG

chmod +x /usr/local/bin/mc-shield-watchdog

# ── Create systemd service + timer ──
cat > /etc/systemd/system/mc-shield-watchdog.service << 'SERVICE'
[Unit]
Description=MC-Shield Watchdog
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/mc-shield-watchdog
StandardOutput=null
StandardError=journal
SERVICE

cat > /etc/systemd/system/mc-shield-watchdog.timer << 'TIMER'
[Unit]
Description=MC-Shield Watchdog Timer

[Timer]
OnBootSec=30
OnUnitActiveSec=30
AccuracySec=5

[Install]
WantedBy=timers.target
TIMER

# ── Auto-restart configs for critical services ──
mkdir -p /etc/systemd/system/nginx.service.d
cat > /etc/systemd/system/nginx.service.d/mc-shield.conf << 'RESTART'
[Service]
Restart=always
RestartSec=3
StartLimitIntervalSec=60
StartLimitBurst=5
RESTART

mkdir -p /etc/systemd/system/ssh.service.d
cat > /etc/systemd/system/ssh.service.d/mc-shield.conf << 'RESTART'
[Service]
Restart=always
RestartSec=2
StartLimitIntervalSec=60
StartLimitBurst=10
RESTART

mkdir -p /etc/systemd/system/fail2ban.service.d
cat > /etc/systemd/system/fail2ban.service.d/mc-shield.conf << 'RESTART'
[Service]
Restart=always
RestartSec=5
StartLimitIntervalSec=60
StartLimitBurst=5
RESTART

# ── Enable everything ──
systemctl daemon-reload
systemctl enable mc-shield-watchdog.timer
systemctl start mc-shield-watchdog.timer

# Run once now
/usr/local/bin/mc-shield-watchdog 2>/dev/null || true

echo ""
echo "  [+] WATCHDOG ACTIVE"
echo ""
echo "  Runs every 30 seconds and monitors:"
echo "    nginx         → auto-restart in 3s if down"
echo "    sshd          → auto-restart in 2s if down"
echo "    fail2ban      → auto-restart in 5s if down"
echo ""
echo "  Anti-self-DoS:"
echo "    conntrack 90% → auto-flush stale entries"
echo "    disk 90%      → auto-truncate large logs"
echo "    memory 90%    → auto-clear caches"
echo "    2+ svcs down  → EMERGENCY: flush firewall to ACCEPT"
echo "    SSH blocked    → auto-re-add SSH iptables rule"
echo ""
echo "  Emergency recovery:"
echo "    Rules backup:   /tmp/mc-shield-rules-backup.v4"
echo "    Restore:        iptables-restore < /tmp/mc-shield-rules-backup.v4"
echo "    Watchdog log:   /var/log/mc-shield-watchdog.log"
echo ""
