#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 5: Intrusion Detection + File Integrity
# ═══════════════════════════════════════════════════════════════
#
# - AIDE: File integrity monitoring (detects if attacker modifies binaries)
# - auditd: System call auditing (tracks who does what)
# - rkhunter: Rootkit detection
# - Automatic daily scans with email alerts
#
# Run: sudo bash 05-intrusion-detect.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Intrusion Detection         ║"
echo "╚══════════════════════════════════════════╝"

ALERT_EMAIL="${ALERT_EMAIL:-}"

# ── Install tools ──
echo "  [*] Installing AIDE, auditd, rkhunter..."
apt-get update -qq
apt-get install -y -qq aide auditd audispd-plugins rkhunter

# ══════════════════════════════════════════
# AIDE — File Integrity Monitoring
# ══════════════════════════════════════════

echo "  [*] Configuring AIDE..."

cat > /etc/aide/aide.conf.d/99-mc-shield << 'AIDE'
# MC-Shield AIDE rules — monitor critical files for tampering

# Critical binaries
/usr/bin Full
/usr/sbin Full
/bin Full
/sbin Full

# SSH config
/etc/ssh Full

# System configs
/etc/passwd Full
/etc/shadow Full
/etc/group Full
/etc/sudoers Full
/etc/crontab Full
/etc/cron.d Full

# Firewall rules
/etc/iptables Full

# Fail2ban
/etc/fail2ban Full

# MC-Shield itself
/opt/mc-shield Full

# Kernel modules (detect rootkits loading modules)
/lib/modules Full

# Ignore frequently changing files
!/var/log
!/var/cache
!/tmp
!/proc
!/sys
!/run
AIDE

# Initialize AIDE database
echo "  [*] Building initial AIDE database (this takes a minute)..."
aideinit 2>/dev/null || aide --init 2>/dev/null || true

if [ -f /var/lib/aide/aide.db.new ]; then
  cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
fi

# ══════════════════════════════════════════
# AUDITD — System Call Auditing
# ══════════════════════════════════════════

echo "  [*] Configuring auditd..."

cat > /etc/audit/rules.d/99-mc-shield.rules << 'AUDIT'
# MC-Shield Audit Rules

# Delete all existing rules first
-D

# Buffer size
-b 8192

# Failure mode (1=printk, 2=panic)
-f 1

# ── Monitor critical file changes ──
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /etc/sudoers.d/ -p wa -k identity

# ── SSH key tampering ──
-w /root/.ssh/ -p wa -k ssh_keys
-w /home/ -p wa -k ssh_keys

# ── Cron tampering (persistence mechanism) ──
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/cron.daily/ -p wa -k cron
-w /etc/cron.hourly/ -p wa -k cron

# ── Firewall changes ──
-w /etc/iptables/ -p wa -k firewall
-w /sbin/iptables -p x -k firewall

# ── Module loading (rootkit detection) ──
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules

# ── Suspicious network activity ──
-a always,exit -F arch=b64 -S socket -F a0=2 -k network
-a always,exit -F arch=b64 -S connect -k network

# ── Process injection ──
-a always,exit -F arch=b64 -S ptrace -k process_injection

# ── Privilege escalation ──
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k priv_escalation

# ── File deletion by non-root ──
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete

# ── MC-Shield config/binary changes ──
-w /opt/mc-shield/ -p wa -k mc_shield
-w /etc/fail2ban/ -p wa -k mc_shield

# Make rules immutable (requires reboot to change)
-e 2
AUDIT

# Restart auditd
systemctl enable auditd
systemctl restart auditd 2>/dev/null || service auditd restart 2>/dev/null || true

# ══════════════════════════════════════════
# RKHUNTER — Rootkit Detection
# ══════════════════════════════════════════

echo "  [*] Configuring rkhunter..."

# Update rkhunter database
rkhunter --update 2>/dev/null || true
rkhunter --propupd 2>/dev/null || true

# Configure rkhunter
sed -i 's/CRON_DAILY_RUN=""/CRON_DAILY_RUN="true"/' /etc/default/rkhunter 2>/dev/null || true
sed -i 's/CRON_DB_UPDATE=""/CRON_DB_UPDATE="true"/' /etc/default/rkhunter 2>/dev/null || true

# ══════════════════════════════════════════
# DAILY SCAN CRON
# ══════════════════════════════════════════

cat > /etc/cron.daily/mc-shield-scan << 'CRON'
#!/bin/bash
# MC-Shield Daily Security Scan

LOG="/var/log/mc-shield-scan.log"
echo "=== MC-Shield Security Scan $(date) ===" > "$LOG"

# AIDE check
echo "--- AIDE File Integrity ---" >> "$LOG"
aide --check 2>&1 >> "$LOG" || true

# rkhunter check
echo "--- Rootkit Scan ---" >> "$LOG"
rkhunter --check --skip-keypress --report-warnings-only 2>&1 >> "$LOG" || true

# Check for unauthorized SUID binaries
echo "--- SUID Binaries ---" >> "$LOG"
find / -perm -4000 -type f 2>/dev/null >> "$LOG"

# Check for world-writable files in critical dirs
echo "--- World-Writable Files ---" >> "$LOG"
find /etc /usr /bin /sbin -perm -o+w -type f 2>/dev/null >> "$LOG"

# Check listening ports
echo "--- Listening Ports ---" >> "$LOG"
ss -tlnp >> "$LOG"

# Check for unauthorized users with UID 0
echo "--- UID 0 Users ---" >> "$LOG"
awk -F: '$3 == 0 {print}' /etc/passwd >> "$LOG"

# Check failed SSH logins
echo "--- Failed SSH (last 24h) ---" >> "$LOG"
journalctl -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep -i "failed\|invalid" >> "$LOG" || true

# Check fail2ban status
echo "--- Fail2Ban Status ---" >> "$LOG"
fail2ban-client status 2>&1 >> "$LOG" || true

echo "=== Scan Complete ===" >> "$LOG"
CRON

chmod +x /etc/cron.daily/mc-shield-scan

echo ""
echo "  [+] Intrusion Detection Configured"
echo ""
echo "  Components:"
echo "    AIDE         — File integrity monitoring (detects tampered binaries)"
echo "    auditd       — System call auditing (tracks privilege escalation)"
echo "    rkhunter     — Daily rootkit scans"
echo "    Daily scan   — AIDE + rkhunter + SUID check + port audit"
echo ""
echo "  Commands:"
echo "    aide --check                    # Manual integrity check"
echo "    rkhunter --check                # Manual rootkit scan"
echo "    ausearch -k identity            # Who changed /etc/passwd?"
echo "    ausearch -k ssh_keys            # Who touched SSH keys?"
echo "    ausearch -k priv_escalation     # Privilege escalation events"
echo "    aureport --auth                 # Auth report"
echo "    cat /var/log/mc-shield-scan.log # Last daily scan"
echo ""
