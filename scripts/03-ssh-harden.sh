#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 3: SSH Hardening + Port Knocking
# ═══════════════════════════════════════════════════════════════
#
# - Disables password auth (key-only)
# - Changes SSH port (optional)
# - Enables port knocking (must knock 3 ports in sequence to open SSH)
# - Restricts SSH ciphers to strong ones only
# - Auto-disconnects idle sessions
#
# Run: sudo bash 03-ssh-harden.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — SSH Hardening               ║"
echo "╚══════════════════════════════════════════╝"

SSH_PORT="${SSH_PORT:-22}"
KNOCK_SEQ="${KNOCK_SEQ:-7000,8000,9000}"  # 3-port knock sequence

# ── Backup original sshd_config ──
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%s)

# ── Write hardened SSH config ──
cat > /etc/ssh/sshd_config.d/99-mc-shield.conf << SSHCONF
# MC-Shield SSH Hardening
# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)

Port ${SSH_PORT}

# Authentication
PermitRootLogin prohibit-password
PasswordAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
MaxSessions 3
LoginGraceTime 30

# Disable unused auth methods
KerberosAuthentication no
GSSAPIAuthentication no
UsePAM yes

# Disable forwarding (reduce attack surface)
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no

# Strong ciphers only
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# Idle timeout (5 min)
ClientAliveInterval 60
ClientAliveCountMax 5

# Logging
LogLevel VERBOSE
SyslogFacility AUTH

# Misc hardening
PermitEmptyPasswords no
PermitUserEnvironment no
PrintMotd no
TCPKeepAlive no
Compression no
SSHCONF

echo "  [+] SSH hardened config written"

# ── Install knockd for port knocking ──
if ! command -v knockd &> /dev/null; then
  echo "  [*] Installing knockd..."
  apt-get update -qq && apt-get install -y -qq knockd
fi

# ── Configure port knocking ──
# Players/admins must knock ports in sequence to open SSH
IFS=',' read -ra KNOCK_PORTS <<< "$KNOCK_SEQ"
KNOCK_OPEN="${KNOCK_PORTS[0]},${KNOCK_PORTS[1]},${KNOCK_PORTS[2]}"

cat > /etc/knockd.conf << KNOCKCONF
# MC-Shield Port Knocking
# To connect: knock ${KNOCK_PORTS[0]} ${KNOCK_PORTS[1]} ${KNOCK_PORTS[2]} then SSH
#
# Example:   knock -v your-server ${KNOCK_PORTS[0]} ${KNOCK_PORTS[1]} ${KNOCK_PORTS[2]}
#            ssh user@your-server
#
# On Mac:    brew install knock
# On Linux:  apt install knockd
# On Windows: use knock.exe from zeroflux.org

[options]
    UseSyslog
    logfile = /var/log/knockd.log

[openSSH]
    sequence    = ${KNOCK_OPEN}
    seq_timeout = 10
    command     = /sbin/iptables -I INPUT -s %IP% -p tcp --dport ${SSH_PORT} -j ACCEPT
    tcpflags    = syn

[closeSSH]
    sequence    = ${KNOCK_PORTS[2]},${KNOCK_PORTS[1]},${KNOCK_PORTS[0]}
    seq_timeout = 10
    command     = /sbin/iptables -D INPUT -s %IP% -p tcp --dport ${SSH_PORT} -j ACCEPT
    tcpflags    = syn
KNOCKCONF

# Enable knockd
if [ -f /etc/default/knockd ]; then
  sed -i 's/START_KNOCKD=0/START_KNOCKD=1/' /etc/default/knockd
  # Auto-detect interface
  IFACE=$(ip route get 8.8.8.8 | awk '{print $5; exit}')
  sed -i "s/KNOCKD_OPTS=\".*\"/KNOCKD_OPTS=\"-i ${IFACE}\"/" /etc/default/knockd
fi

# ── Remove weak SSH host keys ──
echo "  [*] Removing weak SSH host keys..."
rm -f /etc/ssh/ssh_host_dsa_key* 2>/dev/null || true
rm -f /etc/ssh/ssh_host_ecdsa_key* 2>/dev/null || true

# Regenerate strong keys if missing
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
  ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" > /dev/null
fi

# ── Restart services ──
echo "  [*] Restarting sshd..."
systemctl restart sshd

echo "  [*] Starting knockd..."
systemctl enable knockd 2>/dev/null || true
systemctl restart knockd 2>/dev/null || true

echo ""
echo "  [+] SSH Hardening Complete"
echo ""
echo "  Changes:"
echo "    - Password auth:     DISABLED (key-only)"
echo "    - Root login:        key-only (no password)"
echo "    - Max auth tries:    3"
echo "    - Idle timeout:      5 minutes"
echo "    - Weak ciphers:      REMOVED"
echo "    - Agent/TCP fwd:     DISABLED"
echo "    - Weak host keys:    REMOVED"
echo ""
echo "  Port Knocking:"
echo "    Sequence: ${KNOCK_PORTS[0]} → ${KNOCK_PORTS[1]} → ${KNOCK_PORTS[2]}"
echo "    To connect:"
echo "      knock your-server ${KNOCK_PORTS[0]} ${KNOCK_PORTS[1]} ${KNOCK_PORTS[2]}"
echo "      ssh -p ${SSH_PORT} user@your-server"
echo ""
echo "  ⚠ IMPORTANT: Make sure you have your SSH key on the server"
echo "  ⚠ before logging out, or you'll be locked out!"
echo ""
