#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Full VPS Hardening (Master Script)
# ═══════════════════════════════════════════════════════════════
#
# One command. 7 layers. Rock solid VPS.
# Website runs directly on 80/443. No backend port.
#
# Usage:
#   sudo bash harden.sh                    # Run all layers
#   sudo bash harden.sh --layer 2          # Run specific layer only
#   sudo bash harden.sh --skip-ssh         # Skip SSH changes
#   sudo bash harden.sh --dry-run          # Preview only
#
# ENV VARS:
#   SSH_PORT=22              SSH port
#   MC_PORT=25565            Minecraft proxy port
#   DOMAIN=example.com       Website domain
#   WEB_ROOT=/var/www/html   Website files
#   WHITELIST=1.2.3.4,5.6.7.8  Your IPs (NEVER rate limited)
#   KNOCK_SEQ=7000,8000,9000   Port knock sequence
#
# ANTI-SELF-DOS: Server IP auto-whitelisted. SSH always protected.
# Emergency mode if 2+ services crash. Watchdog auto-restarts.
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

LAYER=""
SKIP_SSH=false
DRY_RUN=false

while [[ $# -gt 0 ]]; do
  case $1 in
    --layer) LAYER="$2"; shift 2 ;;
    --skip-ssh) SKIP_SSH=true; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

echo ""
echo "  ██╗   ██╗ ██████╗    ███████╗██╗  ██╗██╗███████╗██╗     ██████╗ "
echo "  ███╗ ███║██╔════╝    ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗"
echo "  ██╔████╔╝██║         ███████╗███████║██║█████╗  ██║     ██║  ██║"
echo "  ██║╚██╔╝██║         ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║"
echo "  ██║ ╚═╝ ██║╚██████╗ ███████║██║  ██║██║███████╗███████╗██████╔╝"
echo "  ╚═╝     ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝ "
echo ""
echo "  Full VPS Hardening — 7 Defense Layers (Maximum)"
echo ""

if [ "$EUID" -ne 0 ]; then
  echo "  [!] Must run as root: sudo bash harden.sh"
  exit 1
fi

# ── Pre-flight ──
SERVER_IP=$(hostname -I | awk '{print $1}')
echo "  [*] Pre-flight checks..."
echo "      OS:         $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d '"')"
echo "      Kernel:     $(uname -r)"
echo "      Server IP:  $SERVER_IP (auto-whitelisted)"
echo "      SSH key:    $(test -f ~/.ssh/authorized_keys && echo 'FOUND' || echo 'NOT FOUND')"
echo "      Domain:     ${DOMAIN:-not set}"
echo "      Web root:   ${WEB_ROOT:-/var/www/html}"
echo "      MC port:    ${MC_PORT:-25565}"
echo ""

if [ ! -f ~/.ssh/authorized_keys ] && ! $DRY_RUN && ! $SKIP_SSH; then
  echo "  *** WARNING: No SSH key found ***"
  echo "  This script disables password login."
  echo "  Add your key first: ssh-copy-id user@$SERVER_IP"
  echo ""
  read -p "  Continue anyway? (y/N) " -n 1 -r
  echo
  [[ ! $REPLY =~ ^[Yy]$ ]] && exit 1
fi

run_layer() {
  local num=$1 name=$2 script=$3
  [ -n "$LAYER" ] && [ "$LAYER" != "$num" ] && return

  echo ""
  echo "  ════════════════════════════════════════"
  echo "  Layer $num: $name"
  echo "  ════════════════════════════════════════"

  if $DRY_RUN; then
    echo "  [DRY RUN] Would run: $script"
    return
  fi

  bash "$SCRIPT_DIR/$script"
}

run_layer 1 "Kernel Hardening"                 "01-kernel-harden.sh"
run_layer 2 "Firewall (iptables + ipset)"      "02-firewall.sh"

if ! $SKIP_SSH; then
  run_layer 3 "SSH Hardening + Port Knock"     "03-ssh-harden.sh"
else
  echo "  [*] Skipping Layer 3 (SSH) — --skip-ssh"
fi

run_layer 4 "Fail2Ban (all services)"          "04-fail2ban.sh"
run_layer 5 "Intrusion Detection (AIDE+audit)" "05-intrusion-detect.sh"
run_layer 6 "Nginx Website Shield (80/443)"    "06-nginx-harden.sh"
run_layer 7 "Watchdog + Anti-Self-DoS"         "07-watchdog.sh"
run_layer 8 "Military-Grade Hardening"         "08-military-harden.sh"

# ── Install domain manager as system command ──
if [ -z "$LAYER" ] || [ "$LAYER" = "9" ]; then
  echo ""
  echo "  ════════════════════════════════════════"
  echo "  Installing domain manager..."
  echo "  ════════════════════════════════════════"

  cp "$SCRIPT_DIR/domain" /usr/local/bin/domain
  chmod +x /usr/local/bin/domain
  mkdir -p /etc/mc-shield/domains
  touch /etc/mc-shield/domains.conf

  # Install certbot if missing
  if ! command -v certbot &> /dev/null && ! $DRY_RUN; then
    echo "  [*] Installing certbot..."
    apt-get update -qq && apt-get install -y -qq certbot python3-certbot-nginx
  fi

  # Setup auto-renewal
  if ! $DRY_RUN; then
    if ! crontab -l 2>/dev/null | grep -q "certbot renew"; then
      (crontab -l 2>/dev/null; echo "0 3 * * * certbot renew --quiet --deploy-hook 'systemctl reload nginx' >> /var/log/mc-shield-ssl-renew.log 2>&1") | crontab -
    fi
  fi

  echo "  [+] 'domain' command installed system-wide"
  echo "  [+] SSL auto-renewal: daily 3am"
fi

echo ""
echo "  ════════════════════════════════════════════════════════════"
echo "  MC-SHIELD — VPS HARDENED (MAXIMUM PROTECTION)"
echo "  ════════════════════════════════════════════════════════════"
echo ""
echo "  ┌───────────────────────────────────────────────────────┐"
echo "  │  Layer 1: Kernel      SYN cookies, anti-spoof, tuned │"
echo "  │  Layer 2: Firewall    iptables + ipset, flood gates   │"
echo "  │  Layer 3: SSH         Key-only + port knocking        │"
echo "  │  Layer 4: Fail2Ban    Auto-ban + recidivist escalation│"
echo "  │  Layer 5: IDS         AIDE + auditd + rootkit scans   │"
echo "  │  Layer 6: Nginx       Rate limit + WAF + bot block    │"
echo "  │  Layer 7: Watchdog    Auto-restart + emergency mode   │"
echo "  ├───────────────────────────────────────────────────────┤"
echo "  │  + MC-Shield Proxy    MC protocol validation (TCP)    │"
echo "  │  + Report Shield      Anti-bot report flooding        │"
echo "  └───────────────────────────────────────────────────────┘"
echo ""
echo "    Internet"
echo "        │"
echo "    [L1] Kernel drops garbage at the NIC"
echo "        │"
echo "    [L2] iptables: rate limit + ipset blacklist + flood gates"
echo "        │"
echo "    [L4] Fail2Ban: auto-ban repeat offenders (escalating)"
echo "        │"
echo "    ┌────────────────────┬─────────────────────┐"
echo "    │ :25565 Minecraft   │ :80/:443 Website     │"
echo "    │ MC-Shield proxy    │ Nginx (direct serve) │"
echo "    │ Protocol validate  │ Rate limit + WAF     │"
echo "    │ Handshake parse    │ Bot block + headers   │"
echo "    │       ↓            │       ↓              │"
echo "    │ :25566 MC Server   │ /var/www/html        │"
echo "    └────────────────────┴─────────────────────┘"
echo "        │"
echo "    [L5] IDS: file integrity + audit trail + rootkit scan"
echo "    [L3] SSH: key-only, port knock, strong ciphers"
echo "    [L7] Watchdog: auto-restart, conntrack flush, emergency"
echo ""
echo "  Anti-self-DoS safeguards:"
echo "    - Server IP $SERVER_IP → ALWAYS whitelisted"
echo "    - SSH rule → auto-restored if missing"
echo "    - 2+ services down → emergency: flush all rules"
echo "    - conntrack > 90% → auto-flush stale entries"
echo "    - disk > 90% → auto-truncate logs"
echo "    - memory > 90% → auto-drop caches"
echo "    - Firewall backup → /tmp/mc-shield-rules-backup.v4"
echo ""
echo "  Deploy MC-Shield proxy:"
echo "    cd packages/mc-shield && npm install && npm run dev"
echo ""
echo "  Add domains (SSH in anytime and run):"
echo "    domain add mysite.com                    # Static site + SSL"
echo "    domain add api.mysite.com proxy 4000     # Reverse proxy + SSL"
echo "    domain add shop.mysite.com /var/www/shop  # Custom root + SSL"
echo "    domain list                               # Show all domains"
echo "    domain status                             # SSL + health check"
echo "    domain remove old-site.com                # Remove domain"
echo ""
echo "  Deploy MC-Shield proxy:"
echo "    cd packages/mc-shield && npm install && npm run start"
echo ""
echo "  Monitor:"
echo "    fail2ban-client status"
echo "    cat /var/log/mc-shield-watchdog.log"
echo "    cat /var/log/mc-shield-scan.log"
echo "    ausearch -k priv_escalation"
echo ""
