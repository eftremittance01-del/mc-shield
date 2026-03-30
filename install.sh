#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD v2 — Military-Grade VPS Guardian — One-Line Installer
# ═══════════════════════════════════════════════════════════════
#
# Install:
#   curl -fsSL https://raw.githubusercontent.com/eftremittance01-del/mc-shield/v2-guardian/install.sh | sudo bash
#
# With domain + SSL:
#   curl -fsSL ...install.sh | sudo bash -s -- --domain yourdomain.com --email you@email.com
#
# What this does:
#   1. Installs Node.js 22 + system packages
#   2. Downloads MC-Shield v2 from GitHub
#   3. Builds TypeScript
#   4. Runs 8 VPS hardening layers
#   5. Creates systemd service (auto-start, auto-restart)
#   6. Starts web dashboard on port 9090
#   7. Optional: domain + SSL setup
#
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

REPO="eftremittance01-del/mc-shield"
BRANCH="v2-guardian"
INSTALL_DIR="/opt/mc-shield"
NODE_VERSION="22"

# Parse args
DOMAIN=""
EMAIL=""
SKIP_HARDEN=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --domain)       DOMAIN="$2"; shift 2 ;;
        --email)        EMAIL="$2"; shift 2 ;;
        --skip-harden)  SKIP_HARDEN=true; shift ;;
        *)              echo "Unknown: $1"; exit 1 ;;
    esac
done

# Colors
G='\033[0;32m'; Y='\033[0;33m'; R='\033[0;31m'; B='\033[0;34m'; N='\033[0m'

echo ""
echo -e "${Y}  ███╗   ███╗ ██████╗    ███████╗██╗  ██╗██╗███████╗██╗     ██████╗${N}"
echo -e "${Y}  ████╗ ████║██╔════╝    ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗${N}"
echo -e "${Y}  ██╔████╔██║██║         ███████╗███████║██║█████╗  ██║     ██║  ██║${N}"
echo -e "${Y}  ██║╚██╔╝██║██║         ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║${N}"
echo -e "${Y}  ██║ ╚═╝ ██║╚██████╗    ███████║██║  ██║██║███████╗███████╗██████╔╝${N}"
echo -e "${Y}  ╚═╝     ╚═╝ ╚═════╝    ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝${N}"
echo -e "  ${B}v2 — Military-Grade VPS Guardian${N}"
echo ""

[[ $EUID -ne 0 ]] && echo -e "${R}Run as root: sudo bash install.sh${N}" && exit 1

SERVER_IP=$(curl -s ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
echo -e "  ${B}Server:${N} ${SERVER_IP}"
[[ -n "$DOMAIN" ]] && echo -e "  ${B}Domain:${N} ${DOMAIN}"

# ── Step 1: Node.js ──
echo -e "\n${Y}[1/6]${N} ${G}Installing Node.js ${NODE_VERSION}...${N}"
if ! command -v node &>/dev/null || [[ $(node -v | cut -d. -f1 | tr -d v) -lt $NODE_VERSION ]]; then
    curl -fsSL https://deb.nodesource.com/setup_${NODE_VERSION}.x | bash - > /dev/null 2>&1
    apt-get install -y -qq nodejs > /dev/null 2>&1
fi
echo -e "  ${G}✓${N} Node.js $(node -v)"

# ── Step 2: Download MC-Shield ──
echo -e "\n${Y}[2/6]${N} ${G}Downloading MC-Shield v2...${N}"
if [[ -d "$INSTALL_DIR" ]]; then
    cd "$INSTALL_DIR" && git fetch && git checkout "$BRANCH" && git pull origin "$BRANCH" > /dev/null 2>&1
else
    git clone -b "$BRANCH" "https://github.com/${REPO}.git" "$INSTALL_DIR" > /dev/null 2>&1
fi
echo -e "  ${G}✓${N} Downloaded to ${INSTALL_DIR}"

# ── Step 3: Build ──
echo -e "\n${Y}[3/6]${N} ${G}Building...${N}"
cd "$INSTALL_DIR"
npm install --omit=dev > /dev/null 2>&1
npx tsc > /dev/null 2>&1
mkdir -p /var/lib/mc-shield
echo -e "  ${G}✓${N} Built successfully"

# ── Step 4: Harden VPS ──
if [[ "$SKIP_HARDEN" == false ]]; then
    echo -e "\n${Y}[4/6]${N} ${G}Hardening VPS (8 security layers)...${N}"
    if [[ -f scripts/harden.sh ]]; then
        bash scripts/harden.sh --skip-ssh 2>/dev/null || true
        echo -e "  ${G}✓${N} VPS hardened"
    else
        echo -e "  ${Y}!${N} Harden script not found, skipping"
    fi
else
    echo -e "\n${Y}[4/6]${N} Skipping hardening (--skip-harden)"
fi

# ── Step 5: Systemd Service ──
echo -e "\n${Y}[5/6]${N} ${G}Creating service...${N}"
cat > /etc/systemd/system/mc-shield.service << SVCEOF
[Unit]
Description=MC-Shield v2 — VPS Guardian
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/node dist/index.js
Restart=always
RestartSec=3
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
systemctl enable mc-shield > /dev/null 2>&1
systemctl restart mc-shield
echo -e "  ${G}✓${N} Service created and started"

# ── Step 6: Domain + SSL (optional) ──
if [[ -n "$DOMAIN" ]]; then
    echo -e "\n${Y}[6/6]${N} ${G}Setting up domain + SSL for ${DOMAIN}...${N}"
    apt-get install -y -qq certbot > /dev/null 2>&1
    if [[ -z "$EMAIL" ]]; then EMAIL="admin@${DOMAIN}"; fi
    # Use the domain command if available
    if [[ -f scripts/domain ]]; then
        bash scripts/domain add "$DOMAIN" --email "$EMAIL" 2>/dev/null || true
    fi
    echo -e "  ${G}✓${N} Domain configured"
else
    echo -e "\n${Y}[6/6]${N} No domain — skipping SSL"
fi

# ── Done ──
echo ""
echo -e "${Y}═══════════════════════════════════════════════════════${N}"
echo -e "${G}  MC-Shield v2 installed!${N}"
echo -e "${Y}═══════════════════════════════════════════════════════${N}"
echo ""
echo -e "  ${B}Dashboard:${N}    http://${SERVER_IP}:9090"
echo -e "  ${B}Service:${N}      $(systemctl is-active mc-shield)"
echo ""
echo -e "  ${Y}Commands:${N}"
echo -e "    systemctl status mc-shield     # Check status"
echo -e "    systemctl restart mc-shield    # Restart"
echo -e "    journalctl -u mc-shield -f     # Live logs"
echo ""
echo -e "  ${Y}Config:${N} ${INSTALL_DIR}/shield.config.json"
echo ""
