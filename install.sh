#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — One-Line Installer
# ═══════════════════════════════════════════════════════════════
#
# Install from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/YOUR_USERNAME/mc-shield/main/install.sh | sudo bash
#
# Or with options:
#   curl -fsSL https://...install.sh | sudo bash -s -- \
#     --domain mysite.com \
#     --mc-port 25565 \
#     --whitelist "1.2.3.4,5.6.7.8" \
#     --email you@email.com
#
# What this does:
#   1. Installs Node.js 22 (if missing)
#   2. Downloads MC-Shield from GitHub
#   3. Builds the TypeScript proxy
#   4. Runs ALL 7 hardening layers
#   5. Installs MC-Shield proxy as systemd service
#   6. Installs the 'domain' command
#   7. Adds your first domain (if specified)
#   8. Everything starts automatically on boot
#
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

# ── Config ──
REPO="${MC_SHIELD_REPO:-eftremittance01-del/mc-shield}"
BRANCH="${MC_SHIELD_BRANCH:-main}"
INSTALL_DIR="/opt/mc-shield"
NODE_VERSION="22"

# Parse args
DOMAIN=""
MC_PORT="25565"
WHITELIST=""
CERTS_EMAIL=""
SKIP_HARDEN=false
SKIP_SSH=false

while [[ $# -gt 0 ]]; do
  case $1 in
    --domain)     DOMAIN="$2"; shift 2 ;;
    --mc-port)    MC_PORT="$2"; shift 2 ;;
    --whitelist)  WHITELIST="$2"; shift 2 ;;
    --email)      CERTS_EMAIL="$2"; shift 2 ;;
    --skip-harden) SKIP_HARDEN=true; shift ;;
    --skip-ssh)   SKIP_SSH=true; shift ;;
    --repo)       REPO="$2"; shift 2 ;;
    --branch)     BRANCH="$2"; shift 2 ;;
    *)            echo "Unknown: $1"; exit 1 ;;
  esac
done

echo ""
echo "  ███╗   ███╗ ██████╗    ███████╗██╗  ██╗██╗███████╗██╗     ██████╗ "
echo "  ████╗ ████║██╔════╝    ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗"
echo "  ██╔████╔╝██║  ███╗    ███████╗███████║██║█████╗  ██║     ██║  ██║"
echo "  ██║╚██╔╝██║██║   ██║    ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║"
echo "  ██║ ╚═╝ ██║╚██████╔╝    ███████║██║  ██║██║███████╗███████╗██████╔╝"
echo "  ╚═╝     ╚═╝ ╚═════╝     ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝ "
echo ""
echo "  One-Line Installer"
echo ""

# Check root
if [ "$EUID" -ne 0 ]; then
  echo "  [!] Run as root: curl ... | sudo bash"
  exit 1
fi

SERVER_IP=$(hostname -I | awk '{print $1}')
echo "  Server IP:   $SERVER_IP"
echo "  Domain:      ${DOMAIN:-none (add later with 'domain add')}"
echo "  MC Port:     $MC_PORT"
echo "  Whitelist:   ${WHITELIST:-auto (server IP)}"
echo "  Repository:  github.com/$REPO @ $BRANCH"
echo ""

# ══════════════════════════════════════════
# STEP 1: Install Node.js (if missing)
# ══════════════════════════════════════════

echo "  [1/7] Checking Node.js..."

if command -v node &> /dev/null; then
  NODE_CURRENT=$(node -v | tr -d 'v' | cut -d. -f1)
  if [ "$NODE_CURRENT" -ge "$NODE_VERSION" ]; then
    echo "  [+] Node.js $(node -v) found"
  else
    echo "  [*] Node.js $NODE_CURRENT too old, installing $NODE_VERSION..."
    curl -fsSL https://deb.nodesource.com/setup_${NODE_VERSION}.x | bash - > /dev/null 2>&1
    apt-get install -y -qq nodejs
  fi
else
  echo "  [*] Installing Node.js $NODE_VERSION..."
  apt-get update -qq
  apt-get install -y -qq curl
  curl -fsSL https://deb.nodesource.com/setup_${NODE_VERSION}.x | bash - > /dev/null 2>&1
  apt-get install -y -qq nodejs
fi

echo "  [+] Node $(node -v), npm $(npm -v)"

# ══════════════════════════════════════════
# STEP 2: Install git + download MC-Shield
# ══════════════════════════════════════════

echo "  [2/7] Downloading MC-Shield..."

apt-get install -y -qq git > /dev/null 2>&1

if [ -d "$INSTALL_DIR" ]; then
  echo "  [*] Updating existing installation..."
  cd "$INSTALL_DIR"
  git pull origin "$BRANCH" 2>/dev/null || true
else
  git clone --depth 1 --branch "$BRANCH" "https://github.com/${REPO}.git" "$INSTALL_DIR"
  cd "$INSTALL_DIR"
fi

echo "  [+] MC-Shield downloaded to $INSTALL_DIR"

# ══════════════════════════════════════════
# STEP 3: Build TypeScript proxy
# ══════════════════════════════════════════

echo "  [3/7] Building MC-Shield proxy..."

npm install --production=false 2>/dev/null | tail -1
npx tsc 2>/dev/null

echo "  [+] Build complete"

# ══════════════════════════════════════════
# STEP 4: Update config
# ══════════════════════════════════════════

echo "  [4/7] Configuring..."

# Update shield.config.json with user settings
if [ -f shield.config.json ]; then
  # Use node to update JSON properly
  node -e "
    const fs = require('fs');
    const config = JSON.parse(fs.readFileSync('shield.config.json', 'utf-8'));
    config.proxyPort = ${MC_PORT};
    if ('${WHITELIST}') {
      config.whitelistedIps = ['127.0.0.1', '${SERVER_IP}', ...'${WHITELIST}'.split(',').filter(Boolean)];
    } else {
      config.whitelistedIps = ['127.0.0.1', '${SERVER_IP}'];
    }
    fs.writeFileSync('shield.config.json', JSON.stringify(config, null, 2));
  "
fi

echo "  [+] Config updated (server IP $SERVER_IP whitelisted)"

# ══════════════════════════════════════════
# STEP 5: Run VPS hardening
# ══════════════════════════════════════════

if ! $SKIP_HARDEN; then
  echo "  [5/7] Hardening VPS (7 security layers)..."

  export MC_PORT WHITELIST CERTS_EMAIL

  if $SKIP_SSH; then
    bash scripts/harden.sh --skip-ssh
  else
    bash scripts/harden.sh
  fi
else
  echo "  [5/7] Skipping VPS hardening (--skip-harden)"

  # Still install domain manager even if skipping hardening
  cp scripts/domain /usr/local/bin/domain
  chmod +x /usr/local/bin/domain
  mkdir -p /etc/mc-shield/domains
  touch /etc/mc-shield/domains.conf
fi

# ══════════════════════════════════════════
# STEP 6: Install MC-Shield as systemd service
# ══════════════════════════════════════════

echo "  [6/7] Installing MC-Shield service..."

cat > /etc/systemd/system/mc-shield.service << SERVICE
[Unit]
Description=MC-Shield — Minecraft DDoS Protection + Adaptive Defense
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=$(which node) dist/index.js
Restart=always
RestartSec=3
StartLimitIntervalSec=60
StartLimitBurst=10

# Resource limits
LimitNOFILE=1048576
LimitNPROC=65535

# Environment
Environment=NODE_ENV=production
Environment=MC_PORT=${MC_PORT}

# Security
NoNewPrivileges=false
ProtectSystem=false

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=mc-shield

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable mc-shield
systemctl start mc-shield

echo "  [+] MC-Shield service installed and running"

# ══════════════════════════════════════════
# STEP 7: Add domain (if specified)
# ══════════════════════════════════════════

if [ -n "$DOMAIN" ]; then
  echo "  [7/7] Adding domain ${DOMAIN}..."
  export CERTS_EMAIL
  domain add "$DOMAIN"
else
  echo "  [7/7] No domain specified (add later: domain add your-site.com)"
fi

# ══════════════════════════════════════════
# DONE
# ══════════════════════════════════════════

echo ""
echo "  ════════════════════════════════════════════════════════"
echo "  MC-SHIELD INSTALLED SUCCESSFULLY"
echo "  ════════════════════════════════════════════════════════"
echo ""
echo "  Server IP:     $SERVER_IP"
echo "  MC Proxy:      :${MC_PORT} → :25566"
echo "  Dashboard:     http://127.0.0.1:8080"
echo "  Install dir:   $INSTALL_DIR"
echo ""
echo "  Services:"
echo "    systemctl status mc-shield     # Proxy status"
echo "    journalctl -u mc-shield -f     # Live logs"
echo "    systemctl restart mc-shield    # Restart proxy"
echo ""
echo "  Domains (run anytime via SSH):"
echo "    domain add mysite.com                   # Static site + SSL"
echo "    domain add api.mysite.com proxy 3000    # Reverse proxy + SSL"
echo "    domain list                              # Show all domains"
echo "    domain status                            # SSL + health"
echo "    domain remove old.com                    # Remove"
echo ""
echo "  Your MC server should listen on port 25566"
echo "  Players connect to port ${MC_PORT}"
echo ""
if [ -z "$DOMAIN" ]; then
  echo "  Add your first domain:"
  echo "    domain add your-site.com"
  echo ""
fi
echo "  Everything survives reboots. Everything auto-restarts."
echo "  9 defense engines active. Rock solid."
echo ""
