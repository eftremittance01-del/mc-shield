#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Validate Deployment (via Parrot VM)
# ═══════════════════════════════════════════════════════════════
#
# Uses YOUR Parrot Security VM to attack YOUR server and verify
# every defense layer is working. Run this AFTER deploying MC-Shield.
#
# Usage:
#   bash validate.sh <your-server-ip> [domain]
#
# Requires: Parrot VM API running at 64.225.59.84:4005
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

TARGET_IP="${1:-}"
TARGET_DOMAIN="${2:-}"
VM_API="http://64.225.59.84:4005"
VM_KEY="parrot-vm-key-2024"

if [ -z "$TARGET_IP" ]; then
  echo "Usage: bash validate.sh <your-server-ip> [your-domain.com]"
  exit 1
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass() { echo -e "  ${GREEN}[PASS]${NC} $1"; PASS=$((PASS+1)); }
fail() { echo -e "  ${RED}[FAIL]${NC} $1"; FAIL=$((FAIL+1)); }
warn() { echo -e "  ${YELLOW}[WARN]${NC} $1"; WARN=$((WARN+1)); }
info() { echo -e "  [....] $1"; }

vm_exec() {
  local cmd=$1
  local timeout=${2:-30000}
  curl -sf -X POST -H "x-api-key: $VM_KEY" -H "Content-Type: application/json" \
    -d "{\"command\": \"$cmd\", \"timeoutMs\": $timeout}" \
    "$VM_API/vm/exec" 2>/dev/null
}

vm_nmap() {
  curl -sf -X POST -H "x-api-key: $VM_KEY" -H "Content-Type: application/json" \
    -d "{\"target\": \"$1\", \"flags\": \"$2\", \"ports\": \"${3:-}\"}" \
    "$VM_API/vm/tools/nmap" 2>/dev/null
}

echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  MC-SHIELD — Security Validation         ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""
echo "  Target:    $TARGET_IP"
echo "  Domain:    ${TARGET_DOMAIN:-none}"
echo "  Attacker:  Parrot VM (64.225.59.84)"
echo ""

# ── Check VM is alive ──
info "Checking Parrot VM connectivity..."
VM_HEALTH=$(curl -sf "$VM_API/health" 2>/dev/null || echo "")
if [ -z "$VM_HEALTH" ]; then
  fail "Parrot VM not reachable at $VM_API"
  echo "  Start it: ssh root@64.225.59.84 'systemctl start mc-vm-service'"
  exit 1
fi
pass "Parrot VM online"
echo ""

# ══════════════════════════════════════════
# TEST 1: Port Exposure (nmap)
# ══════════════════════════════════════════

echo "  ── Test 1: Port Exposure ──"
info "Running nmap scan (top 1000 ports)..."

NMAP_RESULT=$(vm_nmap "$TARGET_IP" "-sV --top-ports 1000 -T4" "" 2>/dev/null)
NMAP_OUTPUT=$(echo "$NMAP_RESULT" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout',''))" 2>/dev/null || echo "")

if [ -n "$NMAP_OUTPUT" ]; then
  # Count open ports
  OPEN_PORTS=$(echo "$NMAP_OUTPUT" | grep -c "open" || echo "0")

  if [ "$OPEN_PORTS" -le 4 ]; then
    pass "Only $OPEN_PORTS ports open (expected: SSH, HTTP, HTTPS, MC)"
  else
    warn "$OPEN_PORTS ports open — expected max 4"
  fi

  # Check if server version is hidden
  if echo "$NMAP_OUTPUT" | grep -qi "nginx"; then
    fail "Nginx version exposed in nmap scan"
  else
    pass "Server version hidden from nmap"
  fi

  echo "$NMAP_OUTPUT" | grep "open" | while read -r line; do
    echo "    $line"
  done
else
  warn "nmap scan returned no output (VM may need starting)"
fi

echo ""

# ══════════════════════════════════════════
# TEST 2: Port Scan Detection (masscan)
# ══════════════════════════════════════════

echo "  ── Test 2: Port Scan Detection ──"
info "Running fast port scan (should get banned)..."

SCAN_RESULT=$(vm_exec "masscan $TARGET_IP -p1-100 --rate=100 2>&1 | head -20" 60000 2>/dev/null || echo "")

# Try connecting again — should be blocked now
sleep 2
BLOCKED_CHECK=$(vm_exec "curl -sf --max-time 3 http://$TARGET_IP 2>&1 || echo 'BLOCKED'" 10000 2>/dev/null || echo "")

if echo "$BLOCKED_CHECK" | grep -q "BLOCKED"; then
  pass "Port scanner was auto-banned by firewall"
else
  warn "Scanner may not have been banned (check iptables manually)"
fi

echo ""

# ══════════════════════════════════════════
# TEST 3: SSH Brute Force (hydra simulation)
# ══════════════════════════════════════════

echo "  ── Test 3: SSH Hardening ──"
info "Testing SSH for password auth..."

SSH_CHECK=$(vm_exec "ssh -o BatchMode=yes -o ConnectTimeout=5 -o PasswordAuthentication=yes test@$TARGET_IP exit 2>&1 || true" 15000 2>/dev/null)

if echo "$SSH_CHECK" | grep -qi "permission denied\|publickey"; then
  pass "SSH password auth disabled (key-only)"
elif echo "$SSH_CHECK" | grep -qi "connection refused\|timed out"; then
  pass "SSH port not directly accessible (port knocking active)"
else
  warn "SSH response unclear — verify manually"
fi

echo ""

# ══════════════════════════════════════════
# TEST 4: Web Application Attacks (if domain provided)
# ══════════════════════════════════════════

if [ -n "$TARGET_DOMAIN" ]; then
  echo "  ── Test 4: Web Application Security ──"

  # Test attack tool user-agent blocking
  info "Testing attack tool blocking (nikto user-agent)..."
  NIKTO_UA=$(vm_exec "curl -sf -o /dev/null -w '%{http_code}' -H 'User-Agent: Nikto/2.1.6' --max-time 5 http://$TARGET_DOMAIN 2>/dev/null || echo '000'" 10000 2>/dev/null)
  NIKTO_CODE=$(echo "$NIKTO_UA" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout','000').strip())" 2>/dev/null || echo "000")

  if [ "$NIKTO_CODE" = "000" ] || [ "$NIKTO_CODE" = "444" ] || [ "$NIKTO_CODE" = "403" ]; then
    pass "Nikto user-agent blocked (got $NIKTO_CODE)"
  else
    fail "Nikto user-agent NOT blocked (got $NIKTO_CODE)"
  fi

  # Test empty user-agent blocking
  info "Testing empty user-agent blocking..."
  EMPTY_UA=$(vm_exec "curl -sf -o /dev/null -w '%{http_code}' -H 'User-Agent: ' --max-time 5 http://$TARGET_DOMAIN 2>/dev/null || echo '000'" 10000 2>/dev/null)
  EMPTY_CODE=$(echo "$EMPTY_UA" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout','000').strip())" 2>/dev/null || echo "000")

  if [ "$EMPTY_CODE" = "000" ] || [ "$EMPTY_CODE" = "444" ] || [ "$EMPTY_CODE" = "403" ]; then
    pass "Empty user-agent blocked (got $EMPTY_CODE)"
  else
    fail "Empty user-agent NOT blocked (got $EMPTY_CODE)"
  fi

  # Test .env access
  info "Testing .env exposure..."
  ENV_CHECK=$(vm_exec "curl -sf -o /dev/null -w '%{http_code}' --max-time 5 http://$TARGET_DOMAIN/.env 2>/dev/null || echo '000'" 10000 2>/dev/null)
  ENV_CODE=$(echo "$ENV_CHECK" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout','000').strip())" 2>/dev/null || echo "000")

  if [ "$ENV_CODE" = "000" ] || [ "$ENV_CODE" = "444" ] || [ "$ENV_CODE" = "403" ] || [ "$ENV_CODE" = "404" ]; then
    pass ".env file blocked (got $ENV_CODE)"
  else
    fail ".env file accessible! (got $ENV_CODE)"
  fi

  # Test SQL injection in query string
  info "Testing SQL injection blocking..."
  SQLI_CHECK=$(vm_exec "curl -sf -o /dev/null -w '%{http_code}' --max-time 5 'http://$TARGET_DOMAIN/?id=1+UNION+SELECT+1,2,3' 2>/dev/null || echo '000'" 10000 2>/dev/null)
  SQLI_CODE=$(echo "$SQLI_CHECK" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout','000').strip())" 2>/dev/null || echo "000")

  if [ "$SQLI_CODE" = "000" ] || [ "$SQLI_CODE" = "444" ] || [ "$SQLI_CODE" = "403" ]; then
    pass "SQL injection blocked (got $SQLI_CODE)"
  else
    fail "SQL injection NOT blocked (got $SQLI_CODE)"
  fi

  # Test security headers
  info "Testing security headers..."
  HEADERS=$(vm_exec "curl -sI --max-time 5 http://$TARGET_DOMAIN 2>/dev/null" 10000 2>/dev/null)
  HEADERS_TEXT=$(echo "$HEADERS" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout',''))" 2>/dev/null || echo "")

  for header in "X-Frame-Options" "X-Content-Type-Options" "X-XSS-Protection" "Content-Security-Policy"; do
    if echo "$HEADERS_TEXT" | grep -qi "$header"; then
      pass "Header present: $header"
    else
      fail "Header MISSING: $header"
    fi
  done

  if echo "$HEADERS_TEXT" | grep -qi "server: nginx"; then
    fail "Server header exposes nginx"
  else
    pass "Server header hidden"
  fi

  echo ""

  # ── Test 5: Rate limiting ──
  echo "  ── Test 5: Rate Limiting ──"
  info "Sending 50 rapid requests..."

  RATE_RESULT=$(vm_exec "for i in \$(seq 1 50); do curl -sf -o /dev/null -w '%{http_code}\n' --max-time 2 http://$TARGET_DOMAIN 2>/dev/null; done | sort | uniq -c | sort -rn" 30000 2>/dev/null)
  RATE_TEXT=$(echo "$RATE_RESULT" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout',''))" 2>/dev/null || echo "")

  if echo "$RATE_TEXT" | grep -q "429"; then
    pass "Rate limiting active (429 responses detected)"
  else
    warn "No 429 responses — rate limit may be too generous or test too slow"
  fi

  echo ""
fi

# ══════════════════════════════════════════
# TEST 6: MC Protocol (if port 25565 open)
# ══════════════════════════════════════════

echo "  ── Test 6: Minecraft Proxy ──"
info "Testing MC port with garbage data..."

MC_GARBAGE=$(vm_exec "echo 'AAAAAAAAAA' | nc -w 3 $TARGET_IP 25565 2>&1 || echo 'REJECTED'" 10000 2>/dev/null)
MC_TEXT=$(echo "$MC_GARBAGE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('data',{}).get('stdout',''))" 2>/dev/null || echo "")

if echo "$MC_TEXT" | grep -qi "REJECTED\|refused\|reset\|timeout"; then
  pass "MC proxy rejects garbage data (invalid handshake)"
else
  warn "MC proxy response unclear — check manually"
fi

echo ""

# ══════════════════════════════════════════
# RESULTS
# ══════════════════════════════════════════

echo "  ════════════════════════════════════════════"
echo "  VALIDATION RESULTS"
echo "  ════════════════════════════════════════════"
echo ""
echo -e "  ${GREEN}PASS: $PASS${NC}  ${RED}FAIL: $FAIL${NC}  ${YELLOW}WARN: $WARN${NC}"
echo ""

if [ "$FAIL" -eq 0 ]; then
  echo -e "  ${GREEN}MC-SHIELD DEPLOYMENT VERIFIED${NC}"
else
  echo -e "  ${RED}$FAIL issue(s) found — review above${NC}"
fi

echo ""
echo "  For deeper testing, run from Parrot VM directly:"
echo "    nuclei -u https://$TARGET_DOMAIN -severity critical,high"
echo "    nikto -h $TARGET_DOMAIN"
echo "    gobuster dir -u https://$TARGET_DOMAIN -w /usr/share/seclists/Discovery/Web-Content/common.txt"
echo ""
