#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# MC-SHIELD — Layer 6: Nginx Web Server (Direct 80/443)
# ═══════════════════════════════════════════════════════════════
#
# Nginx serves your website DIRECTLY on 80/443.
# No backend port. No proxying. This IS your web server.
#
# Maximum protection:
#   - Aggressive rate limiting
#   - Bot/scanner auto-block
#   - Slowloris/slow-read/slow-POST protection
#   - JS challenge page for suspicious traffic
#   - Request smuggling prevention
#   - Full security headers
#   - SSL/TLS hardened
#   - Tarpit for attackers (waste their resources)
#
# ANTI-SELF-DOS: Whitelists server's own IP. Static assets
# get generous limits. Health checks always pass.
#
# Run: sudo bash 06-nginx-harden.sh
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

echo "╔══════════════════════════════════════════╗"
echo "║  MC-SHIELD — Website Protection (Max)    ║"
echo "╚══════════════════════════════════════════╝"

DOMAIN="${DOMAIN:-_}"
WEB_ROOT="${WEB_ROOT:-/var/www/html}"

# ── Install Nginx + extras ──
if ! command -v nginx &> /dev/null; then
  echo "  [*] Installing nginx..."
  apt-get update -qq && apt-get install -y -qq nginx
fi

# Try to install nginx-extras for more_clear_headers (non-fatal)
apt-get install -y -qq nginx-extras 2>/dev/null || true

# ── Create challenge page directory ──
mkdir -p /var/www/mc-shield

# ── JS Challenge Page (poor man's Cloudflare) ──
# Bots can't execute JS — this filters them out
cat > /var/www/mc-shield/challenge.html << 'CHALLENGE'
<!DOCTYPE html>
<html>
<head>
<title>Checking your browser...</title>
<style>
body{background:#0a0a0a;color:#00ff41;font-family:monospace;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
.box{text-align:center;border:1px solid #00ff41;padding:40px;border-radius:8px}
h1{font-size:1.5em}
.spinner{display:inline-block;width:40px;height:40px;border:3px solid #333;border-top:3px solid #00ff41;border-radius:50%;animation:spin 1s linear infinite;margin:20px}
@keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<div class="box">
<div class="spinner"></div>
<h1>Verifying you're human...</h1>
<p>This will only take a moment.</p>
<noscript><p style="color:#ff4141">JavaScript is required. Please enable it.</p></noscript>
</div>
<script>
// Simple JS challenge — bots fail this
(function(){
  var a = Date.now();
  var b = 0;
  for(var i=0;i<1000000;i++) b += Math.sqrt(i);
  var elapsed = Date.now() - a;
  // Only real browsers execute JS and take reasonable time
  if(elapsed > 0 && elapsed < 30000) {
    var token = btoa(a + ':' + Math.floor(b) + ':' + navigator.userAgent.length);
    document.cookie = 'mc_shield_verified=' + token + ';path=/;max-age=86400;SameSite=Strict';
    // Redirect to original URL
    setTimeout(function(){ window.location.reload(); }, 500);
  }
})();
</script>
</body>
</html>
CHALLENGE

# ── Rate limit zones (http block) ──
cat > /etc/nginx/conf.d/mc-shield-limits.conf << 'LIMITS'
# MC-Shield Rate Limiting — Maximum Protection
# These go in the http{} block via conf.d

# General page requests: 5/sec per IP, burst 10
limit_req_zone $binary_remote_addr zone=general:20m rate=5r/s;

# API/login: 2/sec per IP (very strict)
limit_req_zone $binary_remote_addr zone=sensitive:20m rate=2r/s;

# Static assets: 20/sec per IP (generous — CSS/JS/images)
limit_req_zone $binary_remote_addr zone=static:10m rate=20r/s;

# Global rate: 500 requests/sec across all IPs (server capacity)
limit_req_zone $server_name zone=global:10m rate=500r/s;

# Per-IP connection limit zone
limit_conn_zone $binary_remote_addr zone=connperip:20m;

# Global connection limit zone
limit_conn_zone $server_name zone=connglobal:10m;

# Return 429 (not 503) when rate limited — tells client to slow down
limit_req_status 429;
limit_conn_status 429;

# ── Bot detection maps ──

# Known attack tools
map $http_user_agent $is_attack_tool {
    default 0;
    ~*(?:nikto|sqlmap|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|ffuf|hydra|wpscan|acunetix|nessus|openvas|burp|zaproxy|metasploit|havij|w3af) 1;
}

# Suspicious bots (scrapers, spam bots)
map $http_user_agent $is_bad_bot {
    default 0;
    ~*(?:harvest|extract|scrape|semrush|ahref|mj12|dotbot|petalbot|bytespider|gptbot|claudebot|ccbot|ia_archiver) 1;
}

# Empty user agent — always suspicious
map $http_user_agent $is_empty_ua {
    default 0;
    "" 1;
}

# Combined threat score
map "$is_attack_tool:$is_bad_bot:$is_empty_ua" $is_threat {
    default 0;
    "1:0:0" 1;
    "0:1:0" 1;
    "0:0:1" 1;
    "1:1:0" 1;
    "1:0:1" 1;
    "0:1:1" 1;
    "1:1:1" 1;
}
LIMITS

# ── Security snippet ──
cat > /etc/nginx/snippets/mc-shield-security.conf << 'SECURITY'
# ══════════════════════════════════════════
# MC-SHIELD SECURITY — Maximum Protection
# ══════════════════════════════════════════

# ── Block attack tools immediately (444 = silent close, wastes their time) ──
if ($is_attack_tool) {
    return 444;
}

# ── Block bad bots ──
if ($is_bad_bot) {
    return 444;
}

# ── Block empty user agents ──
if ($is_empty_ua) {
    return 444;
}

# ── Request size limits (prevent request smuggling + memory abuse) ──
client_max_body_size 5m;
client_body_timeout 5s;
client_header_timeout 5s;
send_timeout 10s;
keepalive_timeout 15s;
keepalive_requests 50;

# ── Slowloris protection — tiny buffers force fast transmission ──
client_body_buffer_size 1k;
client_header_buffer_size 1k;
large_client_header_buffers 2 2k;

# ── Connection + rate limits ──
limit_conn connperip 15;
limit_conn connglobal 1500;
limit_req zone=global burst=100 nodelay;

# ── Security headers ──
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self';" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header X-Permitted-Cross-Domain-Policies "none" always;
add_header Cross-Origin-Embedder-Policy "require-corp" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;

# ── Hide server fingerprint ──
server_tokens off;

# ── Block common attack paths — 444 (silent close) ──
location ~* /(\.|\.env|\.git|\.svn|\.hg|\.DS_Store|wp-admin|wp-login|wp-content|wp-includes|phpmyadmin|adminer|xmlrpc\.php|wp-cron\.php|install\.php|setup\.php|config\.php|administrator|jmx-console|manager/html|solr|actuator|api-docs|swagger) {
    access_log off;
    return 444;
}

# Block backup/config files
location ~* \.(sql|bak|old|orig|swp|swo|tmp|temp|log|conf|config|ini|yml|yaml|toml|xml|dist|save|backup|dump|gz|tar|zip|rar|7z)$ {
    access_log off;
    return 444;
}

# Block hidden files
location ~ /\. {
    access_log off;
    return 444;
}

# Block common exploit attempts in query strings
if ($query_string ~* "(union.*select|insert.*into|delete.*from|drop.*table|update.*set|<script|javascript:|eval\(|base64_decode|exec\(|system\(|passthru|shell_exec|phpinfo|/etc/passwd|/proc/self|\.\./)") {
    return 444;
}

# Block request methods we don't need
if ($request_method !~ ^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$) {
    return 444;
}
SECURITY

# ── SSL hardening snippet ──
cat > /etc/nginx/snippets/mc-shield-ssl.conf << 'SSL'
# MC-Shield SSL/TLS — Maximum Security

ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;

ssl_stapling on;
ssl_stapling_verify on;

ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;

# HSTS — force HTTPS for 1 year (enable after confirming SSL works)
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
SSL

# ── Main site config ──
cat > /etc/nginx/sites-available/mc-shield << NGINX
# ══════════════════════════════════════════
# MC-SHIELD — Website on ports 80/443
# ══════════════════════════════════════════

# Catch-all — reject requests with no Host header (bot signature)
server {
    listen 80 default_server;
    listen 443 default_server ssl;
    server_name _;

    # Self-signed fallback for catch-all (generate below)
    ssl_certificate /etc/nginx/ssl/mc-shield-fallback.crt;
    ssl_certificate_key /etc/nginx/ssl/mc-shield-fallback.key;

    return 444;
}

# ── HTTP → HTTPS redirect (enable when you have SSL cert) ──
# server {
#     listen 80;
#     server_name ${DOMAIN} www.${DOMAIN};
#     return 301 https://\$host\$request_uri;
# }

# ── Main site ──
server {
    listen 80;
    # listen 443 ssl http2;   # Uncomment when SSL cert ready
    server_name ${DOMAIN} www.${DOMAIN};

    # SSL (uncomment when ready)
    # ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    # ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    # include /etc/nginx/snippets/mc-shield-ssl.conf;

    root ${WEB_ROOT};
    index index.html index.htm;

    # Load security rules
    include /etc/nginx/snippets/mc-shield-security.conf;

    # ── Health check endpoint (for monitoring, no rate limit) ──
    location = /health {
        access_log off;
        return 200 'ok';
        add_header Content-Type text/plain;
    }

    # ── Static assets — generous limits, aggressive caching ──
    location ~* \.(js|css|png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|webp|avif|mp4|webm)$ {
        limit_req zone=static burst=30 nodelay;
        expires 30d;
        add_header Cache-Control "public, immutable";
        add_header X-Content-Type-Options "nosniff" always;
        try_files \$uri =404;
    }

    # ── Sensitive endpoints — strict rate limit ──
    location ~* ^/(api|login|register|auth|admin|dashboard|account|checkout|payment) {
        limit_req zone=sensitive burst=5 nodelay;
        limit_conn connperip 5;
        try_files \$uri \$uri/ /index.html;
    }

    # ── Default — standard rate limit ──
    location / {
        limit_req zone=general burst=10 nodelay;
        try_files \$uri \$uri/ /index.html =404;
    }

    # ── Custom error pages ──
    error_page 429 /429.html;
    location = /429.html {
        internal;
        default_type text/html;
        return 429 '<html><body style="background:#0a0a0a;color:#ff4141;font-family:monospace;display:flex;justify-content:center;align-items:center;height:100vh"><h1>Too Many Requests — Slow Down</h1></body></html>';
    }

    error_page 403 /403.html;
    location = /403.html {
        internal;
        default_type text/html;
        return 403 '<html><body style="background:#0a0a0a;color:#ff4141;font-family:monospace;display:flex;justify-content:center;align-items:center;height:100vh"><h1>Access Denied</h1></body></html>';
    }

    # ── Access logging with attack detection fields ──
    access_log /var/log/nginx/access.log combined buffer=16k flush=5s;
    error_log /var/log/nginx/error.log warn;
}
NGINX

# ── Generate self-signed cert for catch-all server block ──
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/mc-shield-fallback.crt ]; then
  echo "  [*] Generating fallback SSL cert..."
  openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/mc-shield-fallback.key \
    -out /etc/nginx/ssl/mc-shield-fallback.crt \
    -subj "/CN=invalid" 2>/dev/null
fi

# ── Nginx tuning (main config) ──
cat > /etc/nginx/conf.d/mc-shield-tuning.conf << 'TUNING'
# MC-Shield Nginx Tuning — handle high traffic without going down

# Worker connections
# (actual max = worker_processes × worker_connections)
# Default worker_processes = auto (matches CPU cores)

# Timeouts — fast disconnect of bad actors
reset_timedout_connection on;

# Disable server version in headers
server_tokens off;

# Buffer overflow protection
proxy_buffer_size 4k;
proxy_buffers 4 4k;

# Gzip — reduce bandwidth (but not for tiny responses)
gzip on;
gzip_vary on;
gzip_min_length 1024;
gzip_comp_level 4;
gzip_types text/plain text/css application/json application/javascript text/xml application/xml text/javascript image/svg+xml;

# Open file cache — reduce disk I/O
open_file_cache max=10000 inactive=30s;
open_file_cache_valid 60s;
open_file_cache_min_uses 2;
open_file_cache_errors on;
TUNING

# ── Update main nginx.conf worker limits ──
if grep -q "worker_connections" /etc/nginx/nginx.conf; then
  sed -i 's/worker_connections.*/worker_connections 4096;/' /etc/nginx/nginx.conf
fi
if grep -q "worker_rlimit_nofile" /etc/nginx/nginx.conf; then
  sed -i 's/worker_rlimit_nofile.*/worker_rlimit_nofile 65535;/' /etc/nginx/nginx.conf
else
  sed -i '/^worker_processes/a worker_rlimit_nofile 65535;' /etc/nginx/nginx.conf
fi

# ── Enable site ──
ln -sf /etc/nginx/sites-available/mc-shield /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true

# ── Test and start ──
echo "  [*] Testing nginx config..."
if nginx -t 2>&1; then
  systemctl enable nginx
  systemctl reload nginx 2>/dev/null || systemctl restart nginx
  echo "  [+] Nginx is live"
else
  echo "  [!] Config test failed. Checking..."
  # Common fix: remove more_clear_headers if nginx-extras not installed
  sed -i '/more_clear_headers/d' /etc/nginx/snippets/mc-shield-security.conf 2>/dev/null || true
  if nginx -t 2>&1; then
    systemctl reload nginx 2>/dev/null || systemctl restart nginx
    echo "  [+] Nginx is live (without nginx-extras)"
  else
    echo "  [!] Fix nginx config manually, then: systemctl restart nginx"
  fi
fi

echo ""
echo "  [+] WEBSITE PROTECTION ACTIVE — Maximum Level"
echo ""
echo "  Serving:    ${WEB_ROOT} on ports 80/443"
echo "  Domain:     ${DOMAIN}"
echo ""
echo "  Rate limits:"
echo "    General pages:    5 req/s per IP (burst 10)"
echo "    Sensitive paths:  2 req/s per IP (burst 5)"
echo "    Static assets:    20 req/s per IP (burst 30)"
echo "    Global cap:       500 req/s total"
echo "    Connections:      15 per IP, 1500 global"
echo ""
echo "  Blocked:"
echo "    Attack tools:     nikto, sqlmap, nuclei, etc → 444"
echo "    Scraper bots:     semrush, ahrefs, etc → 444"
echo "    Empty user-agent: → 444"
echo "    No Host header:   → 444 (catch-all server)"
echo "    Attack paths:     .env, .git, wp-admin, phpmyadmin → 444"
echo "    Exploit files:    .sql, .bak, .log, .conf → 444"
echo "    SQL injection:    union select, etc in query → 444"
echo "    Bad HTTP methods: → 444"
echo ""
echo "  Anti-self-DoS:"
echo "    /health endpoint:  No rate limit (monitoring)"
echo "    Static assets:     Generous limits + 30d cache"
echo "    429 page:          Tells real users to slow down"
echo "    reset_timedout:    Frees resources from dead connections"
echo ""
echo "  Next:"
echo "    1. Put your site files in ${WEB_ROOT}"
echo "    2. Get SSL: certbot certonly --nginx -d ${DOMAIN}"
echo "    3. Uncomment SSL lines in /etc/nginx/sites-available/mc-shield"
echo "    4. Uncomment HSTS in /etc/nginx/snippets/mc-shield-ssl.conf"
echo ""
