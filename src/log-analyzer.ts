// MC-Shield v2 — Log Analyzer
// Real-time parsing of nginx access logs and auth logs for threat detection

import { watch, readFileSync, existsSync, statSync } from 'fs';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';
import { banIp } from './firewall.js';

interface LogStats {
    totalRequests: number;
    blockedIps: number;
    sshAttempts: number;
    scannerDetections: number;
    lastParsed: number;
}

const _stats: LogStats = { totalRequests: 0, blockedIps: 0, sshAttempts: 0, scannerDetections: 0, lastParsed: 0 };
const _ipHits = new Map<string, { count: number; firstSeen: number; paths: Set<string> }>();
const _sshAttempts = new Map<string, { count: number; firstSeen: number }>();

// Suspicious patterns
const SCANNER_PATHS = [
    '/wp-login.php', '/wp-admin', '/.env', '/phpMyAdmin', '/phpmyadmin',
    '/admin', '/administrator', '/.git', '/config.php', '/xmlrpc.php',
    '/wp-config.php', '/backup', '/db', '/database', '/sql',
    '/.aws', '/credentials', '/actuator', '/api/v1', '/swagger',
    '/solr', '/jenkins', '/manager', '/console', '/.well-known/security.txt',
];

const EXPLOIT_PATTERNS = [
    /\.\.\//,                          // Path traversal
    /<script/i,                        // XSS
    /union\s+select/i,                 // SQL injection
    /\$\{jndi:/i,                      // Log4Shell
    /etc\/passwd/,                     // LFI
    /\|.*\|/,                          // Command injection
    /base64_decode/i,                  // PHP injection
];

let _nginxWatcher: ReturnType<typeof setInterval> | null = null;
let _authWatcher: ReturnType<typeof setInterval> | null = null;
let _nginxOffset = 0;
let _authOffset = 0;

export function getLogStats(): LogStats { return { ..._stats }; }

export function startLogAnalyzer(): void {
    console.log('[LOG] Starting real-time log analyzer...');
    // Initialize file offsets to current end (don't parse old logs)
    const nginxLog = '/var/log/nginx/access.log';
    const authLog = '/var/log/auth.log';

    if (existsSync(nginxLog)) {
        _nginxOffset = statSync(nginxLog).size;
        _nginxWatcher = setInterval(() => parseNginxLog(nginxLog), 5000);
        console.log('[LOG] Monitoring nginx access log');
    }

    if (existsSync(authLog)) {
        _authOffset = statSync(authLog).size;
        _authWatcher = setInterval(() => parseAuthLog(authLog), 5000);
        console.log('[LOG] Monitoring auth log');
    }
}

export function stopLogAnalyzer(): void {
    if (_nginxWatcher) { clearInterval(_nginxWatcher); _nginxWatcher = null; }
    if (_authWatcher) { clearInterval(_authWatcher); _authWatcher = null; }
}

function parseNginxLog(path: string): void {
    try {
        const stat = statSync(path);
        if (stat.size <= _nginxOffset) {
            if (stat.size < _nginxOffset) _nginxOffset = 0; // log rotated
            return;
        }

        const fd = require('fs').openSync(path, 'r');
        const buf = Buffer.alloc(stat.size - _nginxOffset);
        require('fs').readSync(fd, buf, 0, buf.length, _nginxOffset);
        require('fs').closeSync(fd);
        _nginxOffset = stat.size;

        const lines = buf.toString('utf-8').split('\n').filter(Boolean);
        for (const line of lines) {
            _stats.totalRequests++;
            analyzeNginxLine(line);
        }
        _stats.lastParsed = Date.now();
    } catch { /* log may be temporarily unavailable during rotation */ }
}

function analyzeNginxLine(line: string): void {
    // nginx combined log format: IP - - [date] "METHOD PATH HTTP/ver" status size "referer" "UA"
    const ipMatch = line.match(/^(\d+\.\d+\.\d+\.\d+)/);
    if (!ipMatch) return;
    const ip = ipMatch[1];
    const config = getConfig();
    if (config.firewall.whitelistedIps.includes(ip)) return;

    // Extract path
    const pathMatch = line.match(/"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^\s]+)/);
    const path = pathMatch ? pathMatch[1] : '';

    // Track IP hits
    let record = _ipHits.get(ip);
    if (!record) { record = { count: 0, firstSeen: Date.now(), paths: new Set() }; _ipHits.set(ip, record); }
    record.count++;
    record.paths.add(path);

    // Scanner detection
    const isScanner = SCANNER_PATHS.some(p => path.toLowerCase().includes(p.toLowerCase()));
    if (isScanner) {
        _stats.scannerDetections++;
        if (record.paths.size > 5) {
            banIp(ip, `Scanner: probed ${record.paths.size} sensitive paths`, 3600000);
            _stats.blockedIps++;
        }
    }

    // Exploit pattern detection
    for (const pattern of EXPLOIT_PATTERNS) {
        if (pattern.test(line)) {
            banIp(ip, `Exploit attempt: ${pattern.source.substring(0, 30)}`, 7200000);
            _stats.blockedIps++;
            emitAlert('critical', `Exploit Attempt from ${ip}`, `Pattern: ${pattern.source.substring(0, 40)}`);
            return;
        }
    }

    // Rate-based detection: >100 requests in 60 seconds from one IP
    const elapsed = (Date.now() - record.firstSeen) / 1000;
    if (record.count > 100 && elapsed < 60) {
        banIp(ip, `Rate limit: ${record.count} requests in ${Math.round(elapsed)}s`, 1800000);
        _stats.blockedIps++;
    }

    // Cleanup old records every 1000 requests
    if (_stats.totalRequests % 1000 === 0) cleanupIpHits();
}

function parseAuthLog(path: string): void {
    try {
        const stat = statSync(path);
        if (stat.size <= _authOffset) {
            if (stat.size < _authOffset) _authOffset = 0;
            return;
        }

        const fd = require('fs').openSync(path, 'r');
        const buf = Buffer.alloc(stat.size - _authOffset);
        require('fs').readSync(fd, buf, 0, buf.length, _authOffset);
        require('fs').closeSync(fd);
        _authOffset = stat.size;

        const lines = buf.toString('utf-8').split('\n').filter(Boolean);
        for (const line of lines) {
            analyzeAuthLine(line);
        }
    } catch { /* ignore */ }
}

function analyzeAuthLine(line: string): void {
    // SSH failed password
    if (line.includes('Failed password') || line.includes('authentication failure')) {
        const ipMatch = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/);
        if (!ipMatch) return;
        const ip = ipMatch[1];
        const config = getConfig();
        if (config.firewall.whitelistedIps.includes(ip)) return;

        _stats.sshAttempts++;
        let record = _sshAttempts.get(ip);
        if (!record) { record = { count: 0, firstSeen: Date.now() }; _sshAttempts.set(ip, record); }
        record.count++;

        // Ban after 5 failed attempts
        if (record.count >= 5) {
            banIp(ip, `SSH brute force: ${record.count} failed attempts`, 3600000);
            _stats.blockedIps++;
            _sshAttempts.delete(ip);
        }
    }

    // Successful SSH login from new IP
    if (line.includes('Accepted') && line.includes('ssh')) {
        const ipMatch = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/);
        const userMatch = line.match(/for\s+(\S+)/);
        if (ipMatch) {
            emitAlert('info', 'SSH Login', `User ${userMatch?.[1] || '?'} from ${ipMatch[1]}`);
        }
    }
}

function cleanupIpHits(): void {
    const now = Date.now();
    for (const [ip, record] of _ipHits) {
        if (now - record.firstSeen > 120000) _ipHits.delete(ip); // 2 min window
    }
    for (const [ip, record] of _sshAttempts) {
        if (now - record.firstSeen > 600000) _sshAttempts.delete(ip); // 10 min window
    }
}
