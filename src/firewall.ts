// MC-Shield v2 — Adaptive Firewall
// Dynamic iptables management, geo-blocking, per-service rate limiting

import { exec } from 'child_process';
import { promisify } from 'util';
import { existsSync, readFileSync, writeFileSync } from 'fs';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';

const execAsync = promisify(exec);

interface BanRecord {
    ip: string;
    reason: string;
    timestamp: number;
    expiresAt: number;
}

function isValidIp(ip: string): boolean {
    return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip) &&
        ip.split('.').every(n => { const v = parseInt(n); return v >= 0 && v <= 255; });
}

function isValidCidr(cidr: string): boolean {
    const parts = cidr.split('/');
    if (parts.length !== 2) return false;
    const prefix = parseInt(parts[1]);
    return isValidIp(parts[0]) && prefix >= 0 && prefix <= 32;
}

const _bans = new Map<string, BanRecord>();
let _interval: NodeJS.Timeout | null = null;
let _initialized = false;

export function getBannedIps(): BanRecord[] {
    return Array.from(_bans.values());
}

export async function startFirewall(): Promise<void> {
    const config = getConfig();
    if (!config.firewall.enabled) { console.log('[FIREWALL] Disabled in config'); return; }
    console.log('[FIREWALL] Starting adaptive firewall...');

    await initIptables();

    // Auto-whitelist server's own IP so it never bans itself
    try {
        const { stdout } = await execAsync('curl -s --max-time 5 ifconfig.me');
        const serverIp = stdout.trim();
        if (serverIp && isValidIp(serverIp) && !config.firewall.whitelistedIps.includes(serverIp)) {
            config.firewall.whitelistedIps.push(serverIp);
            console.log(`[FIREWALL] Auto-whitelisted server IP: ${serverIp}`);
        }
    } catch { /* offline — skip */ }

    await applyGeoBlock(config.firewall.geoBlock);
    await applyBlacklist(config.firewall.blacklistedIps);
    await applyWhitelist(config.firewall.whitelistedIps);
    await applyRateLimits(config.firewall.rateLimitPerIp);

    // Load persistent bans
    loadBans();

    // Cleanup expired bans every 60 seconds
    _interval = setInterval(cleanupExpiredBans, 60000);
    _initialized = true;
    console.log(`[FIREWALL] Active — ${config.firewall.geoBlock.length} countries blocked, ${config.firewall.blacklistedIps.length} IPs blacklisted`);
}

export function stopFirewall(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

export async function banIp(ip: string, reason: string, durationMs = 3600000): Promise<void> {
    if (!isValidIp(ip)) { console.log(`[FIREWALL] Rejected invalid IP: ${ip.substring(0, 20)}`); return; }
    const config = getConfig();
    if (config.firewall.whitelistedIps.includes(ip)) return; // never ban whitelisted

    if (!_bans.has(ip)) {
        await execAsync(`iptables -A INPUT -s ${ip} -j DROP`).catch(() => {});
        const record: BanRecord = { ip, reason, timestamp: Date.now(), expiresAt: Date.now() + durationMs };
        _bans.set(ip, record);
        saveBans();
        console.log(`[FIREWALL] Banned ${ip} for ${Math.round(durationMs / 60000)}m — ${reason}`);
        emitAlert('warning', `IP Banned: ${ip}`, reason);
    }
}

export async function unbanIp(ip: string): Promise<void> {
    if (!isValidIp(ip)) return;
    if (_bans.has(ip)) {
        await execAsync(`iptables -D INPUT -s ${ip} -j DROP`).catch(() => {});
        _bans.delete(ip);
        saveBans();
        console.log(`[FIREWALL] Unbanned ${ip}`);
    }
}

async function initIptables(): Promise<void> {
    // Create MC-Shield chain if not exists
    await execAsync('iptables -N MC-SHIELD 2>/dev/null || true');
    // Insert at top of INPUT if not already there
    const { stdout } = await execAsync('iptables -L INPUT -n --line-numbers').catch(() => ({ stdout: '' }));
    if (!stdout.includes('MC-SHIELD')) {
        await execAsync('iptables -I INPUT 1 -j MC-SHIELD').catch(() => {});
    }
    // Allow loopback
    await execAsync('iptables -A MC-SHIELD -i lo -j RETURN').catch(() => {});
    // Allow established connections
    await execAsync('iptables -A MC-SHIELD -m state --state ESTABLISHED,RELATED -j RETURN').catch(() => {});
}

async function applyGeoBlock(countries: string[]): Promise<void> {
    if (countries.length === 0) return;
    // Create ipset for geo-blocking
    await execAsync('ipset create shield-geoblock hash:net -exist').catch(() => {});
    await execAsync('ipset flush shield-geoblock').catch(() => {});

    for (const cc of countries) {
        // Download country IP ranges from free GeoIP service
        try {
            const { stdout } = await execAsync(`curl -s "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/${cc.toLowerCase()}.cidr" 2>/dev/null | head -500`, { timeout: 10000 });
            const cidrs = stdout.trim().split('\n').filter(l => l.match(/^\d/));
            for (const cidr of cidrs.slice(0, 200)) {
                if (!isValidCidr(cidr)) continue;
                await execAsync(`ipset add shield-geoblock ${cidr} -exist`).catch(() => {});
            }
        } catch {
            console.log(`[FIREWALL] Could not load GeoIP for ${cc}`);
        }
    }
    await execAsync('iptables -A MC-SHIELD -m set --match-set shield-geoblock src -j DROP').catch(() => {});
    console.log(`[FIREWALL] Geo-blocked ${countries.length} countries: ${countries.join(', ')}`);
}

async function applyBlacklist(ips: string[]): Promise<void> {
    for (const ip of ips) {
        if (!isValidIp(ip)) continue;
        await execAsync(`iptables -A MC-SHIELD -s ${ip} -j DROP`).catch(() => {});
    }
}

async function applyWhitelist(ips: string[]): Promise<void> {
    for (const ip of ips) {
        if (!isValidIp(ip)) continue;
        await execAsync(`iptables -I MC-SHIELD 1 -s ${ip} -j RETURN`).catch(() => {});
    }
}

async function applyRateLimits(limits: Record<string, number>): Promise<void> {
    // HTTP rate limiting
    if (limits.http) {
        await execAsync(`iptables -A MC-SHIELD -p tcp --dport 80 -m connlimit --connlimit-above ${limits.http} -j DROP`).catch(() => {});
        await execAsync(`iptables -A MC-SHIELD -p tcp --dport 443 -m connlimit --connlimit-above ${limits.http} -j DROP`).catch(() => {});
    }
    // SSH rate limiting
    if (limits.ssh) {
        await execAsync(`iptables -A MC-SHIELD -p tcp --dport 22 -m recent --name sshbrute --set`).catch(() => {});
        await execAsync(`iptables -A MC-SHIELD -p tcp --dport 22 -m recent --name sshbrute --update --seconds 60 --hitcount ${limits.ssh} -j DROP`).catch(() => {});
    }
}

async function cleanupExpiredBans(): Promise<void> {
    const now = Date.now();
    for (const [ip, record] of _bans) {
        if (now > record.expiresAt) {
            await unbanIp(ip);
        }
    }
}

function saveBans(): void {
    const config = getConfig();
    const path = `${config.dataDir}/bans.json`;
    writeFileSync(path, JSON.stringify(Array.from(_bans.values()), null, 2));
}

function loadBans(): void {
    const config = getConfig();
    const path = `${config.dataDir}/bans.json`;
    if (existsSync(path)) {
        try {
            const bans: BanRecord[] = JSON.parse(readFileSync(path, 'utf-8'));
            const now = Date.now();
            for (const b of bans) {
                if (now < b.expiresAt && isValidIp(b.ip)) {
                    _bans.set(b.ip, b);
                    execAsync(`iptables -A INPUT -s ${b.ip} -j DROP`).catch(() => {});
                }
            }
            console.log(`[FIREWALL] Loaded ${_bans.size} persistent ban(s)`);
        } catch { /* ignore */ }
    }
}
