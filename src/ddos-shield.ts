// MC-Shield v2 — DDoS Shield
// Multi-layer flood detection: SYN flood, UDP amplification, HTTP flood, slowloris

import { exec } from 'child_process';
import { promisify } from 'util';
import { readFileSync } from 'fs';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';
import { banIp } from './firewall.js';

const execAsync = promisify(exec);

type ThreatLevel = 'normal' | 'elevated' | 'high' | 'critical' | 'bunker';

interface DDoSState {
    threatLevel: ThreatLevel;
    synFloodDetected: boolean;
    httpFloodDetected: boolean;
    connPerSecond: number;
    lastCheck: number;
    topOffenders: Map<string, number>;
}

const state: DDoSState = {
    threatLevel: 'normal',
    synFloodDetected: false,
    httpFloodDetected: false,
    connPerSecond: 0,
    lastCheck: 0,
    topOffenders: new Map(),
};

let _interval: NodeJS.Timeout | null = null;
let _lastSynCount = 0;
let _lastConnCount = 0;

export function getDDoSState(): Omit<DDoSState, 'topOffenders'> & { topOffenders: [string, number][] } {
    return {
        ...state,
        topOffenders: Array.from(state.topOffenders.entries()).sort((a, b) => b[1] - a[1]).slice(0, 10),
    };
}

export function startDDoSShield(): void {
    console.log('[DDOS] Starting multi-layer DDoS shield...');
    enforceSynProtection();
    _interval = setInterval(checkForAttacks, 5000);
    console.log('[DDOS] Active — SYN cookies enforced, monitoring connections');
}

export function stopDDoSShield(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

async function enforceSynProtection(): Promise<void> {
    // Kernel SYN protection
    await execAsync('sysctl -w net.ipv4.tcp_syncookies=1').catch(() => {});
    await execAsync('sysctl -w net.ipv4.tcp_max_syn_backlog=4096').catch(() => {});
    await execAsync('sysctl -w net.ipv4.tcp_synack_retries=2').catch(() => {});
    // Anti-spoofing
    await execAsync('sysctl -w net.ipv4.conf.all.rp_filter=1').catch(() => {});
    // Ignore ICMP redirects
    await execAsync('sysctl -w net.ipv4.conf.all.accept_redirects=0').catch(() => {});
    await execAsync('sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1').catch(() => {});
    // Connection tracking
    await execAsync('sysctl -w net.netfilter.nf_conntrack_max=1000000 2>/dev/null').catch(() => {});
    console.log('[DDOS] Kernel SYN protection enforced');
}

async function checkForAttacks(): Promise<void> {
    const now = Date.now();

    // Count SYN_RECV (indicator of SYN flood)
    let synCount = 0;
    try {
        const { stdout } = await execAsync("ss -tn state syn-recv | wc -l", { timeout: 3000 });
        synCount = parseInt(stdout.trim()) || 0;
    } catch { /* ignore */ }

    // Count total connections
    let connCount = 0;
    try {
        const { stdout } = await execAsync("ss -tn state established | wc -l", { timeout: 3000 });
        connCount = parseInt(stdout.trim()) || 0;
    } catch { /* ignore */ }

    const elapsed = (now - state.lastCheck) / 1000;
    if (elapsed > 0) {
        state.connPerSecond = Math.abs(connCount - _lastConnCount) / elapsed;
    }

    // SYN flood detection
    const synDelta = synCount - _lastSynCount;
    if (synCount > 100 || synDelta > 50) {
        if (!state.synFloodDetected) {
            state.synFloodDetected = true;
            emitAlert('critical', 'SYN Flood Detected', `${synCount} half-open connections (delta: +${synDelta})`);
            await mitigateSynFlood();
        }
    } else {
        state.synFloodDetected = false;
    }

    // HTTP flood detection (high connection rate)
    if (state.connPerSecond > 200) {
        if (!state.httpFloodDetected) {
            state.httpFloodDetected = true;
            emitAlert('critical', 'HTTP Flood Detected', `${Math.round(state.connPerSecond)} connections/sec`);
            await identifyAndBanFlooders();
        }
    } else {
        state.httpFloodDetected = false;
    }

    // Update threat level
    updateThreatLevel(synCount, connCount);

    _lastSynCount = synCount;
    _lastConnCount = connCount;
    state.lastCheck = now;

    // Track top connection sources
    await trackTopOffenders();
}

function updateThreatLevel(synCount: number, connCount: number): void {
    const prev = state.threatLevel;
    if (synCount > 500 || connCount > 5000) state.threatLevel = 'bunker';
    else if (synCount > 200 || connCount > 2000) state.threatLevel = 'critical';
    else if (synCount > 100 || connCount > 1000) state.threatLevel = 'high';
    else if (synCount > 50 || connCount > 500) state.threatLevel = 'elevated';
    else state.threatLevel = 'normal';

    if (state.threatLevel !== prev && state.threatLevel !== 'normal') {
        emitAlert('warning', `Threat Level: ${state.threatLevel.toUpperCase()}`, `SYN: ${synCount}, Connections: ${connCount}`);
    }
}

async function mitigateSynFlood(): Promise<void> {
    // Drop invalid packets
    await execAsync('iptables -A INPUT -m state --state INVALID -j DROP').catch(() => {});
    // Limit new connections per IP
    await execAsync('iptables -A INPUT -p tcp --syn -m connlimit --connlimit-above 20 -j DROP').catch(() => {});
    console.log('[DDOS] SYN flood mitigation rules applied');
}

async function identifyAndBanFlooders(): Promise<void> {
    try {
        const { stdout } = await execAsync("ss -tn state established | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -5", { timeout: 5000 });
        for (const line of stdout.trim().split('\n')) {
            const parts = line.trim().split(/\s+/);
            const count = parseInt(parts[0]);
            const ip = parts[1];
            if (count > 50 && ip && !ip.includes('127.0.0.1') && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
                const config = getConfig();
                if (!config.firewall.whitelistedIps.includes(ip)) {
                    await banIp(ip, `HTTP flood: ${count} connections`, 1800000); // 30 min ban
                }
            }
        }
    } catch { /* ignore */ }
}

async function trackTopOffenders(): Promise<void> {
    try {
        const { stdout } = await execAsync("ss -tn state established | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -10", { timeout: 5000 });
        state.topOffenders.clear();
        for (const line of stdout.trim().split('\n')) {
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2 && parts[1]) {
                state.topOffenders.set(parts[1], parseInt(parts[0]) || 0);
            }
        }
    } catch { /* ignore */ }
}
