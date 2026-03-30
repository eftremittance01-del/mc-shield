// MC-Shield v2 — Resource Monitor
// CPU, RAM, disk, network monitoring with auto-kill for runaway processes

import { exec } from 'child_process';
import { promisify } from 'util';
import { readFileSync, statfsSync } from 'fs';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';

const execAsync = promisify(exec);

export interface ResourceSnapshot {
    timestamp: number;
    cpu: { percent: number; loadAvg: number[]; };
    ram: { totalMB: number; usedMB: number; percent: number; };
    disk: { totalGB: number; usedGB: number; percent: number; path: string; };
    network: { rxBytesPerSec: number; txBytesPerSec: number; };
    processes: number;
    uptime: number;
}

let _interval: NodeJS.Timeout | null = null;
let _lastSnapshot: ResourceSnapshot | null = null;
let _lastNetRx = 0;
let _lastNetTx = 0;
let _lastNetTime = 0;
let _cpuAlerted = false;
let _ramAlerted = false;
let _diskAlerted = false;

// Track high CPU processes for kill
const _highCpuProcesses = new Map<number, number>(); // pid → first seen timestamp

export function getResourceSnapshot(): ResourceSnapshot | null {
    return _lastSnapshot;
}

export function startResourceMonitor(): void {
    const config = getConfig();
    console.log(`[RESOURCES] Starting — checking every ${config.resources.checkIntervalMs}ms`);
    collectSnapshot(); // first run
    _interval = setInterval(collectSnapshot, config.resources.checkIntervalMs);
}

export function stopResourceMonitor(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

async function collectSnapshot(): Promise<void> {
    const config = getConfig();

    try {
        const cpu = getCpu();
        const ram = getRam();
        const disk = getDisk();
        const network = getNetwork();
        const processes = await getProcessCount();
        const uptime = getUptime();

        _lastSnapshot = { timestamp: Date.now(), cpu, ram, disk, network, processes, uptime };

        // Check thresholds
        if (cpu.percent > config.resources.cpuAlertPercent) {
            if (!_cpuAlerted) {
                emitAlert('warning', 'CPU High', `CPU at ${cpu.percent.toFixed(1)}% (threshold: ${config.resources.cpuAlertPercent}%)`);
                _cpuAlerted = true;
            }
            await checkRunawayProcesses(config.resources.killRunawayAfterSeconds);
        } else {
            _cpuAlerted = false;
            _highCpuProcesses.clear();
        }

        if (ram.percent > config.resources.ramAlertPercent) {
            if (!_ramAlerted) {
                emitAlert('warning', 'RAM High', `RAM at ${ram.percent.toFixed(1)}% (${ram.usedMB}MB / ${ram.totalMB}MB)`);
                _ramAlerted = true;
            }
        } else { _ramAlerted = false; }

        if (disk.percent > config.resources.diskAlertPercent) {
            if (!_diskAlerted) {
                emitAlert('critical', 'Disk Full', `Disk at ${disk.percent.toFixed(1)}% (${disk.usedGB.toFixed(1)}GB / ${disk.totalGB.toFixed(1)}GB)`);
                _diskAlerted = true;
            }
        } else { _diskAlerted = false; }
    } catch (e) {
        console.error('[RESOURCES] Collection error:', e);
    }
}

function getCpu(): { percent: number; loadAvg: number[] } {
    const loadAvg = readFileSync('/proc/loadavg', 'utf-8').split(' ').slice(0, 3).map(Number);
    // CPU percent from /proc/stat
    try {
        const stat = readFileSync('/proc/stat', 'utf-8');
        const line = stat.split('\n')[0]; // cpu line
        const parts = line.split(/\s+/).slice(1).map(Number);
        const idle = parts[3] + (parts[4] || 0);
        const total = parts.reduce((a, b) => a + b, 0);
        // This gives instantaneous, not delta — for delta we'd need two readings
        // Approximate from load average instead
        const cpuCount = require('os').cpus().length;
        const percent = Math.min(100, (loadAvg[0] / cpuCount) * 100);
        return { percent, loadAvg };
    } catch {
        return { percent: loadAvg[0] * 100, loadAvg };
    }
}

function getRam(): { totalMB: number; usedMB: number; percent: number } {
    const meminfo = readFileSync('/proc/meminfo', 'utf-8');
    const total = parseInt(meminfo.match(/MemTotal:\s+(\d+)/)?.[1] || '0') / 1024;
    const available = parseInt(meminfo.match(/MemAvailable:\s+(\d+)/)?.[1] || '0') / 1024;
    const used = total - available;
    return { totalMB: Math.round(total), usedMB: Math.round(used), percent: total > 0 ? (used / total) * 100 : 0 };
}

function getDisk(): { totalGB: number; usedGB: number; percent: number; path: string } {
    try {
        const stats = statfsSync('/');
        const totalGB = (stats.blocks * stats.bsize) / (1024 ** 3);
        const freeGB = (stats.bfree * stats.bsize) / (1024 ** 3);
        const usedGB = totalGB - freeGB;
        return { totalGB, usedGB, percent: totalGB > 0 ? (usedGB / totalGB) * 100 : 0, path: '/' };
    } catch {
        return { totalGB: 0, usedGB: 0, percent: 0, path: '/' };
    }
}

function getNetwork(): { rxBytesPerSec: number; txBytesPerSec: number } {
    try {
        const net = readFileSync('/proc/net/dev', 'utf-8');
        const lines = net.split('\n').filter(l => l.includes('eth0') || l.includes('ens') || l.includes('enp'));
        if (lines.length === 0) return { rxBytesPerSec: 0, txBytesPerSec: 0 };
        const parts = lines[0].trim().split(/\s+/);
        const rx = parseInt(parts[1] || '0');
        const tx = parseInt(parts[9] || '0');
        const now = Date.now();
        const elapsed = (now - _lastNetTime) / 1000;
        let rxPerSec = 0, txPerSec = 0;
        if (_lastNetTime > 0 && elapsed > 0) {
            rxPerSec = (rx - _lastNetRx) / elapsed;
            txPerSec = (tx - _lastNetTx) / elapsed;
        }
        _lastNetRx = rx; _lastNetTx = tx; _lastNetTime = now;
        return { rxBytesPerSec: Math.max(0, rxPerSec), txBytesPerSec: Math.max(0, txPerSec) };
    } catch {
        return { rxBytesPerSec: 0, txBytesPerSec: 0 };
    }
}

async function getProcessCount(): Promise<number> {
    try {
        const { stdout } = await execAsync('ps -e --no-headers | wc -l', { timeout: 3000 });
        return parseInt(stdout.trim()) || 0;
    } catch { return 0; }
}

function getUptime(): number {
    try {
        return parseFloat(readFileSync('/proc/uptime', 'utf-8').split(' ')[0]);
    } catch { return 0; }
}

async function checkRunawayProcesses(killAfterSeconds: number): Promise<void> {
    try {
        const { stdout } = await execAsync('ps -eo pid,pcpu,comm --sort=-pcpu --no-headers | head -5', { timeout: 3000 });
        const now = Date.now();
        for (const line of stdout.trim().split('\n')) {
            const parts = line.trim().split(/\s+/);
            const pid = parseInt(parts[0]);
            const cpu = parseFloat(parts[1]);
            const name = parts.slice(2).join(' ');
            if (cpu > 95 && pid > 1 && !['mc-shield', 'node', 'graphspy', 'python3', 'nginx'].some(s => name.includes(s))) {
                const firstSeen = _highCpuProcesses.get(pid) || now;
                _highCpuProcesses.set(pid, firstSeen);
                if ((now - firstSeen) / 1000 > killAfterSeconds) {
                    console.log(`[RESOURCES] Killing runaway process ${pid} (${name}) — CPU ${cpu}% for ${killAfterSeconds}s+`);
                    emitAlert('warning', 'Runaway Process Killed', `PID ${pid} (${name}) using ${cpu}% CPU for ${killAfterSeconds}s+`);
                    await execAsync(`kill -9 ${pid}`).catch(() => {});
                    _highCpuProcesses.delete(pid);
                }
            }
        }
    } catch { /* ignore */ }
}
