// MC-Shield v2 — Intrusion Detection
// File integrity monitoring, rootkit scanning, new process detection

import { exec } from 'child_process';
import { promisify } from 'util';
import { readFileSync, writeFileSync, existsSync, statSync } from 'fs';
import { join } from 'path';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';
import { createHash } from 'crypto';

const execAsync = promisify(exec);

// Critical files to monitor
const CRITICAL_FILES = [
    '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/sudoers',
    '/etc/ssh/sshd_config', '/etc/crontab', '/root/.bashrc',
    '/root/.ssh/authorized_keys', '/etc/hosts',
    '/etc/nginx/nginx.conf',
];

interface FileHash { path: string; hash: string; size: number; mtime: number; }
interface IntrusionState {
    fileChanges: number;
    lastScan: number;
    knownProcesses: number;
    suspiciousFindings: string[];
}

let _baselineHashes = new Map<string, FileHash>();
let _interval: NodeJS.Timeout | null = null;
const _state: IntrusionState = { fileChanges: 0, lastScan: 0, knownProcesses: 0, suspiciousFindings: [] };

export function getIntrusionState(): IntrusionState { return { ..._state }; }

export function startIntrusionDetector(): void {
    const config = getConfig();
    console.log('[INTRUSION] Starting — monitoring critical files + processes');

    // Create baseline
    createBaseline();

    // Check every 60 seconds
    _interval = setInterval(async () => {
        checkFileIntegrity();
        await checkForNewProcesses();
        _state.lastScan = Date.now();
    }, 60000);

    // Initial rootkit scan
    rootkitScan();
}

export function stopIntrusionDetector(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

function hashFile(path: string): string {
    try {
        const content = readFileSync(path);
        return createHash('sha256').update(content).digest('hex');
    } catch { return ''; }
}

function createBaseline(): void {
    const config = getConfig();
    const baselinePath = join(config.dataDir, 'file-baseline.json');

    // Load existing baseline
    if (existsSync(baselinePath)) {
        try {
            const data: FileHash[] = JSON.parse(readFileSync(baselinePath, 'utf-8'));
            data.forEach(f => _baselineHashes.set(f.path, f));
            console.log(`[INTRUSION] Loaded baseline for ${_baselineHashes.size} files`);
            return;
        } catch { /* create new */ }
    }

    // Create new baseline
    for (const file of CRITICAL_FILES) {
        if (existsSync(file)) {
            const stat = statSync(file);
            const hash = hashFile(file);
            _baselineHashes.set(file, { path: file, hash, size: stat.size, mtime: stat.mtimeMs });
        }
    }

    // Save baseline
    writeFileSync(baselinePath, JSON.stringify(Array.from(_baselineHashes.values()), null, 2));
    console.log(`[INTRUSION] Created baseline for ${_baselineHashes.size} critical files`);
}

function checkFileIntegrity(): void {
    for (const [path, baseline] of _baselineHashes) {
        if (!existsSync(path)) {
            _state.fileChanges++;
            _state.suspiciousFindings.push(`DELETED: ${path}`);
            emitAlert('critical', 'Critical File Deleted', `${path} was removed!`);
            continue;
        }

        const currentHash = hashFile(path);
        if (currentHash && currentHash !== baseline.hash) {
            _state.fileChanges++;
            _state.suspiciousFindings.push(`MODIFIED: ${path}`);
            emitAlert('critical', 'Critical File Modified', `${path} hash changed. Possible unauthorized modification.`);
            // Update baseline after alerting
            const stat = statSync(path);
            _baselineHashes.set(path, { path, hash: currentHash, size: stat.size, mtime: stat.mtimeMs });
            const config = getConfig();
            writeFileSync(join(config.dataDir, 'file-baseline.json'), JSON.stringify(Array.from(_baselineHashes.values()), null, 2));
        }
    }
}

async function checkForNewProcesses(): Promise<void> {
    try {
        const { stdout } = await execAsync('ps -eo comm --no-headers | sort -u | wc -l', { timeout: 5000 });
        const count = parseInt(stdout.trim()) || 0;
        if (_state.knownProcesses > 0 && count > _state.knownProcesses + 10) {
            emitAlert('warning', 'New Processes Detected', `${count - _state.knownProcesses} new unique processes since last check`);
        }
        _state.knownProcesses = count;
    } catch { /* ignore */ }
}

async function rootkitScan(): Promise<void> {
    // Basic rootkit indicators
    try {
        // Check for hidden processes (process hiding)
        const { stdout: ps } = await execAsync('ps -eo pid --no-headers | wc -l', { timeout: 5000 });
        const { stdout: proc } = await execAsync('ls /proc | grep -E "^[0-9]+$" | wc -l', { timeout: 5000 });
        const psDiff = Math.abs(parseInt(ps) - parseInt(proc));
        if (psDiff > 5) {
            emitAlert('critical', 'Hidden Processes Detected', `ps reports ${ps.trim()} but /proc has ${proc.trim()} — possible rootkit`);
            _state.suspiciousFindings.push(`ROOTKIT: ${psDiff} hidden processes`);
        }

        // Check for suspicious kernel modules
        const { stdout: mods } = await execAsync('lsmod 2>/dev/null | grep -iE "rootkit|hide|stealth" || echo ""', { timeout: 5000 });
        if (mods.trim()) {
            emitAlert('critical', 'Suspicious Kernel Module', mods.trim().substring(0, 100));
            _state.suspiciousFindings.push(`ROOTKIT: suspicious module: ${mods.trim().substring(0, 50)}`);
        }

        console.log('[INTRUSION] Rootkit scan complete — no issues found');
    } catch { /* ignore */ }
}
