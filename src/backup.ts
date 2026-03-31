// MC-Shield v2 — Backup Manager
// Auto-backup to GitHub every 24 hours

import { exec } from 'child_process';
import { promisify } from 'util';
import { existsSync, mkdirSync, readdirSync, statSync, copyFileSync, writeFileSync } from 'fs';
import { join, basename } from 'path';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';

const execAsync = promisify(exec);

interface BackupState {
    lastBackup: number;
    lastStatus: 'success' | 'failed' | 'never';
    totalBackups: number;
    nextBackup: number;
}

const _state: BackupState = { lastBackup: 0, lastStatus: 'never', totalBackups: 0, nextBackup: 0 };
let _interval: NodeJS.Timeout | null = null;

export function getBackupState(): BackupState { return { ..._state }; }

export function startBackupManager(): void {
    const config = getConfig();
    if (!config.backup.enabled || !config.backup.githubRepo) {
        console.log('[BACKUP] Disabled (no repo configured)');
        return;
    }
    console.log(`[BACKUP] Starting — every ${config.backup.intervalHours}h to ${config.backup.githubRepo}`);

    // Schedule backups
    const ms = config.backup.intervalHours * 60 * 60 * 1000;
    _state.nextBackup = Date.now() + ms;
    _interval = setInterval(runBackup, ms);
}

export function stopBackupManager(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

export async function runBackup(): Promise<boolean> {
    const config = getConfig();
    if (!config.backup.githubRepo || !config.backup.githubToken) {
        console.log('[BACKUP] Skipped — no GitHub repo or token configured');
        return false;
    }

    console.log('[BACKUP] Starting backup...');
    const backupDir = join(config.dataDir, 'backup-staging');
    const repoDir = join(config.dataDir, 'backup-repo');

    try {
        // Create staging dir
        mkdirSync(backupDir, { recursive: true });

        // Clone or pull repo
        if (!existsSync(join(repoDir, '.git'))) {
            const repoUrl = `https://${config.backup.githubToken}@github.com/${config.backup.githubRepo}.git`;
            await execAsync(`git clone ${repoUrl} ${repoDir}`, { timeout: 60000 });
        } else {
            await execAsync(`cd ${repoDir} && git pull`, { timeout: 30000 });
        }

        // Write .gitignore to prevent sensitive files from ever being committed
        const gitignorePath = join(repoDir, '.gitignore');
        if (!existsSync(gitignorePath)) {
            writeFileSync(gitignorePath, '# Sensitive files — never backup\n*.db\n*.sqlite\n*.sqlite3\n*.key\n*.pem\n');
        }

        // Copy backup targets
        const date = new Date().toISOString().split('T')[0];
        const targetDir = join(repoDir, date);
        mkdirSync(targetDir, { recursive: true });

        for (const srcPath of config.backup.paths) {
            if (!existsSync(srcPath)) continue;
            const stat = statSync(srcPath);
            if (stat.isDirectory()) {
                copyDir(srcPath, join(targetDir, basename(srcPath)));
            } else {
                copyFileSync(srcPath, join(targetDir, basename(srcPath)));
            }
        }

        // Git commit and push
        await execAsync(`cd ${repoDir} && git add -A && git commit -m "Backup ${date}" --allow-empty`, { timeout: 30000 });
        await execAsync(`cd ${repoDir} && git push`, { timeout: 60000 });

        // Cleanup old backups (retention)
        await cleanupOldBackups(repoDir, config.backup.retentionDays);

        _state.lastBackup = Date.now();
        _state.lastStatus = 'success';
        _state.totalBackups++;
        _state.nextBackup = Date.now() + config.backup.intervalHours * 60 * 60 * 1000;
        console.log(`[BACKUP] Success — pushed to ${config.backup.githubRepo}`);
        return true;
    } catch (e) {
        _state.lastStatus = 'failed';
        console.error('[BACKUP] Failed:', e);
        emitAlert('warning', 'Backup Failed', String(e).substring(0, 100));
        return false;
    }
}

function copyDir(src: string, dest: string): void {
    mkdirSync(dest, { recursive: true });
    try {
        const entries = readdirSync(src, { withFileTypes: true });
        for (const entry of entries) {
            const srcPath = join(src, entry.name);
            const destPath = join(dest, entry.name);
            if (entry.isDirectory()) {
                copyDir(srcPath, destPath);
            } else {
                // Skip sensitive database files
                if (entry.name.match(/\.(db|sqlite|sqlite3)$/i)) {
                    console.log(`[BACKUP] Skipped sensitive file: ${entry.name}`);
                    continue;
                }
                try { copyFileSync(srcPath, destPath); } catch { /* skip files we can't read */ }
            }
        }
    } catch { /* skip dirs we can't read */ }
}

async function cleanupOldBackups(repoDir: string, retentionDays: number): Promise<void> {
    try {
        const entries = readdirSync(repoDir).filter(e => e.match(/^\d{4}-\d{2}-\d{2}$/));
        const cutoff = new Date();
        cutoff.setDate(cutoff.getDate() - retentionDays);

        for (const entry of entries) {
            const entryDate = new Date(entry);
            if (entryDate < cutoff) {
                await execAsync(`rm -rf ${join(repoDir, entry)}`);
            }
        }

        // Commit cleanup
        await execAsync(`cd ${repoDir} && git add -A && git commit -m "Cleanup: remove backups older than ${retentionDays} days" --allow-empty`, { timeout: 15000 }).catch(() => {});
        await execAsync(`cd ${repoDir} && git push`, { timeout: 30000 }).catch(() => {});
    } catch { /* ignore cleanup errors */ }
}
