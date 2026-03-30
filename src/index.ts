/**
 * MC-Shield v2 — Military-Grade VPS Guardian
 *
 * Modules:
 *   1. Service Watchdog    — Monitor + auto-restart services (5s check)
 *   2. Alert System        — Dashboard notifications + optional Telegram
 *   3. Resource Monitor    — CPU/RAM/disk/network with auto-kill
 *   4. Rate Limiter        — Sliding window per-IP rate limiting
 *   5. Circuit Breaker     — 5-stage load shedding (OPEN → BUNKER)
 *   6. Threat Intel        — IP reputation scoring with decay
 *   7. Honeypot            — Decoy ports + tarpitting
 *   8. Firewall            — Adaptive iptables + geo-blocking
 *   9. DDoS Shield         — Multi-layer flood protection
 *  10. Log Analyzer        — Real-time nginx/auth log parsing
 *  11. Intrusion Detector  — File integrity + rootkit scanning
 *  12. SSL Monitor         — Auto-renewal, self-healing
 *  13. Backup Manager      — GitHub auto-backup every 24h
 *  14. Web Dashboard       — Real-time monitoring UI
 */

import { loadConfig, getConfig } from './config.js';
import { startWatchdog, stopWatchdog } from './watchdog.js';
import { emitAlert } from './alerts.js';
import { startResourceMonitor, stopResourceMonitor } from './resources.js';
import { startDashboard, stopDashboard } from './dashboard.js';
import { startFirewall, stopFirewall } from './firewall.js';
import { startDDoSShield, stopDDoSShield } from './ddos-shield.js';
import { startLogAnalyzer, stopLogAnalyzer } from './log-analyzer.js';
import { startIntrusionDetector, stopIntrusionDetector } from './intrusion.js';
import { startSslMonitor, stopSslMonitor } from './ssl-monitor.js';
import { startBackupManager, stopBackupManager } from './backup.js';

// ── Banner ──────────────────────────────────────────────
function banner(): void {
    console.log('');
    console.log('  ███╗   ███╗ ██████╗    ███████╗██╗  ██╗██╗███████╗██╗     ██████╗  v2');
    console.log('  ████╗ ████║██╔════╝    ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗');
    console.log('  ██╔████╔██║██║         ███████╗███████║██║█████╗  ██║     ██║  ██║');
    console.log('  ██║╚██╔╝██║██║         ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║');
    console.log('  ██║ ╚═╝ ██║╚██████╗    ███████║██║  ██║██║███████╗███████╗██████╔╝');
    console.log('  ╚═╝     ╚═╝ ╚═════╝    ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝');
    console.log('');
    console.log('  Military-Grade VPS Guardian');
    console.log('');
}

// ── Startup ─────────────────────────────────────────────
async function main(): Promise<void> {
    banner();

    // Load config
    const configPath = process.argv.find(a => a.startsWith('--config='))?.split('=')[1];
    const config = loadConfig(configPath);
    console.log(`[CORE] Config loaded — ${config.services.length} service(s), dashboard on :${config.dashboardPort}`);

    // Start modules in order
    try {
        // Phase 1: Core monitoring (always on)
        startResourceMonitor();
        startWatchdog();
        emitAlert('info', 'MC-Shield Started', `Monitoring ${config.services.length} service(s). Dashboard: http://0.0.0.0:${config.dashboardPort}`);

        // Phase 2: Security modules
        await startFirewall();
        startDDoSShield();
        startLogAnalyzer();

        // Phase 3: Maintenance modules
        startIntrusionDetector();
        startSslMonitor();
        startBackupManager();

        // Dashboard (always last — depends on all other modules for data)
        startDashboard(config.dashboardPort);

        console.log('[CORE] All modules started. MC-Shield is active.');
        console.log(`[CORE] Dashboard: http://0.0.0.0:${config.dashboardPort}`);
    } catch (e) {
        console.error('[CORE] Fatal startup error:', e);
        emitAlert('critical', 'MC-Shield Startup Failed', String(e));
        process.exit(1);
    }
}

// ── Graceful Shutdown ───────────────────────────────────
function shutdown(signal: string): void {
    console.log(`\n[CORE] Received ${signal} — shutting down gracefully...`);
    emitAlert('info', 'MC-Shield Stopping', `Received ${signal}`);
    stopBackupManager();
    stopSslMonitor();
    stopIntrusionDetector();
    stopLogAnalyzer();
    stopDDoSShield();
    stopFirewall();
    stopWatchdog();
    stopResourceMonitor();
    stopDashboard();
    console.log('[CORE] Shutdown complete.');
    process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException', (e) => {
    console.error('[CORE] Uncaught exception:', e);
    emitAlert('critical', 'Uncaught Exception', e.message);
});
process.on('unhandledRejection', (e) => {
    console.error('[CORE] Unhandled rejection:', e);
});

// ── Launch ──────────────────────────────────────────────
main().catch((e) => {
    console.error('[CORE] Fatal:', e);
    process.exit(1);
});
