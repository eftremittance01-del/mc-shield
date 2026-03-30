// MC-Shield v2 — Service Watchdog
// Monitors configured services, auto-restarts on failure, escalates on repeated failures

import { exec } from 'child_process';
import { promisify } from 'util';
import http from 'http';
import https from 'https';
import { getConfig, ServiceConfig } from './config.js';
import { emitAlert } from './alerts.js';

const execAsync = promisify(exec);

interface ServiceState {
    name: string;
    status: 'up' | 'down' | 'restarting' | 'unknown';
    upSince: number | null;
    lastCheck: number;
    lastDown: number | null;
    restartCount: number;
    restartCountWindow: number;  // restarts in current escalation window
    totalRestarts: number;
    uptimeSeconds: number;
    responseTimeMs: number | null;
    config: ServiceConfig;
}

const states = new Map<string, ServiceState>();
let _interval: NodeJS.Timeout | null = null;

export function getServiceStates(): ServiceState[] {
    return Array.from(states.values());
}

export function getServiceState(name: string): ServiceState | undefined {
    return states.get(name);
}

export function startWatchdog(): void {
    const config = getConfig();
    console.log(`[WATCHDOG] Starting — monitoring ${config.services.length} service(s) every ${config.watchdogIntervalMs}ms`);

    // Initialize states
    for (const svc of config.services) {
        states.set(svc.name, {
            name: svc.name,
            status: 'unknown',
            upSince: null,
            lastCheck: 0,
            lastDown: null,
            restartCount: 0,
            restartCountWindow: 0,
            totalRestarts: 0,
            uptimeSeconds: 0,
            responseTimeMs: null,
            config: svc,
        });
    }

    // Run first check immediately
    checkAll();

    // Schedule periodic checks
    _interval = setInterval(checkAll, config.watchdogIntervalMs);
}

export function stopWatchdog(): void {
    if (_interval) {
        clearInterval(_interval);
        _interval = null;
    }
    console.log('[WATCHDOG] Stopped');
}

async function checkAll(): Promise<void> {
    const config = getConfig();
    for (const svc of config.services) {
        const state = states.get(svc.name);
        if (!state) continue;

        const start = Date.now();
        let isUp = false;

        try {
            isUp = await checkService(svc);
            state.responseTimeMs = Date.now() - start;
        } catch {
            isUp = false;
            state.responseTimeMs = null;
        }

        state.lastCheck = Date.now();

        if (isUp) {
            if (state.status === 'down' || state.status === 'restarting') {
                console.log(`[WATCHDOG] ${svc.name} is UP (was ${state.status})`);
                emitAlert('info', `${svc.name} is back UP`, `Service recovered after ${state.restartCountWindow} restart(s)`);
                state.restartCountWindow = 0;
            }
            state.status = 'up';
            if (!state.upSince) state.upSince = Date.now();
            state.uptimeSeconds = Math.floor((Date.now() - state.upSince) / 1000);
        } else {
            if (state.status === 'up' || state.status === 'unknown') {
                console.log(`[WATCHDOG] ${svc.name} is DOWN — initiating restart`);
                state.lastDown = Date.now();
                state.upSince = null;
                state.uptimeSeconds = 0;
                emitAlert('critical', `${svc.name} is DOWN`, `Service not responding. Attempting auto-restart.`);
            }
            state.status = 'down';
            await attemptRestart(state);
        }
    }
}

async function checkService(svc: ServiceConfig): Promise<boolean> {
    switch (svc.type) {
        case 'systemd':
            return checkSystemd(svc);
        case 'http':
            return checkHttp(svc.check);
        case 'process':
            return checkProcess(svc.check);
        default:
            // If check starts with http, use http check
            if (svc.check.startsWith('http')) return checkHttp(svc.check);
            // Otherwise try systemd
            return checkSystemd(svc);
    }
}

async function checkSystemd(svc: ServiceConfig): Promise<boolean> {
    // If check is a URL, do HTTP check first (more reliable than systemd status)
    if (svc.check.startsWith('http')) {
        return checkHttp(svc.check);
    }
    try {
        const { stdout } = await execAsync(svc.check, { timeout: 5000 });
        return stdout.trim() === 'active';
    } catch {
        return false;
    }
}

async function checkHttp(url: string): Promise<boolean> {
    return new Promise((resolve) => {
        const mod = url.startsWith('https') ? https : http;
        const req = mod.get(url, { timeout: 5000 }, (res) => {
            resolve(res.statusCode !== undefined && res.statusCode < 500);
            res.resume(); // consume response
        });
        req.on('error', () => resolve(false));
        req.on('timeout', () => { req.destroy(); resolve(false); });
    });
}

async function checkProcess(name: string): Promise<boolean> {
    try {
        const { stdout } = await execAsync(`pgrep -f "${name}"`, { timeout: 3000 });
        return stdout.trim().length > 0;
    } catch {
        return false;
    }
}

async function attemptRestart(state: ServiceState): Promise<void> {
    const maxRestarts = state.config.maxRestarts || 3;

    if (state.restartCountWindow >= maxRestarts) {
        // Escalation — too many restarts
        if (state.restartCountWindow === maxRestarts) {
            console.log(`[WATCHDOG] ${state.name} — ${maxRestarts} restarts failed. Escalating.`);
            emitAlert('critical', `${state.name} UNRECOVERABLE`,
                `Service failed ${maxRestarts} restart attempts. Manual intervention needed.`);
        }
        // Still try every 30 seconds as a last resort
        if (Date.now() - (state.lastDown || 0) > 30000) {
            await doRestart(state);
        }
        return;
    }

    state.status = 'restarting';
    await doRestart(state);
}

async function doRestart(state: ServiceState): Promise<void> {
    try {
        console.log(`[WATCHDOG] Restarting ${state.name} (attempt ${state.restartCountWindow + 1})...`);
        await execAsync(state.config.restartCmd, { timeout: 15000 });
        state.restartCount++;
        state.restartCountWindow++;
        state.totalRestarts++;
        // Wait 2 seconds then check again
        await new Promise(r => setTimeout(r, 2000));
    } catch (e) {
        console.error(`[WATCHDOG] Failed to restart ${state.name}:`, e);
        state.restartCountWindow++;
    }
}
