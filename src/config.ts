// MC-Shield v2 — Configuration
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'fs';
import { join } from 'path';

export interface ServiceConfig {
    name: string;
    type: 'systemd' | 'process' | 'http';
    check: string;           // URL for http, service name for systemd
    restartCmd: string;
    maxRestarts?: number;     // before escalation (default 3)
    checkIntervalMs?: number; // per-service override
}

export interface FirewallConfig {
    enabled: boolean;
    geoBlock: string[];
    rateLimitPerIp: Record<string, number>;
    whitelistedIps: string[];
    blacklistedIps: string[];
    autoBanThreshold: number;
}

export interface AlertConfig {
    telegram: { botToken: string; chatId: string; enabled: boolean; };
    dashboardNotifications: boolean;
    rateLimitMinutes: number;
}

export interface BackupConfig {
    enabled: boolean;
    githubRepo: string;
    githubToken: string;
    paths: string[];
    intervalHours: number;
    retentionDays: number;
}

export interface ResourceConfig {
    cpuAlertPercent: number;
    ramAlertPercent: number;
    diskAlertPercent: number;
    killRunawayAfterSeconds: number;
    checkIntervalMs: number;
}

export interface SslConfig {
    enabled: boolean;
    checkIntervalHours: number;
    autoRenewDaysBeforeExpiry: number;
}

export interface HoneypotConfig {
    enabled: boolean;
    decoyPorts: number[];
    tarpitDelayMs: number;
}

export interface ShieldConfig {
    services: ServiceConfig[];
    firewall: FirewallConfig;
    alerts: AlertConfig;
    backup: BackupConfig;
    resources: ResourceConfig;
    ssl: SslConfig;
    honeypot: HoneypotConfig;
    dashboardPort: number;
    logLevel: 'trace' | 'debug' | 'info' | 'warn' | 'error';
    dataDir: string;
    watchdogIntervalMs: number;
}

const DEFAULT_CONFIG: ShieldConfig = {
    services: [
        { name: 'nginx', type: 'systemd', check: 'systemctl is-active nginx', restartCmd: 'systemctl restart nginx' },
    ],
    firewall: {
        enabled: true, geoBlock: [],
        rateLimitPerIp: { http: 100, ssh: 5 },
        whitelistedIps: ['127.0.0.1'], blacklistedIps: [],
        autoBanThreshold: 20,
    },
    alerts: {
        telegram: { botToken: '', chatId: '', enabled: false },
        dashboardNotifications: true, rateLimitMinutes: 5,
    },
    backup: {
        enabled: false, githubRepo: '', githubToken: '',
        paths: [], intervalHours: 24, retentionDays: 7,
    },
    resources: {
        cpuAlertPercent: 90, ramAlertPercent: 85, diskAlertPercent: 90,
        killRunawayAfterSeconds: 60, checkIntervalMs: 10000,
    },
    ssl: { enabled: true, checkIntervalHours: 6, autoRenewDaysBeforeExpiry: 14 },
    honeypot: { enabled: true, decoyPorts: [3306, 6379, 27017, 5432, 9200], tarpitDelayMs: 30000 },
    dashboardPort: 9090, logLevel: 'info',
    dataDir: '/var/lib/mc-shield', watchdogIntervalMs: 5000,
};

let _config: ShieldConfig = { ...DEFAULT_CONFIG };

export function loadConfig(configPath?: string): ShieldConfig {
    const path = configPath || join(process.cwd(), 'shield.config.json');
    if (existsSync(path)) {
        try {
            const raw = JSON.parse(readFileSync(path, 'utf-8'));
            _config = deepMerge(DEFAULT_CONFIG, raw);
        } catch (e) {
            console.error(`[CONFIG] Failed to parse ${path}:`, e);
            _config = { ...DEFAULT_CONFIG };
        }
    } else {
        writeFileSync(path, JSON.stringify(DEFAULT_CONFIG, null, 2));
        _config = { ...DEFAULT_CONFIG };
    }
    // Ensure data dir exists
    if (!existsSync(_config.dataDir)) mkdirSync(_config.dataDir, { recursive: true });

    // Env overrides
    if (process.env.SHIELD_DASHBOARD_PORT) _config.dashboardPort = parseInt(process.env.SHIELD_DASHBOARD_PORT);
    if (process.env.SHIELD_LOG_LEVEL) _config.logLevel = process.env.SHIELD_LOG_LEVEL as ShieldConfig['logLevel'];
    if (process.env.SHIELD_TELEGRAM_TOKEN) { _config.alerts.telegram.botToken = process.env.SHIELD_TELEGRAM_TOKEN; _config.alerts.telegram.enabled = true; }
    if (process.env.SHIELD_TELEGRAM_CHAT) _config.alerts.telegram.chatId = process.env.SHIELD_TELEGRAM_CHAT;
    return _config;
}

export function getConfig(): ShieldConfig { return _config; }

export function updateConfig(updates: Partial<ShieldConfig>, configPath?: string): void {
    _config = deepMerge(_config, updates as any);
    const path = configPath || join(process.cwd(), 'shield.config.json');
    writeFileSync(path, JSON.stringify(_config, null, 2));
}

function deepMerge(target: any, source: any): any {
    const result = { ...target };
    for (const key of Object.keys(source)) {
        if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
            result[key] = deepMerge(target[key] || {}, source[key]);
        } else { result[key] = source[key]; }
    }
    return result;
}
