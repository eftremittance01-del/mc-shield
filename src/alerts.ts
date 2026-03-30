// MC-Shield v2 — Alert System
// Dashboard notification center + optional Telegram

import https from 'https';
import { getConfig } from './config.js';

export type AlertLevel = 'critical' | 'warning' | 'info';

export interface Alert {
    id: number;
    level: AlertLevel;
    title: string;
    message: string;
    timestamp: number;
    acknowledged: boolean;
    source?: string;
}

const alerts: Alert[] = [];
let _nextId = 1;
const _rateLimitMap = new Map<string, number>(); // key → last alert timestamp
const MAX_ALERTS = 500; // keep last 500

export function emitAlert(level: AlertLevel, title: string, message: string, source?: string): Alert {
    const config = getConfig();

    // Rate limiting — same title within rateLimitMinutes
    const key = `${level}:${title}`;
    const now = Date.now();
    const lastTime = _rateLimitMap.get(key) || 0;
    if (now - lastTime < config.alerts.rateLimitMinutes * 60 * 1000) {
        return alerts[alerts.length - 1]; // return last alert without creating new
    }
    _rateLimitMap.set(key, now);

    const alert: Alert = {
        id: _nextId++,
        level,
        title,
        message,
        timestamp: now,
        acknowledged: false,
        source,
    };

    alerts.push(alert);

    // Trim old alerts
    while (alerts.length > MAX_ALERTS) alerts.shift();

    // Log
    const icon = level === 'critical' ? '!!!' : level === 'warning' ? '!!' : 'i';
    console.log(`[ALERT ${icon}] ${title}: ${message}`);

    // Send to Telegram if enabled
    if (config.alerts.telegram.enabled && config.alerts.telegram.botToken && config.alerts.telegram.chatId) {
        sendTelegram(config.alerts.telegram.botToken, config.alerts.telegram.chatId, level, title, message);
    }

    return alert;
}

export function getAlerts(limit = 100, unacknowledgedOnly = false): Alert[] {
    let filtered = unacknowledgedOnly ? alerts.filter(a => !a.acknowledged) : alerts;
    return filtered.slice(-limit).reverse(); // newest first
}

export function getUnacknowledgedCount(): number {
    return alerts.filter(a => !a.acknowledged).length;
}

export function acknowledgeAlert(id: number): boolean {
    const alert = alerts.find(a => a.id === id);
    if (alert) { alert.acknowledged = true; return true; }
    return false;
}

export function acknowledgeAll(): void {
    alerts.forEach(a => a.acknowledged = true);
}

function sendTelegram(token: string, chatId: string, level: AlertLevel, title: string, message: string): void {
    const emoji = level === 'critical' ? '🔴' : level === 'warning' ? '🟡' : '🔵';
    const text = `${emoji} *MC-Shield: ${title}*\n${message}`;

    const body = JSON.stringify({ chat_id: chatId, text, parse_mode: 'Markdown' });
    const req = https.request({
        hostname: 'api.telegram.org',
        path: `/bot${token}/sendMessage`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
    }, (res) => {
        res.resume(); // consume
        if (res.statusCode !== 200) {
            console.error(`[ALERT] Telegram send failed: HTTP ${res.statusCode}`);
        }
    });
    req.on('error', (e) => console.error('[ALERT] Telegram error:', e.message));
    req.write(body);
    req.end();
}
