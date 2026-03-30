// MC-Shield v2 — SSL Monitor
// Auto-renewal, self-healing — fully silent when working

import { exec } from 'child_process';
import { promisify } from 'util';
import { readdirSync, existsSync } from 'fs';
import { getConfig } from './config.js';
import { emitAlert } from './alerts.js';

const execAsync = promisify(exec);

interface CertStatus {
    domain: string;
    expiresAt: Date | null;
    daysLeft: number;
    status: 'valid' | 'expiring' | 'expired' | 'unknown';
    lastRenewal: number;
}

const _certs = new Map<string, CertStatus>();
let _interval: NodeJS.Timeout | null = null;

export function getCertStatuses(): CertStatus[] {
    return Array.from(_certs.values());
}

export function startSslMonitor(): void {
    const config = getConfig();
    if (!config.ssl.enabled) { console.log('[SSL] Disabled in config'); return; }
    console.log('[SSL] Starting — checking certs, auto-renewing silently');

    // Check immediately
    checkAllCerts();

    // Check periodically
    const ms = config.ssl.checkIntervalHours * 60 * 60 * 1000;
    _interval = setInterval(checkAllCerts, ms);
}

export function stopSslMonitor(): void {
    if (_interval) { clearInterval(_interval); _interval = null; }
}

async function checkAllCerts(): Promise<void> {
    const config = getConfig();
    const certDir = '/etc/letsencrypt/live';
    if (!existsSync(certDir)) return;

    try {
        const domains = readdirSync(certDir).filter(d => !d.startsWith('.') && d !== 'README');
        for (const domain of domains) {
            await checkCert(domain, config.ssl.autoRenewDaysBeforeExpiry);
        }
    } catch { /* no certs installed */ }
}

async function checkCert(domain: string, renewThreshold: number): Promise<void> {
    const certPath = `/etc/letsencrypt/live/${domain}/fullchain.pem`;
    if (!existsSync(certPath)) return;

    try {
        const { stdout } = await execAsync(`openssl x509 -enddate -noout -in ${certPath}`, { timeout: 5000 });
        const dateStr = stdout.replace('notAfter=', '').trim();
        const expiresAt = new Date(dateStr);
        const daysLeft = Math.floor((expiresAt.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

        let status: CertStatus['status'] = 'valid';
        if (daysLeft <= 0) status = 'expired';
        else if (daysLeft <= renewThreshold) status = 'expiring';

        const prev = _certs.get(domain);
        _certs.set(domain, { domain, expiresAt, daysLeft, status, lastRenewal: prev?.lastRenewal || 0 });

        // Auto-renew if expiring or expired
        if (status === 'expiring' || status === 'expired') {
            await renewCert(domain);
        }
    } catch {
        _certs.set(domain, { domain, expiresAt: null, daysLeft: -1, status: 'unknown', lastRenewal: 0 });
    }
}

async function renewCert(domain: string): Promise<void> {
    const cert = _certs.get(domain);
    // Don't retry more than once every 6 hours
    if (cert && cert.lastRenewal && (Date.now() - cert.lastRenewal) < 6 * 60 * 60 * 1000) return;

    console.log(`[SSL] Auto-renewing certificate for ${domain}...`);
    try {
        await execAsync(`certbot renew --cert-name ${domain} --quiet --no-self-upgrade`, { timeout: 120000 });
        // Reload nginx to pick up new cert
        await execAsync('systemctl reload nginx', { timeout: 10000 }).catch(() => {});

        if (cert) cert.lastRenewal = Date.now();

        // Verify renewal
        await checkCert(domain, 0);
        const updated = _certs.get(domain);
        if (updated && updated.daysLeft > 0) {
            console.log(`[SSL] Renewed ${domain} — expires in ${updated.daysLeft} days`);
        } else {
            // Renewal failed — try full re-issue
            await reissueCert(domain);
        }
    } catch (e) {
        console.error(`[SSL] Renewal failed for ${domain}:`, e);
        await reissueCert(domain);
    }
}

async function reissueCert(domain: string): Promise<void> {
    console.log(`[SSL] Re-issuing certificate for ${domain}...`);
    try {
        await execAsync(`certbot certonly --nginx -d ${domain} --non-interactive --agree-tos --register-unsafely-without-email --force-renewal`, { timeout: 120000 });
        await execAsync('systemctl reload nginx', { timeout: 10000 }).catch(() => {});
        console.log(`[SSL] Re-issued certificate for ${domain}`);
    } catch (e) {
        // Only alert if ALL attempts fail — this is last resort
        emitAlert('critical', `SSL Failed: ${domain}`, `Could not renew or re-issue certificate. Manual intervention needed.`);
    }
}
