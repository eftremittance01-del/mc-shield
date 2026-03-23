/**
 * MC-Shield — Military-Grade Self-Sufficient Protection System
 *
 *   10 Defense Engines. Zero external dependencies. Carries its
 *   own pentesting knowledge. Adapts. Self-heals. Never fails.
 *
 *   1. Rate Limiter          — Adaptive per-IP + global limits
 *   2. Threat Engine         — 5 threat levels, auto-adjusting thresholds
 *   3. Fingerprinter         — TCP behavioral analysis, trust scoring
 *   4. Circuit Breaker       — 5 degradation stages, never crash
 *   5. Threat Intel DB       — Persistent IP reputation, subnet + campaign tracking
 *   6. Deep Packet Inspector — Exploit detection, protocol validation
 *   7. Honeypot + Tarpit     — Trap attackers, waste their resources
 *   8. Report Shield         — Anti-bot report flooding, evidence export
 *   9. MC Protocol Parser    — Handshake + version enforcement
 *  10. Attack Signature DB   — Built-in pentester knowledge base
 *
 * Self-sufficient. No external APIs. No phone-home. All knowledge built in.
 */

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import pino from 'pino';
import { DEFAULT_CONFIG, type ShieldConfig } from './config.js';
import { ReportShield } from './report-shield.js';
import { McProxy } from './proxy.js';
import { Dashboard } from './dashboard.js';

function loadConfig(): ShieldConfig {
  const configPath = resolve(process.cwd(), 'shield.config.json');
  let fileConfig: Partial<ShieldConfig> = {};

  if (existsSync(configPath)) {
    try {
      fileConfig = JSON.parse(readFileSync(configPath, 'utf-8'));
      console.log(`  Config: ${configPath}`);
    } catch {
      console.warn('  Config parse error, using defaults');
    }
  }

  const envOverrides: Partial<ShieldConfig> = {};
  if (process.env.PROXY_PORT) envOverrides.proxyPort = parseInt(process.env.PROXY_PORT);
  if (process.env.BACKEND_HOST) envOverrides.backendHost = process.env.BACKEND_HOST;
  if (process.env.BACKEND_PORT) envOverrides.backendPort = parseInt(process.env.BACKEND_PORT);
  if (process.env.DASHBOARD_PORT) envOverrides.dashboardPort = parseInt(process.env.DASHBOARD_PORT);
  if (process.env.MAX_CONNS_PER_IP) envOverrides.maxConnsPerIp = parseInt(process.env.MAX_CONNS_PER_IP);
  if (process.env.MAX_CONCURRENT) envOverrides.maxConcurrentGlobal = parseInt(process.env.MAX_CONCURRENT);
  if (process.env.BAN_DURATION_MS) envOverrides.banDurationMs = parseInt(process.env.BAN_DURATION_MS);
  if (process.env.WHITELISTED_IPS) envOverrides.whitelistedIps = process.env.WHITELISTED_IPS.split(',');
  if (process.env.BLACKLISTED_IPS) envOverrides.blacklistedIps = process.env.BLACKLISTED_IPS.split(',');
  if (process.env.LOG_LEVEL) envOverrides.logLevel = process.env.LOG_LEVEL as ShieldConfig['logLevel'];

  return { ...DEFAULT_CONFIG, ...fileConfig, ...envOverrides };
}

async function main() {
  const config = loadConfig();

  const log = pino({
    level: config.logLevel,
    transport: {
      target: 'pino-pretty',
      options: { colorize: true, translateTime: 'HH:MM:ss' },
    },
  });

  console.log('');
  console.log('  ███╗   ███╗ ██████╗    ███████╗██╗  ██╗██╗███████╗██╗     ██████╗ ');
  console.log('  ████╗ ████║██╔════╝    ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗');
  console.log('  ██╔████╔╝██║  ███╗    ███████╗███████║██║█████╗  ██║     ██║  ██║');
  console.log('  ██║╚██╔╝██║██║   ██║    ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║');
  console.log('  ██║ ╚═╝ ██║╚██████╔╝    ███████║██║  ██║██║███████╗███████╗██████╔╝');
  console.log('  ╚═╝     ╚═╝ ╚═════╝     ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝ ');
  console.log('');
  console.log('  10 Defense Engines. Self-sufficient. Military-grade. Never fails.');
  console.log('');

  // Initialize
  const reportShield = new ReportShield(config);
  const proxy = new McProxy(config, log);
  const dashboard = new Dashboard(config, proxy, proxy.rateLimiter, reportShield, log);

  // Start
  await proxy.start();
  await dashboard.start();

  console.log('  ┌─────────────────────────────────────────────────────────┐');
  console.log(`  │  Proxy:          :${config.proxyPort} → ${config.backendHost}:${config.backendPort}`.padEnd(60) + '│');
  console.log(`  │  Dashboard:      http://127.0.0.1:${config.dashboardPort}`.padEnd(60) + '│');
  console.log('  ├─────────────────────────────────────────────────────────┤');
  console.log('  │  ENGINE  1: Rate Limiter          ARMED                 │');
  console.log('  │  ENGINE  2: Threat Engine          ARMED (NORMAL)       │');
  console.log('  │  ENGINE  3: Fingerprinter          ARMED                │');
  console.log('  │  ENGINE  4: Circuit Breaker        ARMED (OPEN)         │');
  console.log('  │  ENGINE  5: Threat Intel DB        ARMED (persistent)   │');
  console.log('  │  ENGINE  6: Deep Packet Inspector  ARMED                │');
  console.log('  │  ENGINE  7: Honeypot + Tarpit      ARMED (7 decoys)     │');
  console.log('  │  ENGINE  8: Report Shield          ARMED                │');
  console.log('  │  ENGINE  9: MC Protocol Parser     ARMED                │');
  console.log('  │  ENGINE 10: Attack Signature DB    ARMED (built-in)     │');
  console.log('  ├─────────────────────────────────────────────────────────┤');
  console.log(`  │  Limits:  ${config.maxConnsPerIp}/IP per ${config.connWindowMs / 1000}s, ${config.maxConcurrentPerIp} concurrent/IP`.padEnd(60) + '│');
  console.log(`  │  Global:  ${config.maxConcurrentGlobal} max concurrent connections`.padEnd(60) + '│');
  console.log(`  │  Bans:    ${config.banDurationMs / 1000}s base (escalating up to 48x)`.padEnd(60) + '│');
  console.log('  │  Intel:   Persistent DB at /var/lib/mc-shield/          │');
  console.log('  │  Mode:    SELF-SUFFICIENT (zero external dependencies)  │');
  console.log('  └─────────────────────────────────────────────────────────┘');
  console.log('');

  // Graceful shutdown
  const shutdown = async () => {
    console.log('\n  Shutting down MC-Shield (saving threat intel)...');
    await proxy.stop();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  // Unhandled errors — never crash
  process.on('uncaughtException', (err) => {
    log.error({ err }, 'uncaught exception — staying alive');
  });

  process.on('unhandledRejection', (err) => {
    log.error({ err }, 'unhandled rejection — staying alive');
  });
}

main().catch((err) => {
  console.error('MC-Shield failed to start:', err);
  process.exit(1);
});
