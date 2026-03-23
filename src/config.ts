/**
 * MC-Shield Configuration
 *
 * All tunable knobs for the proxy, rate limiter, IP reputation,
 * anti-report-bot, and dashboard.
 */

export interface ShieldConfig {
  /** Port the proxy listens on (players connect here) */
  proxyPort: number;
  /** Where the real MC server lives */
  backendHost: string;
  backendPort: number;

  // ── Connection rate limiting ──
  /** Max new connections per IP per window */
  maxConnsPerIp: number;
  /** Window size in ms */
  connWindowMs: number;
  /** Max concurrent connections from one IP */
  maxConcurrentPerIp: number;
  /** Global max concurrent connections */
  maxConcurrentGlobal: number;

  // ── Packet validation ──
  /** Max handshake packet size (bytes). Legit is ~300, attacks send huge packets */
  maxHandshakeSize: number;
  /** Require valid MC protocol version in handshake */
  enforceProtocolVersion: boolean;
  /** Allowed protocol versions (empty = allow all known) */
  allowedProtocolVersions: number[];

  // ── IP reputation ──
  /** Ban duration in ms for IPs that trip thresholds */
  banDurationMs: number;
  /** Number of violations before auto-ban */
  violationsBeforeBan: number;
  /** Whitelist — never ban these IPs */
  whitelistedIps: string[];
  /** Permanent blacklist */
  blacklistedIps: string[];

  // ── Geo-filtering (optional) ──
  /** Block entire country codes (ISO 3166-1 alpha-2). Empty = disabled */
  blockedCountries: string[];

  // ── Anti-report-bot ──
  /** Enable report flood detection */
  antiReportEnabled: boolean;
  /** Max reports from same IP/fingerprint per window */
  maxReportsPerWindow: number;
  /** Report tracking window in ms */
  reportWindowMs: number;
  /** Min seconds a player must be online before their report counts */
  minPlaytimeForReport: number;
  /** Block reports with duplicate content from different IPs (bot pattern) */
  deduplicateReports: boolean;

  // ── Slowloris / idle protection ──
  /** Kick connections that don't complete handshake within ms */
  handshakeTimeoutMs: number;
  /** Kick connections idle for longer than ms after login */
  idleTimeoutMs: number;

  // ── Dashboard ──
  /** HTTP dashboard port (0 = disabled) */
  dashboardPort: number;

  // ── Logging ──
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  /** Log blocked connections (can be noisy under attack) */
  logBlocked: boolean;
}

export const DEFAULT_CONFIG: ShieldConfig = {
  proxyPort: 25565,
  backendHost: '127.0.0.1',
  backendPort: 25566,

  maxConnsPerIp: 5,
  connWindowMs: 10_000,
  maxConcurrentPerIp: 3,
  maxConcurrentGlobal: 500,

  maxHandshakeSize: 512,
  enforceProtocolVersion: true,
  allowedProtocolVersions: [],

  banDurationMs: 10 * 60 * 1000, // 10 min
  violationsBeforeBan: 3,
  whitelistedIps: ['127.0.0.1'],
  blacklistedIps: [],

  blockedCountries: [],

  antiReportEnabled: true,
  maxReportsPerWindow: 3,
  reportWindowMs: 60_000,
  minPlaytimeForReport: 300,
  deduplicateReports: true,

  handshakeTimeoutMs: 5_000,
  idleTimeoutMs: 300_000,

  dashboardPort: 8080,

  logLevel: 'info',
  logBlocked: true,
};

// Known Minecraft protocol versions (major releases)
export const KNOWN_PROTOCOL_VERSIONS: Record<number, string> = {
  47: '1.8.x',
  107: '1.9',
  108: '1.9.1',
  109: '1.9.2',
  110: '1.9.4',
  210: '1.10.x',
  315: '1.11',
  316: '1.11.2',
  335: '1.12',
  338: '1.12.1',
  340: '1.12.2',
  393: '1.13',
  401: '1.13.1',
  404: '1.13.2',
  477: '1.14',
  480: '1.14.1',
  485: '1.14.2',
  490: '1.14.3',
  498: '1.14.4',
  573: '1.15',
  575: '1.15.1',
  578: '1.15.2',
  735: '1.16',
  736: '1.16.1',
  751: '1.16.2',
  753: '1.16.3',
  754: '1.16.5',
  755: '1.17',
  756: '1.17.1',
  757: '1.18',
  758: '1.18.2',
  759: '1.19',
  760: '1.19.2',
  761: '1.19.3',
  762: '1.19.4',
  763: '1.20',
  764: '1.20.2',
  765: '1.20.3',
  766: '1.20.5',
  767: '1.21',
  768: '1.21.2',
  769: '1.21.4',
};
