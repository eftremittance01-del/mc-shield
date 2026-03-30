/**
 * Rate Limiter + IP Reputation System
 *
 * Tracks per-IP connection rates, violations, and bans.
 * Sliding window counters — no external dependencies.
 */

import type { ShieldConfig } from './config.js';

interface IpRecord {
  /** Timestamps of recent connections (sliding window) */
  connectionTimes: number[];
  /** Current concurrent connections */
  concurrent: number;
  /** Violation count */
  violations: number;
  /** Banned until (epoch ms), 0 = not banned */
  bannedUntil: number;
  /** First seen */
  firstSeen: number;
  /** Total connections ever */
  totalConnections: number;
  /** Total bytes sent (for bandwidth abuse detection) */
  totalBytes: number;
}

export type BlockReason =
  | 'blacklisted'
  | 'banned'
  | 'rate_limit'
  | 'max_concurrent_ip'
  | 'max_concurrent_global'
  | 'geo_blocked'
  | 'invalid_handshake'
  | 'invalid_protocol'
  | 'handshake_timeout'
  | 'report_flood';

export interface BlockResult {
  allowed: boolean;
  reason?: BlockReason;
  detail?: string;
}

export class RateLimiter {
  private ips = new Map<string, IpRecord>();
  private globalConcurrent = 0;
  private config: ShieldConfig;

  // Stats
  public stats = {
    totalConnections: 0,
    totalBlocked: 0,
    totalBanned: 0,
    activeBans: 0,
    currentConnections: 0,
    blocksByReason: new Map<BlockReason, number>(),
  };

  constructor(config: ShieldConfig) {
    this.config = config;

    // Cleanup stale records every 60s
    setInterval(() => this.cleanup(), 60_000);
  }

  /** Get or create an IP record */
  private getRecord(ip: string): IpRecord {
    let record = this.ips.get(ip);
    if (!record) {
      record = {
        connectionTimes: [],
        concurrent: 0,
        violations: 0,
        bannedUntil: 0,
        firstSeen: Date.now(),
        totalConnections: 0,
        totalBytes: 0,
      };
      this.ips.set(ip, record);
    }
    return record;
  }

  /** Check if an IP is allowed to connect */
  checkConnection(ip: string): BlockResult {
    this.stats.totalConnections++;

    // 1. Whitelist always passes
    if (this.config.whitelistedIps.includes(ip)) {
      return { allowed: true };
    }

    // 2. Permanent blacklist
    if (this.config.blacklistedIps.includes(ip)) {
      this.recordBlock('blacklisted');
      return { allowed: false, reason: 'blacklisted' };
    }

    const record = this.getRecord(ip);

    // 3. Check active ban
    if (record.bannedUntil > Date.now()) {
      this.recordBlock('banned');
      return {
        allowed: false,
        reason: 'banned',
        detail: `banned for ${Math.ceil((record.bannedUntil - Date.now()) / 1000)}s more`,
      };
    } else if (record.bannedUntil > 0) {
      // Ban expired — reset violations (give them another chance)
      record.bannedUntil = 0;
      record.violations = Math.floor(record.violations / 2); // decay, don't fully reset
    }

    // 4. Global concurrent limit
    if (this.globalConcurrent >= this.config.maxConcurrentGlobal) {
      this.recordBlock('max_concurrent_global');
      return { allowed: false, reason: 'max_concurrent_global' };
    }

    // 5. Per-IP concurrent limit
    if (record.concurrent >= this.config.maxConcurrentPerIp) {
      this.addViolation(ip, record);
      this.recordBlock('max_concurrent_ip');
      return { allowed: false, reason: 'max_concurrent_ip' };
    }

    // 6. Rate limit (sliding window)
    const now = Date.now();
    const windowStart = now - this.config.connWindowMs;
    record.connectionTimes = record.connectionTimes.filter((t) => t > windowStart);

    if (record.connectionTimes.length >= this.config.maxConnsPerIp) {
      this.addViolation(ip, record);
      this.recordBlock('rate_limit');
      return {
        allowed: false,
        reason: 'rate_limit',
        detail: `${record.connectionTimes.length} conns in ${this.config.connWindowMs}ms window`,
      };
    }

    // Allowed
    record.connectionTimes.push(now);
    record.concurrent++;
    record.totalConnections++;
    this.globalConcurrent++;
    this.stats.currentConnections = this.globalConcurrent;

    return { allowed: true };
  }

  /** Called when a connection closes */
  onDisconnect(ip: string): void {
    const record = this.ips.get(ip);
    if (record && record.concurrent > 0) {
      record.concurrent--;
    }
    if (this.globalConcurrent > 0) {
      this.globalConcurrent--;
    }
    this.stats.currentConnections = this.globalConcurrent;
  }

  /** Record a violation (invalid handshake, bad protocol, etc.) */
  recordViolation(ip: string, reason: BlockReason): void {
    if (this.config.whitelistedIps.includes(ip)) return;
    const record = this.getRecord(ip);
    this.addViolation(ip, record);
    this.recordBlock(reason);
  }

  /** Ban an IP immediately */
  banIp(ip: string, durationMs?: number): void {
    const record = this.getRecord(ip);
    record.bannedUntil = Date.now() + (durationMs || this.config.banDurationMs);
    this.stats.totalBanned++;
    this.stats.activeBans++;
  }

  /** Unban an IP */
  unbanIp(ip: string): boolean {
    const record = this.ips.get(ip);
    if (record && record.bannedUntil > Date.now()) {
      record.bannedUntil = 0;
      record.violations = 0;
      this.stats.activeBans = Math.max(0, this.stats.activeBans - 1);
      return true;
    }
    return false;
  }

  /** Check if IP is currently banned */
  isBanned(ip: string): boolean {
    const record = this.ips.get(ip);
    return !!record && record.bannedUntil > Date.now();
  }

  /** Get all currently banned IPs */
  getBannedIps(): Array<{ ip: string; until: number; violations: number }> {
    const now = Date.now();
    const banned: Array<{ ip: string; until: number; violations: number }> = [];
    for (const [ip, record] of this.ips) {
      if (record.bannedUntil > now) {
        banned.push({ ip, until: record.bannedUntil, violations: record.violations });
      }
    }
    return banned;
  }

  /** Get top offenders by violation count */
  getTopOffenders(limit = 20): Array<{ ip: string; violations: number; totalConns: number; banned: boolean }> {
    const now = Date.now();
    return [...this.ips.entries()]
      .filter(([, r]) => r.violations > 0)
      .sort((a, b) => b[1].violations - a[1].violations)
      .slice(0, limit)
      .map(([ip, r]) => ({
        ip,
        violations: r.violations,
        totalConns: r.totalConnections,
        banned: r.bannedUntil > now,
      }));
  }

  private addViolation(ip: string, record: IpRecord): void {
    record.violations++;

    if (record.violations >= this.config.violationsBeforeBan) {
      // Escalating ban: double duration for repeat offenders
      const multiplier = Math.min(
        Math.pow(2, Math.floor(record.violations / this.config.violationsBeforeBan) - 1),
        64, // cap at 64x
      );
      record.bannedUntil = Date.now() + this.config.banDurationMs * multiplier;
      this.stats.totalBanned++;
      this.stats.activeBans++;
    }
  }

  private recordBlock(reason: BlockReason): void {
    this.stats.totalBlocked++;
    this.stats.blocksByReason.set(reason, (this.stats.blocksByReason.get(reason) || 0) + 1);
  }

  /** Purge stale records (no activity in 30 min and not banned) */
  private cleanup(): void {
    const cutoff = Date.now() - 30 * 60 * 1000;
    let activeBans = 0;

    for (const [ip, record] of this.ips) {
      const lastActivity =
        record.connectionTimes.length > 0
          ? record.connectionTimes[record.connectionTimes.length - 1]
          : record.firstSeen;

      if (record.bannedUntil > Date.now()) {
        activeBans++;
        continue; // keep banned records
      }

      if (lastActivity < cutoff && record.concurrent === 0) {
        this.ips.delete(ip);
      }
    }

    this.stats.activeBans = activeBans;
  }

  /** Total unique IPs tracked */
  get trackedIps(): number {
    return this.ips.size;
  }
}
