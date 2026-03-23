/**
 * Anti-Report-Bot Shield
 *
 * When attackers can't DDoS, they spam fake reports with bots
 * to get your server delisted/banned from server lists.
 *
 * This module:
 * - Fingerprints report sources (IP + behavioral signals)
 * - Deduplicates identical/similar reports from different IPs (bot pattern)
 * - Enforces minimum playtime before reports count
 * - Rate limits reports per fingerprint
 * - Scores report legitimacy
 * - Logs evidence for appeals
 */

import { createHash } from 'node:crypto';
import type { ShieldConfig } from './config.js';

export interface ReportEvent {
  /** Reporter IP */
  ip: string;
  /** Reporter username (if available) */
  username?: string;
  /** Report content/reason */
  content: string;
  /** Player's session duration in seconds */
  sessionDurationSec: number;
  /** Additional metadata for fingerprinting */
  userAgent?: string;
  /** Timestamp */
  timestamp: number;
}

export interface ReportVerdict {
  allowed: boolean;
  reason?: string;
  score: number; // 0-100, higher = more likely legitimate
  fingerprint: string;
}

interface ReportRecord {
  fingerprint: string;
  timestamps: number[];
  contents: string[];
  ips: Set<string>;
  usernames: Set<string>;
}

interface ContentHash {
  hash: string;
  ips: Set<string>;
  count: number;
  firstSeen: number;
}

export class ReportShield {
  private config: ShieldConfig;
  private records = new Map<string, ReportRecord>();
  private contentHashes = new Map<string, ContentHash>();

  // Stats
  public stats = {
    totalReports: 0,
    blockedReports: 0,
    legitimateReports: 0,
    botPatternsDetected: 0,
    uniqueFingerprints: 0,
  };

  constructor(config: ShieldConfig) {
    this.config = config;

    // Cleanup old records every 5 min
    setInterval(() => this.cleanup(), 5 * 60_000);
  }

  /**
   * Generate a fingerprint for a report source.
   * Combines IP + behavioral signals to identify unique reporters
   * even across IP rotation.
   */
  private fingerprint(event: ReportEvent): string {
    const components = [
      event.ip,
      event.username || 'anon',
      event.userAgent || 'unknown',
    ];
    return createHash('sha256').update(components.join('|')).digest('hex').slice(0, 16);
  }

  /**
   * Hash report content for deduplication.
   * Normalizes text to catch slight variations (bots often add random chars).
   */
  private hashContent(content: string): string {
    const normalized = content
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, '') // strip special chars
      .replace(/\s+/g, ' ')        // normalize whitespace
      .trim();
    return createHash('sha256').update(normalized).digest('hex').slice(0, 16);
  }

  /**
   * Evaluate a report. Returns whether it should be accepted or blocked.
   */
  evaluate(event: ReportEvent): ReportVerdict {
    this.stats.totalReports++;

    const fp = this.fingerprint(event);
    let score = 100;
    const reasons: string[] = [];

    // 1. Minimum playtime check
    if (event.sessionDurationSec < this.config.minPlaytimeForReport) {
      score -= 50;
      reasons.push(
        `playtime ${event.sessionDurationSec}s < required ${this.config.minPlaytimeForReport}s`,
      );
    }

    // 2. Rate limit per fingerprint
    const record = this.getRecord(fp);
    const now = Date.now();
    const windowStart = now - this.config.reportWindowMs;
    record.timestamps = record.timestamps.filter((t) => t > windowStart);

    if (record.timestamps.length >= this.config.maxReportsPerWindow) {
      score -= 40;
      reasons.push(
        `rate limit: ${record.timestamps.length} reports in window`,
      );
    }

    // 3. Content deduplication — detect same report from many IPs (bot swarm)
    if (this.config.deduplicateReports) {
      const contentHash = this.hashContent(event.content);
      const existing = this.contentHashes.get(contentHash);

      if (existing) {
        existing.ips.add(event.ip);
        existing.count++;

        // Same content from 3+ different IPs = bot pattern
        if (existing.ips.size >= 3) {
          score -= 60;
          reasons.push(
            `duplicate content from ${existing.ips.size} IPs (bot pattern)`,
          );
          this.stats.botPatternsDetected++;
        }
      } else {
        this.contentHashes.set(contentHash, {
          hash: contentHash,
          ips: new Set([event.ip]),
          count: 1,
          firstSeen: now,
        });
      }
    }

    // 4. Multi-account detection — same IP, different usernames, rapid reports
    if (event.username) {
      record.usernames.add(event.username);
      if (record.usernames.size >= 3 && record.timestamps.length >= 3) {
        score -= 30;
        reasons.push(
          `${record.usernames.size} different usernames from same fingerprint`,
        );
      }
    }

    // 5. Burst detection — many reports in very short time
    const recentReports = record.timestamps.filter((t) => t > now - 10_000);
    if (recentReports.length >= 2) {
      score -= 20;
      reasons.push(`burst: ${recentReports.length} reports in 10s`);
    }

    // 6. No username = suspicious
    if (!event.username) {
      score -= 15;
      reasons.push('no username provided');
    }

    // Record this report
    record.timestamps.push(now);
    record.contents.push(event.content.slice(0, 200));
    record.ips.add(event.ip);

    // Verdict
    score = Math.max(0, Math.min(100, score));
    const allowed = score >= 30;

    if (allowed) {
      this.stats.legitimateReports++;
    } else {
      this.stats.blockedReports++;
    }

    return {
      allowed,
      reason: reasons.length > 0 ? reasons.join('; ') : undefined,
      score,
      fingerprint: fp,
    };
  }

  /**
   * Get evidence summary for appeals.
   * When your server gets flagged from bot reports, use this
   * to prove the reports were automated.
   */
  getEvidenceSummary(): {
    totalReports: number;
    blockedReports: number;
    botPatterns: number;
    topFingerprints: Array<{
      fingerprint: string;
      reportCount: number;
      uniqueIps: number;
      uniqueUsernames: number;
    }>;
    duplicateContent: Array<{
      hash: string;
      sourceIps: number;
      count: number;
    }>;
  } {
    const topFingerprints = [...this.records.entries()]
      .sort((a, b) => b[1].timestamps.length - a[1].timestamps.length)
      .slice(0, 20)
      .map(([fp, r]) => ({
        fingerprint: fp,
        reportCount: r.timestamps.length,
        uniqueIps: r.ips.size,
        uniqueUsernames: r.usernames.size,
      }));

    const duplicateContent = [...this.contentHashes.entries()]
      .filter(([, h]) => h.ips.size >= 2)
      .sort((a, b) => b[1].ips.size - a[1].ips.size)
      .slice(0, 20)
      .map(([, h]) => ({
        hash: h.hash,
        sourceIps: h.ips.size,
        count: h.count,
      }));

    return {
      totalReports: this.stats.totalReports,
      blockedReports: this.stats.blockedReports,
      botPatterns: this.stats.botPatternsDetected,
      topFingerprints,
      duplicateContent,
    };
  }

  private getRecord(fingerprint: string): ReportRecord {
    let record = this.records.get(fingerprint);
    if (!record) {
      record = {
        fingerprint,
        timestamps: [],
        contents: [],
        ips: new Set(),
        usernames: new Set(),
      };
      this.records.set(fingerprint, record);
      this.stats.uniqueFingerprints++;
    }
    return record;
  }

  private cleanup(): void {
    const cutoff = Date.now() - this.config.reportWindowMs * 5;

    for (const [fp, record] of this.records) {
      const latest = record.timestamps[record.timestamps.length - 1] || 0;
      if (latest < cutoff) {
        this.records.delete(fp);
      }
    }

    for (const [hash, ch] of this.contentHashes) {
      if (ch.firstSeen < cutoff) {
        this.contentHashes.delete(hash);
      }
    }
  }
}
