/**
 * Persistent Threat Intelligence Database
 *
 * Maintains a persistent IP reputation database that LEARNS over time.
 * Survives restarts. Remembers attackers forever.
 *
 * Every IP gets a reputation score that evolves:
 *   - Good behavior (valid handshakes, long play sessions) → score goes up
 *   - Bad behavior (invalid packets, rate limits, bans) → score goes down
 *   - Time decay: old events matter less (people change ISPs, bots rotate)
 *
 * The database also tracks attack campaigns:
 *   - Correlates IPs by ASN/subnet (same /24 attacking = block the range)
 *   - Detects botnets (many IPs, same fingerprint, same timing)
 *   - Remembers which subnets are "dirty" (hosting providers used for attacks)
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

interface IpIntelligence {
  ip: string;
  /** Reputation 0-100 (50 = neutral, 100 = trusted, 0 = confirmed attacker) */
  reputation: number;
  /** Total good events */
  goodEvents: number;
  /** Total bad events */
  badEvents: number;
  /** First seen (epoch ms) */
  firstSeen: number;
  /** Last seen */
  lastSeen: number;
  /** Last activity type */
  lastActivity: 'connect' | 'play' | 'violation' | 'ban';
  /** Number of times banned */
  banCount: number;
  /** Last fingerprint classification */
  lastClassification: string;
  /** /24 subnet */
  subnet: string;
  /** Tags */
  tags: string[];
}

interface SubnetIntelligence {
  subnet: string;
  /** Reputation of the subnet (average of IPs) */
  reputation: number;
  /** Number of unique IPs seen */
  uniqueIps: number;
  /** Number of IPs that were banned */
  bannedIps: number;
  /** If bannedIps/uniqueIps > 0.5, mark as dirty */
  dirty: boolean;
}

interface Campaign {
  id: string;
  /** IPs involved */
  ips: string[];
  /** Common fingerprint */
  fingerprint: string;
  /** Start time */
  startTime: number;
  /** End time (0 = ongoing) */
  endTime: number;
  /** Peak connections/sec */
  peakRate: number;
  /** Attack type detected */
  type: string;
}

const DB_DIR = '/var/lib/mc-shield';
const DB_FILE = join(DB_DIR, 'threat-intel.json');
const SAVE_INTERVAL = 60_000; // Save every minute

export class ThreatIntelDB {
  private ips = new Map<string, IpIntelligence>();
  private subnets = new Map<string, SubnetIntelligence>();
  private campaigns: Campaign[] = [];
  private dirty = false;

  public stats = {
    totalIps: 0,
    trustedIps: 0,
    suspiciousIps: 0,
    knownAttackers: 0,
    dirtySubnets: 0,
    activeCampaigns: 0,
  };

  constructor() {
    this.load();

    // Auto-save periodically
    setInterval(() => this.save(), SAVE_INTERVAL);

    // Decay reputations daily
    setInterval(() => this.decayReputations(), 24 * 60 * 60_000);

    // Update stats
    setInterval(() => this.updateStats(), 30_000);
  }

  /** Get IP reputation (50 = unknown/neutral) */
  getReputation(ip: string): number {
    const intel = this.ips.get(ip);
    if (!intel) {
      // Check if subnet is dirty
      const subnet = this.getSubnet(ip);
      const subnetIntel = this.subnets.get(subnet);
      if (subnetIntel?.dirty) {
        return 25; // Start with low trust if from dirty subnet
      }
      return 50; // Unknown = neutral
    }
    return intel.reputation;
  }

  /** Is this IP from a known dirty subnet? */
  isDirtySubnet(ip: string): boolean {
    const subnet = this.getSubnet(ip);
    return this.subnets.get(subnet)?.dirty || false;
  }

  /** Record a good event (valid handshake, play session, etc.) */
  recordGood(ip: string, activity: IpIntelligence['lastActivity'] = 'connect'): void {
    const intel = this.getOrCreate(ip);
    intel.goodEvents++;
    intel.lastSeen = Date.now();
    intel.lastActivity = activity;

    // Increase reputation (diminishing returns)
    const boost = Math.max(1, 10 - Math.floor(intel.goodEvents / 10));
    intel.reputation = Math.min(100, intel.reputation + boost);

    this.dirty = true;
  }

  /** Record a bad event (violation, invalid packet, etc.) */
  recordBad(ip: string, activity: IpIntelligence['lastActivity'] = 'violation'): void {
    const intel = this.getOrCreate(ip);
    intel.badEvents++;
    intel.lastSeen = Date.now();
    intel.lastActivity = activity;

    // Decrease reputation (escalating penalty)
    const penalty = Math.min(20, 5 + Math.floor(intel.badEvents / 3));
    intel.reputation = Math.max(0, intel.reputation - penalty);

    // Update subnet
    this.updateSubnet(ip);
    this.dirty = true;
  }

  /** Record a ban */
  recordBan(ip: string): void {
    const intel = this.getOrCreate(ip);
    intel.banCount++;
    intel.reputation = Math.max(0, intel.reputation - 25);
    intel.lastActivity = 'ban';
    intel.lastSeen = Date.now();

    if (!intel.tags.includes('banned')) intel.tags.push('banned');

    this.updateSubnet(ip);
    this.dirty = true;
  }

  /** Record a fingerprint classification */
  recordClassification(ip: string, classification: string): void {
    const intel = this.getOrCreate(ip);
    intel.lastClassification = classification;

    if (classification === 'attack_tool' && !intel.tags.includes('attack_tool')) {
      intel.tags.push('attack_tool');
      intel.reputation = Math.max(0, intel.reputation - 30);
    }

    this.dirty = true;
  }

  /** Start tracking an attack campaign */
  recordCampaignActivity(ips: string[], fingerprint: string, rate: number, type: string): void {
    // Check if this matches an existing campaign
    const existing = this.campaigns.find(
      (c) => c.endTime === 0 && c.fingerprint === fingerprint,
    );

    if (existing) {
      for (const ip of ips) {
        if (!existing.ips.includes(ip)) existing.ips.push(ip);
      }
      existing.peakRate = Math.max(existing.peakRate, rate);
    } else {
      this.campaigns.push({
        id: `campaign-${Date.now()}`,
        ips: [...ips],
        fingerprint,
        startTime: Date.now(),
        endTime: 0,
        peakRate: rate,
        type,
      });
    }

    // Cap campaigns list
    if (this.campaigns.length > 100) {
      this.campaigns = this.campaigns.slice(-100);
    }

    this.dirty = true;
  }

  /** End active campaigns that haven't seen activity in 5 minutes */
  endStaleCampaigns(): void {
    const cutoff = Date.now() - 5 * 60_000;
    for (const c of this.campaigns) {
      if (c.endTime === 0 && c.startTime < cutoff) {
        c.endTime = Date.now();
      }
    }
  }

  /** Get all known attackers (reputation < 20) */
  getKnownAttackers(limit = 100): IpIntelligence[] {
    return [...this.ips.values()]
      .filter((i) => i.reputation < 20)
      .sort((a, b) => a.reputation - b.reputation)
      .slice(0, limit);
  }

  /** Get dirty subnets */
  getDirtySubnets(): SubnetIntelligence[] {
    return [...this.subnets.values()].filter((s) => s.dirty);
  }

  /** Get active campaigns */
  getActiveCampaigns(): Campaign[] {
    return this.campaigns.filter((c) => c.endTime === 0);
  }

  /** Get campaign history */
  getCampaignHistory(limit = 50): Campaign[] {
    return this.campaigns.slice(-limit);
  }

  /** Get full intelligence report */
  getReport() {
    return {
      stats: this.stats,
      topAttackers: this.getKnownAttackers(20),
      dirtySubnets: this.getDirtySubnets(),
      activeCampaigns: this.getActiveCampaigns(),
      recentCampaigns: this.getCampaignHistory(10),
    };
  }

  // ── Internal ──

  private getOrCreate(ip: string): IpIntelligence {
    let intel = this.ips.get(ip);
    if (!intel) {
      const subnet = this.getSubnet(ip);
      const subnetIntel = this.subnets.get(subnet);

      intel = {
        ip,
        reputation: subnetIntel?.dirty ? 25 : 50,
        goodEvents: 0,
        badEvents: 0,
        firstSeen: Date.now(),
        lastSeen: Date.now(),
        lastActivity: 'connect',
        banCount: 0,
        lastClassification: '',
        subnet,
        tags: [],
      };
      this.ips.set(ip, intel);
    }
    return intel;
  }

  private getSubnet(ip: string): string {
    const parts = ip.split('.');
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
    }
    return ip; // IPv6 or invalid — just use the IP
  }

  private updateSubnet(ip: string): void {
    const subnet = this.getSubnet(ip);
    let subnetIntel = this.subnets.get(subnet);

    if (!subnetIntel) {
      subnetIntel = {
        subnet,
        reputation: 50,
        uniqueIps: 0,
        bannedIps: 0,
        dirty: false,
      };
      this.subnets.set(subnet, subnetIntel);
    }

    // Count IPs in this subnet
    let uniqueIps = 0;
    let bannedIps = 0;
    for (const [, intel] of this.ips) {
      if (intel.subnet === subnet) {
        uniqueIps++;
        if (intel.banCount > 0) bannedIps++;
      }
    }

    subnetIntel.uniqueIps = uniqueIps;
    subnetIntel.bannedIps = bannedIps;

    // Mark as dirty if >50% of IPs from this subnet have been banned
    // and at least 3 IPs seen (avoid flagging single-IP subnets)
    subnetIntel.dirty = uniqueIps >= 3 && (bannedIps / uniqueIps) > 0.5;
    subnetIntel.reputation = uniqueIps > 0
      ? Math.round([...this.ips.values()]
          .filter((i) => i.subnet === subnet)
          .reduce((s, i) => s + i.reputation, 0) / uniqueIps)
      : 50;
  }

  private decayReputations(): void {
    // Over time, reputations drift toward 50 (neutral)
    // This means banned IPs slowly regain some trust
    // And trusted IPs need continued good behavior
    for (const [, intel] of this.ips) {
      if (intel.reputation < 50) {
        intel.reputation = Math.min(50, intel.reputation + 2);
      } else if (intel.reputation > 50) {
        intel.reputation = Math.max(50, intel.reputation - 1);
      }
    }
    this.dirty = true;
  }

  private updateStats(): void {
    let trusted = 0, suspicious = 0, attackers = 0;
    for (const [, intel] of this.ips) {
      if (intel.reputation >= 70) trusted++;
      else if (intel.reputation < 30) attackers++;
      else if (intel.reputation < 50) suspicious++;
    }

    this.stats = {
      totalIps: this.ips.size,
      trustedIps: trusted,
      suspiciousIps: suspicious,
      knownAttackers: attackers,
      dirtySubnets: [...this.subnets.values()].filter((s) => s.dirty).length,
      activeCampaigns: this.campaigns.filter((c) => c.endTime === 0).length,
    };
  }

  private load(): void {
    try {
      if (existsSync(DB_FILE)) {
        const data = JSON.parse(readFileSync(DB_FILE, 'utf-8'));
        if (data.ips) {
          for (const intel of data.ips) {
            this.ips.set(intel.ip, intel);
          }
        }
        if (data.subnets) {
          for (const sub of data.subnets) {
            this.subnets.set(sub.subnet, sub);
          }
        }
        if (data.campaigns) {
          this.campaigns = data.campaigns;
        }
      }
    } catch {
      // Fresh start
    }
  }

  save(): void {
    if (!this.dirty) return;

    try {
      mkdirSync(DB_DIR, { recursive: true });

      const data = {
        savedAt: new Date().toISOString(),
        ips: [...this.ips.values()],
        subnets: [...this.subnets.values()],
        campaigns: this.campaigns.slice(-100),
      };

      writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
      this.dirty = false;
    } catch {
      // Non-fatal — will retry next interval
    }
  }
}
