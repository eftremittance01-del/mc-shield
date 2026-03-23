/**
 * Adaptive Threat Engine
 *
 * The brain of MC-Shield. Unlike static firewalls that use fixed thresholds,
 * this engine LEARNS and ADAPTS in real-time:
 *
 * - Calculates a global threat level (NORMAL → ELEVATED → HIGH → CRITICAL → SIEGE)
 * - Dynamically tightens/loosens every threshold based on current conditions
 * - Detects attack patterns before they overwhelm (early warning)
 * - Maintains rolling statistical baselines of "normal" traffic
 * - Auto-escalates and de-escalates without human intervention
 *
 * Design principle: During peace, be generous. During war, be ruthless.
 * Never punish legitimate users. Never let attackers through.
 */

export enum ThreatLevel {
  NORMAL = 0,
  ELEVATED = 1,    // Unusual activity detected
  HIGH = 2,        // Active probing or light attack
  CRITICAL = 3,    // Full attack in progress
  SIEGE = 4,       // Massive sustained DDoS — survival mode
}

export const THREAT_NAMES: Record<ThreatLevel, string> = {
  [ThreatLevel.NORMAL]: 'NORMAL',
  [ThreatLevel.ELEVATED]: 'ELEVATED',
  [ThreatLevel.HIGH]: 'HIGH',
  [ThreatLevel.CRITICAL]: 'CRITICAL',
  [ThreatLevel.SIEGE]: 'SIEGE',
};

interface TrafficSnapshot {
  timestamp: number;
  connectionsPerSec: number;
  blockedPerSec: number;
  uniqueIpsPerMin: number;
  avgHandshakeMs: number;
  invalidPacketRate: number;
  bandwidthBytesPerSec: number;
}

interface AdaptiveThresholds {
  maxConnsPerIp: number;
  connWindowMs: number;
  maxConcurrentPerIp: number;
  maxConcurrentGlobal: number;
  handshakeTimeoutMs: number;
  maxHandshakeSize: number;
  synFloodRate: number;
  banDurationMs: number;
  violationsBeforeBan: number;
  challengeEnabled: boolean;
  honeypotEnabled: boolean;
}

// Multipliers per threat level — how much to tighten
const LEVEL_MULTIPLIERS: Record<ThreatLevel, {
  connRate: number;         // multiply max conns/IP (lower = tighter)
  concurrent: number;       // multiply max concurrent/IP
  globalCap: number;        // multiply global concurrent
  handshakeTimeout: number; // multiply handshake timeout (lower = tighter)
  banDuration: number;      // multiply ban duration (higher = longer)
  violationThreshold: number; // multiply violations before ban (lower = faster ban)
}> = {
  [ThreatLevel.NORMAL]:   { connRate: 1.0,  concurrent: 1.0,  globalCap: 1.0,  handshakeTimeout: 1.0,  banDuration: 1,   violationThreshold: 1.0 },
  [ThreatLevel.ELEVATED]: { connRate: 0.7,  concurrent: 0.8,  globalCap: 0.9,  handshakeTimeout: 0.8,  banDuration: 2,   violationThreshold: 0.8 },
  [ThreatLevel.HIGH]:     { connRate: 0.4,  concurrent: 0.5,  globalCap: 0.7,  handshakeTimeout: 0.5,  banDuration: 4,   violationThreshold: 0.5 },
  [ThreatLevel.CRITICAL]: { connRate: 0.2,  concurrent: 0.3,  globalCap: 0.5,  handshakeTimeout: 0.3,  banDuration: 12,  violationThreshold: 0.3 },
  [ThreatLevel.SIEGE]:    { connRate: 0.1,  concurrent: 0.15, globalCap: 0.3,  handshakeTimeout: 0.2,  banDuration: 48,  violationThreshold: 0.15 },
};

export class ThreatEngine {
  private currentLevel: ThreatLevel = ThreatLevel.NORMAL;
  private snapshots: TrafficSnapshot[] = [];
  private baseline: TrafficSnapshot | null = null;
  private baselineWindow: TrafficSnapshot[] = [];

  // Counters for current second
  private secConnections = 0;
  private secBlocked = 0;
  private secInvalidPackets = 0;
  private secBytes = 0;
  private secUniqueIps = new Set<string>();
  private lastSecondTick = Date.now();

  // Attack signature detection
  private consecutiveHighBlocks = 0;
  private lastEscalation = 0;
  private lastDeescalation = 0;

  // Base thresholds (from config — the NORMAL values)
  private baseThresholds: AdaptiveThresholds;

  // Event callbacks
  public onThreatChange?: (level: ThreatLevel, prev: ThreatLevel, reason: string) => void;

  constructor(baseThresholds: AdaptiveThresholds) {
    this.baseThresholds = baseThresholds;

    // Tick every second — compute metrics
    setInterval(() => this.tick(), 1000);

    // Recalculate baseline every 5 minutes from peaceful periods
    setInterval(() => this.recalculateBaseline(), 5 * 60_000);
  }

  /** Record a new connection attempt */
  recordConnection(ip: string): void {
    this.secConnections++;
    this.secUniqueIps.add(ip);
  }

  /** Record a blocked connection */
  recordBlock(): void {
    this.secBlocked++;
  }

  /** Record an invalid packet */
  recordInvalidPacket(): void {
    this.secInvalidPackets++;
  }

  /** Record bandwidth */
  recordBytes(n: number): void {
    this.secBytes += n;
  }

  /** Get current threat level */
  get level(): ThreatLevel {
    return this.currentLevel;
  }

  get levelName(): string {
    return THREAT_NAMES[this.currentLevel];
  }

  /**
   * Get current adaptive thresholds.
   * These change dynamically based on threat level.
   */
  getThresholds(): AdaptiveThresholds {
    const m = LEVEL_MULTIPLIERS[this.currentLevel];
    return {
      maxConnsPerIp: Math.max(1, Math.floor(this.baseThresholds.maxConnsPerIp * m.connRate)),
      connWindowMs: this.baseThresholds.connWindowMs,
      maxConcurrentPerIp: Math.max(1, Math.floor(this.baseThresholds.maxConcurrentPerIp * m.concurrent)),
      maxConcurrentGlobal: Math.max(10, Math.floor(this.baseThresholds.maxConcurrentGlobal * m.globalCap)),
      handshakeTimeoutMs: Math.max(1000, Math.floor(this.baseThresholds.handshakeTimeoutMs * m.handshakeTimeout)),
      maxHandshakeSize: this.baseThresholds.maxHandshakeSize,
      synFloodRate: Math.max(10, Math.floor(this.baseThresholds.synFloodRate * m.connRate)),
      banDurationMs: this.baseThresholds.banDurationMs * m.banDuration,
      violationsBeforeBan: Math.max(1, Math.floor(this.baseThresholds.violationsBeforeBan * m.violationThreshold)),
      challengeEnabled: this.currentLevel >= ThreatLevel.HIGH,
      honeypotEnabled: this.currentLevel >= ThreatLevel.ELEVATED,
    };
  }

  /** Get full stats for dashboard */
  getStats() {
    const recent = this.snapshots.slice(-60); // last 60 seconds
    return {
      threatLevel: this.currentLevel,
      threatName: THREAT_NAMES[this.currentLevel],
      thresholds: this.getThresholds(),
      baseline: this.baseline,
      recentTraffic: {
        avgConnsPerSec: recent.length > 0
          ? recent.reduce((s, r) => s + r.connectionsPerSec, 0) / recent.length
          : 0,
        avgBlockRate: recent.length > 0
          ? recent.reduce((s, r) => s + r.blockedPerSec, 0) / recent.length
          : 0,
        peakConnsPerSec: recent.length > 0
          ? Math.max(...recent.map((r) => r.connectionsPerSec))
          : 0,
      },
      snapshots: recent,
    };
  }

  // ── Internal ──

  private tick(): void {
    const now = Date.now();
    const elapsed = (now - this.lastSecondTick) / 1000;
    if (elapsed < 0.5) return; // too soon

    const snapshot: TrafficSnapshot = {
      timestamp: now,
      connectionsPerSec: this.secConnections / elapsed,
      blockedPerSec: this.secBlocked / elapsed,
      uniqueIpsPerMin: this.secUniqueIps.size, // approximation per tick
      avgHandshakeMs: 0,
      invalidPacketRate: this.secConnections > 0
        ? this.secInvalidPackets / this.secConnections
        : 0,
      bandwidthBytesPerSec: this.secBytes / elapsed,
    };

    this.snapshots.push(snapshot);
    if (this.snapshots.length > 3600) this.snapshots.shift(); // keep 1 hour

    // Reset counters
    this.secConnections = 0;
    this.secBlocked = 0;
    this.secInvalidPackets = 0;
    this.secBytes = 0;
    this.secUniqueIps.clear();
    this.lastSecondTick = now;

    // Evaluate threat
    this.evaluateThreat(snapshot);
  }

  private evaluateThreat(snap: TrafficSnapshot): void {
    const now = Date.now();
    let newLevel = ThreatLevel.NORMAL;
    let reason = '';

    // ── Signature 1: Block rate spike ──
    // If >50% of connections are being blocked, we're under attack
    const blockRate = snap.connectionsPerSec > 0
      ? snap.blockedPerSec / snap.connectionsPerSec
      : 0;

    if (blockRate > 0.8) {
      newLevel = Math.max(newLevel, ThreatLevel.CRITICAL);
      reason = `block rate ${(blockRate * 100).toFixed(0)}%`;
    } else if (blockRate > 0.5) {
      newLevel = Math.max(newLevel, ThreatLevel.HIGH);
      reason = `block rate ${(blockRate * 100).toFixed(0)}%`;
    } else if (blockRate > 0.2) {
      newLevel = Math.max(newLevel, ThreatLevel.ELEVATED);
      reason = `block rate ${(blockRate * 100).toFixed(0)}%`;
    }

    // ── Signature 2: Connection rate anomaly ──
    // Compare to baseline — if 5x normal, escalate
    if (this.baseline && this.baseline.connectionsPerSec > 0) {
      const ratio = snap.connectionsPerSec / this.baseline.connectionsPerSec;
      if (ratio > 20) {
        newLevel = Math.max(newLevel, ThreatLevel.SIEGE);
        reason = `${ratio.toFixed(0)}x baseline conn rate`;
      } else if (ratio > 10) {
        newLevel = Math.max(newLevel, ThreatLevel.CRITICAL);
        reason = `${ratio.toFixed(0)}x baseline conn rate`;
      } else if (ratio > 5) {
        newLevel = Math.max(newLevel, ThreatLevel.HIGH);
        reason = `${ratio.toFixed(0)}x baseline conn rate`;
      } else if (ratio > 2.5) {
        newLevel = Math.max(newLevel, ThreatLevel.ELEVATED);
        reason = `${ratio.toFixed(0)}x baseline conn rate`;
      }
    } else {
      // No baseline yet — use absolute thresholds
      if (snap.connectionsPerSec > 500) {
        newLevel = Math.max(newLevel, ThreatLevel.SIEGE);
        reason = `${snap.connectionsPerSec.toFixed(0)} conn/s (no baseline)`;
      } else if (snap.connectionsPerSec > 200) {
        newLevel = Math.max(newLevel, ThreatLevel.CRITICAL);
        reason = `${snap.connectionsPerSec.toFixed(0)} conn/s`;
      } else if (snap.connectionsPerSec > 50) {
        newLevel = Math.max(newLevel, ThreatLevel.HIGH);
        reason = `${snap.connectionsPerSec.toFixed(0)} conn/s`;
      }
    }

    // ── Signature 3: Invalid packet flood ──
    if (snap.invalidPacketRate > 0.5) {
      newLevel = Math.max(newLevel, ThreatLevel.CRITICAL);
      reason = `${(snap.invalidPacketRate * 100).toFixed(0)}% invalid packets`;
    } else if (snap.invalidPacketRate > 0.2) {
      newLevel = Math.max(newLevel, ThreatLevel.HIGH);
      reason = `${(snap.invalidPacketRate * 100).toFixed(0)}% invalid packets`;
    }

    // ── Signature 4: Sustained high blocks (not just a spike) ──
    if (snap.blockedPerSec > 10) {
      this.consecutiveHighBlocks++;
    } else {
      this.consecutiveHighBlocks = Math.max(0, this.consecutiveHighBlocks - 1);
    }

    if (this.consecutiveHighBlocks > 30) { // 30+ seconds of sustained blocking
      newLevel = Math.max(newLevel, ThreatLevel.SIEGE);
      reason = `sustained attack ${this.consecutiveHighBlocks}s`;
    } else if (this.consecutiveHighBlocks > 10) {
      newLevel = Math.max(newLevel, ThreatLevel.CRITICAL);
      reason = `sustained attack ${this.consecutiveHighBlocks}s`;
    }

    // ── Apply hysteresis — don't flap between levels ──
    // Escalation is instant. De-escalation requires stability.
    if (newLevel > this.currentLevel) {
      // Escalate immediately
      const prev = this.currentLevel;
      this.currentLevel = newLevel;
      this.lastEscalation = now;
      this.onThreatChange?.(newLevel, prev, reason);
    } else if (newLevel < this.currentLevel) {
      // De-escalate only after cooldown period
      // Higher levels need longer cooldowns
      const cooldowns: Record<ThreatLevel, number> = {
        [ThreatLevel.NORMAL]: 0,
        [ThreatLevel.ELEVATED]: 30_000,   // 30s
        [ThreatLevel.HIGH]: 60_000,       // 1 min
        [ThreatLevel.CRITICAL]: 180_000,  // 3 min
        [ThreatLevel.SIEGE]: 300_000,     // 5 min
      };

      const cooldown = cooldowns[this.currentLevel] || 60_000;
      if (now - this.lastEscalation > cooldown) {
        // Step down one level at a time (don't jump from SIEGE to NORMAL)
        const prev = this.currentLevel;
        this.currentLevel = Math.max(newLevel, this.currentLevel - 1) as ThreatLevel;
        this.lastDeescalation = now;
        if (this.currentLevel !== prev) {
          this.onThreatChange?.(this.currentLevel, prev, 'de-escalation');
        }
      }
    }
  }

  private recalculateBaseline(): void {
    // Only use snapshots from NORMAL periods for baseline
    if (this.currentLevel !== ThreatLevel.NORMAL) return;

    const recent = this.snapshots.slice(-300); // last 5 minutes
    if (recent.length < 30) return; // need at least 30 seconds of data

    this.baselineWindow.push(...recent);
    // Keep last 30 minutes of peaceful data
    if (this.baselineWindow.length > 1800) {
      this.baselineWindow = this.baselineWindow.slice(-1800);
    }

    const data = this.baselineWindow;
    this.baseline = {
      timestamp: Date.now(),
      connectionsPerSec: data.reduce((s, r) => s + r.connectionsPerSec, 0) / data.length,
      blockedPerSec: data.reduce((s, r) => s + r.blockedPerSec, 0) / data.length,
      uniqueIpsPerMin: data.reduce((s, r) => s + r.uniqueIpsPerMin, 0) / data.length,
      avgHandshakeMs: data.reduce((s, r) => s + r.avgHandshakeMs, 0) / data.length,
      invalidPacketRate: data.reduce((s, r) => s + r.invalidPacketRate, 0) / data.length,
      bandwidthBytesPerSec: data.reduce((s, r) => s + r.bandwidthBytesPerSec, 0) / data.length,
    };
  }
}
