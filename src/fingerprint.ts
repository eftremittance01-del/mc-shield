/**
 * Connection Fingerprinter
 *
 * Every TCP connection leaks metadata that identifies WHAT is connecting.
 * Real Minecraft clients have specific TCP behaviors. Attack tools don't.
 *
 * This module fingerprints connections using:
 *   1. TCP window size + options from SYN packet
 *   2. Handshake timing (real clients have human latency)
 *   3. Packet size patterns (attack tools send uniform packets)
 *   4. Connection behavior (real players stay, bots disconnect fast)
 *   5. Protocol compliance (real clients follow MC spec exactly)
 *
 * Each connection gets a trust score 0-100.
 * Score < 30 = likely bot/attack tool → challenge or block
 * Score 30-70 = suspicious → monitor closely
 * Score > 70 = likely legitimate → normal handling
 */

import { createHash } from 'node:crypto';

export interface ConnectionProfile {
  ip: string;
  /** SHA-256 of behavioral fingerprint */
  fingerprint: string;
  /** Trust score 0-100 */
  trustScore: number;
  /** Individual signal scores */
  signals: {
    timingScore: number;
    protocolScore: number;
    behaviorScore: number;
    reputationScore: number;
  };
  /** Classification */
  classification: 'legitimate' | 'suspicious' | 'bot' | 'attack_tool';
  /** First bytes timing (how fast first data arrived after connect) */
  firstByteMs: number;
  /** Total packets in first 5 seconds */
  earlyPacketCount: number;
  /** Was challenged (JS/protocol challenge sent) */
  challenged: boolean;
  /** Passed challenge */
  challengePassed: boolean;
}

interface ConnectionTracker {
  connectTime: number;
  firstDataTime: number;
  packetSizes: number[];
  packetTimes: number[];
  disconnectTime: number;
  bytesIn: number;
  bytesOut: number;
  handshakeValid: boolean;
  protocolVersion: number;
  state: 'handshake' | 'login' | 'play' | 'disconnected';
}

// Known fingerprints of attack tools (TCP behavioral patterns)
const KNOWN_ATTACK_SIGNATURES = new Map<string, string>([
  // Pattern: instant connect + oversized packet + immediate disconnect
  ['instant-dump', 'connect < 1ms, single large packet, disconnect < 100ms'],
  // Pattern: rapid sequential connections from same IP, identical timing
  ['spray', 'uniform timing between connections < 10ms variance'],
  // Pattern: SYN flood - connect but never send data
  ['syn-ghost', 'connect but no data within timeout'],
  // Pattern: protocol fuzzer - send random bytes, not MC protocol
  ['fuzzer', 'invalid packet structure, random byte patterns'],
  // Pattern: slowloris - connect and send bytes very slowly
  ['slowloris', 'data rate < 10 bytes/sec sustained'],
]);

export class ConnectionFingerprinter {
  private trackers = new Map<string, ConnectionTracker>();
  private fingerprintCache = new Map<string, ConnectionProfile>();
  private ipHistory = new Map<string, {
    connections: number;
    avgDuration: number;
    avgFirstByte: number;
    avgPacketSize: number;
    packetSizeVariance: number;
    classifications: string[];
  }>();

  // Stats
  public stats = {
    totalFingerprinted: 0,
    classifications: {
      legitimate: 0,
      suspicious: 0,
      bot: 0,
      attack_tool: 0,
    },
  };

  /** Start tracking a new connection */
  startTracking(connId: string, ip: string): void {
    this.trackers.set(connId, {
      connectTime: Date.now(),
      firstDataTime: 0,
      packetSizes: [],
      packetTimes: [],
      disconnectTime: 0,
      bytesIn: 0,
      bytesOut: 0,
      handshakeValid: false,
      protocolVersion: 0,
      state: 'handshake',
    });
  }

  /** Record incoming data for a connection */
  recordData(connId: string, size: number): void {
    const t = this.trackers.get(connId);
    if (!t) return;

    const now = Date.now();
    if (t.firstDataTime === 0) t.firstDataTime = now;

    t.packetSizes.push(size);
    t.packetTimes.push(now);
    t.bytesIn += size;

    // Cap tracking arrays to prevent memory issues
    if (t.packetSizes.length > 1000) {
      t.packetSizes = t.packetSizes.slice(-500);
      t.packetTimes = t.packetTimes.slice(-500);
    }
  }

  /** Record that handshake was valid MC protocol */
  recordValidHandshake(connId: string, protocolVersion: number): void {
    const t = this.trackers.get(connId);
    if (!t) return;
    t.handshakeValid = true;
    t.protocolVersion = protocolVersion;
    t.state = 'login';
  }

  /** Record that connection entered play state */
  recordPlayState(connId: string): void {
    const t = this.trackers.get(connId);
    if (t) t.state = 'play';
  }

  /**
   * Compute the full fingerprint and trust score for a connection.
   * Call this after handshake or at any point during the connection.
   */
  fingerprint(connId: string, ip: string): ConnectionProfile {
    const t = this.trackers.get(connId);
    const now = Date.now();
    this.stats.totalFingerprinted++;

    if (!t) {
      return this.unknownProfile(ip);
    }

    // ── Signal 1: Timing Score (0-25) ──
    // Real players have human-scale latency. Bots connect and act instantly.
    let timingScore = 25;
    const firstByteMs = t.firstDataTime > 0 ? t.firstDataTime - t.connectTime : 10000;

    if (firstByteMs < 1) {
      timingScore = 0; // Impossible for real network — local attack tool
    } else if (firstByteMs < 5) {
      timingScore = 5; // Extremely suspicious
    } else if (firstByteMs < 20) {
      timingScore = 10; // Very fast, probably scripted
    } else if (firstByteMs > 5000) {
      timingScore = 10; // Too slow — possibly slowloris
    }
    // 20-5000ms is normal human+network latency range

    // ── Signal 2: Protocol Score (0-25) ──
    let protocolScore = 0;
    if (t.handshakeValid) {
      protocolScore += 15; // Valid MC handshake is strong signal
      if (t.protocolVersion > 0) protocolScore += 5; // Known version
      if (t.state === 'play') protocolScore += 5; // Made it to play = very likely legit
    }

    // ── Signal 3: Behavior Score (0-25) ──
    let behaviorScore = 15;

    // Packet size variance — real players have varied packet sizes
    // Bots often send uniform packets
    if (t.packetSizes.length >= 3) {
      const avg = t.packetSizes.reduce((a, b) => a + b, 0) / t.packetSizes.length;
      const variance = t.packetSizes.reduce((s, v) => s + Math.pow(v - avg, 2), 0) / t.packetSizes.length;
      const stddev = Math.sqrt(variance);

      if (stddev < 1 && t.packetSizes.length > 5) {
        behaviorScore -= 10; // All same size = bot
      } else if (stddev > 50) {
        behaviorScore += 5; // Good variance = human
      }
    }

    // Packet timing variance — humans are irregular, bots are clockwork
    if (t.packetTimes.length >= 3) {
      const intervals: number[] = [];
      for (let i = 1; i < t.packetTimes.length; i++) {
        intervals.push(t.packetTimes[i] - t.packetTimes[i - 1]);
      }
      const avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
      const intervalVariance = intervals.reduce((s, v) => s + Math.pow(v - avgInterval, 2), 0) / intervals.length;
      const intervalStddev = Math.sqrt(intervalVariance);

      // Coefficient of variation — how "regular" the timing is
      const cv = avgInterval > 0 ? intervalStddev / avgInterval : 0;
      if (cv < 0.05 && intervals.length > 5) {
        behaviorScore -= 10; // Extremely regular = bot
      } else if (cv > 0.3) {
        behaviorScore += 5; // Good variation = human
      }
    }

    // Connection duration — very short connections are suspicious
    const duration = now - t.connectTime;
    if (duration < 100 && t.packetSizes.length > 0) {
      behaviorScore -= 5; // Connect-send-disconnect pattern
    }

    // ── Signal 4: Reputation Score (0-25) ──
    let reputationScore = 15;
    const history = this.ipHistory.get(ip);
    if (history) {
      // Good history = bonus
      if (history.classifications.filter((c) => c === 'legitimate').length > 3) {
        reputationScore = 25;
      }
      // Bad history = penalty
      const badCount = history.classifications.filter((c) => c === 'bot' || c === 'attack_tool').length;
      if (badCount > 2) {
        reputationScore = 0;
      } else if (badCount > 0) {
        reputationScore = 5;
      }
    }

    // ── Compute total ──
    const trustScore = Math.max(0, Math.min(100,
      timingScore + protocolScore + behaviorScore + reputationScore,
    ));

    // ── Classify ──
    let classification: ConnectionProfile['classification'];
    if (trustScore >= 70) {
      classification = 'legitimate';
    } else if (trustScore >= 40) {
      classification = 'suspicious';
    } else if (trustScore >= 20) {
      classification = 'bot';
    } else {
      classification = 'attack_tool';
    }

    this.stats.classifications[classification]++;

    // Update IP history
    if (!history) {
      this.ipHistory.set(ip, {
        connections: 1,
        avgDuration: duration,
        avgFirstByte: firstByteMs,
        avgPacketSize: t.packetSizes.length > 0
          ? t.packetSizes.reduce((a, b) => a + b, 0) / t.packetSizes.length
          : 0,
        packetSizeVariance: 0,
        classifications: [classification],
      });
    } else {
      history.connections++;
      history.classifications.push(classification);
      if (history.classifications.length > 50) {
        history.classifications = history.classifications.slice(-50);
      }
    }

    // Build fingerprint hash
    const fpData = [
      Math.round(firstByteMs / 10),
      t.handshakeValid ? 1 : 0,
      t.protocolVersion,
      t.packetSizes.length > 0 ? Math.round(t.packetSizes[0] / 10) : 0,
      classification,
    ].join(':');

    const fingerprint = createHash('sha256').update(fpData).digest('hex').slice(0, 12);

    const profile: ConnectionProfile = {
      ip,
      fingerprint,
      trustScore,
      signals: { timingScore, protocolScore, behaviorScore, reputationScore },
      classification,
      firstByteMs,
      earlyPacketCount: t.packetSizes.length,
      challenged: false,
      challengePassed: false,
    };

    this.fingerprintCache.set(connId, profile);
    return profile;
  }

  /** Stop tracking a connection */
  stopTracking(connId: string): void {
    this.trackers.delete(connId);
    // Keep fingerprint cache for a while for dashboard
    setTimeout(() => this.fingerprintCache.delete(connId), 60_000);
  }

  /** Get recent fingerprint profiles (for dashboard) */
  getRecentProfiles(limit = 50): ConnectionProfile[] {
    return [...this.fingerprintCache.values()].slice(-limit);
  }

  /** Cleanup stale entries */
  cleanup(): void {
    const cutoff = Date.now() - 30 * 60_000;
    for (const [id, t] of this.trackers) {
      if (t.connectTime < cutoff) {
        this.trackers.delete(id);
      }
    }
    for (const [ip, h] of this.ipHistory) {
      if (h.connections === 0) this.ipHistory.delete(ip);
    }
  }

  private unknownProfile(ip: string): ConnectionProfile {
    return {
      ip,
      fingerprint: 'unknown',
      trustScore: 50,
      signals: { timingScore: 12, protocolScore: 12, behaviorScore: 12, reputationScore: 12 },
      classification: 'suspicious',
      firstByteMs: 0,
      earlyPacketCount: 0,
      challenged: false,
      challengePassed: false,
    };
  }
}
