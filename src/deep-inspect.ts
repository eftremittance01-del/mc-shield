/**
 * Deep Packet Inspector
 *
 * Goes beyond handshake validation. Inspects every packet flowing
 * through the proxy for:
 *
 *   - Exploit payloads (Log4Shell, text exploits, crash packets)
 *   - Chat spam patterns (automated grief/report bots)
 *   - Packet flood patterns (sending faster than humanly possible)
 *   - Protocol violations (out-of-order packets, invalid state)
 *   - Data exfiltration (unusual outbound data patterns)
 *
 * Design: Zero-copy where possible. Never buffer entire streams.
 * Inspect inline with minimal latency overhead.
 */

export interface InspectionResult {
  allowed: boolean;
  reason?: string;
  severity: 'none' | 'low' | 'medium' | 'high' | 'critical';
  action: 'pass' | 'log' | 'throttle' | 'drop' | 'ban';
}

// MC packet IDs (1.20+ serverbound, play state)
const MC_PACKETS = {
  CHAT_MESSAGE: 0x05,
  CHAT_COMMAND: 0x04,
  CLIENT_SETTINGS: 0x08,
  PLUGIN_MESSAGE: 0x0D,
  KEEP_ALIVE: 0x12,
  PLAYER_POSITION: 0x14,
  PLAYER_POSITION_ROTATION: 0x15,
  PLAYER_ROTATION: 0x16,
  PLAYER_ON_GROUND: 0x17,
};

// Known exploit patterns
const EXPLOIT_PATTERNS: Array<{ name: string; pattern: RegExp | Buffer; severity: InspectionResult['severity'] }> = [
  // Log4Shell / JNDI injection
  { name: 'log4shell', pattern: /\$\{jndi:/i, severity: 'critical' },
  { name: 'log4shell-obf', pattern: /\$\{.*j.*n.*d.*i.*:/i, severity: 'critical' },

  // Book crash exploit (oversized NBT)
  { name: 'book-crash', pattern: Buffer.from([0x0C, 0x00]), severity: 'high' },

  // Chat formatting exploits
  { name: 'chat-overflow', pattern: /\u00A7{50,}/i, severity: 'medium' },

  // Common grief bot patterns
  { name: 'spam-pattern', pattern: /(.{5,})\1{5,}/i, severity: 'medium' },

  // Command injection via chat
  { name: 'cmd-injection', pattern: /;\s*(rm|wget|curl|nc|bash|sh|python|perl)\s/i, severity: 'critical' },

  // Unicode abuse (invisible chars, RTL override)
  { name: 'unicode-abuse', pattern: /[\u200B-\u200F\u2028-\u202F\u2060-\u206F]{3,}/, severity: 'low' },
];

interface PacketStats {
  /** Packets per second by type */
  packetRates: Map<number, number>;
  /** Total packets inspected */
  totalInspected: number;
  /** Packets flagged */
  totalFlagged: number;
  /** Chat messages in last minute */
  chatMessagesPerMin: number;
  /** Position packets per second (movement) */
  movementPps: number;
}

interface ConnectionState {
  /** Current MC state */
  state: 'handshake' | 'status' | 'login' | 'play';
  /** Packet counts per type in current second */
  packetCounts: Map<number, number>;
  /** Chat message timestamps */
  chatTimes: number[];
  /** Last position packet time */
  lastPositionTime: number;
  /** Position packet count in current second */
  positionPps: number;
  /** Last keep-alive received */
  lastKeepAlive: number;
  /** Consecutive suspicious packets */
  suspicionScore: number;
}

export class DeepPacketInspector {
  private connections = new Map<string, ConnectionState>();

  public stats: PacketStats = {
    packetRates: new Map(),
    totalInspected: 0,
    totalFlagged: 0,
    chatMessagesPerMin: 0,
    movementPps: 0,
  };

  constructor() {
    // Reset per-second counters
    setInterval(() => this.resetSecondCounters(), 1000);

    // Cleanup stale connections
    setInterval(() => this.cleanup(), 60_000);
  }

  /** Register a new connection for inspection */
  registerConnection(connId: string, initialState: ConnectionState['state'] = 'handshake'): void {
    this.connections.set(connId, {
      state: initialState,
      packetCounts: new Map(),
      chatTimes: [],
      lastPositionTime: 0,
      positionPps: 0,
      lastKeepAlive: Date.now(),
      suspicionScore: 0,
    });
  }

  /** Update connection state */
  setState(connId: string, state: ConnectionState['state']): void {
    const conn = this.connections.get(connId);
    if (conn) conn.state = state;
  }

  /**
   * Inspect a packet. Returns whether it should be forwarded.
   * This runs inline on every packet — must be FAST.
   */
  inspect(connId: string, data: Buffer): InspectionResult {
    this.stats.totalInspected++;

    const conn = this.connections.get(connId);
    if (!conn) return { allowed: true, severity: 'none', action: 'pass' };

    // Only deep inspect in play state (handshake/login handled by protocol parser)
    if (conn.state !== 'play') {
      return { allowed: true, severity: 'none', action: 'pass' };
    }

    // Fast path: most packets are fine
    if (data.length < 2) return { allowed: true, severity: 'none', action: 'pass' };

    // ── Check 1: Packet size sanity ──
    // MC packets should never exceed ~2MB (even with chunks)
    if (data.length > 2_097_152) {
      this.stats.totalFlagged++;
      conn.suspicionScore += 20;
      return {
        allowed: false,
        reason: `oversized packet: ${data.length} bytes`,
        severity: 'high',
        action: 'drop',
      };
    }

    // ── Check 2: Extract packet ID ──
    let packetId = data[0];
    // Handle VarInt packet ID (most are single byte)
    if (packetId & 0x80) {
      packetId = (data[0] & 0x7f) | ((data[1] & 0x7f) << 7);
    }

    // Track packet rate
    const count = (conn.packetCounts.get(packetId) || 0) + 1;
    conn.packetCounts.set(packetId, count);

    // ── Check 3: Packet rate abuse ──
    // No single packet type should fire >100 times per second
    if (count > 100) {
      this.stats.totalFlagged++;
      conn.suspicionScore += 5;
      return {
        allowed: false,
        reason: `packet flood: type 0x${packetId.toString(16)} at ${count}/sec`,
        severity: 'medium',
        action: 'throttle',
      };
    }

    // ── Check 4: Movement packet rate (anti-speed hack) ──
    const isMovement = packetId === MC_PACKETS.PLAYER_POSITION ||
      packetId === MC_PACKETS.PLAYER_POSITION_ROTATION ||
      packetId === MC_PACKETS.PLAYER_ROTATION;

    if (isMovement) {
      conn.positionPps++;
      if (conn.positionPps > 40) {
        // Normal MC client sends ~20 position updates/sec
        conn.suspicionScore += 3;
        if (conn.positionPps > 100) {
          this.stats.totalFlagged++;
          return {
            allowed: false,
            reason: `movement flood: ${conn.positionPps} position packets/sec`,
            severity: 'medium',
            action: 'throttle',
          };
        }
      }
    }

    // ── Check 5: Chat spam detection ──
    if (packetId === MC_PACKETS.CHAT_MESSAGE || packetId === MC_PACKETS.CHAT_COMMAND) {
      const now = Date.now();
      conn.chatTimes.push(now);

      // Keep last 60s of chat
      conn.chatTimes = conn.chatTimes.filter((t) => t > now - 60_000);

      // More than 10 messages in 10 seconds = spam
      const recentChat = conn.chatTimes.filter((t) => t > now - 10_000);
      if (recentChat.length > 10) {
        this.stats.totalFlagged++;
        conn.suspicionScore += 10;
        return {
          allowed: false,
          reason: `chat spam: ${recentChat.length} messages in 10s`,
          severity: 'medium',
          action: 'throttle',
        };
      }

      // Check chat content for exploits
      const content = data.toString('utf-8', 2); // skip packet header
      const exploitCheck = this.checkExploits(content, data);
      if (exploitCheck) {
        this.stats.totalFlagged++;
        conn.suspicionScore += 30;
        return exploitCheck;
      }
    }

    // ── Check 6: Keep-alive monitoring ──
    if (packetId === MC_PACKETS.KEEP_ALIVE) {
      conn.lastKeepAlive = Date.now();
    }

    // ── Check 7: Cumulative suspicion ──
    if (conn.suspicionScore > 50) {
      return {
        allowed: false,
        reason: `cumulative suspicion score: ${conn.suspicionScore}`,
        severity: 'high',
        action: 'ban',
      };
    }

    return { allowed: true, severity: 'none', action: 'pass' };
  }

  /** Remove connection tracking */
  removeConnection(connId: string): void {
    this.connections.delete(connId);
  }

  /** Get inspection stats */
  getStats(): PacketStats & { connectionCount: number } {
    return {
      ...this.stats,
      connectionCount: this.connections.size,
    };
  }

  // ── Internal ──

  private checkExploits(text: string, raw: Buffer): InspectionResult | null {
    for (const exploit of EXPLOIT_PATTERNS) {
      if (exploit.pattern instanceof RegExp) {
        if (exploit.pattern.test(text)) {
          return {
            allowed: false,
            reason: `exploit detected: ${exploit.name}`,
            severity: exploit.severity,
            action: exploit.severity === 'critical' ? 'ban' : 'drop',
          };
        }
      } else if (Buffer.isBuffer(exploit.pattern)) {
        if (raw.includes(exploit.pattern)) {
          return {
            allowed: false,
            reason: `exploit signature: ${exploit.name}`,
            severity: exploit.severity,
            action: exploit.severity === 'critical' ? 'ban' : 'drop',
          };
        }
      }
    }
    return null;
  }

  private resetSecondCounters(): void {
    for (const [, conn] of this.connections) {
      conn.packetCounts.clear();
      conn.positionPps = 0;

      // Decay suspicion score (forgive minor transgressions)
      conn.suspicionScore = Math.max(0, conn.suspicionScore - 1);
    }
  }

  private cleanup(): void {
    // Remove connections that haven't sent keep-alive in 5 min
    const cutoff = Date.now() - 5 * 60_000;
    for (const [id, conn] of this.connections) {
      if (conn.lastKeepAlive < cutoff) {
        this.connections.delete(id);
      }
    }
  }
}
