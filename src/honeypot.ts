/**
 * Honeypot + Tarpit System
 *
 * Instead of just blocking attackers (who will just retry),
 * this module TRAPS them and wastes their resources:
 *
 *   1. TARPIT: Accept connections but send data extremely slowly
 *      (1 byte/sec). Ties up the attacker's connection slots.
 *
 *   2. FAKE SERVER: Respond to status pings with fake data.
 *      Makes the attacker think they're connecting to a real server
 *      but they never get in.
 *
 *   3. DECOY PORTS: Listen on common attack target ports
 *      (3389, 5900, 8080, etc). Anyone connecting = scanner → auto-ban.
 *
 *   4. INTELLIGENCE: Log everything attackers do for forensics.
 *      Build a profile of the attack tool being used.
 *
 * The goal: Make attacking your server EXPENSIVE for the attacker.
 * Every minute they waste on the honeypot is a minute they're not
 * attacking the real service.
 */

import net from 'node:net';
import type { Logger } from 'pino';

interface TarpitConnection {
  socket: net.Socket;
  ip: string;
  startTime: number;
  bytesSent: number;
  trickleInterval?: ReturnType<typeof setInterval>;
}

interface DecoyHit {
  ip: string;
  port: number;
  timestamp: number;
  bytesReceived: number;
  firstBytes: string; // hex of first 32 bytes (for fingerprinting)
}

export class Honeypot {
  private tarpits = new Map<string, TarpitConnection>();
  private decoyServers: net.Server[] = [];
  private decoyHits: DecoyHit[] = [];
  private log: Logger;

  // Fake MC server response (status ping)
  private fakeMotd: string;
  private fakeStatusResponse: Buffer;

  public stats = {
    activeTarpits: 0,
    totalTrapped: 0,
    totalTimeStolenMs: 0,
    totalBytesTrickled: 0,
    decoyHits: 0,
    uniqueAttackerIps: new Set<string>(),
  };

  // Callback: when a decoy is hit, report the IP for banning
  public onAttackerDetected?: (ip: string, port: number, reason: string) => void;

  constructor(log: Logger) {
    this.log = log;

    // Build fake MC status response
    this.fakeMotd = JSON.stringify({
      version: { name: '1.21.4', protocol: 769 },
      players: { max: 100, online: 47, sample: [] },
      description: { text: '\u00A76\u00A7lMinecraft Server' },
      enforcesSecureChat: false,
    });

    this.fakeStatusResponse = this.buildStatusPacket(this.fakeMotd);

    // Cleanup every 30s
    setInterval(() => this.cleanup(), 30_000);
  }

  /**
   * Tarpit a connection — accept it but drip data at 1 byte/sec.
   * The attacker's connection is tied up doing nothing.
   */
  tarpit(socket: net.Socket, ip: string): void {
    const connId = `${ip}:${socket.remotePort}`;

    this.stats.totalTrapped++;
    this.stats.activeTarpits++;
    this.stats.uniqueAttackerIps.add(ip);

    const conn: TarpitConnection = {
      socket,
      ip,
      startTime: Date.now(),
      bytesSent: 0,
    };

    // Send fake MC handshake response very slowly
    // Generate random-looking but valid-ish MC packet data
    const trickleData = this.generateTrickleData();
    let offset = 0;

    conn.trickleInterval = setInterval(() => {
      try {
        if (socket.destroyed || !socket.writable) {
          this.releaseTarpit(connId);
          return;
        }

        // Send 1-3 bytes per second
        const bytesToSend = Math.floor(Math.random() * 3) + 1;
        const chunk = trickleData.subarray(offset, offset + bytesToSend);
        socket.write(chunk);
        offset = (offset + bytesToSend) % trickleData.length;
        conn.bytesSent += bytesToSend;
        this.stats.totalBytesTrickled += bytesToSend;
      } catch {
        this.releaseTarpit(connId);
      }
    }, 1000);

    this.tarpits.set(connId, conn);

    socket.on('error', () => this.releaseTarpit(connId));
    socket.on('close', () => this.releaseTarpit(connId));

    // Max tarpit duration: 5 minutes (don't hold forever)
    setTimeout(() => this.releaseTarpit(connId), 5 * 60_000);

    this.log.debug({ ip, connId }, 'connection tarpitted');
  }

  /**
   * Respond to MC status pings with fake server info.
   * Wastes scanner time and hides real server details.
   */
  fakeStatusPing(socket: net.Socket, handshakeData: Buffer): void {
    try {
      socket.write(this.fakeStatusResponse);
      // Keep connection open for a bit (waste their time)
      setTimeout(() => {
        try { socket.destroy(); } catch { /* */ }
      }, 5000);
    } catch { /* */ }
  }

  /**
   * Start decoy port listeners.
   * Anyone connecting to these ports is a scanner — instant ban.
   */
  startDecoys(ports: number[]): void {
    for (const port of ports) {
      try {
        const server = net.createServer((socket) => {
          const ip = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';

          this.stats.decoyHits++;
          this.stats.uniqueAttackerIps.add(ip);

          // Capture first bytes for fingerprinting
          let firstBytes = '';
          socket.once('data', (data) => {
            firstBytes = data.subarray(0, 32).toString('hex');

            this.decoyHits.push({
              ip,
              port,
              timestamp: Date.now(),
              bytesReceived: data.length,
              firstBytes,
            });

            this.log.info({ ip, port, firstBytes: firstBytes.slice(0, 16) }, 'decoy hit — scanner detected');
          });

          // Notify for banning
          this.onAttackerDetected?.(ip, port, `hit decoy port ${port}`);

          // Tarpit the scanner too (double punishment)
          this.tarpit(socket, ip);
        });

        server.on('error', (err) => {
          this.log.debug({ port, err: (err as NodeJS.ErrnoException).code }, 'decoy port unavailable');
        });

        server.listen(port, '0.0.0.0', () => {
          this.log.info({ port }, 'decoy port active');
        });

        this.decoyServers.push(server);
      } catch {
        // Port may be in use — non-fatal
      }
    }
  }

  /** Get recent decoy hits */
  getDecoyHits(limit = 50): DecoyHit[] {
    return this.decoyHits.slice(-limit);
  }

  /** Get stats */
  getStats() {
    return {
      ...this.stats,
      uniqueAttackerCount: this.stats.uniqueAttackerIps.size,
    };
  }

  /** Shut down all honeypot systems */
  async shutdown(): Promise<void> {
    for (const [id] of this.tarpits) {
      this.releaseTarpit(id);
    }
    for (const server of this.decoyServers) {
      server.close();
    }
  }

  // ── Internal ──

  private releaseTarpit(connId: string): void {
    const conn = this.tarpits.get(connId);
    if (!conn) return;

    if (conn.trickleInterval) clearInterval(conn.trickleInterval);

    const duration = Date.now() - conn.startTime;
    this.stats.totalTimeStolenMs += duration;
    this.stats.activeTarpits = Math.max(0, this.stats.activeTarpits - 1);

    try { conn.socket.destroy(); } catch { /* */ }
    this.tarpits.delete(connId);

    if (duration > 5000) {
      this.log.info(
        { ip: conn.ip, durationSec: Math.round(duration / 1000), bytesSent: conn.bytesSent },
        'tarpit released — attacker wasted time',
      );
    }
  }

  private generateTrickleData(): Buffer {
    // Generate 1KB of random-looking MC packet data
    const buf = Buffer.alloc(1024);
    for (let i = 0; i < buf.length; i++) {
      // Mix of valid-looking VarInt headers and random data
      buf[i] = Math.random() > 0.3
        ? Math.floor(Math.random() * 256)
        : Math.floor(Math.random() * 128); // bias toward valid VarInt range
    }
    return buf;
  }

  private buildStatusPacket(json: string): Buffer {
    const jsonBuf = Buffer.from(json, 'utf-8');
    // MC packet: [packet length VarInt] [packet ID 0x00] [string length VarInt] [string]
    const parts: number[] = [];

    // String length as VarInt
    let strLen = jsonBuf.length;
    while (strLen > 0x7f) {
      parts.push((strLen & 0x7f) | 0x80);
      strLen >>>= 7;
    }
    parts.push(strLen);

    const header = Buffer.from([0x00, ...parts]);
    const packetData = Buffer.concat([header, jsonBuf]);

    // Prepend packet length
    const lenParts: number[] = [];
    let pLen = packetData.length;
    while (pLen > 0x7f) {
      lenParts.push((pLen & 0x7f) | 0x80);
      pLen >>>= 7;
    }
    lenParts.push(pLen);

    return Buffer.concat([Buffer.from(lenParts), packetData]);
  }

  private cleanup(): void {
    // Trim decoy hits
    if (this.decoyHits.length > 10000) {
      this.decoyHits = this.decoyHits.slice(-5000);
    }
  }
}
