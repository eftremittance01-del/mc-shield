/**
 * MC-Shield TCP Reverse Proxy — GOD MODE
 *
 * Every connection passes through ALL defense engines:
 *
 *   Connect → Rate Limit → Fingerprint → Protocol Validate
 *     → Deep Inspect → Circuit Break → Threat Intel → Proxy
 *
 * Under attack, the system self-adapts:
 *   - Threat engine raises alert level → thresholds tighten
 *   - Circuit breaker sheds load → only verified players get through
 *   - Honeypot traps attackers → wastes their resources
 *   - Threat intel remembers → attackers blocked instantly next time
 *   - All engines communicate → coordinated defense
 */

import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { parseHandshake, isKnownProtocol, getVersionName } from './mc-protocol.js';
import { RateLimiter } from './rate-limiter.js';
import { AttackSignatureDB } from './attack-signatures.js';
import type { ConnectionBehavior } from './attack-signatures.js';
import { ThreatEngine, ThreatLevel, THREAT_NAMES } from './threat-engine.js';
import { ConnectionFingerprinter } from './fingerprint.js';
import { CircuitBreaker, STAGE_NAMES } from './circuit-breaker.js';
import { ThreatIntelDB } from './threat-intel.js';
import { DeepPacketInspector } from './deep-inspect.js';
import { Honeypot } from './honeypot.js';
import type { ShieldConfig } from './config.js';
import type { Logger } from 'pino';

export interface ProxyStats {
  uptime: number;
  threatLevel: string;
  circuitStage: string;
  connections: {
    total: number;
    active: number;
    blocked: number;
    tarpitted: number;
    byVersion: Record<string, number>;
  };
  rateLimiter: {
    trackedIps: number;
    activeBans: number;
    totalBanned: number;
    blocksByReason: Record<string, number>;
  };
  fingerprinting: {
    totalFingerprinted: number;
    classifications: Record<string, number>;
  };
  threatIntel: {
    totalIps: number;
    trustedIps: number;
    knownAttackers: number;
    dirtySubnets: number;
    activeCampaigns: number;
  };
  deepInspection: {
    totalInspected: number;
    totalFlagged: number;
  };
  honeypot: {
    activeTarpits: number;
    totalTrapped: number;
    timeStolenSec: number;
    decoyHits: number;
  };
  bandwidth: {
    bytesIn: number;
    bytesOut: number;
  };
}

export class McProxy {
  private server: net.Server;
  private config: ShieldConfig;
  private log: Logger;
  private startTime = Date.now();

  // ── Defense Engines ──
  public rateLimiter: RateLimiter;
  public threatEngine: ThreatEngine;
  public fingerprinter: ConnectionFingerprinter;
  public circuitBreaker: CircuitBreaker;
  public signatureDB: AttackSignatureDB;
  public threatIntel: ThreatIntelDB;
  public deepInspector: DeepPacketInspector;
  public honeypot: Honeypot;

  // Stats
  private connectionsByVersion = new Map<string, number>();
  private bytesIn = 0;
  private bytesOut = 0;
  private totalConnections = 0;

  constructor(config: ShieldConfig, log: Logger) {
    this.config = config;
    this.log = log;

    // Initialize all defense engines
    this.rateLimiter = new RateLimiter(config);

    this.threatEngine = new ThreatEngine({
      maxConnsPerIp: config.maxConnsPerIp,
      connWindowMs: config.connWindowMs,
      maxConcurrentPerIp: config.maxConcurrentPerIp,
      maxConcurrentGlobal: config.maxConcurrentGlobal,
      handshakeTimeoutMs: config.handshakeTimeoutMs,
      maxHandshakeSize: config.maxHandshakeSize,
      synFloodRate: 60,
      banDurationMs: config.banDurationMs,
      violationsBeforeBan: config.violationsBeforeBan,
      challengeEnabled: false,
      honeypotEnabled: false,
    });

    this.fingerprinter = new ConnectionFingerprinter();
    this.signatureDB = new AttackSignatureDB();
    this.circuitBreaker = new CircuitBreaker(config.maxConcurrentGlobal);
    this.threatIntel = new ThreatIntelDB();
    this.deepInspector = new DeepPacketInspector();
    this.honeypot = new Honeypot(log);

    // ── Wire up cross-engine communication ──

    // Threat engine level changes → log
    this.threatEngine.onThreatChange = (level, prev, reason) => {
      const arrow = level > prev ? 'ESCALATED' : 'DE-ESCALATED';
      this.log.warn(
        { from: THREAT_NAMES[prev], to: THREAT_NAMES[level], reason },
        `THREAT ${arrow}`,
      );
    };

    // Circuit breaker trips → log
    this.circuitBreaker.on('trip', (stage: number, prev: number) => {
      this.log.warn(
        { from: STAGE_NAMES[prev as keyof typeof STAGE_NAMES], to: STAGE_NAMES[stage as keyof typeof STAGE_NAMES] },
        'CIRCUIT BREAKER TRIPPED',
      );
    });

    this.circuitBreaker.on('recover', (stage: number, prev: number) => {
      this.log.info(
        { from: STAGE_NAMES[prev as keyof typeof STAGE_NAMES], to: STAGE_NAMES[stage as keyof typeof STAGE_NAMES] },
        'circuit breaker recovering',
      );
    });

    // Honeypot attacker detection → ban
    this.honeypot.onAttackerDetected = (ip, port, reason) => {
      this.rateLimiter.banIp(ip, 24 * 60 * 60_000); // 24h ban
      this.threatIntel.recordBan(ip);
      this.log.warn({ ip, port, reason }, 'honeypot: attacker detected and banned');
    };

    // Create server
    this.server = net.createServer((socket) => this.handleConnection(socket));
    this.server.on('error', (err) => this.log.error({ err }, 'proxy server error'));
    this.server.maxConnections = config.maxConcurrentGlobal + 500;
  }

  async start(): Promise<void> {
    // Start decoy ports (common attack targets)
    this.honeypot.startDecoys([3389, 5900, 8443, 9090, 6379, 27017, 11211]);

    return new Promise((resolve, reject) => {
      this.server.listen(this.config.proxyPort, '0.0.0.0', () => {
        this.log.info(`MC-Shield ARMED on :${this.config.proxyPort}`);
        resolve();
      });
      this.server.once('error', reject);
    });
  }

  async stop(): Promise<void> {
    this.threatIntel.save(); // Persist intelligence
    await this.honeypot.shutdown();
    this.circuitBreaker.destroy();
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  getStats(): ProxyStats {
    const blocksByReason: Record<string, number> = {};
    for (const [reason, count] of this.rateLimiter.stats.blocksByReason) {
      blocksByReason[reason] = count;
    }

    const honeyStats = this.honeypot.getStats();

    return {
      uptime: Math.floor((Date.now() - this.startTime) / 1000),
      threatLevel: this.threatEngine.levelName,
      circuitStage: this.circuitBreaker.stageName,
      connections: {
        total: this.totalConnections,
        active: this.rateLimiter.stats.currentConnections,
        blocked: this.rateLimiter.stats.totalBlocked,
        tarpitted: honeyStats.activeTarpits,
        byVersion: Object.fromEntries(this.connectionsByVersion),
      },
      rateLimiter: {
        trackedIps: this.rateLimiter.trackedIps,
        activeBans: this.rateLimiter.stats.activeBans,
        totalBanned: this.rateLimiter.stats.totalBanned,
        blocksByReason,
      },
      fingerprinting: {
        totalFingerprinted: this.fingerprinter.stats.totalFingerprinted,
        classifications: { ...this.fingerprinter.stats.classifications },
      },
      threatIntel: this.threatIntel.stats,
      deepInspection: {
        totalInspected: this.deepInspector.stats.totalInspected,
        totalFlagged: this.deepInspector.stats.totalFlagged,
      },
      honeypot: {
        activeTarpits: honeyStats.activeTarpits,
        totalTrapped: honeyStats.totalTrapped,
        timeStolenSec: Math.round(honeyStats.totalTimeStolenMs / 1000),
        decoyHits: honeyStats.decoyHits,
      },
      bandwidth: {
        bytesIn: this.bytesIn,
        bytesOut: this.bytesOut,
      },
    };
  }

  private handleConnection(clientSocket: net.Socket): void {
    this.totalConnections++;
    const connId = randomUUID();
    const clientIp = clientSocket.remoteAddress?.replace('::ffff:', '') || 'unknown';

    clientSocket.setNoDelay(true);

    // ── Notify threat engine ──
    this.threatEngine.recordConnection(clientIp);

    // ── Gate 1: Threat Intel — instant reject known attackers ──
    const reputation = this.threatIntel.getReputation(clientIp);
    if (reputation < 10) {
      // Known attacker — tarpit instead of clean reject (waste their time)
      if (this.threatEngine.getThresholds().honeypotEnabled) {
        this.honeypot.tarpit(clientSocket, clientIp);
      } else {
        clientSocket.destroy();
      }
      this.threatEngine.recordBlock();
      return;
    }

    // ── Gate 2: Rate limiter ──
    const rateCheck = this.rateLimiter.checkConnection(clientIp);
    if (!rateCheck.allowed) {
      this.threatEngine.recordBlock();
      this.threatIntel.recordBad(clientIp);
      clientSocket.destroy();
      return;
    }

    // ── Gate 3: Circuit breaker ──
    const isWhitelisted = this.config.whitelistedIps.includes(clientIp);
    if (!this.circuitBreaker.shouldAccept(reputation, isWhitelisted)) {
      this.rateLimiter.onDisconnect(clientIp);
      this.threatEngine.recordBlock();
      clientSocket.destroy();
      return;
    }

    // ── Start fingerprinting ──
    this.fingerprinter.startTracking(connId, clientIp);

    // ── Gate 4: Handshake validation ──
    let handshakeComplete = false;
    const thresholds = this.threatEngine.getThresholds();

    const handshakeTimer = setTimeout(() => {
      if (!handshakeComplete) {
        this.rateLimiter.recordViolation(clientIp, 'handshake_timeout');
        this.threatIntel.recordBad(clientIp);
        this.threatEngine.recordBlock();
        this.fingerprinter.stopTracking(connId);
        clientSocket.destroy();
      }
    }, thresholds.handshakeTimeoutMs);

    let initialData = Buffer.alloc(0);

    const onData = (chunk: Buffer) => {
      initialData = Buffer.concat([initialData, chunk]);
      this.fingerprinter.recordData(connId, chunk.length);
      this.threatEngine.recordBytes(chunk.length);

      if (initialData.length > thresholds.maxHandshakeSize) {
        clearTimeout(handshakeTimer);
        this.rateLimiter.recordViolation(clientIp, 'invalid_handshake');
        this.threatIntel.recordBad(clientIp);
        this.threatEngine.recordBlock();
        this.threatEngine.recordInvalidPacket();
        this.fingerprinter.stopTracking(connId);
        clientSocket.destroy();
        return;
      }

      if (initialData.length < 2) return;

      const result = parseHandshake(initialData, thresholds.maxHandshakeSize);

      if (!result.valid) {
        if (result.reason?.includes('buffer underflow') && initialData.length < thresholds.maxHandshakeSize) {
          return;
        }

        clearTimeout(handshakeTimer);
        this.rateLimiter.recordViolation(clientIp, 'invalid_handshake');
        this.threatIntel.recordBad(clientIp);
        this.threatEngine.recordBlock();
        this.threatEngine.recordInvalidPacket();
        this.fingerprinter.stopTracking(connId);

        // Tarpit invalid handshakes during elevated threat
        if (this.threatEngine.level >= ThreatLevel.HIGH) {
          this.honeypot.tarpit(clientSocket, clientIp);
        } else {
          clientSocket.destroy();
        }
        return;
      }

      // Valid handshake!
      handshakeComplete = true;
      clearTimeout(handshakeTimer);
      clientSocket.removeListener('data', onData);

      const hs = result.handshake!;

      // ── Gate 5: Protocol version ──
      if (this.config.enforceProtocolVersion) {
        const allowedVersions = this.config.allowedProtocolVersions;
        const versionOk = allowedVersions.length === 0
          ? isKnownProtocol(hs.protocolVersion)
          : allowedVersions.includes(hs.protocolVersion);

        if (!versionOk) {
          this.rateLimiter.recordViolation(clientIp, 'invalid_protocol');
          this.threatIntel.recordBad(clientIp);
          this.threatEngine.recordBlock();
          this.fingerprinter.stopTracking(connId);
          clientSocket.destroy();
          return;
        }
      }

      // Record valid handshake
      this.fingerprinter.recordValidHandshake(connId, hs.protocolVersion);
      this.threatIntel.recordGood(clientIp, 'connect');

      // ── Gate 5.5: Attack signature check on handshake ──
      const protoSig = this.signatureDB.checkHandshake(initialData, hs.protocolVersion, hs.serverAddress);
      if (protoSig) {
        this.log.warn({ ip: clientIp, sig: protoSig.name, severity: protoSig.severity }, 'SIGNATURE HIT');
        this.rateLimiter.recordViolation(clientIp, 'invalid_handshake');
        this.threatIntel.recordBad(clientIp);
        if (protoSig.action === 'ban') this.rateLimiter.banIp(clientIp);
        this.fingerprinter.stopTracking(connId);
        clientSocket.destroy();
        return;
      }

      // Check for suspicious IP range (lower initial trust)
      if (this.signatureDB.isSuspiciousRange(clientIp)) {
        this.threatIntel.recordBad(clientIp); // slight penalty
      }

      // ── Gate 6: Fingerprint analysis ──
      const profile = this.fingerprinter.fingerprint(connId, clientIp);
      this.threatIntel.recordClassification(clientIp, profile.classification);

      if (profile.classification === 'attack_tool') {
        this.rateLimiter.banIp(clientIp);
        this.threatIntel.recordBan(clientIp);
        this.fingerprinter.stopTracking(connId);

        if (this.threatEngine.level >= ThreatLevel.ELEVATED) {
          this.honeypot.tarpit(clientSocket, clientIp);
        } else {
          clientSocket.destroy();
        }
        return;
      }

      // Track version
      const versionName = getVersionName(hs.protocolVersion);
      this.connectionsByVersion.set(versionName, (this.connectionsByVersion.get(versionName) || 0) + 1);

      // Status ping handling
      if (hs.nextState === 1) {
        if (this.threatEngine.level >= ThreatLevel.HIGH && !isWhitelisted) {
          // Under attack: serve fake status from honeypot
          this.honeypot.fakeStatusPing(clientSocket, initialData);
          this.rateLimiter.onDisconnect(clientIp);
          this.fingerprinter.stopTracking(connId);
          return;
        }
      } else {
        this.log.info(
          { ip: clientIp, version: versionName, trust: profile.trustScore, classification: profile.classification },
          'player connecting',
        );
      }

      // ── Pass to backend with deep inspection ──
      this.circuitBreaker.updateConnections(this.rateLimiter.stats.currentConnections);
      this.deepInspector.registerConnection(connId, 'login');
      this.proxyToBackend(connId, clientSocket, clientIp, initialData);
    };

    clientSocket.on('data', onData);

    clientSocket.on('error', () => {
      clearTimeout(handshakeTimer);
      this.rateLimiter.onDisconnect(clientIp);
      this.fingerprinter.stopTracking(connId);
      this.deepInspector.removeConnection(connId);
    });

    clientSocket.on('close', () => {
      clearTimeout(handshakeTimer);
      this.rateLimiter.onDisconnect(clientIp);
      this.fingerprinter.stopTracking(connId);
      this.deepInspector.removeConnection(connId);
      this.circuitBreaker.updateConnections(this.rateLimiter.stats.currentConnections);
    });
  }

  private proxyToBackend(connId: string, clientSocket: net.Socket, clientIp: string, initialData: Buffer): void {
    const backend = net.createConnection(
      { host: this.config.backendHost, port: this.config.backendPort },
      () => {
        this.circuitBreaker.recordSuccess();
        backend.write(initialData);

        // Track when player enters play state (after successful login)
        let loginPacketsSeen = 0;

        clientSocket.on('data', (chunk) => {
          this.bytesIn += chunk.length;
          this.threatEngine.recordBytes(chunk.length);
          this.fingerprinter.recordData(connId, chunk.length);

          // Attack signature scan (payload-level)
          const sigHit = this.signatureDB.checkPayload(chunk);
          if (sigHit) {
            this.log.warn({ ip: clientIp, sig: sigHit.name, severity: sigHit.severity }, 'PAYLOAD SIGNATURE HIT');
            if (sigHit.action === 'ban') {
              this.rateLimiter.banIp(clientIp);
              this.threatIntel.recordBan(clientIp);
              clientSocket.destroy();
              backend.destroy();
              return;
            } else if (sigHit.action === 'drop') {
              return; // drop packet, keep connection
            }
            this.threatIntel.recordBad(clientIp);
          }

          // Deep packet inspection (protocol-level)
          const inspection = this.deepInspector.inspect(connId, chunk);
          if (!inspection.allowed) {
            if (inspection.action === 'ban') {
              this.rateLimiter.banIp(clientIp);
              this.threatIntel.recordBan(clientIp);
              this.log.warn({ ip: clientIp, reason: inspection.reason }, 'DPI: banned');
              clientSocket.destroy();
              backend.destroy();
              return;
            } else if (inspection.action === 'drop') {
              // Drop this packet but keep connection
              return;
            }
            // 'throttle' or 'log' — forward anyway but record
            this.threatIntel.recordBad(clientIp);
          }

          backend.write(chunk);

          // Detect play state transition (crude but effective)
          loginPacketsSeen++;
          if (loginPacketsSeen === 5) {
            this.deepInspector.setState(connId, 'play');
            this.fingerprinter.recordPlayState(connId);
            this.threatIntel.recordGood(clientIp, 'play');
          }
        });

        backend.on('data', (chunk) => {
          this.bytesOut += chunk.length;
          clientSocket.write(chunk);
        });
      },
    );

    clientSocket.setTimeout(this.config.idleTimeoutMs, () => {
      clientSocket.destroy();
      backend.destroy();
    });

    backend.on('error', (err) => {
      this.circuitBreaker.recordError();
      this.circuitBreaker.updateBackendHealth(false);
      this.log.warn({ ip: clientIp, err: err.message }, 'backend error');
      clientSocket.destroy();
    });

    backend.on('connect', () => {
      this.circuitBreaker.updateBackendHealth(true);
    });

    backend.on('close', () => clientSocket.destroy());
    clientSocket.on('error', () => backend.destroy());
    clientSocket.on('close', () => backend.destroy());
  }
}
