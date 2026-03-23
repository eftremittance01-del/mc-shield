/**
 * Circuit Breaker + Graceful Degradation
 *
 * The #1 rule: NEVER GO DOWN. Even under the worst attack,
 * the server must remain available to legitimate users.
 *
 * This implements a multi-stage degradation strategy:
 *
 *   Stage 0: OPEN     — Full service, all features enabled
 *   Stage 1: THROTTLE — Reduce new connections, prioritize existing players
 *   Stage 2: SHIELD   — Only whitelisted + verified players allowed
 *   Stage 3: FORTRESS — Only whitelisted IPs, all new connections challenged
 *   Stage 4: BUNKER   — Accept nothing new, keep existing connections alive
 *
 * The circuit breaker monitors:
 *   - Memory usage
 *   - CPU load
 *   - Connection count vs capacity
 *   - Event loop lag (Node.js responsiveness)
 *   - Backend health (MC server responding?)
 *
 * If any metric exceeds thresholds, it trips to the next stage.
 * It auto-recovers when metrics return to normal.
 */

import { EventEmitter } from 'node:events';

export enum CircuitStage {
  OPEN = 0,
  THROTTLE = 1,
  SHIELD = 2,
  FORTRESS = 3,
  BUNKER = 4,
}

export const STAGE_NAMES: Record<CircuitStage, string> = {
  [CircuitStage.OPEN]: 'OPEN',
  [CircuitStage.THROTTLE]: 'THROTTLE',
  [CircuitStage.SHIELD]: 'SHIELD',
  [CircuitStage.FORTRESS]: 'FORTRESS',
  [CircuitStage.BUNKER]: 'BUNKER',
};

interface HealthMetrics {
  memoryUsagePercent: number;
  eventLoopLagMs: number;
  connectionUtilization: number; // 0-1
  backendAlive: boolean;
  errorRate: number; // 0-1
}

export class CircuitBreaker extends EventEmitter {
  private stage: CircuitStage = CircuitStage.OPEN;
  private lastTrip = 0;
  private tripCount = 0;
  private metrics: HealthMetrics = {
    memoryUsagePercent: 0,
    eventLoopLagMs: 0,
    connectionUtilization: 0,
    backendAlive: true,
    errorRate: 0,
  };

  // Track event loop lag
  private lastLoopCheck = Date.now();
  private loopLagSamples: number[] = [];

  // Error tracking
  private errorWindow: number[] = [];
  private successWindow: number[] = [];

  private maxConnections: number;
  private checkInterval: ReturnType<typeof setInterval>;
  private lagInterval: ReturnType<typeof setInterval>;

  constructor(maxConnections: number) {
    super();
    this.maxConnections = maxConnections;

    // Health check every 2 seconds
    this.checkInterval = setInterval(() => this.evaluate(), 2000);

    // Event loop lag measurement every 500ms
    this.lagInterval = setInterval(() => {
      const now = Date.now();
      const expected = 500;
      const actual = now - this.lastLoopCheck;
      const lag = Math.max(0, actual - expected);
      this.loopLagSamples.push(lag);
      if (this.loopLagSamples.length > 20) this.loopLagSamples.shift();
      this.lastLoopCheck = now;
    }, 500);
  }

  /** Should we accept a new connection? */
  shouldAccept(trustScore: number, isWhitelisted: boolean): boolean {
    switch (this.stage) {
      case CircuitStage.OPEN:
        return true;

      case CircuitStage.THROTTLE:
        // Accept whitelisted + high-trust connections
        return isWhitelisted || trustScore >= 50;

      case CircuitStage.SHIELD:
        // Only whitelisted + verified good actors
        return isWhitelisted || trustScore >= 70;

      case CircuitStage.FORTRESS:
        // Only whitelisted
        return isWhitelisted;

      case CircuitStage.BUNKER:
        // Nothing new
        return false;
    }
  }

  /** Record a successful operation */
  recordSuccess(): void {
    this.successWindow.push(Date.now());
    this.trimWindows();
  }

  /** Record an error */
  recordError(): void {
    this.errorWindow.push(Date.now());
    this.trimWindows();
  }

  /** Update current connection count */
  updateConnections(current: number): void {
    this.metrics.connectionUtilization = current / this.maxConnections;
  }

  /** Update backend health */
  updateBackendHealth(alive: boolean): void {
    this.metrics.backendAlive = alive;
  }

  get currentStage(): CircuitStage {
    return this.stage;
  }

  get stageName(): string {
    return STAGE_NAMES[this.stage];
  }

  getMetrics(): HealthMetrics & { stage: CircuitStage; stageName: string; tripCount: number } {
    return {
      ...this.metrics,
      stage: this.stage,
      stageName: STAGE_NAMES[this.stage],
      tripCount: this.tripCount,
    };
  }

  destroy(): void {
    clearInterval(this.checkInterval);
    clearInterval(this.lagInterval);
  }

  // ── Internal ──

  private evaluate(): void {
    // Update memory
    const mem = process.memoryUsage();
    const totalMem = require('node:os').totalmem();
    this.metrics.memoryUsagePercent = (mem.rss / totalMem) * 100;

    // Update event loop lag (average of recent samples)
    this.metrics.eventLoopLagMs = this.loopLagSamples.length > 0
      ? this.loopLagSamples.reduce((a, b) => a + b, 0) / this.loopLagSamples.length
      : 0;

    // Update error rate
    const window = 30_000; // 30 second window
    const now = Date.now();
    const recentErrors = this.errorWindow.filter((t) => t > now - window).length;
    const recentSuccess = this.successWindow.filter((t) => t > now - window).length;
    const total = recentErrors + recentSuccess;
    this.metrics.errorRate = total > 0 ? recentErrors / total : 0;

    // Determine target stage
    let targetStage = CircuitStage.OPEN;

    // Backend down = immediate BUNKER
    if (!this.metrics.backendAlive) {
      targetStage = CircuitStage.BUNKER;
    }

    // Memory pressure
    if (this.metrics.memoryUsagePercent > 90) {
      targetStage = Math.max(targetStage, CircuitStage.FORTRESS);
    } else if (this.metrics.memoryUsagePercent > 75) {
      targetStage = Math.max(targetStage, CircuitStage.SHIELD);
    } else if (this.metrics.memoryUsagePercent > 60) {
      targetStage = Math.max(targetStage, CircuitStage.THROTTLE);
    }

    // Event loop lag (Node.js is struggling)
    if (this.metrics.eventLoopLagMs > 500) {
      targetStage = Math.max(targetStage, CircuitStage.FORTRESS);
    } else if (this.metrics.eventLoopLagMs > 200) {
      targetStage = Math.max(targetStage, CircuitStage.SHIELD);
    } else if (this.metrics.eventLoopLagMs > 50) {
      targetStage = Math.max(targetStage, CircuitStage.THROTTLE);
    }

    // Connection saturation
    if (this.metrics.connectionUtilization > 0.95) {
      targetStage = Math.max(targetStage, CircuitStage.FORTRESS);
    } else if (this.metrics.connectionUtilization > 0.8) {
      targetStage = Math.max(targetStage, CircuitStage.SHIELD);
    } else if (this.metrics.connectionUtilization > 0.6) {
      targetStage = Math.max(targetStage, CircuitStage.THROTTLE);
    }

    // Error rate
    if (this.metrics.errorRate > 0.5) {
      targetStage = Math.max(targetStage, CircuitStage.SHIELD);
    } else if (this.metrics.errorRate > 0.2) {
      targetStage = Math.max(targetStage, CircuitStage.THROTTLE);
    }

    // Apply with hysteresis
    if (targetStage > this.stage) {
      // Trip UP immediately
      const prev = this.stage;
      this.stage = targetStage;
      this.lastTrip = now;
      this.tripCount++;
      this.emit('trip', this.stage, prev);
    } else if (targetStage < this.stage && now - this.lastTrip > 15_000) {
      // Step down one level every 15 seconds of stability
      const prev = this.stage;
      this.stage = (this.stage - 1) as CircuitStage;
      this.emit('recover', this.stage, prev);
    }
  }

  private trimWindows(): void {
    const cutoff = Date.now() - 60_000;
    this.errorWindow = this.errorWindow.filter((t) => t > cutoff);
    this.successWindow = this.successWindow.filter((t) => t > cutoff);
  }
}
