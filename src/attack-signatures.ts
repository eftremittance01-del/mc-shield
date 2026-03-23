/**
 * Attack Signature Database — Built-in Pentester Knowledge
 *
 * This is the brain that makes MC-Shield self-sufficient.
 * Instead of connecting to external tools, we carry their
 * knowledge INSIDE the binary.
 *
 * Every signature here comes from real attack techniques used by:
 *   - nmap (port scanning + OS fingerprinting patterns)
 *   - nuclei (vulnerability template patterns)
 *   - sqlmap (injection signatures)
 *   - nikto (web server misconfig patterns)
 *   - hydra (brute force behavioral patterns)
 *   - masscan (high-rate scan signatures)
 *   - metasploit (exploit payload patterns)
 *
 * Three detection categories:
 *   1. NETWORK — TCP/IP level patterns (how attack tools behave)
 *   2. PROTOCOL — MC protocol abuse patterns
 *   3. PAYLOAD — Content-level exploit signatures
 */

// ══════════════════════════════════════════
// 1. NETWORK SIGNATURES
// How attack tools behave at the TCP level
// ══════════════════════════════════════════

export interface NetworkSignature {
  name: string;
  tool: string;
  description: string;
  detect: (conn: ConnectionBehavior) => boolean;
  severity: 'low' | 'medium' | 'high' | 'critical';
  action: 'log' | 'throttle' | 'drop' | 'ban' | 'tarpit';
}

export interface ConnectionBehavior {
  /** Time from TCP connect to first data byte (ms) */
  firstByteMs: number;
  /** Total packets received in first 5 seconds */
  earlyPacketCount: number;
  /** Packet sizes (first 10) */
  packetSizes: number[];
  /** Inter-packet timing variance (coefficient of variation) */
  timingVariance: number;
  /** Duration of connection before disconnect (ms) */
  durationMs: number;
  /** Whether handshake was valid MC protocol */
  validHandshake: boolean;
  /** Number of connections from this IP in last 60s */
  recentConnectionCount: number;
  /** Bytes sent total */
  bytesSent: number;
  /** Protocol version if valid */
  protocolVersion: number;
}

export const NETWORK_SIGNATURES: NetworkSignature[] = [
  // ── nmap SYN scan ──
  // nmap -sS sends SYN, gets SYN-ACK, then RST (never completes handshake)
  // But at our layer we see: connect → no data → fast disconnect
  {
    name: 'nmap-syn-scan',
    tool: 'nmap',
    description: 'SYN scan: connect with no data, disconnect < 500ms',
    detect: (c) => c.firstByteMs === 0 && c.durationMs < 500 && c.earlyPacketCount === 0,
    severity: 'medium',
    action: 'ban',
  },

  // ── nmap version scan ──
  // nmap -sV connects, sends probes, disconnects rapidly
  {
    name: 'nmap-version-scan',
    tool: 'nmap',
    description: 'Version scan: connect, send small probe, disconnect < 2s',
    detect: (c) =>
      c.firstByteMs < 10 &&
      c.durationMs < 2000 &&
      c.earlyPacketCount <= 3 &&
      c.packetSizes.length > 0 &&
      c.packetSizes[0] < 50 &&
      !c.validHandshake,
    severity: 'medium',
    action: 'ban',
  },

  // ── masscan ──
  // masscan sends SYN at extreme rates, never sends data
  // Signature: many connections from same IP, zero data, uniform timing
  {
    name: 'masscan-flood',
    tool: 'masscan',
    description: 'High-rate connect flood with zero data (masscan pattern)',
    detect: (c) =>
      c.recentConnectionCount > 20 &&
      c.earlyPacketCount === 0 &&
      c.firstByteMs === 0,
    severity: 'critical',
    action: 'ban',
  },

  // ── zgrab/zmap ──
  // Internet-wide scanners: single connection, grab banner, leave
  {
    name: 'banner-grab',
    tool: 'zgrab/zmap',
    description: 'Single connection, small probe, fast disconnect (banner grab)',
    detect: (c) =>
      c.durationMs < 3000 &&
      c.earlyPacketCount <= 2 &&
      c.packetSizes.length === 1 &&
      c.packetSizes[0] < 100 &&
      !c.validHandshake,
    severity: 'medium',
    action: 'drop',
  },

  // ── Slowloris / slow attack ──
  // Connect and trickle data extremely slowly to hold connections open
  {
    name: 'slowloris',
    tool: 'slowloris',
    description: 'Connection open > 30s with < 100 bytes sent (resource exhaustion)',
    detect: (c) =>
      c.durationMs > 30_000 &&
      c.bytesSent < 100 &&
      c.earlyPacketCount < 5,
    severity: 'high',
    action: 'drop',
  },

  // ── Connection flood (generic botnet) ──
  // Many rapid connections from same IP, may or may not send data
  {
    name: 'conn-flood',
    tool: 'botnet',
    description: 'Connection flood: > 30 connections in 60s from single IP',
    detect: (c) => c.recentConnectionCount > 30,
    severity: 'critical',
    action: 'ban',
  },

  // ── Uniform packet bot ──
  // Bots send identical packet sizes with clockwork timing
  // Real humans have natural variance
  {
    name: 'bot-uniform-packets',
    tool: 'bot',
    description: 'Identical packet sizes + regular timing (automated tool)',
    detect: (c) =>
      c.packetSizes.length >= 5 &&
      c.timingVariance < 0.05 &&
      new Set(c.packetSizes).size <= 2,
    severity: 'medium',
    action: 'throttle',
  },

  // ── Instant connect-send-disconnect (fuzzer) ──
  // Fuzz tools connect, blast data, disconnect in < 50ms
  {
    name: 'protocol-fuzzer',
    tool: 'fuzzer',
    description: 'Connect → blast data → disconnect in < 50ms (fuzzing)',
    detect: (c) =>
      c.durationMs < 50 &&
      c.bytesSent > 100 &&
      !c.validHandshake,
    severity: 'high',
    action: 'ban',
  },

  // ── Metasploit/exploit framework ──
  // Characteristic: connect, send staged payload (often > 500 bytes first packet),
  // wait for response, disconnect
  {
    name: 'exploit-framework',
    tool: 'metasploit',
    description: 'Large first packet + fast disconnect (staged exploit pattern)',
    detect: (c) =>
      c.packetSizes.length >= 1 &&
      c.packetSizes[0] > 500 &&
      c.durationMs < 5000 &&
      !c.validHandshake,
    severity: 'critical',
    action: 'ban',
  },
];

// ══════════════════════════════════════════
// 2. PROTOCOL SIGNATURES
// MC-specific protocol abuse patterns
// ══════════════════════════════════════════

export interface ProtocolSignature {
  name: string;
  description: string;
  /** Check against raw handshake data */
  detectHandshake?: (data: Buffer, protocolVersion: number, serverAddress: string) => boolean;
  /** Check against play-state packet */
  detectPacket?: (packetId: number, data: Buffer) => boolean;
  severity: 'low' | 'medium' | 'high' | 'critical';
  action: 'log' | 'throttle' | 'drop' | 'ban';
}

export const PROTOCOL_SIGNATURES: ProtocolSignature[] = [
  // ── Forged server address (domain fronting) ──
  {
    name: 'forged-address',
    description: 'Handshake server address contains suspicious characters',
    detectHandshake: (_data, _pv, addr) =>
      /[<>"'{}|\\^`]/.test(addr) ||        // injection chars
      addr.length > 255 ||                   // too long
      addr.includes('\x00') ||               // null bytes
      addr.includes('${'),                   // JNDI
    severity: 'critical',
    action: 'ban',
  },

  // ── Protocol version abuse ──
  // Attackers use ancient/invalid protocol versions to probe
  {
    name: 'ancient-protocol',
    description: 'Protocol version < 1.7 (used by scanning tools, not real players)',
    detectHandshake: (_data, pv) => pv > 0 && pv < 4,
    severity: 'medium',
    action: 'drop',
  },

  // ── Impossibly high protocol version ──
  {
    name: 'future-protocol',
    description: 'Protocol version unreasonably high (crafted packet)',
    detectHandshake: (_data, pv) => pv > 1000,
    severity: 'high',
    action: 'ban',
  },

  // ── Oversized handshake (buffer overflow attempt) ──
  {
    name: 'oversized-handshake',
    description: 'Handshake packet > 300 bytes (normal is ~50-200)',
    detectHandshake: (data) => data.length > 300,
    severity: 'medium',
    action: 'drop',
  },

  // ── Null byte injection ──
  {
    name: 'null-injection',
    description: 'Null bytes in handshake (injection/overflow attempt)',
    detectHandshake: (data) => {
      // Check for null bytes in the string portions (after header)
      const strPortion = data.subarray(5); // skip VarInt header
      for (let i = 0; i < strPortion.length - 2; i++) {
        if (strPortion[i] === 0x00 && strPortion[i + 1] !== 0x00) {
          return true;
        }
      }
      return false;
    },
    severity: 'high',
    action: 'ban',
  },
];

// ══════════════════════════════════════════
// 3. PAYLOAD SIGNATURES
// Content-level exploit patterns
// ══════════════════════════════════════════

export interface PayloadSignature {
  name: string;
  description: string;
  /** Pattern to match against packet content */
  pattern: RegExp | Buffer;
  /** Match against raw bytes (true) or UTF-8 string (false) */
  binary: boolean;
  severity: 'low' | 'medium' | 'high' | 'critical';
  action: 'log' | 'throttle' | 'drop' | 'ban';
}

export const PAYLOAD_SIGNATURES: PayloadSignature[] = [
  // ── Log4Shell (CVE-2021-44228) — all known obfuscations ──
  { name: 'log4shell-basic', description: 'Log4j JNDI injection', pattern: /\$\{jndi:/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'log4shell-lower', description: 'Log4j JNDI (lower)', pattern: /\$\{lower:j\}.*ndi/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'log4shell-upper', description: 'Log4j JNDI (upper)', pattern: /\$\{upper:j\}.*ndi/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'log4shell-env', description: 'Log4j JNDI (env)', pattern: /\$\{env:.*\}.*\$\{.*jndi/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'log4shell-nested', description: 'Log4j nested lookup', pattern: /\$\{[^}]*\$\{[^}]*jndi/i, binary: false, severity: 'critical', action: 'ban' },

  // ── Text4Shell (CVE-2022-42889) ──
  { name: 'text4shell', description: 'Apache Commons Text injection', pattern: /\$\{(script|dns|url):/i, binary: false, severity: 'critical', action: 'ban' },

  // ── Spring4Shell (CVE-2022-22965) ──
  { name: 'spring4shell', description: 'Spring class loader manipulation', pattern: /class\.module\.classLoader/i, binary: false, severity: 'critical', action: 'ban' },

  // ── Command injection patterns ──
  { name: 'cmd-inject-semicolon', description: 'Command injection via semicolon', pattern: /;\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|python|perl|ruby|php)\s/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'cmd-inject-pipe', description: 'Command injection via pipe', pattern: /\|\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\s/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'cmd-inject-backtick', description: 'Command injection via backtick', pattern: /`(cat|ls|id|whoami|wget|curl|bash|sh)`/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'cmd-inject-subshell', description: 'Command injection via $()', pattern: /\$\((cat|ls|id|whoami|wget|curl|bash|sh)\)/i, binary: false, severity: 'critical', action: 'ban' },

  // ── Path traversal ──
  { name: 'path-traversal', description: 'Directory traversal attempt', pattern: /\.\.[\/\\]{1,}(etc|proc|sys|var|tmp|boot|root|home|usr)/i, binary: false, severity: 'high', action: 'ban' },
  { name: 'path-traversal-null', description: 'Null byte path traversal', pattern: /\.\.[\/\\].*%00/i, binary: false, severity: 'critical', action: 'ban' },

  // ── SQL injection (from sqlmap knowledge) ──
  { name: 'sqli-union', description: 'UNION-based SQL injection', pattern: /union\s+(all\s+)?select\s/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'sqli-stacked', description: 'Stacked query injection', pattern: /;\s*(select|insert|update|delete|drop|alter|create|exec|declare)\s/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'sqli-boolean', description: 'Boolean-based blind SQLi', pattern: /'\s*(or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i, binary: false, severity: 'high', action: 'drop' },
  { name: 'sqli-time', description: 'Time-based blind SQLi', pattern: /(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'sqli-error', description: 'Error-based SQLi', pattern: /(extractvalue|updatexml|xmltype|dbms_pipe)\s*\(/i, binary: false, severity: 'critical', action: 'ban' },

  // ── XSS patterns ──
  { name: 'xss-script', description: 'Script tag injection', pattern: /<script[\s>]/i, binary: false, severity: 'high', action: 'drop' },
  { name: 'xss-event', description: 'Event handler injection', pattern: /\bon(error|load|click|mouseover|focus|blur)\s*=/i, binary: false, severity: 'high', action: 'drop' },
  { name: 'xss-javascript', description: 'JavaScript protocol injection', pattern: /javascript\s*:/i, binary: false, severity: 'high', action: 'drop' },

  // ── MC-specific exploits ──
  { name: 'mc-chat-overflow', description: 'MC chat section sign flood', pattern: /\u00A7{20,}/, binary: false, severity: 'medium', action: 'drop' },
  { name: 'mc-book-crash', description: 'MC book NBT overflow', pattern: /\x0C\x00.{500,}/s, binary: true, severity: 'high', action: 'ban' },
  { name: 'mc-chat-spam-pattern', description: 'Repeated chat pattern (bot)', pattern: /(.{10,})\1{4,}/, binary: false, severity: 'medium', action: 'throttle' },

  // ── Unicode abuse ──
  { name: 'unicode-rtl', description: 'RTL override (disguise attack)', pattern: /[\u202A-\u202E\u2066-\u2069]{2,}/, binary: false, severity: 'medium', action: 'drop' },
  { name: 'unicode-invisible', description: 'Invisible character flood', pattern: /[\u200B-\u200F\u2060-\u206F]{5,}/, binary: false, severity: 'low', action: 'log' },

  // ── Shellshock (CVE-2014-6271) — still common ──
  { name: 'shellshock', description: 'Shellshock bash function injection', pattern: /\(\)\s*\{[^}]*\}\s*;/, binary: false, severity: 'critical', action: 'ban' },

  // ── SSRF patterns ──
  { name: 'ssrf-internal', description: 'SSRF to internal network', pattern: /https?:\/\/(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|0\.0\.0\.0|localhost)/i, binary: false, severity: 'critical', action: 'ban' },
  { name: 'ssrf-cloud-meta', description: 'SSRF to cloud metadata', pattern: /169\.254\.169\.254|metadata\.google|metadata\.azure/i, binary: false, severity: 'critical', action: 'ban' },

  // ── Deserialization attacks ──
  { name: 'java-deser', description: 'Java deserialization gadget', pattern: Buffer.from('aced0005', 'hex'), binary: true, severity: 'critical', action: 'ban' },
  { name: 'java-deser-class', description: 'Java dangerous class reference', pattern: /java\.lang\.Runtime|ProcessBuilder|getRuntime|ysoserial|CommonsCollections/i, binary: false, severity: 'critical', action: 'ban' },
];

// ══════════════════════════════════════════
// 4. KNOWN MALICIOUS ASN/SUBNET RANGES
// Data centers commonly used for attacks
// ══════════════════════════════════════════

export const SUSPICIOUS_ASN_PREFIXES = [
  // These are /16 and /8 ranges known for hosting botnets
  // Not auto-blocked, but get lower initial trust score
  '185.220.',  // Tor exit nodes (common for attacks)
  '198.98.',   // BuyVM (cheap VPS, popular with attackers)
  '23.129.',   // Emerald Onion (Tor)
  '45.153.',   // Cheap hosting, frequent abuse
  '193.218.',  // Abuse-heavy range
];

// ══════════════════════════════════════════
// 5. MASTER DETECTION ENGINE
// Runs all signatures against data
// ══════════════════════════════════════════

export class AttackSignatureDB {
  public stats = {
    totalChecks: 0,
    detections: 0,
    bySignature: new Map<string, number>(),
    bySeverity: { low: 0, medium: 0, high: 0, critical: 0 },
  };

  /** Check a connection's behavior against network signatures */
  checkNetwork(behavior: ConnectionBehavior): NetworkSignature | null {
    this.stats.totalChecks++;
    for (const sig of NETWORK_SIGNATURES) {
      if (sig.detect(behavior)) {
        this.recordDetection(sig.name, sig.severity);
        return sig;
      }
    }
    return null;
  }

  /** Check handshake data against protocol signatures */
  checkHandshake(data: Buffer, protocolVersion: number, serverAddress: string): ProtocolSignature | null {
    this.stats.totalChecks++;
    for (const sig of PROTOCOL_SIGNATURES) {
      if (sig.detectHandshake?.(data, protocolVersion, serverAddress)) {
        this.recordDetection(sig.name, sig.severity);
        return sig;
      }
    }
    return null;
  }

  /** Check packet content against payload signatures */
  checkPayload(data: Buffer): PayloadSignature | null {
    this.stats.totalChecks++;

    // Convert to string once for regex checks
    const text = data.toString('utf-8');

    for (const sig of PAYLOAD_SIGNATURES) {
      if (sig.binary) {
        if (sig.pattern instanceof RegExp) {
          if (sig.pattern.test(text)) {
            this.recordDetection(sig.name, sig.severity);
            return sig;
          }
        } else if (Buffer.isBuffer(sig.pattern)) {
          if (data.includes(sig.pattern)) {
            this.recordDetection(sig.name, sig.severity);
            return sig;
          }
        }
      } else {
        if (sig.pattern instanceof RegExp && sig.pattern.test(text)) {
          this.recordDetection(sig.name, sig.severity);
          return sig;
        }
      }
    }
    return null;
  }

  /** Check if an IP is from a suspicious range */
  isSuspiciousRange(ip: string): boolean {
    return SUSPICIOUS_ASN_PREFIXES.some((prefix) => ip.startsWith(prefix));
  }

  /** Get detection stats */
  getStats() {
    const topSignatures = [...this.stats.bySignature.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([name, count]) => ({ name, count }));

    return {
      totalChecks: this.stats.totalChecks,
      totalDetections: this.stats.detections,
      bySeverity: { ...this.stats.bySeverity },
      topSignatures,
      signatureCount: {
        network: NETWORK_SIGNATURES.length,
        protocol: PROTOCOL_SIGNATURES.length,
        payload: PAYLOAD_SIGNATURES.length,
        total: NETWORK_SIGNATURES.length + PROTOCOL_SIGNATURES.length + PAYLOAD_SIGNATURES.length,
      },
    };
  }

  private recordDetection(name: string, severity: string): void {
    this.stats.detections++;
    this.stats.bySignature.set(name, (this.stats.bySignature.get(name) || 0) + 1);
    if (severity in this.stats.bySeverity) {
      this.stats.bySeverity[severity as keyof typeof this.stats.bySeverity]++;
    }
  }
}
