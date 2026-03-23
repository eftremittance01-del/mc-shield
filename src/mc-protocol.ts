/**
 * Minecraft Protocol Parser
 *
 * Parses the MC handshake packet to validate connections before
 * they ever reach the real server. Catches:
 * - Oversized packets (attack payloads)
 * - Invalid protocol versions (bot tools)
 * - Malformed VarInts (crash exploits)
 * - Invalid next-state values
 */

import { KNOWN_PROTOCOL_VERSIONS } from './config.js';

export interface HandshakePacket {
  packetId: number;
  protocolVersion: number;
  serverAddress: string;
  serverPort: number;
  nextState: number; // 1 = status ping, 2 = login
}

export interface ParseResult {
  valid: boolean;
  handshake?: HandshakePacket;
  reason?: string;
}

/**
 * Read a VarInt from a buffer. Returns [value, bytesRead] or throws.
 * MC VarInts are max 5 bytes.
 */
export function readVarInt(buf: Buffer, offset: number): [number, number] {
  let value = 0;
  let length = 0;
  let currentByte: number;

  do {
    if (offset + length >= buf.length) {
      throw new Error('VarInt: buffer underflow');
    }
    if (length >= 5) {
      throw new Error('VarInt: too long (>5 bytes)');
    }

    currentByte = buf[offset + length];
    value |= (currentByte & 0x7f) << (length * 7);
    length++;
  } while ((currentByte & 0x80) !== 0);

  return [value, length];
}

/**
 * Read a MC string (VarInt length prefix + UTF-8 bytes)
 */
function readString(buf: Buffer, offset: number): [string, number] {
  const [strLen, lenBytes] = readVarInt(buf, offset);

  if (strLen < 0 || strLen > 32767) {
    throw new Error(`String: invalid length ${strLen}`);
  }

  const strStart = offset + lenBytes;
  if (strStart + strLen > buf.length) {
    throw new Error('String: buffer underflow');
  }

  const str = buf.subarray(strStart, strStart + strLen).toString('utf-8');
  return [str, lenBytes + strLen];
}

/**
 * Parse the first MC packet from raw TCP data.
 * Returns the handshake if it's a valid handshake (packet ID 0x00).
 */
export function parseHandshake(data: Buffer, maxSize: number): ParseResult {
  try {
    if (data.length < 2) {
      return { valid: false, reason: 'packet too small' };
    }

    if (data.length > maxSize) {
      return { valid: false, reason: `packet too large: ${data.length} > ${maxSize}` };
    }

    let offset = 0;

    // Packet length (VarInt)
    const [packetLen, packetLenBytes] = readVarInt(data, offset);
    offset += packetLenBytes;

    if (packetLen <= 0 || packetLen > maxSize) {
      return { valid: false, reason: `invalid packet length: ${packetLen}` };
    }

    // Packet ID (VarInt) — must be 0x00 for handshake
    const [packetId, packetIdBytes] = readVarInt(data, offset);
    offset += packetIdBytes;

    if (packetId !== 0x00) {
      return { valid: false, reason: `unexpected packet id: 0x${packetId.toString(16)}` };
    }

    // Protocol version (VarInt)
    const [protocolVersion, pvBytes] = readVarInt(data, offset);
    offset += pvBytes;

    // Server address (String)
    const [serverAddress, saBytes] = readString(data, offset);
    offset += saBytes;

    // Server port (unsigned short, big-endian)
    if (offset + 2 > data.length) {
      return { valid: false, reason: 'missing server port' };
    }
    const serverPort = data.readUInt16BE(offset);
    offset += 2;

    // Next state (VarInt) — 1=status, 2=login
    const [nextState] = readVarInt(data, offset);

    if (nextState !== 1 && nextState !== 2) {
      return { valid: false, reason: `invalid next state: ${nextState}` };
    }

    return {
      valid: true,
      handshake: {
        packetId,
        protocolVersion,
        serverAddress,
        serverPort,
        nextState,
      },
    };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : 'parse error' };
  }
}

/**
 * Check if a protocol version is known/valid
 */
export function isKnownProtocol(version: number): boolean {
  return version in KNOWN_PROTOCOL_VERSIONS;
}

/**
 * Get MC version string for a protocol version
 */
export function getVersionName(version: number): string {
  return KNOWN_PROTOCOL_VERSIONS[version] || `unknown(${version})`;
}
