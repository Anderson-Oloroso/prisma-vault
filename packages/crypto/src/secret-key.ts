import { sha256 } from '@noble/hashes/sha2';
import { SECRET_KEY_CHAR_COUNT, SECRET_KEY_PREFIX } from '@prisma-vault/shared';
import { randomBytes, zeroize } from './zeroize.js';

const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CROCKFORD_MAP: Record<string, number> = (() => {
  const map: Record<string, number> = {};
  for (let i = 0; i < CROCKFORD_ALPHABET.length; i += 1) {
    const ch = CROCKFORD_ALPHABET[i];
    if (ch) {
      map[ch] = i;
    }
  }
  // Crockford tolerance for common visual lookalikes
  map['O'] = 0;
  map['I'] = 1;
  map['L'] = 1;
  return map;
})();

const SECRET_ENTROPY_BYTES = 16; // 128 bits
const TOTAL_SECRET_BITS = 140; // 28 * 5 bits = 128-bit entropy + 12-bit checksum

function computeChecksum12Bits(entropy: Uint8Array): number {
  const digest = sha256(entropy);
  const b0 = digest[0] ?? 0;
  const b1 = digest[1] ?? 0;
  // Top 12 bits of SHA-256(entropy)
  const checksum = ((b0 << 4) | (b1 >>> 4)) & 0x0fff;
  zeroize(digest);
  return checksum;
}

function encode28CrockfordChars(entropy: Uint8Array): string {
  if (entropy.byteLength !== SECRET_ENTROPY_BYTES) {
    throw new Error('Secret Key entropy must be exactly 16 bytes (128 bits)');
  }
  const checksum = computeChecksum12Bits(entropy);

  // Build 140-bit stream: 128 bits entropy + 12 bits checksum
  // Represented across 28 5-bit symbols
  const bits: number[] = [];
  for (let i = 0; i < entropy.length; i += 1) {
    const byte = entropy[i] ?? 0;
    for (let b = 7; b >= 0; b -= 1) {
      bits.push((byte >>> b) & 1);
    }
  }
  for (let b = 11; b >= 0; b -= 1) {
    bits.push((checksum >>> b) & 1);
  }

  let raw = '';
  for (let i = 0; i < TOTAL_SECRET_BITS; i += 5) {
    const val =
      ((bits[i] ?? 0) << 4) |
      ((bits[i + 1] ?? 0) << 3) |
      ((bits[i + 2] ?? 0) << 2) |
      ((bits[i + 3] ?? 0) << 1) |
      (bits[i + 4] ?? 0);
    raw += CROCKFORD_ALPHABET[val] ?? '0';
  }

  return `${SECRET_KEY_PREFIX}-${raw.slice(0, 7)}-${raw.slice(7, 14)}-${raw.slice(14, 21)}-${raw.slice(21, 28)}`;
}

export interface SecretKeyPair {
  formatted: string;
  entropyBytes: Uint8Array;
}

export function generateSecretKey(): SecretKeyPair {
  const entropyBytes = randomBytes(SECRET_ENTROPY_BYTES);
  const formatted = encode28CrockfordChars(entropyBytes);
  return { formatted, entropyBytes };
}

export function normalizeSecretKeyInput(input: string): string {
  const cleaned = input.trim().toUpperCase().replace(/[\s-]+/g, '');
  const withoutPrefix = cleaned.startsWith(SECRET_KEY_PREFIX)
    ? cleaned.slice(SECRET_KEY_PREFIX.length)
    : cleaned;

  if (withoutPrefix.length !== SECRET_KEY_CHAR_COUNT) {
    throw new Error(`Invalid Secret Key length: expected ${SECRET_KEY_CHAR_COUNT} Crockford symbols`);
  }

  let canonical = '';
  for (const ch of withoutPrefix) {
    const idx = CROCKFORD_MAP[ch];
    if (idx === undefined) {
      throw new Error(`Invalid Secret Key character: "${ch}"`);
    }
    canonical += CROCKFORD_ALPHABET[idx] ?? '0';
  }

  return `${SECRET_KEY_PREFIX}-${canonical.slice(0, 7)}-${canonical.slice(7, 14)}-${canonical.slice(14, 21)}-${canonical.slice(21, 28)}`;
}

export function parseAndVerifySecretKey(input: string): Uint8Array {
  const normalized = normalizeSecretKeyInput(input);
  const body = normalized.slice(SECRET_KEY_PREFIX.length + 1).replace(/-/g, '');

  const bits: number[] = [];
  for (const ch of body) {
    const val = CROCKFORD_MAP[ch];
    if (val === undefined) {
      throw new Error('Unexpected character in normalized Secret Key');
    }
    for (let b = 4; b >= 0; b -= 1) {
      bits.push((val >>> b) & 1);
    }
  }

  const entropy = new Uint8Array(SECRET_ENTROPY_BYTES);
  for (let byteIdx = 0; byteIdx < SECRET_ENTROPY_BYTES; byteIdx += 1) {
    let byte = 0;
    for (let b = 0; b < 8; b += 1) {
      byte = (byte << 1) | (bits[byteIdx * 8 + b] ?? 0);
    }
    entropy[byteIdx] = byte;
  }

  let parsedChecksum = 0;
  for (let b = 0; b < 12; b += 1) {
    parsedChecksum = (parsedChecksum << 1) | (bits[128 + b] ?? 0);
  }

  const expectedChecksum = computeChecksum12Bits(entropy);
  if (parsedChecksum !== expectedChecksum) {
    zeroize(entropy);
    throw new Error('Secret Key checksum verification failed');
  }

  return entropy;
}

export function isValidSecretKey(input: string): boolean {
  let bytes: Uint8Array | null = null;
  try {
    bytes = parseAndVerifySecretKey(input);
    return true;
  } catch {
    return false;
  } finally {
    zeroize(bytes);
  }
}
