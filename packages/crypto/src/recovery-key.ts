import { generateMnemonic, validateMnemonic } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english.js';
import { sha256 } from '@noble/hashes/sha2';
import {
  AEAD_CONSTANTS,
  HKDF_INFO,
  KDF_DEFAULTS,
  type KdfParamsDto
} from '@prisma-vault/shared';
import { decryptAead, encryptAead, type EncryptedBox } from './aead.js';
import { hkdfExpandSha256 } from './hkdf.js';
import { normalizeEmail, runArgon2id } from './kdf.js';
import { encodeLengthPrefixed, randomBytes, zeroize } from './zeroize.js';

const textEncoder = new TextEncoder();

export interface RecoveryKeyWrapContext {
  email: string;
  rkVersion: number;
}

export interface DerivedRecoveryKeys {
  recoveryAuthProof: Uint8Array;
  rkKek: Uint8Array;
}

export function normalizeRecoveryMnemonic(phrase: string): string {
  return phrase.trim().toLowerCase().replace(/\s+/g, ' ');
}

export function generateRecoveryMnemonic(): string {
  return generateMnemonic(englishWordlist, 256);
}

export function isValidRecoveryMnemonic(phrase: string): boolean {
  const normalized = normalizeRecoveryMnemonic(phrase);
  if (!normalized || normalized.split(' ').length !== 24) {
    return false;
  }
  return validateMnemonic(normalized, englishWordlist);
}

export function pickRandomWordIndices(wordCount: number = 24, count: number = 3): number[] {
  if (count < 1 || count > wordCount || wordCount > 255) {
    throw new Error('Invalid word index sampling parameters');
  }
  const maxUnbiased = 256 - (256 % wordCount);
  const picked = new Set<number>();
  while (picked.size < count) {
    const buf = randomBytes(8);
    try {
      for (const byte of buf) {
        if (byte < maxUnbiased) {
          picked.add(byte % wordCount);
          if (picked.size === count) {
            break;
          }
        }
      }
    } finally {
      zeroize(buf);
    }
  }
  return Array.from(picked).sort((a, b) => a - b);
}

function computeRecoveryCompositeSalt(email: string, recoveryKdfSalt: Uint8Array): Uint8Array {
  if (recoveryKdfSalt.byteLength !== 32) {
    throw new Error('recoveryKdfSalt must be 32 bytes');
  }
  const emailBytes = textEncoder.encode(normalizeEmail(email));
  const domainTag = textEncoder.encode('prisma-vault:v1:rk-kdf');
  const payload = encodeLengthPrefixed([emailBytes, recoveryKdfSalt, domainTag]);
  try {
    return sha256(payload);
  } finally {
    zeroize(payload);
  }
}

export async function deriveRecoveryKeys(
  mnemonic: string,
  email: string,
  recoveryKdfSalt: Uint8Array,
  recoveryAuthSalt: Uint8Array,
  params: Pick<KdfParamsDto, 'memoryKiB' | 'iterations' | 'parallelism' | 'hashLength'> = KDF_DEFAULTS
): Promise<DerivedRecoveryKeys> {
  if (!isValidRecoveryMnemonic(mnemonic)) {
    throw new Error('Invalid 24-word BIP-39 Recovery Key');
  }
  if (recoveryAuthSalt.byteLength !== 32) {
    throw new Error('recoveryAuthSalt must be 32 bytes');
  }

  const normalized = normalizeRecoveryMnemonic(mnemonic);
  const phraseBytes = textEncoder.encode(normalized);
  const compositeSalt = computeRecoveryCompositeSalt(email, recoveryKdfSalt);
  let rkMaster: Uint8Array | null = null;
  let rkAuthKey: Uint8Array | null = null;
  try {
    rkMaster = await runArgon2id(phraseBytes, compositeSalt, params);
    rkAuthKey = hkdfExpandSha256(rkMaster, HKDF_INFO.RECOVERY_AUTH_KEY, 32);
    const rkKek = hkdfExpandSha256(rkMaster, HKDF_INFO.RECOVERY_WRAP_KEY, 32);
    const recoveryAuthProof = await runArgon2id(rkAuthKey, recoveryAuthSalt, params);
    return { recoveryAuthProof, rkKek };
  } finally {
    zeroize(phraseBytes, compositeSalt, rkMaster, rkAuthKey);
  }
}

function encodeRecoveryWrapAad(ctx: RecoveryKeyWrapContext): Uint8Array {
  if (!Number.isInteger(ctx.rkVersion) || ctx.rkVersion < 1) {
    throw new Error('rkVersion must be a positive integer');
  }
  const versionBuf = new Uint8Array(4);
  new DataView(versionBuf.buffer).setUint32(0, ctx.rkVersion, false);
  return encodeLengthPrefixed([
    textEncoder.encode('prisma-vault:v1:dek-wrap:rk'),
    textEncoder.encode(normalizeEmail(ctx.email)),
    versionBuf
  ]);
}

export function wrapDekWithRecoveryKey(
  rkKek: Uint8Array,
  vaultDek: Uint8Array,
  ctx: RecoveryKeyWrapContext
): EncryptedBox {
  if (vaultDek.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('Vault DEK must be 32 bytes');
  }
  const aad = encodeRecoveryWrapAad(ctx);
  try {
    return encryptAead(rkKek, vaultDek, aad);
  } finally {
    zeroize(aad);
  }
}

export function unwrapDekWithRecoveryKey(
  rkKek: Uint8Array,
  nonce: Uint8Array,
  encryptedDek: Uint8Array,
  ctx: RecoveryKeyWrapContext
): Uint8Array {
  const aad = encodeRecoveryWrapAad(ctx);
  try {
    return decryptAead(rkKek, nonce, encryptedDek, aad);
  } finally {
    zeroize(aad);
  }
}
