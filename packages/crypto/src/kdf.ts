import { argon2id } from 'hash-wasm';
import { sha256 } from '@noble/hashes/sha2';
import { KDF_DEFAULTS, type KdfParamsDto } from '@prisma-vault/shared';
import { encodeLengthPrefixed, zeroize } from './zeroize.js';

const textEncoder = new TextEncoder();

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function computeCompositeSalt(
  email: string,
  userServerSalt: Uint8Array,
  secretKeyBytes: Uint8Array
): Uint8Array {
  if (userServerSalt.byteLength !== 32) {
    throw new Error('userServerSalt must be 32 bytes');
  }
  if (secretKeyBytes.byteLength !== 16) {
    throw new Error('secretKeyBytes must be 16 bytes');
  }
  const emailBytes = textEncoder.encode(normalizeEmail(email));
  const payload = encodeLengthPrefixed([emailBytes, userServerSalt, secretKeyBytes]);
  try {
    return sha256(payload);
  } finally {
    zeroize(payload);
  }
}

export async function runArgon2id(
  password: string | Uint8Array,
  salt: Uint8Array,
  params: Pick<KdfParamsDto, 'memoryKiB' | 'iterations' | 'parallelism' | 'hashLength'> = KDF_DEFAULTS
): Promise<Uint8Array> {
  return argon2id({
    password,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKiB,
    hashLength: params.hashLength,
    outputType: 'binary'
  });
}

export async function deriveMasterKey(
  masterPassword: string,
  email: string,
  userServerSalt: Uint8Array,
  secretKeyBytes: Uint8Array,
  params: Pick<KdfParamsDto, 'memoryKiB' | 'iterations' | 'parallelism' | 'hashLength'> = KDF_DEFAULTS
): Promise<Uint8Array> {
  const compositeSalt = computeCompositeSalt(email, userServerSalt, secretKeyBytes);
  const passwordBytes = textEncoder.encode(masterPassword);
  try {
    return await runArgon2id(passwordBytes, compositeSalt, params);
  } finally {
    zeroize(compositeSalt, passwordBytes);
  }
}

export async function deriveAuthProof(
  authKey: Uint8Array,
  authSalt: Uint8Array,
  params: Pick<KdfParamsDto, 'memoryKiB' | 'iterations' | 'parallelism' | 'hashLength'> = KDF_DEFAULTS
): Promise<Uint8Array> {
  if (authKey.byteLength !== 32) {
    throw new Error('authKey must be 32 bytes');
  }
  if (authSalt.byteLength !== 32) {
    throw new Error('authSalt must be 32 bytes');
  }
  return runArgon2id(authKey, authSalt, params);
}
