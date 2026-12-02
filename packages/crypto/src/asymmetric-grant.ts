import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2';
import { AEAD_CONSTANTS, HKDF_INFO } from '@prisma-vault/shared';
import { decryptAead, encryptAead, type EncryptedBox } from './aead.js';
import { hkdfExpandSha256, hkdfExtractSha256 } from './hkdf.js';
import { normalizeEmail } from './kdf.js';
import { encodeLengthPrefixed, zeroize } from './zeroize.js';

const textEncoder = new TextEncoder();
const WRAP_X25519_PRIV_AAD = textEncoder.encode('prisma-vault:v1:wrap-x25519-priv');
const GRANT_SALT = textEncoder.encode('prisma-vault:v1:x25519-grant');

export interface X25519KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface TrustedGrantAadContext {
  ownerEmail: string;
  contactEmail: string;
  waitPeriodHours: number;
}

export interface SealedTrustedGrant {
  ephemeralPublicKey: Uint8Array;
  encryptedGrantDek: Uint8Array;
  grantNonce: Uint8Array;
}

export function generateX25519KeyPair(): X25519KeyPair {
  const { publicKey, secretKey } = x25519.keygen();
  return {
    publicKey: Uint8Array.from(publicKey),
    privateKey: Uint8Array.from(secretKey)
  };
}

export function computePublicKeyFingerprintSas(publicKey: Uint8Array): string {
  if (publicKey.byteLength !== 32) {
    throw new Error('X25519 public key must be 32 bytes');
  }
  const digest = sha256(publicKey);
  const blocks: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const hi = (digest[i] ?? 0).toString(16).padStart(2, '0');
    const lo = (digest[i + 1] ?? 0).toString(16).padStart(2, '0');
    blocks.push((hi + lo).toUpperCase());
  }
  return blocks.join('-');
}

export function wrapX25519PrivateKey(vaultDek: Uint8Array, privateKey: Uint8Array): EncryptedBox {
  if (privateKey.byteLength !== 32) {
    throw new Error('X25519 private key must be 32 bytes');
  }
  return encryptAead(vaultDek, privateKey, WRAP_X25519_PRIV_AAD);
}

export function unwrapX25519PrivateKey(
  vaultDek: Uint8Array,
  nonce: Uint8Array,
  encryptedPrivateKey: Uint8Array
): Uint8Array {
  return decryptAead(vaultDek, nonce, encryptedPrivateKey, WRAP_X25519_PRIV_AAD);
}

function encodeTrustedGrantAad(ctx: TrustedGrantAadContext): Uint8Array {
  const waitBuf = new Uint8Array(4);
  new DataView(waitBuf.buffer).setUint32(0, ctx.waitPeriodHours, false);
  return encodeLengthPrefixed([
    textEncoder.encode('prisma-vault:v1:trusted-grant'),
    textEncoder.encode(normalizeEmail(ctx.ownerEmail)),
    textEncoder.encode(normalizeEmail(ctx.contactEmail)),
    waitBuf
  ]);
}

export function sealDekForTrustedContact(
  vaultDek: Uint8Array,
  contactPublicKey: Uint8Array,
  ctx: TrustedGrantAadContext
): SealedTrustedGrant {
  if (vaultDek.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('Vault DEK must be 32 bytes');
  }
  if (contactPublicKey.byteLength !== 32) {
    throw new Error('Contact X25519 public key must be 32 bytes');
  }

  const ephemeral = x25519.keygen();
  let shared: Uint8Array | null = null;
  let prk: Uint8Array | null = null;
  let wrapKey: Uint8Array | null = null;
  const aad = encodeTrustedGrantAad(ctx);
  try {
    shared = x25519.getSharedSecret(ephemeral.secretKey, contactPublicKey);
    prk = hkdfExtractSha256(shared, GRANT_SALT);
    wrapKey = hkdfExpandSha256(prk, HKDF_INFO.TRUSTED_GRANT_WRAP_KEY, 32);
    const box = encryptAead(wrapKey, vaultDek, aad);
    return {
      ephemeralPublicKey: Uint8Array.from(ephemeral.publicKey),
      encryptedGrantDek: box.ciphertext,
      grantNonce: box.nonce
    };
  } finally {
    zeroize(ephemeral.secretKey, shared, prk, wrapKey, aad);
  }
}

export function openDekFromTrustedGrant(
  contactPrivateKey: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  grantNonce: Uint8Array,
  encryptedGrantDek: Uint8Array,
  ctx: TrustedGrantAadContext
): Uint8Array {
  if (contactPrivateKey.byteLength !== 32 || ephemeralPublicKey.byteLength !== 32) {
    throw new Error('X25519 keys must be 32 bytes');
  }
  let shared: Uint8Array | null = null;
  let prk: Uint8Array | null = null;
  let wrapKey: Uint8Array | null = null;
  const aad = encodeTrustedGrantAad(ctx);
  try {
    shared = x25519.getSharedSecret(contactPrivateKey, ephemeralPublicKey);
    prk = hkdfExtractSha256(shared, GRANT_SALT);
    wrapKey = hkdfExpandSha256(prk, HKDF_INFO.TRUSTED_GRANT_WRAP_KEY, 32);
    return decryptAead(wrapKey, grantNonce, encryptedGrantDek, aad);
  } finally {
    zeroize(shared, prk, wrapKey, aad);
  }
}
