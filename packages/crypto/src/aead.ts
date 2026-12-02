import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { AEAD_CONSTANTS } from '@prisma-vault/shared';
import { encodeLengthPrefixed, randomBytes, zeroize } from './zeroize.js';

const textEncoder = new TextEncoder();

export interface VaultItemAadInput {
  userId: string;
  vaultId: string;
  itemId: string;
  itemVersion: number;
  schemaVersion: number;
}

export interface EncryptedBox {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export function encodeVaultItemAad(input: VaultItemAadInput): Uint8Array {
  const versionBuf = new Uint8Array(8);
  const view = new DataView(versionBuf.buffer);
  view.setUint32(0, input.itemVersion, false);
  view.setUint32(4, input.schemaVersion, false);

  return encodeLengthPrefixed([
    textEncoder.encode(input.userId),
    textEncoder.encode(input.vaultId),
    textEncoder.encode(input.itemId),
    versionBuf
  ]);
}

export function encryptAead(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
  explicitNonce?: Uint8Array
): EncryptedBox {
  if (key.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('AEAD key must be 32 bytes');
  }
  const nonce = explicitNonce ?? randomBytes(AEAD_CONSTANTS.NONCE_BYTES);
  if (nonce.byteLength !== AEAD_CONSTANTS.NONCE_BYTES) {
    throw new Error('XChaCha20-Poly1305 nonce must be 24 bytes');
  }
  const cipher = xchacha20poly1305(key, nonce, aad);
  const ciphertext = cipher.encrypt(plaintext);
  return { nonce, ciphertext };
}

export function decryptAead(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array
): Uint8Array {
  if (key.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('AEAD key must be 32 bytes');
  }
  if (nonce.byteLength !== AEAD_CONSTANTS.NONCE_BYTES) {
    throw new Error('XChaCha20-Poly1305 nonce must be 24 bytes');
  }
  const cipher = xchacha20poly1305(key, nonce, aad);
  return cipher.decrypt(ciphertext);
}

export function encryptVaultItem(
  vaultDek: Uint8Array,
  plaintextJsonBytes: Uint8Array,
  aadInput: VaultItemAadInput
): EncryptedBox {
  const aad = encodeVaultItemAad(aadInput);
  try {
    return encryptAead(vaultDek, plaintextJsonBytes, aad);
  } finally {
    zeroize(aad);
  }
}

export function decryptVaultItem(
  vaultDek: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aadInput: VaultItemAadInput
): Uint8Array {
  const aad = encodeVaultItemAad(aadInput);
  try {
    return decryptAead(vaultDek, nonce, ciphertext, aad);
  } finally {
    zeroize(aad);
  }
}
