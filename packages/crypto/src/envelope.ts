import { AEAD_CONSTANTS } from '@prisma-vault/shared';
import { decryptAead, encryptAead, type EncryptedBox } from './aead.js';
import { randomBytes } from './zeroize.js';

const textEncoder = new TextEncoder();
const WRAP_DEK_AAD = textEncoder.encode('prisma-vault:v1:wrap-dek');
const WRAP_FILE_KEY_AAD = textEncoder.encode('prisma-vault:v1:wrap-file-key');

export function generateRandomKey256(): Uint8Array {
  return randomBytes(AEAD_CONSTANTS.KEY_BYTES);
}

export function wrapVaultDek(vaultWrapKey: Uint8Array, vaultDek: Uint8Array): EncryptedBox {
  if (vaultDek.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('Vault DEK must be 32 bytes');
  }
  return encryptAead(vaultWrapKey, vaultDek, WRAP_DEK_AAD);
}

export function unwrapVaultDek(
  vaultWrapKey: Uint8Array,
  nonce: Uint8Array,
  encryptedDek: Uint8Array
): Uint8Array {
  return decryptAead(vaultWrapKey, nonce, encryptedDek, WRAP_DEK_AAD);
}

export function wrapFileKey(vaultDek: Uint8Array, fileKey: Uint8Array): EncryptedBox {
  if (fileKey.byteLength !== AEAD_CONSTANTS.KEY_BYTES) {
    throw new Error('FileKey must be 32 bytes');
  }
  return encryptAead(vaultDek, fileKey, WRAP_FILE_KEY_AAD);
}

export function unwrapFileKey(
  vaultDek: Uint8Array,
  nonce: Uint8Array,
  encryptedFileKey: Uint8Array
): Uint8Array {
  return decryptAead(vaultDek, nonce, encryptedFileKey, WRAP_FILE_KEY_AAD);
}
