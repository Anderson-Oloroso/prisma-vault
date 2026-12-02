import { expand, extract } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { HKDF_INFO } from '@prisma-vault/shared';

const textEncoder = new TextEncoder();

export interface DomainKeys {
  authKey: Uint8Array;
  vaultWrapKey: Uint8Array;
}

export function hkdfExtractSha256(ikm: Uint8Array, salt?: Uint8Array): Uint8Array {
  return extract(sha256, ikm, salt);
}

export function hkdfExpandSha256(prk: Uint8Array, info: Uint8Array | string, length: number): Uint8Array {
  const infoBytes = typeof info === 'string' ? textEncoder.encode(info) : info;
  return expand(sha256, prk, infoBytes, length);
}

export function deriveDomainKeys(masterKey: Uint8Array): DomainKeys {
  if (masterKey.byteLength !== 32) {
    throw new Error('MasterKey must be 32 bytes for HKDF domain separation');
  }
  const authKey = hkdfExpandSha256(masterKey, HKDF_INFO.AUTH_KEY, 32);
  const vaultWrapKey = hkdfExpandSha256(masterKey, HKDF_INFO.VAULT_WRAP_KEY, 32);
  return { authKey, vaultWrapKey };
}
