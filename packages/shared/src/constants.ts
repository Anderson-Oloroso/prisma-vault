export const PROTOCOL_VERSION = 1 as const;
export const SCHEMA_VERSION = 1 as const;

export const SECRET_KEY_PREFIX = 'PV1' as const;
export const SECRET_KEY_CHAR_COUNT = 28 as const;
export const SECRET_KEY_REGEX =
  /^PV1-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}$/;

export const MASTER_PASSWORD_MIN_LENGTH = 16 as const;
export const RECOVERY_CODE_COUNT = 10 as const;

export const KDF_DEFAULTS = {
  algorithm: 'argon2id',
  version: 1,
  memoryKiB: 65_536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32
} as const;

export const HKDF_INFO = {
  AUTH_KEY: 'prisma-vault:v1:auth-key',
  VAULT_WRAP_KEY: 'prisma-vault:v1:vault-wrap-key'
} as const;

export const AEAD_CONSTANTS = {
  NONCE_BYTES: 24,
  KEY_BYTES: 32,
  TAG_BYTES: 16,
  CHUNK_OVERHEAD_BYTES: 40
} as const;

export const DOCUMENT_LIMITS = {
  CHUNK_SIZE_BYTES: 1_048_576, // 1 MiB
  MAX_CHUNK_COUNT: 50,
  MAX_PLAINTEXT_BYTES: 52_428_800, // 50 MiB
  MAX_ENCRYPTED_BYTES: 52_430_800 // 50 MiB + 50 * 40 B overhead
} as const;

export const ITEM_TYPES = [
  'credential',
  'totp',
  'ssh_key',
  'secure_note',
  'document_ref'
] as const;

export type VaultItemType = (typeof ITEM_TYPES)[number];

export const DOCUMENT_STATUSES = ['UPLOADING', 'ACTIVE', 'DELETED'] as const;
export type DocumentStatus = (typeof DOCUMENT_STATUSES)[number];
