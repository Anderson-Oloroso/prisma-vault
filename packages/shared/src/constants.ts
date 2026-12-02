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
  VAULT_WRAP_KEY: 'prisma-vault:v1:vault-wrap-key',
  RECOVERY_AUTH_KEY: 'prisma-vault:v1:recovery-auth-key',
  RECOVERY_WRAP_KEY: 'prisma-vault:v1:recovery-wrap-key',
  TRUSTED_GRANT_WRAP_KEY: 'prisma-vault:v1:trusted-grant-wrap-key'
} as const;

export const TRUSTED_WAIT_HOURS = [48, 168, 336] as const;
export type TrustedWaitHours = (typeof TRUSTED_WAIT_HOURS)[number];

export const TRUSTED_GRANT_STATUSES = [
  'ACTIVE',
  'WAITING',
  'REJECTED',
  'APPROVED_TIMEOUT',
  'REVOKED'
] as const;
export type TrustedGrantStatus = (typeof TRUSTED_GRANT_STATUSES)[number];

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
