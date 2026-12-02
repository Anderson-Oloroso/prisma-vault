import { z } from 'zod';
import { base64String, kdfParamsSchema } from './auth.schema.js';
import { RECOVERY_CODE_COUNT, TRUSTED_GRANT_STATUSES, TRUSTED_WAIT_HOURS } from './constants.js';

export const recoveryInitRequestSchema = z
  .object({
    email: z.string().trim().email().max(254)
  })
  .strict();

export const recoveryInitResponseSchema = z
  .object({
    recoveryKdfSalt: base64String,
    recoveryAuthSalt: base64String,
    kdfParams: kdfParamsSchema,
    recoveryKeyVersion: z.number().int().min(1)
  })
  .strict();

export const recoveryVerifyRequestSchema = z
  .object({
    email: z.string().trim().email().max(254),
    recoveryAuthProof: base64String
  })
  .strict();

export const recoveryVerifyResponseSchema = z
  .object({
    recoveryResetToken: z.string().min(24),
    recoveryEncryptedDek: base64String,
    recoveryKekNonce: base64String,
    recoveryKeyVersion: z.number().int().min(1),
    newUserServerSalt: base64String,
    newAuthSalt: base64String,
    newRecoveryKdfSalt: base64String,
    newRecoveryAuthSalt: base64String,
    kdfParams: kdfParamsSchema
  })
  .strict();

export const recoveryCompleteRequestSchema = z
  .object({
    recoveryResetToken: z.string().min(24),
    email: z.string().trim().email().max(254),
    expectedRecoveryKeyVersion: z.number().int().min(1),
    newAuthProof: base64String,
    newEncryptedDek: base64String,
    newKekNonce: base64String,
    newRecoveryAuthProof: base64String,
    newRecoveryEncryptedDek: base64String,
    newRecoveryKekNonce: base64String,
    newRecoveryCodes: z.array(z.string().min(16).max(64)).length(RECOVERY_CODE_COUNT).optional()
  })
  .strict();

export const publishX25519KeysRequestSchema = z
  .object({
    publicKeyX25519: base64String,
    encryptedPrivateKeyX25519: base64String,
    privateKeyNonce: base64String
  })
  .strict();

export const lookupTrustedContactRequestSchema = z
  .object({
    email: z.string().trim().email().max(254)
  })
  .strict();

export const lookupTrustedContactResponseSchema = z
  .object({
    userId: z.string().uuid(),
    email: z.string().email(),
    publicKeyX25519: base64String,
    pubkeyFingerprintSha256: z.string().min(16)
  })
  .strict();

export const waitPeriodHoursSchema = z
  .number()
  .int()
  .refine(
    (val): val is (typeof TRUSTED_WAIT_HOURS)[number] =>
      (TRUSTED_WAIT_HOURS as readonly number[]).includes(val),
    'Wait period must be 48, 168, or 336 hours'
  );

export const createTrustedGrantRequestSchema = z
  .object({
    contactEmail: z.string().trim().email().max(254),
    pubkeyFingerprintSha256: z.string().min(16).max(128),
    encryptedGrantDek: base64String,
    ephemeralPublicKey: base64String,
    grantNonce: base64String,
    waitPeriodHours: waitPeriodHoursSchema
  })
  .strict();

export const trustedGrantDtoSchema = z
  .object({
    id: z.string().uuid(),
    ownerUserId: z.string().uuid(),
    ownerEmail: z.string().email(),
    contactUserId: z.string().uuid(),
    contactEmailSnapshot: z.string().email(),
    pubkeyFingerprintSha256: z.string(),
    waitPeriodHours: z.number().int(),
    status: z.enum(TRUSTED_GRANT_STATUSES),
    requestedAt: z.string().datetime().nullable(),
    unlockAt: z.string().datetime().nullable(),
    resolvedAt: z.string().datetime().nullable(),
    createdAt: z.string().datetime()
  })
  .strict();

export const claimTrustedGrantResponseSchema = z
  .object({
    grant: trustedGrantDtoSchema,
    encryptedGrantDek: base64String,
    ephemeralPublicKey: base64String,
    grantNonce: base64String,
    ownerVaultItems: z.array(z.unknown())
  })
  .strict();

export type RecoveryInitRequest = z.infer<typeof recoveryInitRequestSchema>;
export type RecoveryInitResponse = z.infer<typeof recoveryInitResponseSchema>;
export type RecoveryVerifyRequest = z.infer<typeof recoveryVerifyRequestSchema>;
export type RecoveryVerifyResponse = z.infer<typeof recoveryVerifyResponseSchema>;
export type RecoveryCompleteRequest = z.infer<typeof recoveryCompleteRequestSchema>;
export type PublishX25519KeysRequest = z.infer<typeof publishX25519KeysRequestSchema>;
export type LookupTrustedContactRequest = z.infer<typeof lookupTrustedContactRequestSchema>;
export type LookupTrustedContactResponse = z.infer<typeof lookupTrustedContactResponseSchema>;
export type CreateTrustedGrantRequest = z.infer<typeof createTrustedGrantRequestSchema>;
export type TrustedGrantDto = z.infer<typeof trustedGrantDtoSchema>;
export type ClaimTrustedGrantResponse = z.infer<typeof claimTrustedGrantResponseSchema>;
