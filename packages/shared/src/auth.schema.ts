import { z } from 'zod';
import { KDF_DEFAULTS, RECOVERY_CODE_COUNT } from './constants.js';

export const base64UrlString = z
  .string()
  .min(1)
  .regex(/^[A-Za-z0-9_-]+={0,2}$/, 'Expected valid base64url string');

export const base64String = z
  .string()
  .min(1)
  .regex(/^[A-Za-z0-9+/]+={0,2}$/, 'Expected valid base64 string');

export const kdfParamsSchema = z
  .object({
    algorithm: z.literal(KDF_DEFAULTS.algorithm),
    version: z.number().int().min(1),
    memoryKiB: z.number().int().min(19_456).max(262_144),
    iterations: z.number().int().min(2).max(10),
    parallelism: z.number().int().min(1).max(4),
    hashLength: z.literal(32)
  })
  .strict();

export type KdfParamsDto = z.infer<typeof kdfParamsSchema>;

export const registerInitRequestSchema = z
  .object({
    email: z.string().trim().email().max(254)
  })
  .strict();

export const registerInitResponseSchema = z
  .object({
    registrationToken: z.string().min(16),
    userServerSalt: base64String,
    authSalt: base64String,
    recoveryKdfSalt: base64String,
    recoveryAuthSalt: base64String,
    kdfParams: kdfParamsSchema
  })
  .strict();

export const registerCompleteRequestSchema = z
  .object({
    registrationToken: z.string().min(16),
    email: z.string().trim().email().max(254),
    authProof: base64String,
    encryptedDek: base64String,
    kekNonce: base64String,
    kdfParams: kdfParamsSchema,
    recoveryCodes: z.array(z.string().min(16).max(64)).length(RECOVERY_CODE_COUNT),
    recoveryAuthProof: base64String.optional(),
    recoveryEncryptedDek: base64String.optional(),
    recoveryKekNonce: base64String.optional(),
    publicKeyX25519: base64String.optional(),
    encryptedPrivateKeyX25519: base64String.optional(),
    privateKeyNonce: base64String.optional()
  })
  .strict();

export const preloginRequestSchema = z
  .object({
    email: z.string().trim().email().max(254)
  })
  .strict();

export const preloginResponseSchema = z
  .object({
    userServerSalt: base64String,
    authSalt: base64String,
    kdfParams: kdfParamsSchema,
    webauthnChallenge: z.string().nullable(),
    allowedCredentialIds: z.array(z.string()),
    totpEnabled: z.boolean()
  })
  .strict();

export const loginRequestSchema = z
  .object({
    email: z.string().trim().email().max(254),
    authProof: base64String,
    secondFactor: z.discriminatedUnion('method', [
      z
        .object({
          method: z.literal('webauthn'),
          assertionResponse: z.record(z.string(), z.unknown())
        })
        .strict(),
      z
        .object({
          method: z.literal('totp'),
          code: z.string().regex(/^\d{6}$/, 'TOTP code must be 6 digits')
        })
        .strict(),
      z
        .object({
          method: z.literal('recovery_code'),
          code: z.string().min(12).max(64)
        })
        .strict(),
      z
        .object({
          method: z.literal('passkey_bypass_initial_dev')
        })
        .strict()
    ])
  })
  .strict();

export const authSessionResponseSchema = z
  .object({
    accessToken: z.string().min(16),
    expiresInSeconds: z.number().int().positive(),
    user: z
      .object({
        id: z.string().uuid(),
        email: z.string().email(),
        vaultId: z.string().uuid(),
        panicLocked: z.boolean(),
        activeWebauthnCount: z.number().int().nonnegative()
      })
      .strict(),
    encryptedDek: base64String,
    kekNonce: base64String,
    kdfParams: kdfParamsSchema,
    recoveryKeyVersion: z.number().int().nonnegative(),
    publicKeyX25519: base64String.nullable(),
    encryptedPrivateKeyX25519: base64String.nullable(),
    privateKeyNonce: base64String.nullable()
  })
  .strict();

export type RegisterInitRequest = z.infer<typeof registerInitRequestSchema>;
export type RegisterInitResponse = z.infer<typeof registerInitResponseSchema>;
export type RegisterCompleteRequest = z.infer<typeof registerCompleteRequestSchema>;
export type PreloginRequest = z.infer<typeof preloginRequestSchema>;
export type PreloginResponse = z.infer<typeof preloginResponseSchema>;
export type LoginRequest = z.infer<typeof loginRequestSchema>;
export type AuthSessionResponse = z.infer<typeof authSessionResponseSchema>;
