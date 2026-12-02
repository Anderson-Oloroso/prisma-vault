import { z } from 'zod';
import { ITEM_TYPES, SCHEMA_VERSION } from './constants.js';
import { base64String } from './auth.schema.js';

export const encryptedVaultItemDtoSchema = z
  .object({
    id: z.string().uuid(),
    userId: z.string().uuid(),
    vaultId: z.string().uuid(),
    itemType: z.enum(ITEM_TYPES),
    encryptedPayload: base64String,
    nonce: base64String,
    itemVersion: z.number().int().min(1),
    schemaVersion: z.number().int().min(1),
    deletedAt: z.string().datetime().nullable(),
    createdAt: z.string().datetime(),
    updatedAt: z.string().datetime()
  })
  .strict();

export const createVaultItemRequestSchema = z
  .object({
    id: z.string().uuid().optional(),
    vaultId: z.string().uuid(),
    itemType: z.enum(ITEM_TYPES),
    encryptedPayload: base64String,
    nonce: base64String,
    schemaVersion: z.number().int().min(1).default(SCHEMA_VERSION)
  })
  .strict();

export const updateVaultItemRequestSchema = z
  .object({
    itemType: z.enum(ITEM_TYPES).optional(),
    encryptedPayload: base64String,
    nonce: base64String,
    expectedItemVersion: z.number().int().min(1),
    schemaVersion: z.number().int().min(1).default(SCHEMA_VERSION)
  })
  .strict();

export const decryptedVaultSecretPayloadSchema = z.discriminatedUnion('itemType', [
  z
    .object({
      itemType: z.literal('credential'),
      title: z.string().min(1).max(160),
      username: z.string().max(254),
      password: z.string().max(1024),
      url: z.string().max(512).optional(),
      totpSecret: z.string().max(256).optional(),
      recoveryCodes: z.array(z.string()).optional(),
      notes: z.string().max(10_000).optional(),
      tags: z.array(z.string().max(40)).optional()
    })
    .strict(),
  z
    .object({
      itemType: z.literal('totp'),
      title: z.string().min(1).max(160),
      issuer: z.string().max(120),
      accountName: z.string().max(254),
      secret: z.string().min(8).max(256),
      periodSeconds: z.number().int().min(15).max(120).default(30),
      digits: z.union([z.literal(6), z.literal(8)]).default(6),
      recoveryCodes: z.array(z.string()).optional()
    })
    .strict(),
  z
    .object({
      itemType: z.literal('ssh_key'),
      title: z.string().min(1).max(160),
      fingerprint: z.string().max(200),
      publicKey: z.string().max(8_192),
      privateKey: z.string().max(16_384),
      passphrase: z.string().max(512).optional(),
      notes: z.string().max(10_000).optional()
    })
    .strict(),
  z
    .object({
      itemType: z.literal('secure_note'),
      title: z.string().min(1).max(160),
      body: z.string().max(50_000),
      isEmergencyChecklist: z.boolean().optional()
    })
    .strict(),
  z
    .object({
      itemType: z.literal('document_ref'),
      title: z.string().min(1).max(160),
      documentId: z.string().uuid(),
      originalFilename: z.string().min(1).max(255),
      mimeType: z.string().min(1).max(120),
      plaintextBytes: z.number().int().positive()
    })
    .strict()
]);

export type EncryptedVaultItemDto = z.infer<typeof encryptedVaultItemDtoSchema>;
export type CreateVaultItemRequest = z.infer<typeof createVaultItemRequestSchema>;
export type UpdateVaultItemRequest = z.infer<typeof updateVaultItemRequestSchema>;
export type DecryptedVaultSecretPayload = z.infer<typeof decryptedVaultSecretPayloadSchema>;
