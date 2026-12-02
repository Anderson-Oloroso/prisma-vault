import { z } from 'zod';
import { DOCUMENT_LIMITS, DOCUMENT_STATUSES } from './constants.js';
import { base64String } from './auth.schema.js';

export const initDocumentUploadRequestSchema = z
  .object({
    id: z.string().uuid().optional(),
    vaultItemId: z.string().uuid().nullable().optional(),
    totalCiphertextBytes: z
      .number()
      .int()
      .positive()
      .max(DOCUMENT_LIMITS.MAX_ENCRYPTED_BYTES),
    chunkCount: z.number().int().min(1).max(DOCUMENT_LIMITS.MAX_CHUNK_COUNT),
    chunkSizeBytes: z.literal(DOCUMENT_LIMITS.CHUNK_SIZE_BYTES),
    encryptedFileKey: base64String,
    fileKeyNonce: base64String,
    encryptedMetadata: base64String,
    metadataNonce: base64String
  })
  .strict();

export const completeDocumentUploadRequestSchema = z
  .object({
    checksumSha256: z.string().regex(/^[a-f0-9]{64}$/),
    etags: z
      .array(
        z
          .object({
            partNumber: z.number().int().min(1).max(DOCUMENT_LIMITS.MAX_CHUNK_COUNT),
            etag: z.string().min(1)
          })
          .strict()
      )
      .min(1)
  })
  .strict();

export const encryptedDocumentDtoSchema = z
  .object({
    id: z.string().uuid(),
    userId: z.string().uuid(),
    vaultItemId: z.string().uuid().nullable(),
    objectKey: z.string().min(1),
    encryptedFileKey: base64String,
    fileKeyNonce: base64String,
    encryptedMetadata: base64String,
    metadataNonce: base64String,
    totalCiphertextBytes: z.number().int().positive(),
    chunkCount: z.number().int().min(1),
    chunkSizeBytes: z.number().int().positive(),
    status: z.enum(DOCUMENT_STATUSES),
    checksumSha256: z.string(),
    createdAt: z.string().datetime(),
    updatedAt: z.string().datetime()
  })
  .strict();

export type InitDocumentUploadRequest = z.infer<typeof initDocumentUploadRequestSchema>;
export type CompleteDocumentUploadRequest = z.infer<typeof completeDocumentUploadRequestSchema>;
export type EncryptedDocumentDto = z.infer<typeof encryptedDocumentDtoSchema>;
