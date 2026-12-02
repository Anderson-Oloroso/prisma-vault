import crypto from 'node:crypto';
import {
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  GetObjectCommand,
  UploadPartCommand
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import {
  ERROR_CODES,
  type CompleteDocumentUploadRequest,
  type EncryptedDocumentDto,
  type InitDocumentUploadRequest
} from '@prisma-vault/shared';
import { getEnv } from '../config/env.js';
import { getS3Client } from '../config/s3.js';
import { AppError } from '../middleware/error-handler.js';
import { appendAuditLog } from '../repositories/audit.repository.js';
import {
  createPendingDocument,
  findDocumentById,
  listActiveDocuments,
  markDocumentComplete,
  softDeleteDocument
} from '../repositories/document.repository.js';

function mapDocumentDto(row: {
  id: string;
  userId: string;
  vaultItemId: string | null;
  objectKey: string;
  encryptedFileKey: Uint8Array;
  fileKeyNonce: Uint8Array;
  encryptedMetadata: Uint8Array;
  metadataNonce: Uint8Array;
  totalCiphertextBytes: bigint;
  chunkCount: number;
  chunkSizeBytes: number;
  status: string;
  checksumSha256: string;
  createdAt: Date;
  updatedAt: Date;
}): EncryptedDocumentDto {
  return {
    id: row.id,
    userId: row.userId,
    vaultItemId: row.vaultItemId,
    objectKey: row.objectKey,
    encryptedFileKey: Buffer.from(row.encryptedFileKey).toString('base64'),
    fileKeyNonce: Buffer.from(row.fileKeyNonce).toString('base64'),
    encryptedMetadata: Buffer.from(row.encryptedMetadata).toString('base64'),
    metadataNonce: Buffer.from(row.metadataNonce).toString('base64'),
    totalCiphertextBytes: Number(row.totalCiphertextBytes),
    chunkCount: row.chunkCount,
    chunkSizeBytes: row.chunkSizeBytes,
    status: row.status as EncryptedDocumentDto['status'],
    checksumSha256: row.checksumSha256,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString()
  };
}

export async function initDocumentUpload(userId: string, payload: InitDocumentUploadRequest) {
  const env = getEnv();
  if (payload.totalCiphertextBytes > env.MAX_ENCRYPTED_DOCUMENT_BYTES) {
    throw new AppError(413, ERROR_CODES.DOCUMENT_TOO_LARGE, 'Document exceeds 50 MiB limit');
  }

  const fileId = payload.id ?? crypto.randomUUID();
  const objectKey = `vault/${userId}/${fileId}.enc`;
  const s3 = getS3Client();

  const multipart = await s3.send(
    new CreateMultipartUploadCommand({
      Bucket: env.S3_BUCKET,
      Key: objectKey,
      ContentType: 'application/octet-stream'
    })
  );

  if (!multipart.UploadId) {
    throw new AppError(500, ERROR_CODES.INTERNAL_ERROR, 'Failed to initialize S3 multipart upload');
  }

  await createPendingDocument({
    id: fileId,
    userId,
    vaultItemId: payload.vaultItemId ?? null,
    objectKey,
    encryptedFileKey: Buffer.from(payload.encryptedFileKey, 'base64'),
    fileKeyNonce: Buffer.from(payload.fileKeyNonce, 'base64'),
    encryptedMetadata: Buffer.from(payload.encryptedMetadata, 'base64'),
    metadataNonce: Buffer.from(payload.metadataNonce, 'base64'),
    totalCiphertextBytes: BigInt(payload.totalCiphertextBytes),
    chunkCount: payload.chunkCount,
    chunkSizeBytes: payload.chunkSizeBytes
  });

  const presignedUrls: Array<{ partNumber: number; url: string }> = [];
  for (let partNumber = 1; partNumber <= payload.chunkCount; partNumber += 1) {
    const url = await getSignedUrl(
      s3,
      new UploadPartCommand({
        Bucket: env.S3_BUCKET,
        Key: objectKey,
        UploadId: multipart.UploadId,
        PartNumber: partNumber
      }),
      { expiresIn: env.S3_PRESIGNED_URL_TTL_SECONDS }
    );
    presignedUrls.push({ partNumber, url });
  }

  return { fileId, uploadId: multipart.UploadId, objectKey, presignedUrls };
}

export async function completeDocumentUpload(
  userId: string,
  documentId: string,
  uploadId: string,
  payload: CompleteDocumentUploadRequest
): Promise<EncryptedDocumentDto> {
  const doc = await findDocumentById(userId, documentId);
  if (!doc) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Encrypted document not found');
  }

  const env = getEnv();
  const s3 = getS3Client();
  await s3.send(
    new CompleteMultipartUploadCommand({
      Bucket: env.S3_BUCKET,
      Key: doc.objectKey,
      UploadId: uploadId,
      MultipartUpload: {
        Parts: payload.etags.map((e) => ({ PartNumber: e.partNumber, ETag: e.etag }))
      }
    })
  );

  const completed = await markDocumentComplete(userId, documentId, payload.checksumSha256);
  await appendAuditLog({
    userId,
    eventType: 'DOCUMENT_UPLOAD_COMPLETED',
    severity: 'INFO',
    outcome: 'SUCCESS',
    metadataSafe: { documentId, chunkCount: doc.chunkCount }
  });
  return mapDocumentDto(completed);
}

export async function listDocuments(userId: string): Promise<EncryptedDocumentDto[]> {
  const rows = await listActiveDocuments(userId);
  return rows.map(mapDocumentDto);
}

export async function getDocumentDownloadUrl(userId: string, documentId: string) {
  const doc = await findDocumentById(userId, documentId);
  if (!doc || doc.status !== 'ACTIVE') {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Encrypted document not found');
  }
  const env = getEnv();
  const s3 = getS3Client();
  const downloadUrl = await getSignedUrl(
    s3,
    new GetObjectCommand({
      Bucket: env.S3_BUCKET,
      Key: doc.objectKey
    }),
    { expiresIn: env.S3_PRESIGNED_URL_TTL_SECONDS }
  );

  return {
    document: mapDocumentDto(doc),
    downloadUrl
  };
}

export async function deleteDocument(userId: string, documentId: string): Promise<void> {
  const ok = await softDeleteDocument(userId, documentId);
  if (!ok) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Encrypted document not found');
  }
}
