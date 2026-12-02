import { getPrismaClient } from '../config/prisma.js';
import { toPrismaBytes } from './bytes.js';

export async function createPendingDocument(input: {
  id: string;
  userId: string;
  vaultItemId: string | null;
  objectKey: string;
  encryptedFileKey: Buffer;
  fileKeyNonce: Buffer;
  encryptedMetadata: Buffer;
  metadataNonce: Buffer;
  totalCiphertextBytes: bigint;
  chunkCount: number;
  chunkSizeBytes: number;
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
    return tx.encryptedDocument.create({
      data: {
        id: input.id,
        userId: input.userId,
        vaultItemId: input.vaultItemId,
        objectKey: input.objectKey,
        encryptedFileKey: toPrismaBytes(input.encryptedFileKey),
        fileKeyNonce: toPrismaBytes(input.fileKeyNonce),
        encryptedMetadata: toPrismaBytes(input.encryptedMetadata),
        metadataNonce: toPrismaBytes(input.metadataNonce),
        totalCiphertextBytes: input.totalCiphertextBytes,
        chunkCount: input.chunkCount,
        chunkSizeBytes: input.chunkSizeBytes,
        status: 'UPLOADING',
        checksumSha256: '0'.repeat(64)
      }
    });
  });
}

export async function findDocumentById(userId: string, documentId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.encryptedDocument.findFirst({
      where: { id: documentId, userId, deletedAt: null }
    });
  });
}

export async function listActiveDocuments(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.encryptedDocument.findMany({
      where: { userId, status: 'ACTIVE', deletedAt: null },
      orderBy: { createdAt: 'desc' }
    });
  });
}

export async function markDocumentComplete(
  userId: string,
  documentId: string,
  checksumSha256: string
) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.encryptedDocument.update({
      where: { id: documentId },
      data: {
        status: 'ACTIVE',
        checksumSha256
      }
    });
  });
}

export async function softDeleteDocument(userId: string, documentId: string): Promise<boolean> {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const res = await tx.encryptedDocument.updateMany({
      where: { id: documentId, userId, deletedAt: null },
      data: { status: 'DELETED', deletedAt: new Date() }
    });
    return res.count === 1;
  });
}
