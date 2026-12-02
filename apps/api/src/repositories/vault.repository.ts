import type { VaultItemType } from '@prisma-vault/shared';
import { getPrismaClient } from '../config/prisma.js';
import { toPrismaBytes } from './bytes.js';

export async function listActiveVaultItems(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.vaultItem.findMany({
      where: { userId, deletedAt: null },
      orderBy: { updatedAt: 'desc' }
    });
  });
}

export async function findVaultItemById(userId: string, itemId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.vaultItem.findFirst({
      where: { id: itemId, userId, deletedAt: null }
    });
  });
}

export async function createVaultItemRecord(input: {
  id?: string;
  userId: string;
  vaultId: string;
  itemType: VaultItemType;
  encryptedPayload: Buffer;
  nonce: Buffer;
  schemaVersion: number;
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
    return tx.vaultItem.create({
      data: {
        ...(input.id ? { id: input.id } : {}),
        userId: input.userId,
        vaultId: input.vaultId,
        itemType: input.itemType,
        encryptedPayload: toPrismaBytes(input.encryptedPayload),
        nonce: toPrismaBytes(input.nonce),
        itemVersion: 1,
        schemaVersion: input.schemaVersion
      }
    });
  });
}

export async function updateVaultItemOptimistic(input: {
  userId: string;
  itemId: string;
  itemType?: VaultItemType;
  encryptedPayload: Buffer;
  nonce: Buffer;
  expectedItemVersion: number;
  schemaVersion: number;
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
    const updated = await tx.vaultItem.updateMany({
      where: {
        id: input.itemId,
        userId: input.userId,
        deletedAt: null,
        itemVersion: input.expectedItemVersion
      },
      data: {
        ...(input.itemType ? { itemType: input.itemType } : {}),
        encryptedPayload: toPrismaBytes(input.encryptedPayload),
        nonce: toPrismaBytes(input.nonce),
        itemVersion: { increment: 1 },
        schemaVersion: input.schemaVersion
      }
    });
    if (updated.count === 0) {
      return null;
    }
    return tx.vaultItem.findFirst({
      where: { id: input.itemId, userId: input.userId }
    });
  });
}

export async function softDeleteVaultItem(userId: string, itemId: string): Promise<boolean> {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const res = await tx.vaultItem.updateMany({
      where: { id: itemId, userId, deletedAt: null },
      data: { deletedAt: new Date() }
    });
    return res.count === 1;
  });
}
