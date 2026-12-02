import type { Prisma } from '@prisma/client';
import { getPrismaClient } from '../config/prisma.js';
import { toPrismaBytes } from './bytes.js';

export interface CreateUserInput {
  email: string;
  authVerifierHash: string;
  userServerSalt: Buffer;
  authSalt: Buffer;
  kdfParams: Prisma.InputJsonValue;
  encryptedDek: Buffer;
  kekNonce: Buffer;
  recoveryCodeHashes: string[];
}

export async function findUserByEmail(email: string) {
  const prisma = getPrismaClient();
  return prisma.user.findUnique({
    where: { email: email.trim().toLowerCase() },
    include: {
      webauthnCredentials: {
        where: { revokedAt: null },
        select: { id: true, credentialId: true, transports: true, deviceLabel: true, lastUsedAt: true, createdAt: true }
      }
    }
  });
}

export async function findUserById(userId: string) {
  const prisma = getPrismaClient();
  return prisma.user.findUnique({
    where: { id: userId },
    include: {
      webauthnCredentials: {
        where: { revokedAt: null },
        select: { id: true, credentialId: true, transports: true, deviceLabel: true, lastUsedAt: true, createdAt: true }
      }
    }
  });
}

export async function createUserWithRecoveryCodes(input: CreateUserInput) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    const user = await tx.user.create({
      data: {
        email: input.email.trim().toLowerCase(),
        authVerifierHash: input.authVerifierHash,
        userServerSalt: toPrismaBytes(input.userServerSalt),
        authSalt: toPrismaBytes(input.authSalt),
        kdfParams: input.kdfParams,
        encryptedDek: toPrismaBytes(input.encryptedDek),
        kekNonce: toPrismaBytes(input.kekNonce)
      }
    });

    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${user.id}, true)`;

    await tx.recoveryCode.createMany({
      data: input.recoveryCodeHashes.map((codeHash) => ({
        userId: user.id,
        codeHash,
        batchVersion: 1
      }))
    });

    return user;
  });
}

export async function findUnusedRecoveryCodes(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.recoveryCode.findMany({
      where: { userId, usedAt: null },
      orderBy: { createdAt: 'asc' }
    });
  });
}

export async function markRecoveryCodeUsed(userId: string, codeId: string): Promise<boolean> {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const updated = await tx.recoveryCode.updateMany({
      where: { id: codeId, userId, usedAt: null },
      data: { usedAt: new Date() }
    });
    return updated.count === 1;
  });
}

export async function replaceRecoveryCodesBatch(
  userId: string,
  newCodeHashes: string[]
): Promise<number> {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const latest = await tx.recoveryCode.aggregate({
      where: { userId },
      _max: { batchVersion: true }
    });
    const nextBatch = (latest._max.batchVersion ?? 0) + 1;

    await tx.recoveryCode.updateMany({
      where: { userId, usedAt: null },
      data: { usedAt: new Date() }
    });

    await tx.recoveryCode.createMany({
      data: newCodeHashes.map((codeHash) => ({
        userId,
        codeHash,
        batchVersion: nextBatch
      }))
    });

    return nextBatch;
  });
}

export async function setPanicLockFlag(userId: string, locked: boolean): Promise<void> {
  const prisma = getPrismaClient();
  await prisma.user.update({
    where: { id: userId },
    data: { panicLocked: locked }
  });
}

export async function updateTotpSecret(userId: string, encryptedSecret: string | null): Promise<void> {
  const prisma = getPrismaClient();
  await prisma.user.update({
    where: { id: userId },
    data: { totpSecretEncrypted: encryptedSecret }
  });
}

export async function findWebauthnCredentialsForUser(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.webauthnCredential.findMany({
      where: { userId, revokedAt: null },
      orderBy: { createdAt: 'asc' }
    });
  });
}

export async function insertWebauthnCredential(data: {
  userId: string;
  credentialId: string;
  publicKey: Buffer;
  counter: bigint;
  deviceLabel: string;
  transports: string[];
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${data.userId}, true)`;
    return tx.webauthnCredential.create({
      data: {
        ...data,
        publicKey: toPrismaBytes(data.publicKey)
      }
    });
  });
}

export async function updateWebauthnCounter(
  userId: string,
  credentialId: string,
  counter: bigint
): Promise<void> {
  const prisma = getPrismaClient();
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    await tx.webauthnCredential.updateMany({
      where: { userId, credentialId, revokedAt: null },
      data: { counter, lastUsedAt: new Date() }
    });
  });
}

export async function revokeWebauthnCredential(
  userId: string,
  credentialId: string
): Promise<number> {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const res = await tx.webauthnCredential.updateMany({
      where: { userId, credentialId, revokedAt: null },
      data: { revokedAt: new Date() }
    });
    return res.count;
  });
}
