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
  recoveryKdfSalt?: Buffer;
  recoveryAuthSalt?: Buffer;
  recoveryVerifierHash?: string;
  recoveryEncryptedDek?: Buffer;
  recoveryKekNonce?: Buffer;
  recoveryKeyVersion?: number;
  publicKeyX25519?: Buffer;
  encryptedPrivateKeyX25519?: Buffer;
  privateKeyNonce?: Buffer;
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
        kekNonce: toPrismaBytes(input.kekNonce),
        ...(input.recoveryKdfSalt ? { recoveryKdfSalt: toPrismaBytes(input.recoveryKdfSalt) } : {}),
        ...(input.recoveryAuthSalt ? { recoveryAuthSalt: toPrismaBytes(input.recoveryAuthSalt) } : {}),
        ...(input.recoveryVerifierHash ? { recoveryVerifierHash: input.recoveryVerifierHash } : {}),
        ...(input.recoveryEncryptedDek
          ? { recoveryEncryptedDek: toPrismaBytes(input.recoveryEncryptedDek) }
          : {}),
        ...(input.recoveryKekNonce ? { recoveryKekNonce: toPrismaBytes(input.recoveryKekNonce) } : {}),
        recoveryKeyVersion: input.recoveryKeyVersion ?? 0,
        ...(input.publicKeyX25519 ? { publicKeyX25519: toPrismaBytes(input.publicKeyX25519) } : {}),
        ...(input.encryptedPrivateKeyX25519
          ? { encryptedPrivateKeyX25519: toPrismaBytes(input.encryptedPrivateKeyX25519) }
          : {}),
        ...(input.privateKeyNonce ? { privateKeyNonce: toPrismaBytes(input.privateKeyNonce) } : {})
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

export async function rotateUserSecretsWithRecovery(input: {
  userId: string;
  expectedRecoveryKeyVersion: number;
  newAuthVerifierHash: string;
  newUserServerSalt: Buffer;
  newAuthSalt: Buffer;
  newEncryptedDek: Buffer;
  newKekNonce: Buffer;
  newRecoveryKdfSalt: Buffer;
  newRecoveryAuthSalt: Buffer;
  newRecoveryVerifierHash: string;
  newRecoveryEncryptedDek: Buffer;
  newRecoveryKekNonce: Buffer;
  newRecoveryCodeHashes?: string[];
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    const updated = await tx.user.updateMany({
      where: {
        id: input.userId,
        recoveryKeyVersion: input.expectedRecoveryKeyVersion
      },
      data: {
        authVerifierHash: input.newAuthVerifierHash,
        userServerSalt: toPrismaBytes(input.newUserServerSalt),
        authSalt: toPrismaBytes(input.newAuthSalt),
        encryptedDek: toPrismaBytes(input.newEncryptedDek),
        kekNonce: toPrismaBytes(input.newKekNonce),
        recoveryKdfSalt: toPrismaBytes(input.newRecoveryKdfSalt),
        recoveryAuthSalt: toPrismaBytes(input.newRecoveryAuthSalt),
        recoveryVerifierHash: input.newRecoveryVerifierHash,
        recoveryEncryptedDek: toPrismaBytes(input.newRecoveryEncryptedDek),
        recoveryKekNonce: toPrismaBytes(input.newRecoveryKekNonce),
        recoveryKeyVersion: { increment: 1 },
        panicLocked: false
      }
    });

    if (updated.count !== 1) {
      return null;
    }

    if (input.newRecoveryCodeHashes && input.newRecoveryCodeHashes.length > 0) {
      await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
      const latest = await tx.recoveryCode.aggregate({
        where: { userId: input.userId },
        _max: { batchVersion: true }
      });
      const nextBatch = (latest._max.batchVersion ?? 0) + 1;
      await tx.recoveryCode.updateMany({
        where: { userId: input.userId, usedAt: null },
        data: { usedAt: new Date() }
      });
      await tx.recoveryCode.createMany({
        data: input.newRecoveryCodeHashes.map((codeHash) => ({
          userId: input.userId,
          codeHash,
          batchVersion: nextBatch
        }))
      });
    }

    return tx.user.findUnique({
      where: { id: input.userId },
      include: {
        webauthnCredentials: {
          where: { revokedAt: null },
          select: { id: true, credentialId: true }
        }
      }
    });
  });
}

export async function updateUserX25519Keys(input: {
  userId: string;
  publicKeyX25519: Buffer;
  encryptedPrivateKeyX25519: Buffer;
  privateKeyNonce: Buffer;
}) {
  const prisma = getPrismaClient();
  return prisma.user.update({
    where: { id: input.userId },
    data: {
      publicKeyX25519: toPrismaBytes(input.publicKeyX25519),
      encryptedPrivateKeyX25519: toPrismaBytes(input.encryptedPrivateKeyX25519),
      privateKeyNonce: toPrismaBytes(input.privateKeyNonce)
    }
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
