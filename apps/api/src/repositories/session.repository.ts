import { getPrismaClient } from '../config/prisma.js';
import { getRedisClient } from '../config/redis.js';

export interface CreateSessionInput {
  userId: string;
  familyId: string;
  refreshTokenHash: string;
  ipAddress: string | null;
  userAgentSummary: string;
  expiresAt: Date;
  ttlSeconds: number;
}

export async function createSessionRecord(input: CreateSessionInput) {
  const prisma = getPrismaClient();
  const session = await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
    return tx.session.create({
      data: {
        userId: input.userId,
        familyId: input.familyId,
        refreshTokenHash: input.refreshTokenHash,
        ipAddress: input.ipAddress,
        userAgentSummary: input.userAgentSummary,
        expiresAt: input.expiresAt
      }
    });
  });

  const redis = getRedisClient();
  await redis.set(`pv:rt:family:${input.familyId}`, input.refreshTokenHash, 'EX', input.ttlSeconds);
  await redis.sadd(`pv:user:families:${input.userId}`, input.familyId);
  await redis.expire(`pv:user:families:${input.userId}`, input.ttlSeconds);

  return session;
}

export async function findSessionByRefreshHash(refreshTokenHash: string) {
  const prisma = getPrismaClient();
  return prisma.session.findUnique({
    where: { refreshTokenHash }
  });
}

export async function rotateSessionToken(input: {
  userId: string;
  oldSessionId: string;
  familyId: string;
  newRefreshTokenHash: string;
  ipAddress: string | null;
  userAgentSummary: string;
  expiresAt: Date;
  ttlSeconds: number;
}) {
  const prisma = getPrismaClient();
  const nextSession = await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.userId}, true)`;
    await tx.session.update({
      where: { id: input.oldSessionId },
      data: { revokedAt: new Date() }
    });
    return tx.session.create({
      data: {
        userId: input.userId,
        familyId: input.familyId,
        refreshTokenHash: input.newRefreshTokenHash,
        ipAddress: input.ipAddress,
        userAgentSummary: input.userAgentSummary,
        expiresAt: input.expiresAt
      }
    });
  });

  const redis = getRedisClient();
  await redis.set(`pv:rt:family:${input.familyId}`, input.newRefreshTokenHash, 'EX', input.ttlSeconds);
  return nextSession;
}

export async function revokeTokenFamily(userId: string, familyId: string): Promise<void> {
  const prisma = getPrismaClient();
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    await tx.session.updateMany({
      where: { userId, familyId, revokedAt: null },
      data: { revokedAt: new Date() }
    });
  });

  const redis = getRedisClient();
  await redis.del(`pv:rt:family:${familyId}`);
  await redis.srem(`pv:user:families:${userId}`, familyId);
}

export async function revokeAllUserSessions(userId: string): Promise<number> {
  const prisma = getPrismaClient();
  const res = await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.session.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: new Date() }
    });
  });

  const redis = getRedisClient();
  const userSetKey = `pv:user:families:${userId}`;
  const families = await redis.smembers(userSetKey);
  if (families.length > 0) {
    const pipeline = redis.pipeline();
    for (const fam of families) {
      pipeline.del(`pv:rt:family:${fam}`);
    }
    pipeline.del(userSetKey);
    await pipeline.exec();
  }

  return res.count;
}

export async function listUserActiveSessions(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.session.findMany({
      where: {
        userId,
        revokedAt: null,
        expiresAt: { gt: new Date() }
      },
      orderBy: { createdAt: 'desc' }
    });
  });
}

export async function getActiveFamilyTokenHash(familyId: string): Promise<string | null> {
  const redis = getRedisClient();
  return redis.get(`pv:rt:family:${familyId}`);
}
