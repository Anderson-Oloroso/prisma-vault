import type { Request, Response } from 'express';
import { getPrismaClient } from '../config/prisma.js';
import { getRedisClient } from '../config/redis.js';

export function livenessCheck(_req: Request, res: Response): void {
  res.status(200).json({ status: 'ok', service: 'prisma-vault-api' });
}

export async function readinessCheck(_req: Request, res: Response): Promise<void> {
  const prisma = getPrismaClient();
  const redis = getRedisClient();

  await prisma.$queryRaw`SELECT 1`;
  const pong = await redis.ping();

  res.status(200).json({
    status: 'ready',
    postgres: 'ok',
    redis: pong === 'PONG' ? 'ok' : pong
  });
}
