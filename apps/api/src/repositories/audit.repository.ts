import type { Prisma } from '@prisma/client';
import { getPrismaClient } from '../config/prisma.js';

export type AuditSeverity = 'INFO' | 'WARN' | 'CRITICAL';
export type AuditOutcome = 'SUCCESS' | 'FAILURE' | 'BLOCKED';

export async function appendAuditLog(input: {
  userId?: string | null;
  eventType: string;
  severity: AuditSeverity;
  outcome: AuditOutcome;
  ipAddress?: string | null;
  userAgentSummary?: string;
  metadataSafe?: Prisma.InputJsonValue;
}) {
  const prisma = getPrismaClient();
  return prisma.auditLog.create({
    data: {
      userId: input.userId ?? null,
      eventType: input.eventType,
      severity: input.severity,
      outcome: input.outcome,
      ipAddress: input.ipAddress ?? null,
      userAgentSummary: (input.userAgentSummary ?? 'unknown').slice(0, 180),
      metadataSafe: input.metadataSafe ?? {}
    }
  });
}

export async function listUserAuditLogs(userId: string, limit: number = 100) {
  const prisma = getPrismaClient();
  return prisma.auditLog.findMany({
    where: { userId },
    orderBy: { createdAt: 'desc' },
    take: Math.min(limit, 200)
  });
}
