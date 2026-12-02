import { hash as argon2Hash } from '@node-rs/argon2';
import {
  ERROR_CODES,
  type ActiveSessionDto,
  type AuditLogDto,
  type PanicLockRequest,
  type RevokeDeviceRequest,
  type RotateRecoveryCodesRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import { appendAuditLog, listUserAuditLogs } from '../repositories/audit.repository.js';
import {
  listUserActiveSessions,
  revokeAllUserSessions
} from '../repositories/session.repository.js';
import {
  replaceRecoveryCodesBatch,
  revokeWebauthnCredential,
  setPanicLockFlag
} from '../repositories/user.repository.js';

export async function activatePanicLock(
  userId: string,
  payload: PanicLockRequest,
  ctx: { ipAddress: string | null; userAgent: string }
) {
  await setPanicLockFlag(userId, true);
  const revokedSessions = await revokeAllUserSessions(userId);

  await appendAuditLog({
    userId,
    eventType: 'PANIC_LOCK_ACTIVATED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { reason: payload.reason, revokedSessions }
  });

  return { panicLocked: true, revokedSessions };
}

export async function revokeCompromisedDevice(
  userId: string,
  payload: RevokeDeviceRequest,
  ctx: { ipAddress: string | null; userAgent: string }
) {
  let revokedCredentials = 0;
  if (payload.credentialId) {
    revokedCredentials = await revokeWebauthnCredential(userId, payload.credentialId);
    if (revokedCredentials === 0) {
      throw new AppError(404, ERROR_CODES.NOT_FOUND, 'WebAuthn credential not found');
    }
  }

  const revokedSessions = payload.revokeAllSessions ? await revokeAllUserSessions(userId) : 0;

  await appendAuditLog({
    userId,
    eventType: 'EMERGENCY_DEVICE_REVOKED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: {
      credentialRevoked: Boolean(payload.credentialId),
      revokedSessions
    }
  });

  return { revokedCredentials, revokedSessions };
}

export async function rotateRecoveryCodes(
  userId: string,
  payload: RotateRecoveryCodesRequest,
  ctx: { ipAddress: string | null; userAgent: string }
) {
  const hashes = await Promise.all(
    payload.newRecoveryCodes.map((code) =>
      argon2Hash(code, { memoryCost: 65_536, timeCost: 3, parallelism: 1 })
    )
  );
  const batchVersion = await replaceRecoveryCodesBatch(userId, hashes);

  await appendAuditLog({
    userId,
    eventType: 'RECOVERY_CODES_ROTATED',
    severity: 'WARN',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { batchVersion }
  });

  return { batchVersion, count: hashes.length };
}

export async function getActiveSessions(
  userId: string,
  currentSessionId: string
): Promise<ActiveSessionDto[]> {
  const rows = await listUserActiveSessions(userId);
  return rows.map((row) => ({
    id: row.id,
    familyId: row.familyId,
    ipAddress: row.ipAddress,
    userAgentSummary: row.userAgentSummary,
    expiresAt: row.expiresAt.toISOString(),
    createdAt: row.createdAt.toISOString(),
    isCurrent: row.id === currentSessionId
  }));
}

export async function getSecurityAuditLogs(userId: string): Promise<AuditLogDto[]> {
  const rows = await listUserAuditLogs(userId);
  return rows.map((row) => ({
    id: row.id.toString(),
    eventType: row.eventType,
    severity: row.severity as AuditLogDto['severity'],
    outcome: row.outcome as AuditLogDto['outcome'],
    ipAddress: row.ipAddress,
    userAgentSummary: row.userAgentSummary,
    metadataSafe: row.metadataSafe as Record<string, unknown>,
    createdAt: row.createdAt.toISOString()
  }));
}
