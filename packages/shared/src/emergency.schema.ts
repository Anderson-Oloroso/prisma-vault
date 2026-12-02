import { z } from 'zod';
import { RECOVERY_CODE_COUNT } from './constants.js';

export const revokeDeviceRequestSchema = z
  .object({
    credentialId: z.string().min(1).optional(),
    revokeAllSessions: z.boolean().default(true)
  })
  .strict();

export const panicLockRequestSchema = z
  .object({
    reason: z.enum(['stolen_phone', 'stolen_laptop', 'suspected_compromise', 'manual']).default('manual')
  })
  .strict();

export const rotateRecoveryCodesRequestSchema = z
  .object({
    newRecoveryCodes: z.array(z.string().min(16).max(64)).length(RECOVERY_CODE_COUNT)
  })
  .strict();

export const activeSessionDtoSchema = z
  .object({
    id: z.string().uuid(),
    familyId: z.string().uuid(),
    ipAddress: z.string().nullable(),
    userAgentSummary: z.string(),
    expiresAt: z.string().datetime(),
    createdAt: z.string().datetime(),
    isCurrent: z.boolean()
  })
  .strict();

export const auditLogDtoSchema = z
  .object({
    id: z.string(),
    eventType: z.string(),
    severity: z.enum(['INFO', 'WARN', 'CRITICAL']),
    outcome: z.enum(['SUCCESS', 'FAILURE', 'BLOCKED']),
    ipAddress: z.string().nullable(),
    userAgentSummary: z.string(),
    metadataSafe: z.record(z.string(), z.unknown()),
    createdAt: z.string().datetime()
  })
  .strict();

export type RevokeDeviceRequest = z.infer<typeof revokeDeviceRequestSchema>;
export type PanicLockRequest = z.infer<typeof panicLockRequestSchema>;
export type RotateRecoveryCodesRequest = z.infer<typeof rotateRecoveryCodesRequestSchema>;
export type ActiveSessionDto = z.infer<typeof activeSessionDtoSchema>;
export type AuditLogDto = z.infer<typeof auditLogDtoSchema>;
