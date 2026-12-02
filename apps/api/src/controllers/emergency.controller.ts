import type { Request, Response } from 'express';
import {
  ERROR_CODES,
  type PanicLockRequest,
  type RevokeDeviceRequest,
  type RotateRecoveryCodesRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import {
  activatePanicLock,
  getActiveSessions,
  getSecurityAuditLogs,
  revokeCompromisedDevice,
  rotateRecoveryCodes
} from '../services/emergency.service.js';

function getRequestContext(req: Request) {
  return {
    ipAddress: req.ip ?? null,
    userAgent: req.get('user-agent') ?? 'unknown'
  };
}

export async function handlePanicLock(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as PanicLockRequest;
  const result = await activatePanicLock(req.auth.userId, body, getRequestContext(req));
  res.status(200).json(result);
}

export async function handleRevokeDevice(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as RevokeDeviceRequest;
  const result = await revokeCompromisedDevice(req.auth.userId, body, getRequestContext(req));
  res.status(200).json(result);
}

export async function handleRotateRecoveryCodes(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as RotateRecoveryCodesRequest;
  const result = await rotateRecoveryCodes(req.auth.userId, body, getRequestContext(req));
  res.status(200).json(result);
}

export async function handleListSessions(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const sessions = await getActiveSessions(req.auth.userId, req.auth.sessionId);
  res.status(200).json({ sessions });
}

export async function handleListAuditLogs(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const logs = await getSecurityAuditLogs(req.auth.userId);
  res.status(200).json({ logs });
}
