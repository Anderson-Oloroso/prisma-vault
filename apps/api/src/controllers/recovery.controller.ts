import type { Request, Response } from 'express';
import type {
  RecoveryCompleteRequest,
  RecoveryInitRequest,
  RecoveryVerifyRequest
} from '@prisma-vault/shared';
import { getRequestContext, setRefreshCookie } from './auth.controller.js';
import {
  completeRecoveryAndRotate,
  initRecoveryByKey,
  verifyRecoveryProof
} from '../services/recovery.service.js';

export async function handleRecoveryInit(req: Request, res: Response): Promise<void> {
  const body = req.body as RecoveryInitRequest;
  const result = await initRecoveryByKey(body.email);
  res.status(200).json(result);
}

export async function handleRecoveryVerify(req: Request, res: Response): Promise<void> {
  const body = req.body as RecoveryVerifyRequest;
  const result = await verifyRecoveryProof(body, getRequestContext(req));
  res.status(200).json(result);
}

export async function handleRecoveryComplete(req: Request, res: Response): Promise<void> {
  const body = req.body as RecoveryCompleteRequest;
  const { session, refreshToken } = await completeRecoveryAndRotate(body, getRequestContext(req));
  setRefreshCookie(res, refreshToken);
  res.status(200).json(session);
}
