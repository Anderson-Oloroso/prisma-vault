import type { Request, Response } from 'express';
import {
  ERROR_CODES,
  type CreateTrustedGrantRequest,
  type LookupTrustedContactRequest,
  type PublishX25519KeysRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import {
  claimEmergencyAccess,
  createEmergencyGrant,
  listEmergencyGrants,
  lookupTrustedContact,
  publishUserX25519Keys,
  rejectEmergencyAccess,
  requestEmergencyAccess
} from '../services/emergency-access.service.js';
import { getRequestContext } from './auth.controller.js';

export async function handlePublishX25519Keys(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as PublishX25519KeysRequest;
  const result = await publishUserX25519Keys(req.auth.userId, body);
  res.status(200).json(result);
}

export async function handleLookupTrustedContact(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as LookupTrustedContactRequest;
  const result = await lookupTrustedContact(req.auth.userId, body.email);
  res.status(200).json(result);
}

export async function handleListEmergencyGrants(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const result = await listEmergencyGrants(req.auth.userId);
  res.status(200).json(result);
}

export async function handleCreateEmergencyGrant(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as CreateTrustedGrantRequest;
  const grant = await createEmergencyGrant(req.auth.userId, body, getRequestContext(req));
  res.status(201).json({ grant });
}

export async function handleRequestEmergencyAccess(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const grantId = String(req.params.id ?? '');
  const grant = await requestEmergencyAccess(req.auth.userId, grantId, getRequestContext(req));
  res.status(200).json({ grant });
}

export async function handleRejectEmergencyAccess(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const grantId = String(req.params.id ?? '');
  const grant = await rejectEmergencyAccess(req.auth.userId, grantId, getRequestContext(req));
  res.status(200).json({ grant });
}

export async function handleClaimEmergencyAccess(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const grantId = String(req.params.id ?? '');
  const payload = await claimEmergencyAccess(req.auth.userId, grantId, getRequestContext(req));
  res.status(200).json(payload);
}
