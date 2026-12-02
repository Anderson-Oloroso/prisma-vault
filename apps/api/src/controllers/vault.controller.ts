import type { Request, Response } from 'express';
import {
  ERROR_CODES,
  type CreateVaultItemRequest,
  type UpdateVaultItemRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import {
  createVaultItem,
  deleteVaultItem,
  getVaultItems,
  updateVaultItem
} from '../services/vault.service.js';

export async function handleListVaultItems(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const items = await getVaultItems(req.auth.userId);
  res.status(200).json({ items });
}

export async function handleCreateVaultItem(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as CreateVaultItemRequest;
  const item = await createVaultItem(req.auth.userId, body);
  res.status(201).json({ item });
}

export async function handleUpdateVaultItem(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const itemId = String(req.params.id ?? '');
  const body = req.body as UpdateVaultItemRequest;
  const item = await updateVaultItem(req.auth.userId, itemId, body);
  res.status(200).json({ item });
}

export async function handleDeleteVaultItem(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const itemId = String(req.params.id ?? '');
  await deleteVaultItem(req.auth.userId, itemId);
  res.status(204).send();
}
