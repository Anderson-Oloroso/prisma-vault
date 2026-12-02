import { Router } from 'express';
import {
  createVaultItemRequestSchema,
  updateVaultItemRequestSchema
} from '@prisma-vault/shared';
import {
  handleCreateVaultItem,
  handleDeleteVaultItem,
  handleListVaultItems,
  handleUpdateVaultItem
} from '../controllers/vault.controller.js';
import { requireAuthJwt } from '../middleware/auth-jwt.js';
import { validateBody } from '../middleware/validate.js';

export function createVaultRouter(): Router {
  const router = Router();

  router.use(requireAuthJwt);
  router.get('/items', handleListVaultItems);
  router.post('/items', validateBody(createVaultItemRequestSchema), handleCreateVaultItem);
  router.put('/items/:id', validateBody(updateVaultItemRequestSchema), handleUpdateVaultItem);
  router.delete('/items/:id', handleDeleteVaultItem);

  return router;
}
