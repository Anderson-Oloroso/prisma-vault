import { Router } from 'express';
import {
  panicLockRequestSchema,
  revokeDeviceRequestSchema,
  rotateRecoveryCodesRequestSchema
} from '@prisma-vault/shared';
import {
  handleListAuditLogs,
  handleListSessions,
  handlePanicLock,
  handleRevokeDevice,
  handleRotateRecoveryCodes
} from '../controllers/emergency.controller.js';
import { requireAuthJwt } from '../middleware/auth-jwt.js';
import { validateBody } from '../middleware/validate.js';

export function createEmergencyRouter(): Router {
  const router = Router();

  router.use(requireAuthJwt);
  router.post('/panic-lock', validateBody(panicLockRequestSchema), handlePanicLock);
  router.post('/revoke-device', validateBody(revokeDeviceRequestSchema), handleRevokeDevice);
  router.post(
    '/rotate-recovery-codes',
    validateBody(rotateRecoveryCodesRequestSchema),
    handleRotateRecoveryCodes
  );
  router.get('/sessions', handleListSessions);
  router.get('/audit-logs', handleListAuditLogs);

  return router;
}
