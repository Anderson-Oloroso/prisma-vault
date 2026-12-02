import { Router } from 'express';
import {
  recoveryCompleteRequestSchema,
  recoveryInitRequestSchema,
  recoveryVerifyRequestSchema
} from '@prisma-vault/shared';
import {
  handleRecoveryComplete,
  handleRecoveryInit,
  handleRecoveryVerify
} from '../controllers/recovery.controller.js';
import { createRecoveryRateLimiter } from '../middleware/rate-limit.js';
import { validateBody } from '../middleware/validate.js';

export function createRecoveryRouter(): Router {
  const router = Router();
  const recoveryLimiter = createRecoveryRateLimiter();

  router.post(
    '/init',
    recoveryLimiter,
    validateBody(recoveryInitRequestSchema),
    handleRecoveryInit
  );
  router.post(
    '/verify',
    recoveryLimiter,
    validateBody(recoveryVerifyRequestSchema),
    handleRecoveryVerify
  );
  router.post(
    '/complete',
    recoveryLimiter,
    validateBody(recoveryCompleteRequestSchema),
    handleRecoveryComplete
  );

  return router;
}
