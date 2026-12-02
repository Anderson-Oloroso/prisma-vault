import { Router } from 'express';
import { z } from 'zod';
import {
  loginRequestSchema,
  preloginRequestSchema,
  registerCompleteRequestSchema,
  registerInitRequestSchema
} from '@prisma-vault/shared';
import {
  handleLogin,
  handleLogout,
  handlePrelogin,
  handleRecoveryLogin,
  handleRefresh,
  handleRegisterComplete,
  handleRegisterInit,
  handleTotpEnroll,
  handleWebauthnRegisterOptions,
  handleWebauthnRegisterVerify
} from '../controllers/auth.controller.js';
import { requireAuthJwt } from '../middleware/auth-jwt.js';
import { createAuthRateLimiter } from '../middleware/rate-limit.js';
import { validateBody } from '../middleware/validate.js';

const webauthnRegisterVerifySchema = z
  .object({
    deviceLabel: z.string().trim().min(1).max(80),
    response: z.record(z.string(), z.unknown())
  })
  .strict();

export function createAuthRouter(): Router {
  const router = Router();
  const authLimiter = createAuthRateLimiter();

  router.post(
    '/register/init',
    authLimiter,
    validateBody(registerInitRequestSchema),
    handleRegisterInit
  );
  router.post(
    '/register/complete',
    authLimiter,
    validateBody(registerCompleteRequestSchema),
    handleRegisterComplete
  );
  router.post('/prelogin', authLimiter, validateBody(preloginRequestSchema), handlePrelogin);
  router.post('/login', authLimiter, validateBody(loginRequestSchema), handleLogin);
  router.post(
    '/login/recovery',
    authLimiter,
    validateBody(loginRequestSchema),
    handleRecoveryLogin
  );
  router.post('/refresh', authLimiter, handleRefresh);
  router.post('/logout', handleLogout);

  router.post('/webauthn/register-options', requireAuthJwt, handleWebauthnRegisterOptions);
  router.post(
    '/webauthn/register-verify',
    requireAuthJwt,
    validateBody(webauthnRegisterVerifySchema),
    handleWebauthnRegisterVerify
  );
  router.post('/totp/enroll', requireAuthJwt, handleTotpEnroll);

  return router;
}
