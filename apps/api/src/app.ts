import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import { csrfOriginGuard } from './middleware/csrf-origin.js';
import { errorHandler } from './middleware/error-handler.js';
import { createGlobalRateLimiter } from './middleware/rate-limit.js';
import { buildSecurityHeadersMiddleware } from './middleware/security-headers.js';
import { createAuthRouter } from './routes/auth.routes.js';
import { createDocumentsRouter } from './routes/documents.routes.js';
import { createEmergencyAccessRouter } from './routes/emergency-access.routes.js';
import { createEmergencyRouter } from './routes/emergency.routes.js';
import { healthRouter } from './routes/health.routes.js';
import { createRecoveryRouter } from './routes/recovery.routes.js';
import { createVaultRouter } from './routes/vault.routes.js';

export function createApp(): Express {
  const app = express();
  app.set('trust proxy', 1);

  app.use(...buildSecurityHeadersMiddleware());
  app.use(express.json({ limit: '512kb' }));
  app.use(cookieParser());
  app.use(createGlobalRateLimiter());
  app.use(csrfOriginGuard);

  app.use('/api/v1/health', healthRouter);
  app.use('/api/v1/auth', createAuthRouter());
  app.use('/api/v1/vault', createVaultRouter());
  app.use('/api/v1/documents', createDocumentsRouter());
  app.use('/api/v1/emergency', createEmergencyRouter());
  app.use('/api/v1/recovery', createRecoveryRouter());
  app.use('/api/v1/emergency-access', createEmergencyAccessRouter());

  app.use(errorHandler);
  return app;
}
