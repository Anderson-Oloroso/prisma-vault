import cors from 'cors';
import helmet from 'helmet';
import type { RequestHandler } from 'express';
import { ERROR_CODES } from '@prisma-vault/shared';
import { getEnv } from '../config/env.js';
import { AppError } from './error-handler.js';

export function buildSecurityHeadersMiddleware(): RequestHandler[] {
  const env = getEnv();
  const allowedOrigins = env.CORS_ALLOWED_ORIGINS.split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  return [
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"]
        }
      },
      crossOriginResourcePolicy: { policy: 'same-site' },
      hsts: {
        maxAge: 31_536_000,
        includeSubDomains: true,
        preload: true
      },
      referrerPolicy: { policy: 'no-referrer' }
    }),
    cors({
      origin: (origin, callback) => {
        if (!origin || allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Origin not allowed by CORS policy'));
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'If-Match']
    })
  ];
}
