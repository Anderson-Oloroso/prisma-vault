import { ERROR_CODES } from '@prisma-vault/shared';
import type { NextFunction, Request, Response } from 'express';
import { getEnv } from '../config/env.js';
import { AppError } from './error-handler.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ALLOWED_FETCH_SITES = new Set(['same-origin', 'same-site', 'none']);

export function csrfOriginGuard(req: Request, _res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method)) {
    next();
    return;
  }

  const env = getEnv();
  const allowedOrigins = new Set(
    [env.APP_WEB_ORIGIN, ...env.CORS_ALLOWED_ORIGINS.split(',')]
      .map((o) => o.trim())
      .filter(Boolean)
  );

  const secFetchSite = req.get('sec-fetch-site');
  if (secFetchSite && !ALLOWED_FETCH_SITES.has(secFetchSite)) {
    next(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Cross-site mutation blocked'));
    return;
  }

  const origin = req.get('origin');
  if (secFetchSite === 'same-site' && (!origin || !allowedOrigins.has(origin))) {
    next(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Untrusted same-site request origin'));
    return;
  }

  if (origin && !allowedOrigins.has(origin)) {
    next(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Untrusted request origin'));
    return;
  }

  next();
}
