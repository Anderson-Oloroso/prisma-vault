import { ERROR_CODES } from '@prisma-vault/shared';
import type { NextFunction, Request, Response } from 'express';
import { getEnv } from '../config/env.js';
import { AppError } from './error-handler.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function csrfOriginGuard(req: Request, _res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method)) {
    next();
    return;
  }

  const env = getEnv();
  const secFetchSite = req.get('sec-fetch-site');
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    next(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Cross-site mutation blocked'));
    return;
  }

  const origin = req.get('origin');
  if (origin && origin !== env.APP_WEB_ORIGIN) {
    next(new AppError(403, ERROR_CODES.CSRF_ORIGIN_MISMATCH, 'Untrusted request origin'));
    return;
  }

  next();
}
