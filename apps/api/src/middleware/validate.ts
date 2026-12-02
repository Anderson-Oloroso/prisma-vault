import { ERROR_CODES } from '@prisma-vault/shared';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { ZodTypeAny } from 'zod';
import { AppError } from './error-handler.js';

export function validateBody(schema: ZodTypeAny): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      const normalized: Record<string, string[]> = {};
      for (const issue of result.error.issues) {
        const key = issue.path.length > 0 ? issue.path.join('.') : '_root';
        (normalized[key] ??= []).push(issue.message);
      }
      next(new AppError(422, ERROR_CODES.VALIDATION_ERROR, 'Invalid request payload', normalized));
      return;
    }
    req.body = result.data;
    next();
  };
}
