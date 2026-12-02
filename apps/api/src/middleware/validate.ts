import { ERROR_CODES } from '@prisma-vault/shared';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { ZodTypeAny } from 'zod';
import { AppError } from './error-handler.js';

export function validateBody(schema: ZodTypeAny): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      const flattened = result.error.flatten().fieldErrors;
      const normalized: Record<string, string[]> = {};
      for (const [key, val] of Object.entries(flattened)) {
        if (val && val.length > 0) {
          normalized[key] = val;
        }
      }
      next(new AppError(422, ERROR_CODES.VALIDATION_ERROR, 'Invalid request payload', normalized));
      return;
    }
    req.body = result.data as unknown;
    next();
  };
}
