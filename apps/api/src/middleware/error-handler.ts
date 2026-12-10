import { ERROR_CODES, type ErrorCode, type ProblemDetails } from '@prisma-vault/shared';
import type { NextFunction, Request, Response } from 'express';
import { logger } from '../config/logger.js';

export class AppError extends Error {
  readonly status: number;
  readonly code: ErrorCode;
  readonly errors?: Record<string, string[]>;

  constructor(
    status: number,
    code: ErrorCode,
    message: string,
    errors?: Record<string, string[]>
  ) {
    super(message);
    this.status = status;
    this.code = code;
    if (errors) {
      this.errors = errors;
    }
  }
}

export function errorHandler(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof AppError) {
    const body: ProblemDetails = {
      type: `https://prisma-vault.local/errors/${err.code.toLowerCase()}`,
      title: err.code,
      status: err.status,
      detail: err.message,
      code: err.code,
      instance: req.originalUrl,
      ...(err.errors ? { errors: err.errors } : {})
    };
    res.status(err.status).json(body);
    return;
  }

  if (typeof err === 'object' && err !== null && 'code' in err && (err as { code?: unknown }).code === 'P2002') {
    const body: ProblemDetails = {
      type: 'https://prisma-vault.local/errors/validation_error',
      title: ERROR_CODES.VALIDATION_ERROR,
      status: 409,
      detail: 'Account or resource already exists',
      code: ERROR_CODES.VALIDATION_ERROR,
      instance: req.originalUrl
    };
    res.status(409).json(body);
    return;
  }

  logger.error({ err, path: req.originalUrl, method: req.method }, 'Unhandled API error');

  const body: ProblemDetails = {
    type: 'https://prisma-vault.local/errors/internal_error',
    title: ERROR_CODES.INTERNAL_ERROR,
    status: 500,
    detail: 'An unexpected internal error occurred',
    code: ERROR_CODES.INTERNAL_ERROR,
    instance: req.originalUrl
  };
  res.status(500).json(body);
}
