import { ERROR_CODES } from '@prisma-vault/shared';
import type { NextFunction, Request, Response } from 'express';
import { importSPKI, jwtVerify } from 'jose';
import { getEnv } from '../config/env.js';
import { normalizePemEnv } from '../config/crypto-env.js';
import { AppError } from './error-handler.js';

export interface AuthenticatedContext {
  userId: string;
  email: string;
  vaultId: string;
  sessionId: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      auth?: AuthenticatedContext;
    }
  }
}

let cachedPublicKey: CryptoKey | null = null;

export async function getVerifyKey(): Promise<CryptoKey> {
  if (cachedPublicKey) {
    return cachedPublicKey;
  }
  const env = getEnv();
  const pem = normalizePemEnv(env.JWT_EDDSA_PUBLIC_KEY_PEM);
  cachedPublicKey = await importSPKI(pem, 'EdDSA');
  return cachedPublicKey;
}

export function resetJwtVerifyCacheForTesting(): void {
  cachedPublicKey = null;
}

export async function requireAuthJwt(
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const header = req.get('authorization');
  if (!header || !header.startsWith('Bearer ')) {
    next(new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Missing bearer access token'));
    return;
  }

  const token = header.slice('Bearer '.length).trim();
  if (!token) {
    next(new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Empty bearer access token'));
    return;
  }

  try {
    const env = getEnv();
    const key = await getVerifyKey();
    const { payload } = await jwtVerify(token, key, {
      algorithms: ['EdDSA'],
      issuer: env.JWT_ISSUER,
      audience: env.JWT_AUDIENCE
    });

    const userId = payload.sub;
    const email = typeof payload.email === 'string' ? payload.email : null;
    const vaultId = typeof payload.vaultId === 'string' ? payload.vaultId : null;
    const sessionId = typeof payload.sid === 'string' ? payload.sid : null;

    if (!userId || !email || !vaultId || !sessionId) {
      next(new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Malformed access token claims'));
      return;
    }

    req.auth = { userId, email, vaultId, sessionId };
    next();
  } catch {
    next(new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Invalid or expired access token'));
  }
}
