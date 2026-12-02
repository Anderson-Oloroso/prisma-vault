import type { Request, Response } from 'express';
import type { RegistrationResponseJSON } from '@simplewebauthn/server';
import {
  ERROR_CODES,
  type LoginRequest,
  type PreloginRequest,
  type RegisterCompleteRequest,
  type RegisterInitRequest
} from '@prisma-vault/shared';
import { getEnv } from '../config/env.js';
import { AppError } from '../middleware/error-handler.js';
import {
  completeRegistration,
  initRegistration,
  loginWithDualSecret,
  logoutSession,
  prelogin,
  REFRESH_COOKIE_NAME,
  refreshSessionToken
} from '../services/auth.service.js';
import {
  createWebauthnRegistrationOptions,
  enrollOptionalTotp,
  verifyAndSaveWebauthnRegistration
} from '../services/webauthn.service.js';

export function setRefreshCookie(res: Response, refreshToken: string): void {
  const env = getEnv();
  const cookieName = env.COOKIE_SECURE ? `__Secure-${REFRESH_COOKIE_NAME}` : REFRESH_COOKIE_NAME;
  res.cookie(cookieName, refreshToken, {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: 'strict',
    path: '/api/v1/auth',
    maxAge: env.REFRESH_TOKEN_TTL_SECONDS * 1000,
    ...(env.COOKIE_DOMAIN ? { domain: env.COOKIE_DOMAIN } : {})
  });
}

function clearRefreshCookie(res: Response): void {
  const env = getEnv();
  const cookieName = env.COOKIE_SECURE ? `__Secure-${REFRESH_COOKIE_NAME}` : REFRESH_COOKIE_NAME;
  res.clearCookie(cookieName, {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: 'strict',
    path: '/api/v1/auth'
  });
}

function getPresentedRefreshCookie(req: Request): string | undefined {
  const cookies = (req.cookies ?? {}) as Record<string, string | undefined>;
  return cookies[`__Secure-${REFRESH_COOKIE_NAME}`] ?? cookies[REFRESH_COOKIE_NAME];
}

export function getRequestContext(req: Request) {
  return {
    ipAddress: req.ip ?? null,
    userAgent: req.get('user-agent') ?? 'unknown'
  };
}

export async function handleRegisterInit(req: Request, res: Response): Promise<void> {
  const body = req.body as RegisterInitRequest;
  const result = await initRegistration(body.email);
  res.status(200).json(result);
}

export async function handleRegisterComplete(req: Request, res: Response): Promise<void> {
  const body = req.body as RegisterCompleteRequest;
  const { session, refreshToken } = await completeRegistration(body, getRequestContext(req));
  setRefreshCookie(res, refreshToken);
  res.status(201).json(session);
}

export async function handlePrelogin(req: Request, res: Response): Promise<void> {
  const body = req.body as PreloginRequest;
  const result = await prelogin(body.email);
  res.status(200).json(result);
}

export async function handleLogin(req: Request, res: Response): Promise<void> {
  const body = req.body as LoginRequest;
  const { session, refreshToken } = await loginWithDualSecret(body, getRequestContext(req));
  setRefreshCookie(res, refreshToken);
  res.status(200).json(session);
}

export async function handleRecoveryLogin(req: Request, res: Response): Promise<void> {
  const body = req.body as LoginRequest;
  const { session, refreshToken } = await loginWithDualSecret(body, getRequestContext(req), {
    recoveryMode: true
  });
  setRefreshCookie(res, refreshToken);
  res.status(200).json(session);
}

export async function handleRefresh(req: Request, res: Response): Promise<void> {
  const token = getPresentedRefreshCookie(req);
  if (!token) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Missing refresh cookie');
  }
  const rotated = await refreshSessionToken(token, getRequestContext(req));
  setRefreshCookie(res, rotated.newRefreshToken);
  res.status(200).json({
    accessToken: rotated.accessToken,
    expiresInSeconds: rotated.expiresInSeconds
  });
}

export async function handleLogout(req: Request, res: Response): Promise<void> {
  await logoutSession(getPresentedRefreshCookie(req));
  clearRefreshCookie(res);
  res.status(204).send();
}

export async function handleWebauthnRegisterOptions(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const options = await createWebauthnRegistrationOptions(req.auth.userId, req.auth.email);
  res.status(200).json(options);
}

export async function handleWebauthnRegisterVerify(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as { deviceLabel: string; response: RegistrationResponseJSON };
  const result = await verifyAndSaveWebauthnRegistration(
    req.auth.userId,
    body.deviceLabel,
    body.response
  );
  res.status(201).json(result);
}

export async function handleTotpEnroll(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const result = await enrollOptionalTotp(req.auth.userId, req.auth.email);
  res.status(200).json(result);
}
