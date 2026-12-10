import crypto from 'node:crypto';
import { hash as argon2Hash, verify as argon2Verify } from '@node-rs/argon2';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import {
  ERROR_CODES,
  KDF_DEFAULTS,
  type AuthSessionResponse,
  type LoginRequest,
  type PreloginResponse,
  type RegisterCompleteRequest,
  type RegisterInitResponse
} from '@prisma-vault/shared';
import { importPKCS8, SignJWT } from 'jose';
import { getEnv } from '../config/env.js';
import {
  hashRecoveryCodesSequentially,
  normalizePemEnv,
  SERVER_ARGON2_OPTIONS
} from '../config/crypto-env.js';
import { getRedisClient } from '../config/redis.js';
import { AppError } from '../middleware/error-handler.js';
import { appendAuditLog } from '../repositories/audit.repository.js';
import {
  createSessionRecord,
  findSessionByRefreshHash,
  getActiveFamilyTokenHash,
  revokeTokenFamily,
  rotateSessionToken
} from '../repositories/session.repository.js';
import {
  createUserWithRecoveryCodes,
  findUnusedRecoveryCodes,
  findUserByEmail,
  findUserById,
  markRecoveryCodeUsed
} from '../repositories/user.repository.js';
import {
  createWebauthnLoginChallenge,
  verifyOptionalTotpCode,
  verifyWebauthnAssertion
} from './webauthn.service.js';

export const REFRESH_COOKIE_NAME = 'pv_refresh';

export { SERVER_ARGON2_OPTIONS };

let cachedSigningKey: CryptoKey | null = null;

export async function getSigningKey(): Promise<CryptoKey> {
  if (cachedSigningKey) {
    return cachedSigningKey;
  }
  const env = getEnv();
  const pem = normalizePemEnv(env.JWT_EDDSA_PRIVATE_KEY_PEM);
  cachedSigningKey = await importPKCS8(pem, 'EdDSA');
  return cachedSigningKey;
}

export function resetJwtSigningCacheForTesting(): void {
  cachedSigningKey = null;
}

export function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function deterministicVaultId(userId: string): string {
  const hash = crypto.createHash('sha256').update(`prisma-vault:default-vault:${userId}`).digest();
  const b = Uint8Array.from(hash.subarray(0, 16));
  b[6] = ((b[6] ?? 0) & 0x0f) | 0x40;
  b[8] = ((b[8] ?? 0) & 0x3f) | 0x80;
  const hex = Buffer.from(b).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export async function issueAccessToken(user: {
  id: string;
  email: string;
  sessionId: string;
}): Promise<string> {
  const env = getEnv();
  const key = await getSigningKey();
  return new SignJWT({
    email: user.email,
    vaultId: deterministicVaultId(user.id),
    sid: user.sessionId
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: env.JWT_EDDSA_KEY_ID, typ: 'JWT' })
    .setSubject(user.id)
    .setIssuer(env.JWT_ISSUER)
    .setAudience(env.JWT_AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(`${env.ACCESS_TOKEN_TTL_SECONDS}s`)
    .sign(key);
}

export async function initRegistration(email: string): Promise<RegisterInitResponse> {
  const normalizedEmail = email.trim().toLowerCase();
  const existing = await findUserByEmail(normalizedEmail);
  if (existing) {
    throw new AppError(409, ERROR_CODES.VALIDATION_ERROR, 'Account already exists');
  }

  const userServerSalt = crypto.randomBytes(32);
  const authSalt = crypto.randomBytes(32);
  const recoveryKdfSalt = crypto.randomBytes(32);
  const recoveryAuthSalt = crypto.randomBytes(32);
  const registrationToken = crypto.randomBytes(24).toString('base64url');

  const redis = getRedisClient();
  await redis.set(
    `pv:reg:${registrationToken}`,
    JSON.stringify({
      email: normalizedEmail,
      userServerSalt: userServerSalt.toString('base64'),
      authSalt: authSalt.toString('base64'),
      recoveryKdfSalt: recoveryKdfSalt.toString('base64'),
      recoveryAuthSalt: recoveryAuthSalt.toString('base64')
    }),
    'EX',
    600
  );

  return {
    registrationToken,
    userServerSalt: userServerSalt.toString('base64'),
    authSalt: authSalt.toString('base64'),
    recoveryKdfSalt: recoveryKdfSalt.toString('base64'),
    recoveryAuthSalt: recoveryAuthSalt.toString('base64'),
    kdfParams: { ...KDF_DEFAULTS }
  };
}

export async function completeRegistration(
  payload: RegisterCompleteRequest,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<{ session: AuthSessionResponse; refreshToken: string }> {
  // Validate signing key before mutating Redis/PostgreSQL to avoid partial account creation
  await getSigningKey();

  const redis = getRedisClient();
  const regKey = `pv:reg:${payload.registrationToken}`;
  const cached = await redis.get(regKey);
  if (!cached) {
    throw new AppError(400, ERROR_CODES.INVALID_CREDENTIALS, 'Registration token expired');
  }

  const parsedReg = JSON.parse(cached) as {
    email: string;
    userServerSalt: string;
    authSalt: string;
    recoveryKdfSalt: string;
    recoveryAuthSalt: string;
  };
  if (parsedReg.email !== payload.email.trim().toLowerCase()) {
    throw new AppError(400, ERROR_CODES.INVALID_CREDENTIALS, 'Registration email mismatch');
  }

  const authVerifierHash = await argon2Hash(payload.authProof, SERVER_ARGON2_OPTIONS);
  const recoveryCodeHashes = await hashRecoveryCodesSequentially(payload.recoveryCodes);

  const hasRecoveryWrapping =
    Boolean(payload.recoveryAuthProof) &&
    Boolean(payload.recoveryEncryptedDek) &&
    Boolean(payload.recoveryKekNonce);

  const recoveryVerifierHash =
    hasRecoveryWrapping && payload.recoveryAuthProof
      ? await argon2Hash(payload.recoveryAuthProof, SERVER_ARGON2_OPTIONS)
      : undefined;

  await redis.del(regKey);

  const user = await createUserWithRecoveryCodes({
    email: parsedReg.email,
    authVerifierHash,
    userServerSalt: Buffer.from(parsedReg.userServerSalt, 'base64'),
    authSalt: Buffer.from(parsedReg.authSalt, 'base64'),
    kdfParams: payload.kdfParams,
    encryptedDek: Buffer.from(payload.encryptedDek, 'base64'),
    kekNonce: Buffer.from(payload.kekNonce, 'base64'),
    recoveryCodeHashes,
    ...(hasRecoveryWrapping && recoveryVerifierHash && payload.recoveryEncryptedDek && payload.recoveryKekNonce
      ? {
          recoveryKdfSalt: Buffer.from(parsedReg.recoveryKdfSalt, 'base64'),
          recoveryAuthSalt: Buffer.from(parsedReg.recoveryAuthSalt, 'base64'),
          recoveryVerifierHash,
          recoveryEncryptedDek: Buffer.from(payload.recoveryEncryptedDek, 'base64'),
          recoveryKekNonce: Buffer.from(payload.recoveryKekNonce, 'base64'),
          recoveryKeyVersion: 1
        }
      : {}),
    ...(payload.publicKeyX25519 && payload.encryptedPrivateKeyX25519 && payload.privateKeyNonce
      ? {
          publicKeyX25519: Buffer.from(payload.publicKeyX25519, 'base64'),
          encryptedPrivateKeyX25519: Buffer.from(payload.encryptedPrivateKeyX25519, 'base64'),
          privateKeyNonce: Buffer.from(payload.privateKeyNonce, 'base64')
        }
      : {})
  });

  const env = getEnv();
  const refreshToken = crypto.randomBytes(32).toString('base64url');
  const familyId = crypto.randomUUID();
  const session = await createSessionRecord({
    userId: user.id,
    familyId,
    refreshTokenHash: sha256Hex(refreshToken),
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    expiresAt: new Date(Date.now() + env.REFRESH_TOKEN_TTL_SECONDS * 1000),
    ttlSeconds: env.REFRESH_TOKEN_TTL_SECONDS
  });

  const accessToken = await issueAccessToken({
    id: user.id,
    email: user.email,
    sessionId: session.id
  });

  await appendAuditLog({
    userId: user.id,
    eventType: 'USER_REGISTERED',
    severity: 'INFO',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent
  });

  return {
    refreshToken,
    session: {
      accessToken,
      expiresInSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
      user: {
        id: user.id,
        email: user.email,
        vaultId: deterministicVaultId(user.id),
        panicLocked: user.panicLocked,
        activeWebauthnCount: 0
      },
      encryptedDek: Buffer.from(user.encryptedDek).toString('base64'),
      kekNonce: Buffer.from(user.kekNonce).toString('base64'),
      kdfParams: user.kdfParams as typeof KDF_DEFAULTS,
      recoveryKeyVersion: user.recoveryKeyVersion,
      publicKeyX25519: user.publicKeyX25519 ? Buffer.from(user.publicKeyX25519).toString('base64') : null,
      encryptedPrivateKeyX25519: user.encryptedPrivateKeyX25519
        ? Buffer.from(user.encryptedPrivateKeyX25519).toString('base64')
        : null,
      privateKeyNonce: user.privateKeyNonce ? Buffer.from(user.privateKeyNonce).toString('base64') : null
    }
  };
}

export async function prelogin(email: string): Promise<PreloginResponse> {
  const user = await findUserByEmail(email);
  if (!user) {
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Invalid credentials');
  }
  const webauthnChallenge = await createWebauthnLoginChallenge(user.id);
  return {
    userServerSalt: Buffer.from(user.userServerSalt).toString('base64'),
    authSalt: Buffer.from(user.authSalt).toString('base64'),
    kdfParams: user.kdfParams as typeof KDF_DEFAULTS,
    webauthnChallenge,
    allowedCredentialIds: user.webauthnCredentials.map((c) => c.credentialId),
    totpEnabled: Boolean(user.totpSecretEncrypted)
  };
}

export async function loginWithDualSecret(
  payload: LoginRequest,
  ctx: { ipAddress: string | null; userAgent: string },
  options: { recoveryMode?: boolean } = {}
): Promise<{ session: AuthSessionResponse; refreshToken: string }> {
  const user = await findUserByEmail(payload.email);
  if (!user) {
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Invalid email or authentication proof');
  }

  const validAuthProof = await argon2Verify(user.authVerifierHash, payload.authProof);
  if (!validAuthProof) {
    await appendAuditLog({
      userId: user.id,
      eventType: 'LOGIN_FAILED_AUTH_PROOF',
      severity: 'WARN',
      outcome: 'FAILURE',
      ipAddress: ctx.ipAddress,
      userAgentSummary: ctx.userAgent
    });
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Invalid email or authentication proof');
  }

  if (payload.secondFactor.method === 'webauthn') {
    await verifyWebauthnAssertion(
      user.id,
      payload.secondFactor.assertionResponse as unknown as AuthenticationResponseJSON
    );
  } else if (payload.secondFactor.method === 'totp') {
    const ok = verifyOptionalTotpCode(user.totpSecretEncrypted, payload.secondFactor.code);
    if (!ok) {
      throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'Invalid TOTP code');
    }
  } else if (payload.secondFactor.method === 'recovery_code') {
    const unused = await findUnusedRecoveryCodes(user.id);
    let matchedId: string | null = null;
    for (const candidate of unused) {
      if (await argon2Verify(candidate.codeHash, payload.secondFactor.code)) {
        matchedId = candidate.id;
        break;
      }
    }
    if (!matchedId) {
      await appendAuditLog({
        userId: user.id,
        eventType: 'RECOVERY_CODE_FAILED',
        severity: 'WARN',
        outcome: 'FAILURE',
        ipAddress: ctx.ipAddress,
        userAgentSummary: ctx.userAgent
      });
      throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'Invalid or already used recovery code');
    }
    const consumed = await markRecoveryCodeUsed(user.id, matchedId);
    if (!consumed) {
      throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'Recovery code already consumed');
    }
  } else if (payload.secondFactor.method === 'passkey_bypass_initial_dev') {
    if (user.webauthnCredentials.length > 0 || options.recoveryMode) {
      throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'Second factor required for this account');
    }
  }

  const env = getEnv();
  const refreshToken = crypto.randomBytes(32).toString('base64url');
  const familyId = crypto.randomUUID();
  const session = await createSessionRecord({
    userId: user.id,
    familyId,
    refreshTokenHash: sha256Hex(refreshToken),
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    expiresAt: new Date(Date.now() + env.REFRESH_TOKEN_TTL_SECONDS * 1000),
    ttlSeconds: env.REFRESH_TOKEN_TTL_SECONDS
  });

  const accessToken = await issueAccessToken({
    id: user.id,
    email: user.email,
    sessionId: session.id
  });

  await appendAuditLog({
    userId: user.id,
    eventType: options.recoveryMode ? 'RECOVERY_LOGIN_SUCCESS' : 'LOGIN_SUCCESS',
    severity: options.recoveryMode ? 'WARN' : 'INFO',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { method: payload.secondFactor.method }
  });

  return {
    refreshToken,
    session: {
      accessToken,
      expiresInSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
      user: {
        id: user.id,
        email: user.email,
        vaultId: deterministicVaultId(user.id),
        panicLocked: user.panicLocked,
        activeWebauthnCount: user.webauthnCredentials.length
      },
      encryptedDek: Buffer.from(user.encryptedDek).toString('base64'),
      kekNonce: Buffer.from(user.kekNonce).toString('base64'),
      kdfParams: user.kdfParams as typeof KDF_DEFAULTS,
      recoveryKeyVersion: user.recoveryKeyVersion,
      publicKeyX25519: user.publicKeyX25519 ? Buffer.from(user.publicKeyX25519).toString('base64') : null,
      encryptedPrivateKeyX25519: user.encryptedPrivateKeyX25519
        ? Buffer.from(user.encryptedPrivateKeyX25519).toString('base64')
        : null,
      privateKeyNonce: user.privateKeyNonce ? Buffer.from(user.privateKeyNonce).toString('base64') : null
    }
  };
}

export async function refreshSessionToken(
  presentedRefreshToken: string,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<{ accessToken: string; expiresInSeconds: number; newRefreshToken: string }> {
  const presentedHash = sha256Hex(presentedRefreshToken);
  const existing = await findSessionByRefreshHash(presentedHash);
  if (!existing) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Invalid refresh token');
  }

  const activeHash = await getActiveFamilyTokenHash(existing.familyId);
  if (existing.revokedAt || activeHash !== presentedHash || existing.expiresAt <= new Date()) {
    // Token reuse or expired family detected -> revoke entire token family immediately
    await revokeTokenFamily(existing.userId, existing.familyId);
    await appendAuditLog({
      userId: existing.userId,
      eventType: 'REFRESH_TOKEN_REUSE_DETECTED',
      severity: 'CRITICAL',
      outcome: 'BLOCKED',
      ipAddress: ctx.ipAddress,
      userAgentSummary: ctx.userAgent,
      metadataSafe: { familyId: existing.familyId }
    });
    throw new AppError(401, ERROR_CODES.TOKEN_REUSE_DETECTED, 'Session revoked due to token reuse');
  }

  const user = await findUserById(existing.userId);
  if (!user) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Account not found');
  }

  const env = getEnv();
  const newRefreshToken = crypto.randomBytes(32).toString('base64url');
  const nextSession = await rotateSessionToken({
    userId: user.id,
    oldSessionId: existing.id,
    familyId: existing.familyId,
    newRefreshTokenHash: sha256Hex(newRefreshToken),
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    expiresAt: new Date(Date.now() + env.REFRESH_TOKEN_TTL_SECONDS * 1000),
    ttlSeconds: env.REFRESH_TOKEN_TTL_SECONDS
  });

  const accessToken = await issueAccessToken({
    id: user.id,
    email: user.email,
    sessionId: nextSession.id
  });

  return {
    accessToken,
    expiresInSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
    newRefreshToken
  };
}

export async function logoutSession(presentedRefreshToken: string | undefined): Promise<void> {
  if (!presentedRefreshToken) {
    return;
  }
  const existing = await findSessionByRefreshHash(sha256Hex(presentedRefreshToken));
  if (existing) {
    await revokeTokenFamily(existing.userId, existing.familyId);
  }
}
