import crypto from 'node:crypto';
import { hash as argon2Hash, verify as argon2Verify } from '@node-rs/argon2';
import {
  ERROR_CODES,
  type KDF_DEFAULTS,
  type AuthSessionResponse,
  type RecoveryCompleteRequest,
  type RecoveryInitResponse,
  type RecoveryVerifyRequest,
  type RecoveryVerifyResponse
} from '@prisma-vault/shared';
import { getEnv } from '../config/env.js';
import { hashRecoveryCodesSequentially } from '../config/crypto-env.js';
import { getRedisClient } from '../config/redis.js';
import { AppError } from '../middleware/error-handler.js';
import { appendAuditLog } from '../repositories/audit.repository.js';
import { createSessionRecord, revokeAllUserSessions } from '../repositories/session.repository.js';
import { findUserByEmail, rotateUserSecretsWithRecovery } from '../repositories/user.repository.js';
import {
  deterministicVaultId,
  issueAccessToken,
  SERVER_ARGON2_OPTIONS,
  sha256Hex
} from './auth.service.js';

export async function initRecoveryByKey(email: string): Promise<RecoveryInitResponse> {
  const user = await findUserByEmail(email);
  if (
    !user ||
    !user.recoveryKdfSalt ||
    !user.recoveryAuthSalt ||
    !user.recoveryVerifierHash ||
    user.recoveryKeyVersion < 1
  ) {
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Recovery Key not configured for account');
  }

  return {
    recoveryKdfSalt: Buffer.from(user.recoveryKdfSalt).toString('base64'),
    recoveryAuthSalt: Buffer.from(user.recoveryAuthSalt).toString('base64'),
    kdfParams: user.kdfParams as typeof KDF_DEFAULTS,
    recoveryKeyVersion: user.recoveryKeyVersion
  };
}

export async function verifyRecoveryProof(
  payload: RecoveryVerifyRequest,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<RecoveryVerifyResponse> {
  const user = await findUserByEmail(payload.email);
  if (
    !user ||
    !user.recoveryVerifierHash ||
    !user.recoveryEncryptedDek ||
    !user.recoveryKekNonce ||
    user.recoveryKeyVersion < 1
  ) {
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Invalid recovery credentials');
  }

  const valid = await argon2Verify(user.recoveryVerifierHash, payload.recoveryAuthProof);
  if (!valid) {
    await appendAuditLog({
      userId: user.id,
      eventType: 'RECOVERY_KEY_VERIFY_FAILED',
      severity: 'CRITICAL',
      outcome: 'FAILURE',
      ipAddress: ctx.ipAddress,
      userAgentSummary: ctx.userAgent,
      metadataSafe: { recoveryKeyVersion: user.recoveryKeyVersion }
    });
    throw new AppError(401, ERROR_CODES.INVALID_CREDENTIALS, 'Invalid Recovery Key proof');
  }

  const newUserServerSalt = crypto.randomBytes(32);
  const newAuthSalt = crypto.randomBytes(32);
  const newRecoveryKdfSalt = crypto.randomBytes(32);
  const newRecoveryAuthSalt = crypto.randomBytes(32);
  const recoveryResetToken = crypto.randomBytes(32).toString('base64url');

  const redis = getRedisClient();
  await redis.set(
    `pv:rkreset:${recoveryResetToken}`,
    JSON.stringify({
      userId: user.id,
      email: user.email,
      expectedRecoveryKeyVersion: user.recoveryKeyVersion,
      newUserServerSalt: newUserServerSalt.toString('base64'),
      newAuthSalt: newAuthSalt.toString('base64'),
      newRecoveryKdfSalt: newRecoveryKdfSalt.toString('base64'),
      newRecoveryAuthSalt: newRecoveryAuthSalt.toString('base64')
    }),
    'EX',
    300
  );

  return {
    recoveryResetToken,
    recoveryEncryptedDek: Buffer.from(user.recoveryEncryptedDek).toString('base64'),
    recoveryKekNonce: Buffer.from(user.recoveryKekNonce).toString('base64'),
    recoveryKeyVersion: user.recoveryKeyVersion,
    newUserServerSalt: newUserServerSalt.toString('base64'),
    newAuthSalt: newAuthSalt.toString('base64'),
    newRecoveryKdfSalt: newRecoveryKdfSalt.toString('base64'),
    newRecoveryAuthSalt: newRecoveryAuthSalt.toString('base64'),
    kdfParams: user.kdfParams as typeof KDF_DEFAULTS
  };
}

export async function completeRecoveryAndRotate(
  payload: RecoveryCompleteRequest,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<{ session: AuthSessionResponse; refreshToken: string }> {
  const redis = getRedisClient();
  const key = `pv:rkreset:${payload.recoveryResetToken}`;
  const raw = await redis.get(key);
  if (!raw) {
    throw new AppError(401, ERROR_CODES.RECOVERY_TOKEN_INVALID, 'Recovery reset token expired or used');
  }
  await redis.del(key);

  const cached = JSON.parse(raw) as {
    userId: string;
    email: string;
    expectedRecoveryKeyVersion: number;
    newUserServerSalt: string;
    newAuthSalt: string;
    newRecoveryKdfSalt: string;
    newRecoveryAuthSalt: string;
  };

  if (
    cached.email !== payload.email.trim().toLowerCase() ||
    cached.expectedRecoveryKeyVersion !== payload.expectedRecoveryKeyVersion
  ) {
    throw new AppError(401, ERROR_CODES.RECOVERY_TOKEN_INVALID, 'Recovery state mismatch');
  }

  const newAuthVerifierHash = await argon2Hash(payload.newAuthProof, SERVER_ARGON2_OPTIONS);
  const newRecoveryVerifierHash = await argon2Hash(
    payload.newRecoveryAuthProof,
    SERVER_ARGON2_OPTIONS
  );
  const newRecoveryCodeHashes = payload.newRecoveryCodes
    ? await hashRecoveryCodesSequentially(payload.newRecoveryCodes)
    : undefined;

  const updatedUser = await rotateUserSecretsWithRecovery({
    userId: cached.userId,
    expectedRecoveryKeyVersion: cached.expectedRecoveryKeyVersion,
    newAuthVerifierHash,
    newUserServerSalt: Buffer.from(cached.newUserServerSalt, 'base64'),
    newAuthSalt: Buffer.from(cached.newAuthSalt, 'base64'),
    newEncryptedDek: Buffer.from(payload.newEncryptedDek, 'base64'),
    newKekNonce: Buffer.from(payload.newKekNonce, 'base64'),
    newRecoveryKdfSalt: Buffer.from(cached.newRecoveryKdfSalt, 'base64'),
    newRecoveryAuthSalt: Buffer.from(cached.newRecoveryAuthSalt, 'base64'),
    newRecoveryVerifierHash,
    newRecoveryEncryptedDek: Buffer.from(payload.newRecoveryEncryptedDek, 'base64'),
    newRecoveryKekNonce: Buffer.from(payload.newRecoveryKekNonce, 'base64'),
    ...(newRecoveryCodeHashes ? { newRecoveryCodeHashes } : {})
  });

  if (!updatedUser) {
    throw new AppError(409, ERROR_CODES.VERSION_CONFLICT, 'Recovery key version conflict');
  }

  const revokedSessions = await revokeAllUserSessions(updatedUser.id);
  const env = getEnv();
  const refreshToken = crypto.randomBytes(32).toString('base64url');
  const familyId = crypto.randomUUID();
  const session = await createSessionRecord({
    userId: updatedUser.id,
    familyId,
    refreshTokenHash: sha256Hex(refreshToken),
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    expiresAt: new Date(Date.now() + env.REFRESH_TOKEN_TTL_SECONDS * 1000),
    ttlSeconds: env.REFRESH_TOKEN_TTL_SECONDS
  });

  const accessToken = await issueAccessToken({
    id: updatedUser.id,
    email: updatedUser.email,
    sessionId: session.id
  });

  await appendAuditLog({
    userId: updatedUser.id,
    eventType: 'RECOVERY_KEY_USED_AND_ROTATED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: {
      previousRkVersion: cached.expectedRecoveryKeyVersion,
      newRkVersion: updatedUser.recoveryKeyVersion,
      revokedSessions
    }
  });

  return {
    refreshToken,
    session: {
      accessToken,
      expiresInSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
      user: {
        id: updatedUser.id,
        email: updatedUser.email,
        vaultId: deterministicVaultId(updatedUser.id),
        panicLocked: updatedUser.panicLocked,
        activeWebauthnCount: updatedUser.webauthnCredentials.length
      },
      encryptedDek: Buffer.from(updatedUser.encryptedDek).toString('base64'),
      kekNonce: Buffer.from(updatedUser.kekNonce).toString('base64'),
      kdfParams: updatedUser.kdfParams as typeof KDF_DEFAULTS,
      recoveryKeyVersion: updatedUser.recoveryKeyVersion,
      publicKeyX25519: updatedUser.publicKeyX25519
        ? Buffer.from(updatedUser.publicKeyX25519).toString('base64')
        : null,
      encryptedPrivateKeyX25519: updatedUser.encryptedPrivateKeyX25519
        ? Buffer.from(updatedUser.encryptedPrivateKeyX25519).toString('base64')
        : null,
      privateKeyNonce: updatedUser.privateKeyNonce
        ? Buffer.from(updatedUser.privateKeyNonce).toString('base64')
        : null
    }
  };
}
