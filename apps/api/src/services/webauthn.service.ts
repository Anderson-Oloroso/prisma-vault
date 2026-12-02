import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type RegistrationResponseJSON
} from '@simplewebauthn/server';
import * as OTPAuth from 'otpauth';
import { ERROR_CODES } from '@prisma-vault/shared';
import { getEnv } from '../config/env.js';
import { getRedisClient } from '../config/redis.js';
import { AppError } from '../middleware/error-handler.js';
import {
  findWebauthnCredentialsForUser,
  insertWebauthnCredential,
  updateTotpSecret,
  updateWebauthnCounter
} from '../repositories/user.repository.js';

function encryptServerTotpSecret(secretBase32: string): string {
  const env = getEnv();
  const key = Buffer.from(env.SERVER_TOTP_ENCRYPTION_KEY, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(secretBase32, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${tag.toString('base64')}.${ciphertext.toString('base64')}`;
}

function decryptServerTotpSecret(packed: string): string {
  const env = getEnv();
  const [ivB64, tagB64, ctB64] = packed.split('.');
  if (!ivB64 || !tagB64 || !ctB64) {
    throw new Error('Malformed encrypted TOTP secret');
  }
  const key = Buffer.from(env.SERVER_TOTP_ENCRYPTION_KEY, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ctB64, 'base64')),
    decipher.final()
  ]);
  return plain.toString('utf8');
}

export async function createWebauthnRegistrationOptions(userId: string, email: string) {
  const env = getEnv();
  const existing = await findWebauthnCredentialsForUser(userId);

  const options = await generateRegistrationOptions({
    rpName: env.WEBAUTHN_RP_NAME,
    rpID: env.WEBAUTHN_RP_ID,
    userName: email,
    userID: new TextEncoder().encode(userId),
    attestationType: 'none',
    excludeCredentials: existing.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports as AuthenticatorTransportFuture[]
    })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred'
    }
  });

  const redis = getRedisClient();
  await redis.set(
    `pv:webauthn:reg:${userId}`,
    options.challenge,
    'EX',
    env.WEBAUTHN_CHALLENGE_TTL_SECONDS
  );

  return options;
}

export async function verifyAndSaveWebauthnRegistration(
  userId: string,
  deviceLabel: string,
  response: RegistrationResponseJSON
) {
  const env = getEnv();
  const redis = getRedisClient();
  const challengeKey = `pv:webauthn:reg:${userId}`;
  const expectedChallenge = await redis.get(challengeKey);
  if (!expectedChallenge) {
    throw new AppError(400, ERROR_CODES.INVALID_SECOND_FACTOR, 'WebAuthn challenge expired');
  }
  await redis.del(challengeKey);

  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: env.WEBAUTHN_EXPECTED_ORIGIN,
    expectedRPID: env.WEBAUTHN_RP_ID
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'WebAuthn registration failed');
  }

  const { credential } = verification.registrationInfo;
  await insertWebauthnCredential({
    userId,
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey),
    counter: BigInt(credential.counter),
    deviceLabel,
    transports: response.response.transports ?? []
  });

  return { credentialId: credential.id, deviceLabel };
}

export async function createWebauthnLoginChallenge(userId: string): Promise<string | null> {
  const env = getEnv();
  const creds = await findWebauthnCredentialsForUser(userId);
  if (creds.length === 0) {
    return null;
  }

  const options = await generateAuthenticationOptions({
    rpID: env.WEBAUTHN_RP_ID,
    allowCredentials: creds.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports as AuthenticatorTransportFuture[]
    })),
    userVerification: 'preferred'
  });

  const redis = getRedisClient();
  await redis.set(
    `pv:webauthn:auth:${userId}`,
    options.challenge,
    'EX',
    env.WEBAUTHN_CHALLENGE_TTL_SECONDS
  );
  return options.challenge;
}

export async function verifyWebauthnAssertion(
  userId: string,
  assertion: AuthenticationResponseJSON
): Promise<string> {
  const env = getEnv();
  const redis = getRedisClient();
  const challengeKey = `pv:webauthn:auth:${userId}`;
  const expectedChallenge = await redis.get(challengeKey);
  if (!expectedChallenge) {
    throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'WebAuthn challenge expired');
  }
  await redis.del(challengeKey);

  const creds = await findWebauthnCredentialsForUser(userId);
  const matching = creds.find((c) => c.credentialId === assertion.id);
  if (!matching) {
    throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'Unknown or revoked FIDO2 key');
  }

  const verification = await verifyAuthenticationResponse({
    response: assertion,
    expectedChallenge,
    expectedOrigin: env.WEBAUTHN_EXPECTED_ORIGIN,
    expectedRPID: env.WEBAUTHN_RP_ID,
    credential: {
      id: matching.credentialId,
      publicKey: new Uint8Array(matching.publicKey),
      counter: Number(matching.counter),
      transports: matching.transports as AuthenticatorTransportFuture[]
    }
  });

  if (!verification.verified) {
    throw new AppError(401, ERROR_CODES.INVALID_SECOND_FACTOR, 'FIDO2 assertion verification failed');
  }

  await updateWebauthnCounter(
    userId,
    matching.credentialId,
    BigInt(verification.authenticationInfo.newCounter)
  );
  return matching.credentialId;
}

export async function enrollOptionalTotp(userId: string, email: string) {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: 'Prisma Vault',
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret
  });

  await updateTotpSecret(userId, encryptServerTotpSecret(secret.base32));
  return { otpauthUri: totp.toString(), secretBase32: secret.base32 };
}

export function verifyOptionalTotpCode(encryptedSecret: string | null, code: string): boolean {
  if (!encryptedSecret) {
    return false;
  }
  const secretBase32 = decryptServerTotpSecret(encryptedSecret);
  const totp = new OTPAuth.TOTP({
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32)
  });
  const delta = totp.validate({ token: code, window: 1 });
  return delta !== null;
}
