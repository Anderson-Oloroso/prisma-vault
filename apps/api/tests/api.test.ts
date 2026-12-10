import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { hashRecoveryCodesSequentially, normalizePemEnv } from '../src/config/crypto-env.js';
import { resetEnvCacheForTesting } from '../src/config/env.js';
import { getVerifyKey, resetJwtVerifyCacheForTesting } from '../src/middleware/auth-jwt.js';
import { getSigningKey, resetJwtSigningCacheForTesting } from '../src/services/auth.service.js';

describe('Prisma Vault API — Contract & Security Boundary Tests', () => {
  beforeAll(() => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    process.env.NODE_ENV = 'test';
    process.env.PORT = '4000';
    process.env.LOG_LEVEL = 'silent';
    process.env.APP_WEB_ORIGIN = 'http://localhost:5173';
    process.env.CORS_ALLOWED_ORIGINS = 'http://localhost:5173';
    process.env.DATABASE_URL = 'postgresql://user:pass@localhost:5432/db';
    process.env.REDIS_URL = 'redis://:pass@localhost:6379/0';
    process.env.JWT_EDDSA_KEY_ID = 'test-key';
    process.env.JWT_EDDSA_PRIVATE_KEY_PEM = privateKey
      .export({
        type: 'pkcs8',
        format: 'pem'
      })
      .toString();
    process.env.JWT_EDDSA_PUBLIC_KEY_PEM = publicKey
      .export({
        type: 'spki',
        format: 'pem'
      })
      .toString();
    process.env.JWT_ISSUER = 'https://vault.test';
    process.env.JWT_AUDIENCE = 'prisma-vault-web';
    process.env.WEBAUTHN_RP_ID = 'localhost';
    process.env.WEBAUTHN_EXPECTED_ORIGIN = 'http://localhost:5173';
    process.env.SERVER_TOTP_ENCRYPTION_KEY = '0'.repeat(64);
    process.env.S3_ENDPOINT = 'http://localhost:9000';
    process.env.S3_BUCKET = 'prisma-vault-dev';
    process.env.S3_ACCESS_KEY_ID = 'test-access';
    process.env.S3_SECRET_ACCESS_KEY = 'test-secret';

    resetEnvCacheForTesting();
    resetJwtVerifyCacheForTesting();
  });

  it('GET /api/v1/health/live responds 200 with security headers', async () => {
    const app = createApp();
    const res = await request(app).get('/api/v1/health/live');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok', service: 'prisma-vault-api' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['cross-origin-resource-policy']).toBe('same-site');
  });

  it('rejects unauthenticated requests to protected vault and emergency routes with 401', async () => {
    const app = createApp();
    const vaultRes = await request(app).get('/api/v1/vault/items');
    expect(vaultRes.status).toBe(401);

    const emergencyRes = await request(app)
      .post('/api/v1/emergency/panic-lock')
      .send({ reason: 'manual' });
    expect(emergencyRes.status).toBe(401);
  });

  it('blocks cross-origin mutations via Sec-Fetch-Site / Origin CSRF guard (403)', async () => {
    const app = createApp();
    const res = await request(app)
      .post('/api/v1/auth/prelogin')
      .set('Sec-Fetch-Site', 'cross-site')
      .set('Origin', 'https://evil.example')
      .send({ email: 'henrik@example.com' });
    expect(res.status).toBe(403);
    expect((res.body as { code: string }).code).toBe('CSRF_ORIGIN_MISMATCH');
  });

  it('allows trusted same-site mutations with allowed Origin and blocks untrusted same-site', async () => {
    const app = createApp();

    const allowedRes = await request(app)
      .post('/api/v1/auth/prelogin')
      .set('Sec-Fetch-Site', 'same-site')
      .set('Origin', 'http://localhost:5173')
      .send({ email: 'not-an-email' });
    expect(allowedRes.status).toBe(422);
    expect((allowedRes.body as { code: string }).code).toBe('VALIDATION_ERROR');

    const missingOriginRes = await request(app)
      .post('/api/v1/auth/prelogin')
      .set('Sec-Fetch-Site', 'same-site')
      .send({ email: 'henrik@example.com' });
    expect(missingOriginRes.status).toBe(403);
    expect((missingOriginRes.body as { code: string }).code).toBe('CSRF_ORIGIN_MISMATCH');

    const untrustedOriginRes = await request(app)
      .post('/api/v1/auth/prelogin')
      .set('Sec-Fetch-Site', 'same-site')
      .set('Origin', 'https://evil.localhost')
      .send({ email: 'henrik@example.com' });
    expect(untrustedOriginRes.status).toBe(403);
    expect((untrustedOriginRes.body as { code: string }).code).toBe('CSRF_ORIGIN_MISMATCH');
  });

  it('enforces strict Zod boundary validation (422) and rejects unknown fields', async () => {
    const app = createApp();
    const res = await request(app)
      .post('/api/v1/auth/prelogin')
      .set('Origin', 'http://localhost:5173')
      .send({ email: 'not-an-email', unexpectedField: 'inject' });
    expect(res.status).toBe(422);
    expect((res.body as { code: string }).code).toBe('VALIDATION_ERROR');
  });

  it('enforces auth and Zod validation on recovery and trusted emergency-access routes', async () => {
    const app = createApp();

    const badRecoveryInit = await request(app)
      .post('/api/v1/recovery/init')
      .set('Origin', 'http://localhost:5173')
      .send({ email: 'bad-email', unknown: true });
    expect(badRecoveryInit.status).toBe(422);
    expect((badRecoveryInit.body as { code: string }).code).toBe('VALIDATION_ERROR');

    const unauthGrants = await request(app).get('/api/v1/emergency-access/grants');
    expect(unauthGrants.status).toBe(401);

    const unauthClaim = await request(app).get(
      '/api/v1/emergency-access/grants/11111111-1111-4111-8111-111111111111/claim'
    );
    expect(unauthClaim.status).toBe(401);
  });

  it('normalizes quoted and escaped Ed25519 PEM keys and hashes recovery codes sequentially', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const escapedPriv = privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString()
      .trim()
      .replace(/\r?\n/g, '\\n');
    const escapedPub = publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString()
      .trim()
      .replace(/\r?\n/g, '\\n');

    expect(normalizePemEnv(`"${escapedPriv}"`)).toContain('\n-----END PRIVATE KEY-----');

    const prevPriv = process.env.JWT_EDDSA_PRIVATE_KEY_PEM;
    const prevPub = process.env.JWT_EDDSA_PUBLIC_KEY_PEM;
    try {
      process.env.JWT_EDDSA_PRIVATE_KEY_PEM = `"${escapedPriv}"`;
      process.env.JWT_EDDSA_PUBLIC_KEY_PEM = `'${escapedPub}'`;
      resetEnvCacheForTesting();
      resetJwtSigningCacheForTesting();
      resetJwtVerifyCacheForTesting();

      await expect(getSigningKey()).resolves.toBeDefined();
      await expect(getVerifyKey()).resolves.toBeDefined();
    } finally {
      process.env.JWT_EDDSA_PRIVATE_KEY_PEM = prevPriv;
      process.env.JWT_EDDSA_PUBLIC_KEY_PEM = prevPub;
      resetEnvCacheForTesting();
      resetJwtSigningCacheForTesting();
      resetJwtVerifyCacheForTesting();
    }

    const hashes = await hashRecoveryCodesSequentially(['CODE-AAAA-1111-2222', 'CODE-BBBB-3333-4444']);
    expect(hashes).toHaveLength(2);
    expect(hashes[0]?.startsWith('$argon2id$')).toBe(true);
    expect(hashes[1]?.startsWith('$argon2id$')).toBe(true);
  });
});
