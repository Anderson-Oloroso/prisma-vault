import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  APP_WEB_ORIGIN: z.string().url(),
  CORS_ALLOWED_ORIGINS: z.string().min(1),
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  JWT_EDDSA_KEY_ID: z.string().min(1),
  JWT_EDDSA_PRIVATE_KEY_PEM: z.string().min(1),
  JWT_EDDSA_PUBLIC_KEY_PEM: z.string().min(1),
  JWT_ISSUER: z.string().min(1),
  JWT_AUDIENCE: z.string().min(1),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(900).default(600),
  REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().int().min(3600).max(2_592_000).default(604_800),
  COOKIE_DOMAIN: z.string().optional().default(''),
  COOKIE_SECURE: z
    .string()
    .optional()
    .default('false')
    .transform((v) => v === 'true'),
  WEBAUTHN_RP_NAME: z.string().min(1).default('Prisma Vault'),
  WEBAUTHN_RP_ID: z.string().min(1),
  WEBAUTHN_EXPECTED_ORIGIN: z.string().url(),
  WEBAUTHN_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(60).max(600).default(300),
  SERVER_TOTP_ENCRYPTION_KEY: z.string().regex(/^[a-fA-F0-9]{64}$/),
  S3_PROVIDER: z.enum(['minio', 'r2']).default('minio'),
  S3_ENDPOINT: z.string().url(),
  S3_REGION: z.string().min(1).default('auto'),
  S3_BUCKET: z.string().min(1),
  S3_ACCESS_KEY_ID: z.string().min(1),
  S3_SECRET_ACCESS_KEY: z.string().min(1),
  S3_FORCE_PATH_STYLE: z
    .string()
    .optional()
    .default('true')
    .transform((v) => v === 'true'),
  S3_PRESIGNED_URL_TTL_SECONDS: z.coerce.number().int().min(30).max(900).default(120),
  MAX_PLAINTEXT_DOCUMENT_BYTES: z.coerce.number().int().positive().default(52_428_800),
  MAX_ENCRYPTED_DOCUMENT_BYTES: z.coerce.number().int().positive().default(52_430_800),
  RATE_LIMIT_GLOBAL_WINDOW_MS: z.coerce.number().int().positive().default(900_000),
  RATE_LIMIT_GLOBAL_MAX: z.coerce.number().int().positive().default(300),
  RATE_LIMIT_AUTH_WINDOW_MS: z.coerce.number().int().positive().default(900_000),
  RATE_LIMIT_AUTH_MAX: z.coerce.number().int().positive().default(10),
  SMTP_HOST: z.string().min(1).default('127.0.0.1'),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(1025),
  SMTP_FROM: z.string().min(1).default('Prisma Vault Security <security@vault.local>'),
  RESEND_API_KEY: z.string().optional().default('')
});

export type AppEnv = z.infer<typeof envSchema>;

let cachedEnv: AppEnv | null = null;

export function getEnv(): AppEnv {
  if (cachedEnv) {
    return cachedEnv;
  }
  const parsed = envSchema.safeParse(process.env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `${i.path.join('.')}: ${i.message}`)
      .join('; ');
    throw new Error(`Invalid API environment configuration: ${issues}`);
  }
  cachedEnv = parsed.data;
  return cachedEnv;
}

export function resetEnvCacheForTesting(): void {
  cachedEnv = null;
}
