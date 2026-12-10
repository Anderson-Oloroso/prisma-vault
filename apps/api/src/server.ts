import fs from 'node:fs';
import path from 'node:path';
import { createApp } from './app.js';
import { getEnv } from './config/env.js';
import { logger } from './config/logger.js';
import { disconnectPrisma } from './config/prisma.js';
import { disconnectRedis } from './config/redis.js';
import { getSigningKey } from './services/auth.service.js';
import { getVerifyKey } from './middleware/auth-jwt.js';

function loadRootEnvFile(): void {
  const candidates = [
    path.resolve(import.meta.dirname, '../../../.env'),
    path.resolve(process.cwd(), '.env')
  ];
  const envPath = candidates.find((candidate) => fs.existsSync(candidate));
  if (!envPath) {
    return;
  }

  const raw = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const key = line.slice(0, eqIndex).trim();
    if (!key || key in process.env) {
      continue;
    }
    let value = line.slice(eqIndex + 1).trim();
    const isDoubleQuoted = value.startsWith('"') && value.endsWith('"') && value.length >= 2;
    const isSingleQuoted = value.startsWith("'") && value.endsWith("'") && value.length >= 2;
    if (isDoubleQuoted || isSingleQuoted) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
}

loadRootEnvFile();

const env = getEnv();
await Promise.all([getSigningKey(), getVerifyKey()]);
const app = createApp();

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, 'Prisma Vault API listening');
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'Graceful shutdown initiated');
  server.close(() => {
    void Promise.allSettled([disconnectPrisma(), disconnectRedis()]).finally(() => {
      process.exit(0);
    });
  });
}

process.on('SIGINT', () => {
  shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
