import { ERROR_CODES } from '@prisma-vault/shared';
import rateLimit, { type RateLimitRequestHandler } from 'express-rate-limit';
import { RedisStore, type RedisReply } from 'rate-limit-redis';
import { getEnv } from '../config/env.js';
import { getRedisClient } from '../config/redis.js';

function createStoreIfAvailable(prefix: string): RedisStore | undefined {
  if (process.env.NODE_ENV === 'test') {
    return undefined;
  }
  const redis = getRedisClient();
  return new RedisStore({
    prefix,
    sendCommand: (...args: string[]) => {
      const [cmd, ...rest] = args;
      if (!cmd) {
        return Promise.resolve(0 as unknown as RedisReply);
      }
      return redis.call(cmd, ...rest) as Promise<RedisReply>;
    }
  });
}

export function createGlobalRateLimiter(): RateLimitRequestHandler {
  const env = getEnv();
  return rateLimit({
    windowMs: env.RATE_LIMIT_GLOBAL_WINDOW_MS,
    limit: env.RATE_LIMIT_GLOBAL_MAX,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: createStoreIfAvailable('pv:rl:global:'),
    message: {
      type: 'https://prisma-vault.local/errors/rate_limited',
      title: ERROR_CODES.RATE_LIMITED,
      status: 429,
      detail: 'Too many requests, please retry later',
      code: ERROR_CODES.RATE_LIMITED
    }
  });
}

export function createAuthRateLimiter(): RateLimitRequestHandler {
  const env = getEnv();
  return rateLimit({
    windowMs: env.RATE_LIMIT_AUTH_WINDOW_MS,
    limit: env.RATE_LIMIT_AUTH_MAX,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: createStoreIfAvailable('pv:rl:auth:'),
    message: {
      type: 'https://prisma-vault.local/errors/rate_limited',
      title: ERROR_CODES.RATE_LIMITED,
      status: 429,
      detail: 'Too many authentication attempts',
      code: ERROR_CODES.RATE_LIMITED
    }
  });
}

export function createRecoveryRateLimiter(): RateLimitRequestHandler {
  const env = getEnv();
  return rateLimit({
    windowMs: env.RATE_LIMIT_AUTH_WINDOW_MS,
    limit: env.NODE_ENV === 'production' ? 3 : 15,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: createStoreIfAvailable('pv:rl:recovery:'),
    message: {
      type: 'https://prisma-vault.local/errors/rate_limited',
      title: ERROR_CODES.RATE_LIMITED,
      status: 429,
      detail: 'Too many recovery attempts, please retry later',
      code: ERROR_CODES.RATE_LIMITED
    }
  });
}
