import pino from 'pino';

export function createLogger(level: string = process.env.LOG_LEVEL ?? 'info'): pino.Logger {
  return pino({
    level,
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'res.headers["set-cookie"]',
        '*.authProof',
        '*.recoveryCode',
        '*.recoveryCodes',
        '*.password',
        '*.token',
        '*.refreshToken',
        '*.accessToken',
        '*.secret',
        '*.totpSecret',
        '*.recoveryAuthProof',
        '*.newRecoveryAuthProof',
        '*.recoveryKey',
        '*.encryptedGrantDek',
        '*.privateKey'
      ],
      censor: '[REDACTED]'
    }
  });
}

export const logger = createLogger();
