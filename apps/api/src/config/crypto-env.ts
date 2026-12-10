import { hash as argon2Hash } from '@node-rs/argon2';

export const SERVER_ARGON2_OPTIONS = {
  memoryCost: 65_536,
  timeCost: 3,
  parallelism: 1
} as const;

/**
 * Normalizes PEM secrets pasted into PaaS dashboards: strips accidental outer quotes
 * and converts escaped `\n` sequences into real line breaks.
 */
export function normalizePemEnv(raw: string): string {
  let cleaned = raw.trim();
  if (
    cleaned.length >= 2 &&
    ((cleaned.startsWith('"') && cleaned.endsWith('"')) ||
      (cleaned.startsWith("'") && cleaned.endsWith("'")))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned.replace(/\\n/g, '\n');
}

/**
 * Hashes recovery codes sequentially so native Argon2id memory stays bounded at ~64 MiB
 * instead of spawning parallel 64 MiB allocations on constrained 512 MB containers.
 */
export async function hashRecoveryCodesSequentially(codes: readonly string[]): Promise<string[]> {
  const hashes: string[] = [];
  for (const code of codes) {
    hashes.push(await argon2Hash(code, SERVER_ARGON2_OPTIONS));
  }
  return hashes;
}
