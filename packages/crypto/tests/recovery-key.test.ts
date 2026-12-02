import { describe, expect, it } from 'vitest';
import {
  deriveRecoveryKeys,
  generateRandomKey256,
  generateRecoveryMnemonic,
  isValidRecoveryMnemonic,
  normalizeRecoveryMnemonic,
  pickRandomWordIndices,
  randomBytes,
  unwrapDekWithRecoveryKey,
  wrapDekWithRecoveryKey,
  zeroize
} from '../src/index.js';

describe('Recovery Key BIP-39 & O(1) DEK Key Wrapping', () => {
  it('generates valid 24-word BIP-39 mnemonics and rejects tampered checksums', () => {
    const phrase = generateRecoveryMnemonic();
    const words = phrase.split(' ');
    expect(words).toHaveLength(24);
    expect(isValidRecoveryMnemonic(phrase)).toBe(true);
    expect(isValidRecoveryMnemonic(`  ${phrase.toUpperCase().replace(/\s+/g, '   ')}  `)).toBe(true);

    // Swap first two words — almost certainly invalidates 8-bit checksum (or force a different word)
    const mutated = [...words];
    mutated[0] = mutated[0] === 'abandon' ? 'ability' : 'abandon';
    expect(isValidRecoveryMnemonic(mutated.join(' '))).toBe(false);
    expect(isValidRecoveryMnemonic('only three words')).toBe(false);
    expect(normalizeRecoveryMnemonic('  Alpha   BETA\nGaMmA  ')).toBe('alpha beta gamma');
  });

  it('picks 3 distinct ascending CSPRNG indices within 0..23', () => {
    for (let i = 0; i < 25; i += 1) {
      const indices = pickRandomWordIndices(24, 3);
      expect(indices).toHaveLength(3);
      expect(new Set(indices).size).toBe(3);
      expect(indices[0]! < indices[1]! && indices[1]! < indices[2]!).toBe(true);
      for (const idx of indices) {
        expect(idx).toBeGreaterThanOrEqual(0);
        expect(idx).toBeLessThan(24);
      }
    }
  });

  it('derives independent RecoveryAuthProof vs RK_KEK and wraps/unwraps Vault DEK in O(1)', async () => {
    const phrase = generateRecoveryMnemonic();
    const email = 'Henrik@Prisma-Vault.local';
    const kdfSalt = randomBytes(32);
    const authSalt = randomBytes(32);
    const vaultDek = generateRandomKey256();

    const derived = await deriveRecoveryKeys(phrase, email, kdfSalt, authSalt, {
      memoryKiB: 19_456,
      iterations: 2,
      parallelism: 1,
      hashLength: 32
    });
    expect(derived.recoveryAuthProof).toHaveLength(32);
    expect(derived.rkKek).toHaveLength(32);
    expect(derived.recoveryAuthProof).not.toEqual(derived.rkKek);

    const wrapped = wrapDekWithRecoveryKey(derived.rkKek, vaultDek, {
      email,
      rkVersion: 1
    });

    const unwrapped = unwrapDekWithRecoveryKey(derived.rkKek, wrapped.nonce, wrapped.ciphertext, {
      email: 'henrik@prisma-vault.local',
      rkVersion: 1
    });
    expect(unwrapped).toEqual(vaultDek);

    // Tampered rkVersion or email in AAD must fail AEAD authentication
    expect(() =>
      unwrapDekWithRecoveryKey(derived.rkKek, wrapped.nonce, wrapped.ciphertext, {
        email,
        rkVersion: 2
      })
    ).toThrow();
    expect(() =>
      unwrapDekWithRecoveryKey(derived.rkKek, wrapped.nonce, wrapped.ciphertext, {
        email: 'attacker@example.com',
        rkVersion: 1
      })
    ).toThrow();

    zeroize(derived.recoveryAuthProof, derived.rkKek, vaultDek, unwrapped);
  });
});
