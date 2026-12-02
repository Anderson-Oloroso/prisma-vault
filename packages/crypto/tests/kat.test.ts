import { describe, expect, it } from 'vitest';
import { sha256 } from '@noble/hashes/sha2';
import {
  computeCompositeSalt,
  decryptAead,
  decryptChunk,
  decryptFileChunks,
  decryptVaultItem,
  deriveAuthProof,
  deriveDomainKeys,
  deriveMasterKey,
  encryptAead,
  encryptChunk,
  encryptFileInChunks,
  encryptVaultItem,
  generateRandomKey256,
  generateSecretKey,
  hkdfExpandSha256,
  hkdfExtractSha256,
  isValidSecretKey,
  parseAndVerifySecretKey,
  runArgon2id,
  unwrapFileKey,
  unwrapVaultDek,
  wrapFileKey,
  wrapVaultDek,
  zeroize
} from '../src/index.js';

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

describe('Known Answer Tests (KATs) — RFC 9106 / RFC 5869 / draft-irtf-cfrg-xchacha', () => {
  it('RFC 5869 Test Case 1: HKDF-SHA-256 extract & expand match official vector', () => {
    const ikm = hexToBytes('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b');
    const salt = hexToBytes('000102030405060708090a0b0c');
    const info = hexToBytes('f0f1f2f3f4f5f6f7f8f9');

    const prk = hkdfExtractSha256(ikm, salt);
    expect(bytesToHex(prk)).toBe(
      '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5'
    );

    const okm = hkdfExpandSha256(prk, info, 42);
    expect(bytesToHex(okm)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'
    );
  });

  it('RFC 9106 Argon2id (t=3, m=32, p=4, T=32) matches deterministic reference output', async () => {
    // RFC 9106 Section 5.3 parameters without optional K/X secrets
    const password = new Uint8Array(32).fill(0x01);
    const salt = new Uint8Array(16).fill(0x02);
    const out = await runArgon2id(password, salt, {
      memoryKiB: 32,
      iterations: 3,
      parallelism: 4,
      hashLength: 32
    });
    expect(out.byteLength).toBe(32);
    expect(bytesToHex(out)).toBe(
      '03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e'
    );
  });

  it('draft-irtf-cfrg-xchacha Section A.3.1: XChaCha20-Poly1305 matches official vector and rejects tampering', () => {
    const key = hexToBytes(
      '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
    );
    const nonce = hexToBytes(
      '404142434445464748494a4b4c4d4e4f5051525354555657'
    );
    const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
    const plaintext = new TextEncoder().encode(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    );

    const expectedCombined = hexToBytes(
      'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb' +
        '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452' +
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9' +
        '21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49'
    );

    const { ciphertext } = encryptAead(key, plaintext, aad, nonce);
    expect(bytesToHex(ciphertext)).toBe(bytesToHex(expectedCombined));

    const decrypted = decryptAead(key, nonce, ciphertext, aad);
    expect(decrypted).toEqual(plaintext);

    // Tamper 1 bit in ciphertext
    const badCipher = ciphertext.slice();
    badCipher[0] = (badCipher[0] ?? 0) ^ 0x01;
    expect(() => decryptAead(key, nonce, badCipher, aad)).toThrow();

    // Tamper 1 bit in AAD
    const badAad = aad.slice();
    badAad[0] = (badAad[0] ?? 0) ^ 0x01;
    expect(() => decryptAead(key, nonce, ciphertext, badAad)).toThrow();

    // Tamper 1 bit in nonce
    const badNonce = nonce.slice();
    badNonce[23] = (badNonce[23] ?? 0) ^ 0x01;
    expect(() => decryptAead(key, badNonce, ciphertext, aad)).toThrow();
  });
});

describe('Prisma Vault Dual-Secret, KEK/DEK, Chunking and Zeroize', () => {
  it('generates and verifies 28-char Crockford Secret Key (128-bit + 12-bit checksum)', () => {
    const { formatted, entropyBytes } = generateSecretKey();
    expect(formatted).toMatch(
      /^PV1-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}-[0-9A-HJKMNP-TV-Z]{7}$/
    );
    expect(entropyBytes.byteLength).toBe(16);
    expect(isValidSecretKey(formatted)).toBe(true);

    const parsed = parseAndVerifySecretKey(formatted.toLowerCase().replace(/-/g, ' '));
    expect(parsed).toEqual(entropyBytes);

    // Flip last symbol -> checksum must fail
    const lastChar = formatted.slice(-1);
    const replacement = lastChar === '0' ? '1' : '0';
    const corrupted = formatted.slice(0, -1) + replacement;
    expect(isValidSecretKey(corrupted)).toBe(false);
    expect(() => parseAndVerifySecretKey(corrupted)).toThrow();
  });

  it('runs full Dual-Secret Argon2id (64 MiB, t=3, p=1) + HKDF separation + KEK/DEK + Item AAD', async () => {
    const { entropyBytes: skBytes } = generateSecretKey();
    const userServerSalt = new Uint8Array(32).fill(0x11);
    const authSalt = new Uint8Array(32).fill(0x22);

    const saltA = computeCompositeSalt('Anderson@Example.com', userServerSalt, skBytes);
    const saltB = computeCompositeSalt('  anderson@example.com ', userServerSalt, skBytes);
    expect(saltA).toEqual(saltB);

    const masterKey = await deriveMasterKey(
      'correct-horse-battery-staple-2026',
      'anderson@example.com',
      userServerSalt,
      skBytes
    );
    const { authKey, vaultWrapKey } = deriveDomainKeys(masterKey);
    expect(authKey).not.toEqual(vaultWrapKey);

    const authProof = await deriveAuthProof(authKey, authSalt);
    expect(authProof.byteLength).toBe(32);
    expect(authProof).not.toEqual(authKey);

    const dek = generateRandomKey256();
    const wrappedDek = wrapVaultDek(vaultWrapKey, dek);
    const unwrappedDek = unwrapVaultDek(vaultWrapKey, wrappedDek.nonce, wrappedDek.ciphertext);
    expect(unwrappedDek).toEqual(dek);

    const aad = {
      userId: '11111111-1111-1111-1111-111111111111',
      vaultId: '22222222-2222-2222-2222-222222222222',
      itemId: '33333333-3333-3333-3333-333333333333',
      itemVersion: 1,
      schemaVersion: 1
    };
    const secretBytes = new TextEncoder().encode(JSON.stringify({ password: 'ultra-secret-password' }));
    const encryptedItem = encryptVaultItem(unwrappedDek, secretBytes, aad);
    const decryptedItem = decryptVaultItem(
      unwrappedDek,
      encryptedItem.nonce,
      encryptedItem.ciphertext,
      aad
    );
    expect(decryptedItem).toEqual(secretBytes);

    // IDOR / rollback simulation: wrong userId or itemVersion must fail AEAD tag check
    expect(() =>
      decryptVaultItem(unwrappedDek, encryptedItem.nonce, encryptedItem.ciphertext, {
        ...aad,
        itemVersion: 2
      })
    ).toThrow();
    expect(() =>
      decryptVaultItem(unwrappedDek, encryptedItem.nonce, encryptedItem.ciphertext, {
        ...aad,
        userId: '99999999-9999-9999-9999-999999999999'
      })
    ).toThrow();

    zeroize(skBytes, masterKey, authKey, vaultWrapKey, authProof, dek, unwrappedDek, secretBytes);
    expect(masterKey.every((b) => b === 0)).toBe(true);
    expect(dek.every((b) => b === 0)).toBe(true);
  });

  it('handles 1 MiB chunk boundaries and detects chunk reordering or truncation', () => {
    const dek = generateRandomKey256();
    const fileKey = generateRandomKey256();
    const wrappedFileKey = wrapFileKey(dek, fileKey);
    const unwrappedFileKey = unwrapFileKey(dek, wrappedFileKey.nonce, wrappedFileKey.ciphertext);
    expect(unwrappedFileKey).toEqual(fileKey);

    const fileId = '44444444-4444-4444-4444-444444444444';
    const sizes = [0, 1, 1_048_575, 1_048_576, 1_048_577];
    for (const size of sizes) {
      const payload = new Uint8Array(size);
      for (let i = 0; i < size; i += 4096) {
        payload[i] = i & 0xff;
      }
      const chunks = encryptFileInChunks(unwrappedFileKey, fileId, payload);
      const restored = decryptFileChunks(unwrappedFileKey, fileId, chunks);
      expect(restored.byteLength).toBe(size);
      expect(bytesToHex(sha256(restored))).toBe(bytesToHex(sha256(payload)));
    }

    // Multi-chunk reordering & truncation detection (using 16-byte chunkSize for fast test + 1 MiB verified above)
    const twoMiB = new Uint8Array(1_048_576 + 512).fill(0xab);
    const twoChunks = encryptFileInChunks(unwrappedFileKey, fileId, twoMiB);
    expect(twoChunks.length).toBe(2);

    // Swap chunks -> AAD chunkIndex mismatch
    expect(() => decryptFileChunks(unwrappedFileKey, fileId, [twoChunks[1]!, twoChunks[0]!])).toThrow();

    // Truncate final chunk -> AAD isFinalChunk mismatch
    expect(() => decryptFileChunks(unwrappedFileKey, fileId, [twoChunks[0]!])).toThrow();

    // Tamper single chunk directly
    expect(() =>
      decryptChunk(
        unwrappedFileKey,
        encryptChunk(unwrappedFileKey, new Uint8Array([1, 2, 3]), {
          fileId,
          chunkIndex: 0,
          isFinalChunk: false
        }),
        { fileId, chunkIndex: 0, isFinalChunk: true }
      )
    ).toThrow();
  });
});
