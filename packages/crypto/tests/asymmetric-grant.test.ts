import { describe, expect, it } from 'vitest';
import {
  computePublicKeyFingerprintSas,
  generateRandomKey256,
  generateX25519KeyPair,
  openDekFromTrustedGrant,
  sealDekForTrustedContact,
  unwrapX25519PrivateKey,
  wrapX25519PrivateKey,
  zeroize
} from '../src/index.js';

describe('Trusted Contact Asymmetric Emergency Grants (X25519 + SAS)', () => {
  it('computes deterministic 8-block SAS fingerprint and wraps/unwraps X25519 private key', () => {
    const ownerDek = generateRandomKey256();
    const pair = generateX25519KeyPair();

    const sas1 = computePublicKeyFingerprintSas(pair.publicKey);
    const sas2 = computePublicKeyFingerprintSas(pair.publicKey);
    expect(sas1).toBe(sas2);
    expect(sas1).toMatch(/^([0-9A-F]{4}-){7}[0-9A-F]{4}$/);

    const wrappedPriv = wrapX25519PrivateKey(ownerDek, pair.privateKey);
    const unwrappedPriv = unwrapX25519PrivateKey(
      ownerDek,
      wrappedPriv.nonce,
      wrappedPriv.ciphertext
    );
    expect(unwrappedPriv).toEqual(pair.privateKey);

    zeroize(ownerDek, pair.privateKey, unwrappedPriv);
  });

  it('seals Vault DEK for trusted contact via ephemeral X25519 ECDH and enforces AAD binding', () => {
    const ownerDek = generateRandomKey256();
    const contactKeys = generateX25519KeyPair();
    const wrongContactKeys = generateX25519KeyPair();

    const ctx = {
      ownerEmail: 'owner@prisma-vault.local',
      contactEmail: 'family@prisma-vault.local',
      waitPeriodHours: 168
    };

    const sealed = sealDekForTrustedContact(ownerDek, contactKeys.publicKey, ctx);
    expect(sealed.ephemeralPublicKey).toHaveLength(32);
    expect(sealed.grantNonce).toHaveLength(24);

    const recoveredDek = openDekFromTrustedGrant(
      contactKeys.privateKey,
      sealed.ephemeralPublicKey,
      sealed.grantNonce,
      sealed.encryptedGrantDek,
      ctx
    );
    expect(recoveredDek).toEqual(ownerDek);

    // Wrong private key or altered wait period / contact email must fail AEAD
    expect(() =>
      openDekFromTrustedGrant(
        wrongContactKeys.privateKey,
        sealed.ephemeralPublicKey,
        sealed.grantNonce,
        sealed.encryptedGrantDek,
        ctx
      )
    ).toThrow();

    expect(() =>
      openDekFromTrustedGrant(
        contactKeys.privateKey,
        sealed.ephemeralPublicKey,
        sealed.grantNonce,
        sealed.encryptedGrantDek,
        { ...ctx, waitPeriodHours: 48 }
      )
    ).toThrow();

    zeroize(ownerDek, contactKeys.privateKey, wrongContactKeys.privateKey, recoveredDek);
  });
});
