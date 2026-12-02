import {
  base64ToBytes,
  bytesToBase64,
  computePublicKeyFingerprintSas,
  decryptAead,
  decryptFileChunks,
  decryptVaultItem,
  deriveAuthProof,
  deriveDomainKeys,
  deriveMasterKey,
  deriveRecoveryKeys,
  encryptAead,
  encryptFileInChunks,
  encryptVaultItem,
  generateRandomKey256,
  generateRecoveryMnemonic,
  generateSecretKey,
  generateX25519KeyPair,
  isValidRecoveryMnemonic,
  isValidSecretKey,
  openDekFromTrustedGrant,
  parseAndVerifySecretKey,
  pickRandomWordIndices,
  randomBytes,
  sealDekForTrustedContact,
  unwrapDekWithRecoveryKey,
  unwrapFileKey,
  unwrapVaultDek,
  unwrapX25519PrivateKey,
  wrapDekWithRecoveryKey,
  wrapFileKey,
  wrapVaultDek,
  wrapX25519PrivateKey,
  zeroize,
  type VaultItemAadInput
} from '@prisma-vault/crypto';
import type { EncryptedVaultItemDto, KdfParamsDto } from '@prisma-vault/shared';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// Key material kept strictly inside isolated Worker RAM
let activeVaultWrapKey: Uint8Array | null = null;
let activeVaultDek: Uint8Array | null = null;
let activeRkKek: Uint8Array | null = null;
let activeX25519PrivateKey: Uint8Array | null = null;

function wipeActiveKeys(): void {
  zeroize(activeVaultWrapKey, activeVaultDek, activeRkKek, activeX25519PrivateKey);
  activeVaultWrapKey = null;
  activeVaultDek = null;
  activeRkKek = null;
  activeX25519PrivateKey = null;
}

export type WorkerRequest =
  | { id: number; op: 'generateSecretKey' }
  | { id: number; op: 'validateSecretKey'; secretKey: string }
  | { id: number; op: 'pickRecoveryVerifyIndices' }
  | { id: number; op: 'validateRecoveryMnemonic'; phrase: string }
  | {
      id: number;
      op: 'prepareRegistration';
      email: string;
      masterPassword: string;
      userServerSaltB64: string;
      authSaltB64: string;
      recoveryKdfSaltB64: string;
      recoveryAuthSaltB64: string;
      kdfParams: KdfParamsDto;
    }
  | {
      id: number;
      op: 'deriveUnlockProof';
      email: string;
      masterPassword: string;
      secretKey: string;
      userServerSaltB64: string;
      authSaltB64: string;
      kdfParams: KdfParamsDto;
    }
  | {
      id: number;
      op: 'unwrapSessionDek';
      encryptedDekB64: string;
      kekNonceB64: string;
    }
  | {
      id: number;
      op: 'rewrapDekWithNewSecrets';
      email: string;
      newMasterPassword: string;
      newSecretKey: string;
      userServerSaltB64: string;
      authSaltB64: string;
      kdfParams: KdfParamsDto;
    }
  | {
      id: number;
      op: 'deriveRecoveryProof';
      email: string;
      recoveryMnemonic: string;
      recoveryKdfSaltB64: string;
      recoveryAuthSaltB64: string;
      kdfParams: KdfParamsDto;
    }
  | {
      id: number;
      op: 'unwrapRecoveryAndPrepareRotation';
      email: string;
      recoveryEncryptedDekB64: string;
      recoveryKekNonceB64: string;
      currentRkVersion: number;
      newMasterPassword: string;
      newUserServerSaltB64: string;
      newAuthSaltB64: string;
      newRecoveryKdfSaltB64: string;
      newRecoveryAuthSaltB64: string;
      kdfParams: KdfParamsDto;
    }
  | { id: number; op: 'generateAndWrapX25519ForActiveVault' }
  | {
      id: number;
      op: 'loadX25519PrivateKey';
      publicKeyX25519B64: string;
      encryptedPrivateKeyX25519B64: string;
      privateKeyNonceB64: string;
    }
  | {
      id: number;
      op: 'sealDekForTrustedContact';
      contactPublicKeyB64: string;
      ownerEmail: string;
      contactEmail: string;
      waitPeriodHours: number;
    }
  | {
      id: number;
      op: 'openTrustedGrantAndDecryptItems';
      ephemeralPublicKeyB64: string;
      grantNonceB64: string;
      encryptedGrantDekB64: string;
      ownerEmail: string;
      contactEmail: string;
      waitPeriodHours: number;
      encryptedItems: EncryptedVaultItemDto[];
    }
  | {
      id: number;
      op: 'encryptVaultItem';
      plaintextJson: string;
      aad: VaultItemAadInput;
    }
  | {
      id: number;
      op: 'decryptVaultItem';
      encryptedPayloadB64: string;
      nonceB64: string;
      aad: VaultItemAadInput;
    }
  | {
      id: number;
      op: 'encryptDocument';
      fileId: string;
      fileBytes: ArrayBuffer;
      metadataJson: string;
    }
  | {
      id: number;
      op: 'decryptDocument';
      fileId: string;
      encryptedFileKeyB64: string;
      fileKeyNonceB64: string;
      encryptedMetadataB64: string;
      metadataNonceB64: string;
      chunks: ArrayBuffer[];
    }
  | { id: number; op: 'zeroizeSession' };

export type WorkerResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: string };

async function handleOperation(req: WorkerRequest): Promise<unknown> {
  switch (req.op) {
    case 'generateSecretKey': {
      const pair = generateSecretKey();
      zeroize(pair.entropyBytes);
      return { formatted: pair.formatted };
    }

    case 'validateSecretKey': {
      return { valid: isValidSecretKey(req.secretKey) };
    }

    case 'pickRecoveryVerifyIndices': {
      return { indices: pickRandomWordIndices(24, 3) };
    }

    case 'validateRecoveryMnemonic': {
      return { valid: isValidRecoveryMnemonic(req.phrase) };
    }

    case 'prepareRegistration': {
      wipeActiveKeys();
      const { formatted, entropyBytes } = generateSecretKey();
      const recoveryMnemonic = generateRecoveryMnemonic();
      const userServerSalt = base64ToBytes(req.userServerSaltB64);
      const authSalt = base64ToBytes(req.authSaltB64);
      const recoveryKdfSalt = base64ToBytes(req.recoveryKdfSaltB64);
      const recoveryAuthSalt = base64ToBytes(req.recoveryAuthSaltB64);

      const masterKey = await deriveMasterKey(
        req.masterPassword,
        req.email,
        userServerSalt,
        entropyBytes,
        req.kdfParams
      );
      const { authKey, vaultWrapKey } = deriveDomainKeys(masterKey);
      const authProof = await deriveAuthProof(authKey, authSalt, req.kdfParams);
      const dek = generateRandomKey256();
      const wrapped = wrapVaultDek(vaultWrapKey, dek);

      const rkDerived = await deriveRecoveryKeys(
        recoveryMnemonic,
        req.email,
        recoveryKdfSalt,
        recoveryAuthSalt,
        req.kdfParams
      );
      const rkWrapped = wrapDekWithRecoveryKey(rkDerived.rkKek, dek, {
        email: req.email,
        rkVersion: 1
      });

      const x25519Pair = generateX25519KeyPair();
      const wrappedX25519Priv = wrapX25519PrivateKey(dek, x25519Pair.privateKey);
      const pubkeyFingerprintSas = computePublicKeyFingerprintSas(x25519Pair.publicKey);

      activeVaultWrapKey = vaultWrapKey;
      activeVaultDek = dek;
      activeX25519PrivateKey = x25519Pair.privateKey;

      const result = {
        secretKey: formatted,
        authProofB64: bytesToBase64(authProof),
        encryptedDekB64: bytesToBase64(wrapped.ciphertext),
        kekNonceB64: bytesToBase64(wrapped.nonce),
        recoveryMnemonic,
        recoveryAuthProofB64: bytesToBase64(rkDerived.recoveryAuthProof),
        recoveryEncryptedDekB64: bytesToBase64(rkWrapped.ciphertext),
        recoveryKekNonceB64: bytesToBase64(rkWrapped.nonce),
        publicKeyX25519B64: bytesToBase64(x25519Pair.publicKey),
        encryptedPrivateKeyX25519B64: bytesToBase64(wrappedX25519Priv.ciphertext),
        privateKeyNonceB64: bytesToBase64(wrappedX25519Priv.nonce),
        pubkeyFingerprintSas
      };

      zeroize(entropyBytes, masterKey, authKey, authProof, rkDerived.recoveryAuthProof, rkDerived.rkKek);
      return result;
    }

    case 'deriveUnlockProof': {
      wipeActiveKeys();
      const skBytes = parseAndVerifySecretKey(req.secretKey);
      const userServerSalt = base64ToBytes(req.userServerSaltB64);
      const authSalt = base64ToBytes(req.authSaltB64);
      const masterKey = await deriveMasterKey(
        req.masterPassword,
        req.email,
        userServerSalt,
        skBytes,
        req.kdfParams
      );
      const { authKey, vaultWrapKey } = deriveDomainKeys(masterKey);
      const authProof = await deriveAuthProof(authKey, authSalt, req.kdfParams);

      activeVaultWrapKey = vaultWrapKey;
      const authProofB64 = bytesToBase64(authProof);
      zeroize(skBytes, masterKey, authKey, authProof);
      return { authProofB64 };
    }

    case 'unwrapSessionDek': {
      if (!activeVaultWrapKey) {
        throw new Error('VaultWrapKey (KEK) is not active in Worker memory');
      }
      const encryptedDek = base64ToBytes(req.encryptedDekB64);
      const kekNonce = base64ToBytes(req.kekNonceB64);
      const dek = unwrapVaultDek(activeVaultWrapKey, kekNonce, encryptedDek);
      zeroize(activeVaultDek);
      activeVaultDek = dek;
      // Clear KEK once DEK is unwrapped into active session memory
      zeroize(activeVaultWrapKey);
      activeVaultWrapKey = null;
      return { unlocked: true };
    }

    case 'rewrapDekWithNewSecrets': {
      if (!activeVaultDek) {
        throw new Error('Vault must be unlocked before rotating secrets');
      }
      const skBytes = parseAndVerifySecretKey(req.newSecretKey);
      const userServerSalt = base64ToBytes(req.userServerSaltB64);
      const authSalt = base64ToBytes(req.authSaltB64);
      const masterKey = await deriveMasterKey(
        req.newMasterPassword,
        req.email,
        userServerSalt,
        skBytes,
        req.kdfParams
      );
      const { authKey, vaultWrapKey } = deriveDomainKeys(masterKey);
      const authProof = await deriveAuthProof(authKey, authSalt, req.kdfParams);
      const wrapped = wrapVaultDek(vaultWrapKey, activeVaultDek);

      const out = {
        authProofB64: bytesToBase64(authProof),
        encryptedDekB64: bytesToBase64(wrapped.ciphertext),
        kekNonceB64: bytesToBase64(wrapped.nonce)
      };
      zeroize(skBytes, masterKey, authKey, vaultWrapKey, authProof);
      return out;
    }

    case 'deriveRecoveryProof': {
      wipeActiveKeys();
      const rkKdfSalt = base64ToBytes(req.recoveryKdfSaltB64);
      const rkAuthSalt = base64ToBytes(req.recoveryAuthSaltB64);
      const derived = await deriveRecoveryKeys(
        req.recoveryMnemonic,
        req.email,
        rkKdfSalt,
        rkAuthSalt,
        req.kdfParams
      );
      activeRkKek = derived.rkKek;
      const recoveryAuthProofB64 = bytesToBase64(derived.recoveryAuthProof);
      zeroize(derived.recoveryAuthProof);
      return { recoveryAuthProofB64 };
    }

    case 'unwrapRecoveryAndPrepareRotation': {
      if (!activeRkKek) {
        throw new Error('Recovery KEK is not active in Worker memory');
      }
      const recoveryEncryptedDek = base64ToBytes(req.recoveryEncryptedDekB64);
      const recoveryKekNonce = base64ToBytes(req.recoveryKekNonceB64);
      const dek = unwrapDekWithRecoveryKey(activeRkKek, recoveryKekNonce, recoveryEncryptedDek, {
        email: req.email,
        rkVersion: req.currentRkVersion
      });
      zeroize(activeRkKek);
      activeRkKek = null;
      zeroize(activeVaultDek);
      activeVaultDek = dek;

      // Rotate both Master credentials + Recovery Key in O(1) without touching vault_items
      const { formatted: newSecretKey, entropyBytes } = generateSecretKey();
      const newRecoveryMnemonic = generateRecoveryMnemonic();
      const newUserServerSalt = base64ToBytes(req.newUserServerSaltB64);
      const newAuthSalt = base64ToBytes(req.newAuthSaltB64);
      const newRecoveryKdfSalt = base64ToBytes(req.newRecoveryKdfSaltB64);
      const newRecoveryAuthSalt = base64ToBytes(req.newRecoveryAuthSaltB64);

      const masterKey = await deriveMasterKey(
        req.newMasterPassword,
        req.email,
        newUserServerSalt,
        entropyBytes,
        req.kdfParams
      );
      const { authKey, vaultWrapKey } = deriveDomainKeys(masterKey);
      const newAuthProof = await deriveAuthProof(authKey, newAuthSalt, req.kdfParams);
      const wrappedPrimary = wrapVaultDek(vaultWrapKey, dek);

      const nextRkVersion = req.currentRkVersion + 1;
      const newRkDerived = await deriveRecoveryKeys(
        newRecoveryMnemonic,
        req.email,
        newRecoveryKdfSalt,
        newRecoveryAuthSalt,
        req.kdfParams
      );
      const wrappedRk = wrapDekWithRecoveryKey(newRkDerived.rkKek, dek, {
        email: req.email,
        rkVersion: nextRkVersion
      });

      const out = {
        newSecretKey,
        newRecoveryMnemonic,
        nextRkVersion,
        newAuthProofB64: bytesToBase64(newAuthProof),
        newEncryptedDekB64: bytesToBase64(wrappedPrimary.ciphertext),
        newKekNonceB64: bytesToBase64(wrappedPrimary.nonce),
        newRecoveryAuthProofB64: bytesToBase64(newRkDerived.recoveryAuthProof),
        newRecoveryEncryptedDekB64: bytesToBase64(wrappedRk.ciphertext),
        newRecoveryKekNonceB64: bytesToBase64(wrappedRk.nonce)
      };

      zeroize(
        entropyBytes,
        masterKey,
        authKey,
        vaultWrapKey,
        newAuthProof,
        newRkDerived.recoveryAuthProof,
        newRkDerived.rkKek
      );
      return out;
    }

    case 'generateAndWrapX25519ForActiveVault': {
      if (!activeVaultDek) {
        throw new Error('Vault must be unlocked before generating X25519 keys');
      }
      const pair = generateX25519KeyPair();
      const wrapped = wrapX25519PrivateKey(activeVaultDek, pair.privateKey);
      zeroize(activeX25519PrivateKey);
      activeX25519PrivateKey = pair.privateKey;
      return {
        publicKeyX25519B64: bytesToBase64(pair.publicKey),
        encryptedPrivateKeyX25519B64: bytesToBase64(wrapped.ciphertext),
        privateKeyNonceB64: bytesToBase64(wrapped.nonce),
        pubkeyFingerprintSas: computePublicKeyFingerprintSas(pair.publicKey)
      };
    }

    case 'loadX25519PrivateKey': {
      if (!activeVaultDek) {
        throw new Error('Vault must be unlocked to load X25519 private key');
      }
      const pub = base64ToBytes(req.publicKeyX25519B64);
      const encPriv = base64ToBytes(req.encryptedPrivateKeyX25519B64);
      const nonce = base64ToBytes(req.privateKeyNonceB64);
      const priv = unwrapX25519PrivateKey(activeVaultDek, nonce, encPriv);
      zeroize(activeX25519PrivateKey);
      activeX25519PrivateKey = priv;
      return { pubkeyFingerprintSas: computePublicKeyFingerprintSas(pub) };
    }

    case 'sealDekForTrustedContact': {
      if (!activeVaultDek) {
        throw new Error('Vault must be unlocked to seal grant');
      }
      const contactPub = base64ToBytes(req.contactPublicKeyB64);
      const sealed = sealDekForTrustedContact(activeVaultDek, contactPub, {
        ownerEmail: req.ownerEmail,
        contactEmail: req.contactEmail,
        waitPeriodHours: req.waitPeriodHours
      });
      return {
        ephemeralPublicKeyB64: bytesToBase64(sealed.ephemeralPublicKey),
        encryptedGrantDekB64: bytesToBase64(sealed.encryptedGrantDek),
        grantNonceB64: bytesToBase64(sealed.grantNonce)
      };
    }

    case 'openTrustedGrantAndDecryptItems': {
      if (!activeX25519PrivateKey) {
        throw new Error('Contact X25519 private key is not loaded in Worker RAM');
      }
      const ownerDek = openDekFromTrustedGrant(
        activeX25519PrivateKey,
        base64ToBytes(req.ephemeralPublicKeyB64),
        base64ToBytes(req.grantNonceB64),
        base64ToBytes(req.encryptedGrantDekB64),
        {
          ownerEmail: req.ownerEmail,
          contactEmail: req.contactEmail,
          waitPeriodHours: req.waitPeriodHours
        }
      );
      try {
        const decrypted: Array<{ id: string; itemType: string; plaintextJson: string }> = [];
        for (const item of req.encryptedItems) {
          const plainBytes = decryptVaultItem(
            ownerDek,
            base64ToBytes(item.nonce),
            base64ToBytes(item.encryptedPayload),
            {
              userId: item.userId,
              vaultId: item.vaultId,
              itemId: item.id,
              itemVersion: item.itemVersion,
              schemaVersion: item.schemaVersion
            }
          );
          decrypted.push({
            id: item.id,
            itemType: item.itemType,
            plaintextJson: textDecoder.decode(plainBytes)
          });
          zeroize(plainBytes);
        }
        return { items: decrypted };
      } finally {
        zeroize(ownerDek);
      }
    }

    case 'encryptVaultItem': {
      if (!activeVaultDek) {
        throw new Error('Vault is locked');
      }
      const plainBytes = textEncoder.encode(req.plaintextJson);
      try {
        const box = encryptVaultItem(activeVaultDek, plainBytes, req.aad);
        return {
          encryptedPayloadB64: bytesToBase64(box.ciphertext),
          nonceB64: bytesToBase64(box.nonce)
        };
      } finally {
        zeroize(plainBytes);
      }
    }

    case 'decryptVaultItem': {
      if (!activeVaultDek) {
        throw new Error('Vault is locked');
      }
      const ciphertext = base64ToBytes(req.encryptedPayloadB64);
      const nonce = base64ToBytes(req.nonceB64);
      const plainBytes = decryptVaultItem(activeVaultDek, nonce, ciphertext, req.aad);
      try {
        return { plaintextJson: textDecoder.decode(plainBytes) };
      } finally {
        zeroize(plainBytes);
      }
    }

    case 'encryptDocument': {
      if (!activeVaultDek) {
        throw new Error('Vault is locked');
      }
      const fileKey = generateRandomKey256();
      const metadataBytes = textEncoder.encode(req.metadataJson);
      try {
        const wrappedFileKey = wrapFileKey(activeVaultDek, fileKey);
        const encryptedMeta = encryptAead(activeVaultDek, metadataBytes);
        const plainFile = new Uint8Array(req.fileBytes);
        const encryptedChunks = encryptFileInChunks(fileKey, req.fileId, plainFile);
        zeroize(plainFile);

        const chunkBuffers = encryptedChunks.map((chunk) => {
          const copy = new Uint8Array(chunk.byteLength);
          copy.set(chunk);
          return copy.buffer;
        });

        let totalCiphertextBytes = 0;
        for (const chunk of encryptedChunks) {
          totalCiphertextBytes += chunk.byteLength;
        }
        const mergedForDigest = new Uint8Array(totalCiphertextBytes);
        let offset = 0;
        for (const chunk of encryptedChunks) {
          mergedForDigest.set(chunk, offset);
          offset += chunk.byteLength;
        }
        const digestBuf = await globalThis.crypto.subtle.digest('SHA-256', mergedForDigest);
        const checksumSha256 = Array.from(new Uint8Array(digestBuf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');

        return {
          encryptedFileKeyB64: bytesToBase64(wrappedFileKey.ciphertext),
          fileKeyNonceB64: bytesToBase64(wrappedFileKey.nonce),
          encryptedMetadataB64: bytesToBase64(encryptedMeta.ciphertext),
          metadataNonceB64: bytesToBase64(encryptedMeta.nonce),
          totalCiphertextBytes,
          checksumSha256,
          chunks: chunkBuffers
        };
      } finally {
        zeroize(fileKey, metadataBytes);
      }
    }

    case 'decryptDocument': {
      if (!activeVaultDek) {
        throw new Error('Vault is locked');
      }
      const encryptedFileKey = base64ToBytes(req.encryptedFileKeyB64);
      const fileKeyNonce = base64ToBytes(req.fileKeyNonceB64);
      const encryptedMetadata = base64ToBytes(req.encryptedMetadataB64);
      const metadataNonce = base64ToBytes(req.metadataNonceB64);

      const fileKey = unwrapFileKey(activeVaultDek, fileKeyNonce, encryptedFileKey);
      try {
        const metaBytes = decryptAead(activeVaultDek, metadataNonce, encryptedMetadata);
        const metadataJson = textDecoder.decode(metaBytes);
        zeroize(metaBytes);

        const encryptedChunks = req.chunks.map((buf) => new Uint8Array(buf));
        const plaintextBytes = decryptFileChunks(fileKey, req.fileId, encryptedChunks);
        const copy = new Uint8Array(plaintextBytes.byteLength);
        copy.set(plaintextBytes);
        zeroize(plaintextBytes);

        return { metadataJson, fileBytes: copy.buffer };
      } finally {
        zeroize(fileKey);
      }
    }

    case 'zeroizeSession': {
      wipeActiveKeys();
      const scrub = randomBytes(16);
      zeroize(scrub);
      return { wiped: true };
    }
  }
}

self.addEventListener('message', (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  void handleOperation(req)
    .then((result) => {
      const response: WorkerResponse = { id: req.id, ok: true, result };
      self.postMessage(response);
    })
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : 'Worker crypto error';
      const response: WorkerResponse = { id: req.id, ok: false, error: message };
      self.postMessage(response);
    });
});
