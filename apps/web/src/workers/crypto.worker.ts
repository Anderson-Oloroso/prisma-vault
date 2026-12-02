import {
  base64ToBytes,
  bytesToBase64,
  decryptAead,
  decryptFileChunks,
  decryptVaultItem,
  deriveAuthProof,
  deriveDomainKeys,
  deriveMasterKey,
  encryptAead,
  encryptFileInChunks,
  encryptVaultItem,
  generateRandomKey256,
  generateSecretKey,
  isValidSecretKey,
  parseAndVerifySecretKey,
  randomBytes,
  unwrapFileKey,
  unwrapVaultDek,
  wrapFileKey,
  wrapVaultDek,
  zeroize,
  type VaultItemAadInput
} from '@prisma-vault/crypto';
import type { KdfParamsDto } from '@prisma-vault/shared';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// Key material kept strictly inside isolated Worker RAM
let activeVaultWrapKey: Uint8Array | null = null;
let activeVaultDek: Uint8Array | null = null;

function wipeActiveKeys(): void {
  zeroize(activeVaultWrapKey, activeVaultDek);
  activeVaultWrapKey = null;
  activeVaultDek = null;
}

export type WorkerRequest =
  | { id: number; op: 'generateSecretKey' }
  | { id: number; op: 'validateSecretKey'; secretKey: string }
  | {
      id: number;
      op: 'prepareRegistration';
      email: string;
      masterPassword: string;
      userServerSaltB64: string;
      authSaltB64: string;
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

    case 'prepareRegistration': {
      wipeActiveKeys();
      const { formatted, entropyBytes } = generateSecretKey();
      const userServerSalt = base64ToBytes(req.userServerSaltB64);
      const authSalt = base64ToBytes(req.authSaltB64);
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

      activeVaultWrapKey = vaultWrapKey;
      activeVaultDek = dek;

      const result = {
        secretKey: formatted,
        authProofB64: bytesToBase64(authProof),
        encryptedDekB64: bytesToBase64(wrapped.ciphertext),
        kekNonceB64: bytesToBase64(wrapped.nonce)
      };

      zeroize(entropyBytes, masterKey, authKey, authProof);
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

        // Compute SHA-256 over concatenated ciphertext chunks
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
      // Touch CSPRNG to ensure no stale stack pattern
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
