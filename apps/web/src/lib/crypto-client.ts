import type { VaultItemAadInput } from '@prisma-vault/crypto';
import type { EncryptedVaultItemDto, KdfParamsDto } from '@prisma-vault/shared';
import type { WorkerRequest, WorkerResponse } from '../workers/crypto.worker';

type WorkerPayload = WorkerRequest extends infer U
  ? U extends WorkerRequest
    ? Omit<U, 'id'>
    : never
  : never;

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
}

class CryptoWorkerClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingCall>();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL('../workers/crypto.worker.ts', import.meta.url), {
        type: 'module'
      });
      this.worker.addEventListener('message', (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        const call = this.pending.get(msg.id);
        if (!call) {
          return;
        }
        this.pending.delete(msg.id);
        if (msg.ok) {
          call.resolve(msg.result);
        } else {
          call.reject(new Error(msg.error));
        }
      });
      this.worker.addEventListener('error', (err) => {
        for (const call of this.pending.values()) {
          call.reject(new Error(err.message || 'Crypto worker crashed'));
        }
        this.pending.clear();
      });
    }
    return this.worker;
  }

  private call<T>(payload: WorkerPayload): Promise<T> {
    const worker = this.ensureWorker();
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (val: unknown) => void,
        reject
      });
      worker.postMessage({ ...payload, id });
    });
  }

  generateSecretKey(): Promise<{ formatted: string }> {
    return this.call({ op: 'generateSecretKey' });
  }

  validateSecretKey(secretKey: string): Promise<{ valid: boolean }> {
    return this.call({ op: 'validateSecretKey', secretKey });
  }

  pickRecoveryVerifyIndices(): Promise<{ indices: number[] }> {
    return this.call({ op: 'pickRecoveryVerifyIndices' });
  }

  validateRecoveryMnemonic(phrase: string): Promise<{ valid: boolean }> {
    return this.call({ op: 'validateRecoveryMnemonic', phrase });
  }

  prepareRegistration(input: {
    email: string;
    masterPassword: string;
    userServerSaltB64: string;
    authSaltB64: string;
    recoveryKdfSaltB64: string;
    recoveryAuthSaltB64: string;
    kdfParams: KdfParamsDto;
  }): Promise<{
    secretKey: string;
    authProofB64: string;
    encryptedDekB64: string;
    kekNonceB64: string;
    recoveryMnemonic: string;
    recoveryAuthProofB64: string;
    recoveryEncryptedDekB64: string;
    recoveryKekNonceB64: string;
    publicKeyX25519B64: string;
    encryptedPrivateKeyX25519B64: string;
    privateKeyNonceB64: string;
    pubkeyFingerprintSas: string;
  }> {
    return this.call({ op: 'prepareRegistration', ...input });
  }

  deriveUnlockProof(input: {
    email: string;
    masterPassword: string;
    secretKey: string;
    userServerSaltB64: string;
    authSaltB64: string;
    kdfParams: KdfParamsDto;
  }): Promise<{ authProofB64: string }> {
    return this.call({ op: 'deriveUnlockProof', ...input });
  }

  unwrapSessionDek(encryptedDekB64: string, kekNonceB64: string): Promise<{ unlocked: boolean }> {
    return this.call({ op: 'unwrapSessionDek', encryptedDekB64, kekNonceB64 });
  }

  rewrapDekWithNewSecrets(input: {
    email: string;
    newMasterPassword: string;
    newSecretKey: string;
    userServerSaltB64: string;
    authSaltB64: string;
    kdfParams: KdfParamsDto;
  }): Promise<{
    authProofB64: string;
    encryptedDekB64: string;
    kekNonceB64: string;
  }> {
    return this.call({ op: 'rewrapDekWithNewSecrets', ...input });
  }

  deriveRecoveryProof(input: {
    email: string;
    recoveryMnemonic: string;
    recoveryKdfSaltB64: string;
    recoveryAuthSaltB64: string;
    kdfParams: KdfParamsDto;
  }): Promise<{ recoveryAuthProofB64: string }> {
    return this.call({ op: 'deriveRecoveryProof', ...input });
  }

  unwrapRecoveryAndPrepareRotation(input: {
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
  }): Promise<{
    newSecretKey: string;
    newRecoveryMnemonic: string;
    nextRkVersion: number;
    newAuthProofB64: string;
    newEncryptedDekB64: string;
    newKekNonceB64: string;
    newRecoveryAuthProofB64: string;
    newRecoveryEncryptedDekB64: string;
    newRecoveryKekNonceB64: string;
  }> {
    return this.call({ op: 'unwrapRecoveryAndPrepareRotation', ...input });
  }

  generateAndWrapX25519ForActiveVault(): Promise<{
    publicKeyX25519B64: string;
    encryptedPrivateKeyX25519B64: string;
    privateKeyNonceB64: string;
    pubkeyFingerprintSas: string;
  }> {
    return this.call({ op: 'generateAndWrapX25519ForActiveVault' });
  }

  loadX25519PrivateKey(input: {
    publicKeyX25519B64: string;
    encryptedPrivateKeyX25519B64: string;
    privateKeyNonceB64: string;
  }): Promise<{ pubkeyFingerprintSas: string }> {
    return this.call({ op: 'loadX25519PrivateKey', ...input });
  }

  sealDekForTrustedContact(input: {
    contactPublicKeyB64: string;
    ownerEmail: string;
    contactEmail: string;
    waitPeriodHours: number;
  }): Promise<{
    ephemeralPublicKeyB64: string;
    encryptedGrantDekB64: string;
    grantNonceB64: string;
  }> {
    return this.call({ op: 'sealDekForTrustedContact', ...input });
  }

  openTrustedGrantAndDecryptItems(input: {
    ephemeralPublicKeyB64: string;
    grantNonceB64: string;
    encryptedGrantDekB64: string;
    ownerEmail: string;
    contactEmail: string;
    waitPeriodHours: number;
    encryptedItems: EncryptedVaultItemDto[];
  }): Promise<{ items: Array<{ id: string; itemType: string; plaintextJson: string }> }> {
    return this.call({ op: 'openTrustedGrantAndDecryptItems', ...input });
  }

  encryptVaultItem(
    plaintextJson: string,
    aad: VaultItemAadInput
  ): Promise<{ encryptedPayloadB64: string; nonceB64: string }> {
    return this.call({ op: 'encryptVaultItem', plaintextJson, aad });
  }

  decryptVaultItem(
    encryptedPayloadB64: string,
    nonceB64: string,
    aad: VaultItemAadInput
  ): Promise<{ plaintextJson: string }> {
    return this.call({ op: 'decryptVaultItem', encryptedPayloadB64, nonceB64, aad });
  }

  encryptDocument(
    fileId: string,
    fileBytes: ArrayBuffer,
    metadataJson: string
  ): Promise<{
    encryptedFileKeyB64: string;
    fileKeyNonceB64: string;
    encryptedMetadataB64: string;
    metadataNonceB64: string;
    totalCiphertextBytes: number;
    checksumSha256: string;
    chunks: ArrayBuffer[];
  }> {
    return this.call({ op: 'encryptDocument', fileId, fileBytes, metadataJson });
  }

  decryptDocument(input: {
    fileId: string;
    encryptedFileKeyB64: string;
    fileKeyNonceB64: string;
    encryptedMetadataB64: string;
    metadataNonceB64: string;
    chunks: ArrayBuffer[];
  }): Promise<{ metadataJson: string; fileBytes: ArrayBuffer }> {
    return this.call({ op: 'decryptDocument', ...input });
  }

  async zeroizeAndTerminate(): Promise<void> {
    if (this.worker) {
      try {
        await this.call({ op: 'zeroizeSession' });
      } catch {
        // Ignore if worker already terminated
      }
      this.worker.terminate();
      this.worker = null;
    }
    this.pending.clear();
  }
}

export const cryptoClient = new CryptoWorkerClient();
