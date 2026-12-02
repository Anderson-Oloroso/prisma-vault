import * as React from 'react';
import { startAuthentication } from '@simplewebauthn/browser';
import {
  SCHEMA_VERSION,
  type AuthSessionResponse,
  type DecryptedVaultSecretPayload,
  type EncryptedDocumentDto,
  type EncryptedVaultItemDto,
  type LoginRequest,
  type RecoveryVerifyResponse
} from '@prisma-vault/shared';
import { apiClient, ensureDemoVaultSeeded, getApiMode } from '../lib/api-client';
import { cryptoClient } from '../lib/crypto-client';

export interface DecryptedVaultEntry {
  meta: EncryptedVaultItemDto;
  data: DecryptedVaultSecretPayload;
}

interface VaultSessionState {
  status: 'locked' | 'unlocking' | 'unlocked';
  accessToken: string | null;
  user: AuthSessionResponse['user'] | null;
  recoveryKeyVersion: number;
  pubkeyFingerprintSas: string | null;
  hasX25519Keys: boolean;
  items: DecryptedVaultEntry[];
  documents: EncryptedDocumentDto[];
  idleMinutes: 5 | 15;
  secondsRemaining: number;
  lastError: string | null;
}

interface VaultSessionContextValue extends VaultSessionState {
  setIdleMinutes: (minutes: 5 | 15) => void;
  unlockWithCredentials: (input: {
    email: string;
    masterPassword: string;
    secretKey: string;
    secondFactorMethod: 'webauthn' | 'recovery_code' | 'totp' | 'passkey_bypass_initial_dev';
    secondFactorCode?: string;
  }) => Promise<void>;
  registerAccount: (input: {
    email: string;
    masterPassword: string;
    recoveryCodes: string[];
  }) => Promise<{ secretKey: string; recoveryMnemonic: string; recoveryKeyVersion: number }>;
  completeOnboardingSession: () => Promise<void>;
  beginRecoveryByKey: (input: { email: string; recoveryMnemonic: string }) => Promise<RecoveryVerifyResponse>;
  finalizeRecoveryRotation: (input: {
    verifyCtx: RecoveryVerifyResponse;
    email: string;
    newMasterPassword: string;
    newRecoveryCodes: string[];
  }) => Promise<{
    newSecretKey: string;
    newRecoveryMnemonic: string;
    nextRkVersion: number;
    pendingSessionCommit: () => Promise<void>;
  }>;
  initializeX25519Keys: () => Promise<string>;
  lockVault: (reason?: string) => Promise<void>;
  triggerPanicLock: () => Promise<void>;
  refreshVaultItems: () => Promise<void>;
  createVaultSecret: (payload: DecryptedVaultSecretPayload) => Promise<void>;
  updateVaultSecret: (
    itemId: string,
    expectedVersion: number,
    payload: DecryptedVaultSecretPayload
  ) => Promise<void>;
  deleteVaultSecret: (itemId: string) => Promise<void>;
  uploadEncryptedFile: (file: File, onProgress: (pct: number) => void) => Promise<void>;
  downloadDecryptedFile: (
    doc: EncryptedDocumentDto
  ) => Promise<{ filename: string; mimeType: string; bytes: ArrayBuffer }>;
  rotateVaultKeys: (newMasterPassword: string) => Promise<{ newSecretKey: string }>;
  touchActivity: () => void;
}

const VaultSessionContext = React.createContext<VaultSessionContextValue | null>(null);

export function VaultSessionProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = React.useState<VaultSessionState>({
    status: 'locked',
    accessToken: null,
    user: null,
    recoveryKeyVersion: 0,
    pubkeyFingerprintSas: null,
    hasX25519Keys: false,
    items: [],
    documents: [],
    idleMinutes: 5,
    secondsRemaining: 300,
    lastError: null
  });

  const pendingSessionRef = React.useRef<AuthSessionResponse | null>(null);

  const lockVault = React.useCallback(async (reason?: string) => {
    await cryptoClient.zeroizeAndTerminate();
    setState((prev) => ({
      status: 'locked',
      accessToken: null,
      user: null,
      recoveryKeyVersion: 0,
      pubkeyFingerprintSas: null,
      hasX25519Keys: false,
      items: [],
      documents: [],
      idleMinutes: prev.idleMinutes,
      secondsRemaining: prev.idleMinutes * 60,
      lastError: reason ?? null
    }));
  }, []);

  const touchActivity = React.useCallback(() => {
    setState((prev) =>
      prev.status === 'unlocked' ? { ...prev, secondsRemaining: prev.idleMinutes * 60 } : prev
    );
  }, []);

  React.useEffect(() => {
    const onPageHide = () => {
      void cryptoClient.zeroizeAndTerminate();
    };
    window.addEventListener('pagehide', onPageHide);
    return () => window.removeEventListener('pagehide', onPageHide);
  }, []);

  React.useEffect(() => {
    if (state.status !== 'unlocked') return;
    const timer = window.setInterval(() => {
      setState((prev) => {
        if (prev.status !== 'unlocked') return prev;
        if (prev.secondsRemaining <= 1) {
          void lockVault('Bóveda bloqueada automáticamente por inactividad (Zeroize RAM).');
          return prev;
        }
        return { ...prev, secondsRemaining: prev.secondsRemaining - 1 };
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [state.status, lockVault]);

  const decryptAllItems = React.useCallback(
    async (encryptedItems: EncryptedVaultItemDto[]): Promise<DecryptedVaultEntry[]> => {
      const decrypted: DecryptedVaultEntry[] = [];
      for (const item of encryptedItems) {
        const res = await cryptoClient.decryptVaultItem(item.encryptedPayload, item.nonce, {
          userId: item.userId,
          vaultId: item.vaultId,
          itemId: item.id,
          itemVersion: item.itemVersion,
          schemaVersion: item.schemaVersion
        });
        const parsed = JSON.parse(res.plaintextJson) as DecryptedVaultSecretPayload;
        decrypted.push({ meta: item, data: parsed });
      }
      return decrypted;
    },
    []
  );

  const loadVaultContents = React.useCallback(
    async (
      accessToken: string,
      user: AuthSessionResponse['user'],
      cryptoMeta?: Pick<
        AuthSessionResponse,
        'recoveryKeyVersion' | 'publicKeyX25519' | 'encryptedPrivateKeyX25519' | 'privateKeyNonce'
      >
    ) => {
      const [encItems, docs] = await Promise.all([
        apiClient.listVaultItems(accessToken),
        apiClient.listDocuments(accessToken)
      ]);
      const items = await decryptAllItems(encItems);

      let sas: string | null = state.pubkeyFingerprintSas;
      let hasX25519Keys = state.hasX25519Keys;
      if (
        cryptoMeta?.publicKeyX25519 &&
        cryptoMeta.encryptedPrivateKeyX25519 &&
        cryptoMeta.privateKeyNonce
      ) {
        const loaded = await cryptoClient.loadX25519PrivateKey({
          publicKeyX25519B64: cryptoMeta.publicKeyX25519,
          encryptedPrivateKeyX25519B64: cryptoMeta.encryptedPrivateKeyX25519,
          privateKeyNonceB64: cryptoMeta.privateKeyNonce
        });
        sas = loaded.pubkeyFingerprintSas;
        hasX25519Keys = true;
      }

      setState((prev) => ({
        ...prev,
        status: 'unlocked',
        accessToken,
        user,
        recoveryKeyVersion: cryptoMeta?.recoveryKeyVersion ?? prev.recoveryKeyVersion,
        pubkeyFingerprintSas: sas,
        hasX25519Keys,
        items,
        documents: docs,
        secondsRemaining: prev.idleMinutes * 60,
        lastError: null
      }));
    },
    [decryptAllItems, state.hasX25519Keys, state.pubkeyFingerprintSas]
  );

  const unlockWithCredentials = React.useCallback(
    async (input: {
      email: string;
      masterPassword: string;
      secretKey: string;
      secondFactorMethod: 'webauthn' | 'recovery_code' | 'totp' | 'passkey_bypass_initial_dev';
      secondFactorCode?: string;
    }) => {
      setState((prev) => ({ ...prev, status: 'unlocking', lastError: null }));
      try {
        const pre = await apiClient.prelogin(input.email);
        const { authProofB64 } = await cryptoClient.deriveUnlockProof({
          email: input.email,
          masterPassword: input.masterPassword,
          secretKey: input.secretKey,
          userServerSaltB64: pre.userServerSalt,
          authSaltB64: pre.authSalt,
          kdfParams: pre.kdfParams
        });

        let secondFactor: LoginRequest['secondFactor'];
        if (input.secondFactorMethod === 'recovery_code') {
          secondFactor = { method: 'recovery_code', code: input.secondFactorCode ?? '' };
        } else if (input.secondFactorMethod === 'totp') {
          secondFactor = { method: 'totp', code: input.secondFactorCode ?? '' };
        } else if (input.secondFactorMethod === 'webauthn' && getApiMode() === 'live') {
          if (pre.allowedCredentialIds.length === 0) {
            secondFactor = { method: 'passkey_bypass_initial_dev' };
          } else {
            if (!pre.webauthnChallenge) {
              throw new Error('El servidor no devolvió un challenge WebAuthn válido.');
            }
            const assertion = await startAuthentication({
              optionsJSON: {
                challenge: pre.webauthnChallenge,
                rpId: window.location.hostname,
                allowCredentials: pre.allowedCredentialIds.map((id) => ({
                  id,
                  type: 'public-key' as const
                })),
                userVerification: 'preferred'
              }
            });
            secondFactor = {
              method: 'webauthn',
              assertionResponse: assertion as unknown as Record<string, unknown>
            };
          }
        } else {
          secondFactor = { method: 'passkey_bypass_initial_dev' };
        }

        const session = await apiClient.login(
          {
            email: input.email,
            authProof: authProofB64,
            secondFactor
          },
          input.secondFactorMethod === 'recovery_code'
        );

        await cryptoClient.unwrapSessionDek(session.encryptedDek, session.kekNonce);
        await loadVaultContents(session.accessToken, session.user, session);
      } catch (err) {
        await cryptoClient.zeroizeAndTerminate();
        const message = err instanceof Error ? err.message : 'Error al desbloquear la bóveda';
        setState((prev) => ({ ...prev, status: 'locked', lastError: message }));
        throw err;
      }
    },
    [loadVaultContents]
  );

  const registerAccount = React.useCallback(
    async (input: { email: string; masterPassword: string; recoveryCodes: string[] }) => {
      const init = await apiClient.registerInit(input.email);
      const prepared = await cryptoClient.prepareRegistration({
        email: input.email,
        masterPassword: input.masterPassword,
        userServerSaltB64: init.userServerSalt,
        authSaltB64: init.authSalt,
        recoveryKdfSaltB64: init.recoveryKdfSalt,
        recoveryAuthSaltB64: init.recoveryAuthSalt,
        kdfParams: init.kdfParams
      });

      const session = await apiClient.registerComplete({
        registrationToken: init.registrationToken,
        email: input.email,
        authProof: prepared.authProofB64,
        encryptedDek: prepared.encryptedDekB64,
        kekNonce: prepared.kekNonceB64,
        kdfParams: init.kdfParams,
        recoveryCodes: input.recoveryCodes,
        recoveryAuthProof: prepared.recoveryAuthProofB64,
        recoveryEncryptedDek: prepared.recoveryEncryptedDekB64,
        recoveryKekNonce: prepared.recoveryKekNonceB64,
        publicKeyX25519: prepared.publicKeyX25519B64,
        encryptedPrivateKeyX25519: prepared.encryptedPrivateKeyX25519B64,
        privateKeyNonce: prepared.privateKeyNonceB64
      });

      pendingSessionRef.current = session;
      return {
        secretKey: prepared.secretKey,
        recoveryMnemonic: prepared.recoveryMnemonic,
        recoveryKeyVersion: session.recoveryKeyVersion || 1
      };
    },
    []
  );

  const completeOnboardingSession = React.useCallback(async () => {
    const session = pendingSessionRef.current;
    if (!session) return;
    pendingSessionRef.current = null;
    await loadVaultContents(session.accessToken, session.user, session);
  }, [loadVaultContents]);

  const beginRecoveryByKey = React.useCallback(
    async (input: { email: string; recoveryMnemonic: string }) => {
      const init = await apiClient.recoveryInit(input.email);
      const { recoveryAuthProofB64 } = await cryptoClient.deriveRecoveryProof({
        email: input.email,
        recoveryMnemonic: input.recoveryMnemonic,
        recoveryKdfSaltB64: init.recoveryKdfSalt,
        recoveryAuthSaltB64: init.recoveryAuthSalt,
        kdfParams: init.kdfParams
      });
      return apiClient.recoveryVerify({
        email: input.email,
        recoveryAuthProof: recoveryAuthProofB64
      });
    },
    []
  );

  const finalizeRecoveryRotation = React.useCallback(
    async (input: {
      verifyCtx: RecoveryVerifyResponse;
      email: string;
      newMasterPassword: string;
      newRecoveryCodes: string[];
    }) => {
      const rotated = await cryptoClient.unwrapRecoveryAndPrepareRotation({
        email: input.email,
        recoveryEncryptedDekB64: input.verifyCtx.recoveryEncryptedDek,
        recoveryKekNonceB64: input.verifyCtx.recoveryKekNonce,
        currentRkVersion: input.verifyCtx.recoveryKeyVersion,
        newMasterPassword: input.newMasterPassword,
        newUserServerSaltB64: input.verifyCtx.newUserServerSalt,
        newAuthSaltB64: input.verifyCtx.newAuthSalt,
        newRecoveryKdfSaltB64: input.verifyCtx.newRecoveryKdfSalt,
        newRecoveryAuthSaltB64: input.verifyCtx.newRecoveryAuthSalt,
        kdfParams: input.verifyCtx.kdfParams
      });

      const pendingSessionCommit = async () => {
        const session = await apiClient.recoveryComplete({
          recoveryResetToken: input.verifyCtx.recoveryResetToken,
          email: input.email.trim(),
          expectedRecoveryKeyVersion: input.verifyCtx.recoveryKeyVersion,
          newAuthProof: rotated.newAuthProofB64,
          newEncryptedDek: rotated.newEncryptedDekB64,
          newKekNonce: rotated.newKekNonceB64,
          newRecoveryAuthProof: rotated.newRecoveryAuthProofB64,
          newRecoveryEncryptedDek: rotated.newRecoveryEncryptedDekB64,
          newRecoveryKekNonce: rotated.newRecoveryKekNonceB64,
          newRecoveryCodes: input.newRecoveryCodes
        });
        await loadVaultContents(session.accessToken, session.user, session);
      };

      return {
        newSecretKey: rotated.newSecretKey,
        newRecoveryMnemonic: rotated.newRecoveryMnemonic,
        nextRkVersion: rotated.nextRkVersion,
        pendingSessionCommit
      };
    },
    [loadVaultContents]
  );

  const initializeX25519Keys = React.useCallback(async () => {
    if (!state.accessToken) throw new Error('Bóveda bloqueada');
    const generated = await cryptoClient.generateAndWrapX25519ForActiveVault();
    const res = await apiClient.publishX25519Keys(state.accessToken, {
      publicKeyX25519: generated.publicKeyX25519B64,
      encryptedPrivateKeyX25519: generated.encryptedPrivateKeyX25519B64,
      privateKeyNonce: generated.privateKeyNonceB64
    });
    setState((prev) => ({
      ...prev,
      pubkeyFingerprintSas: res.pubkeyFingerprintSha256,
      hasX25519Keys: true
    }));
    return res.pubkeyFingerprintSha256;
  }, [state.accessToken]);

  const triggerPanicLock = React.useCallback(async () => {
    if (state.accessToken) {
      await apiClient.triggerPanicLock(state.accessToken, 'manual').catch(() => undefined);
    }
    await lockVault('Panic Lock activado: sesiones revocadas y llaves borradas de RAM.');
  }, [state.accessToken, lockVault]);

  const refreshVaultItems = React.useCallback(async () => {
    if (!state.accessToken || !state.user) return;
    await loadVaultContents(state.accessToken, state.user);
  }, [state.accessToken, state.user, loadVaultContents]);

  const createVaultSecret = React.useCallback(
    async (payload: DecryptedVaultSecretPayload) => {
      if (!state.accessToken || !state.user) throw new Error('Bóveda bloqueada');
      const itemId = crypto.randomUUID();
      const box = await cryptoClient.encryptVaultItem(JSON.stringify(payload), {
        userId: state.user.id,
        vaultId: state.user.vaultId,
        itemId,
        itemVersion: 1,
        schemaVersion: SCHEMA_VERSION
      });
      await apiClient.createVaultItem(state.accessToken, {
        id: itemId,
        vaultId: state.user.vaultId,
        itemType: payload.itemType,
        encryptedPayload: box.encryptedPayloadB64,
        nonce: box.nonceB64,
        schemaVersion: SCHEMA_VERSION
      });
      await refreshVaultItems();
      touchActivity();
    },
    [state.accessToken, state.user, refreshVaultItems, touchActivity]
  );

  const updateVaultSecret = React.useCallback(
    async (itemId: string, expectedVersion: number, payload: DecryptedVaultSecretPayload) => {
      if (!state.accessToken || !state.user) throw new Error('Bóveda bloqueada');
      const box = await cryptoClient.encryptVaultItem(JSON.stringify(payload), {
        userId: state.user.id,
        vaultId: state.user.vaultId,
        itemId,
        itemVersion: expectedVersion + 1,
        schemaVersion: SCHEMA_VERSION
      });
      await apiClient.updateVaultItem(state.accessToken, itemId, {
        itemType: payload.itemType,
        encryptedPayload: box.encryptedPayloadB64,
        nonce: box.nonceB64,
        expectedItemVersion: expectedVersion,
        schemaVersion: SCHEMA_VERSION
      });
      await refreshVaultItems();
      touchActivity();
    },
    [state.accessToken, state.user, refreshVaultItems, touchActivity]
  );

  const deleteVaultSecret = React.useCallback(
    async (itemId: string) => {
      if (!state.accessToken) throw new Error('Bóveda bloqueada');
      await apiClient.deleteVaultItem(state.accessToken, itemId);
      await refreshVaultItems();
      touchActivity();
    },
    [state.accessToken, refreshVaultItems, touchActivity]
  );

  const uploadEncryptedFile = React.useCallback(
    async (file: File, onProgress: (pct: number) => void) => {
      if (!state.accessToken) throw new Error('Bóveda bloqueada');
      onProgress(15);
      const buf = await file.arrayBuffer();
      const fileId = crypto.randomUUID();
      onProgress(40);
      const encrypted = await cryptoClient.encryptDocument(
        fileId,
        buf,
        JSON.stringify({
          filename: file.name,
          mimeType: file.type || 'application/octet-stream',
          plaintextBytes: file.size
        })
      );
      onProgress(75);
      await apiClient.uploadEncryptedDocumentDemoOrLive(state.accessToken, {
        fileId,
        ...encrypted
      });
      onProgress(100);
      await refreshVaultItems();
      touchActivity();
    },
    [state.accessToken, refreshVaultItems, touchActivity]
  );

  const downloadDecryptedFile = React.useCallback(
    async (doc: EncryptedDocumentDto) => {
      if (!state.accessToken) throw new Error('Bóveda bloqueada');
      const chunks = await apiClient.fetchEncryptedDocumentChunks(state.accessToken, doc);
      const result = await cryptoClient.decryptDocument({
        fileId: doc.id,
        encryptedFileKeyB64: doc.encryptedFileKey,
        fileKeyNonceB64: doc.fileKeyNonce,
        encryptedMetadataB64: doc.encryptedMetadata,
        metadataNonceB64: doc.metadataNonce,
        chunks
      });
      const meta = JSON.parse(result.metadataJson) as { filename: string; mimeType: string };
      touchActivity();
      return { filename: meta.filename, mimeType: meta.mimeType, bytes: result.fileBytes };
    },
    [state.accessToken, touchActivity]
  );

  const rotateVaultKeys = React.useCallback(
    async (newMasterPassword: string) => {
      if (!state.user) throw new Error('Bóveda bloqueada');
      const { formatted: newSecretKey } = await cryptoClient.generateSecretKey();
      const pre = await apiClient.prelogin(state.user.email);
      const rotated = await cryptoClient.rewrapDekWithNewSecrets({
        email: state.user.email,
        newMasterPassword,
        newSecretKey,
        userServerSaltB64: pre.userServerSalt,
        authSaltB64: pre.authSalt,
        kdfParams: pre.kdfParams
      });
      if (getApiMode() === 'demo') {
        apiClient.rotateDemoAuthSecret(
          newSecretKey,
          rotated.authProofB64,
          rotated.encryptedDekB64,
          rotated.kekNonceB64
        );
      }
      touchActivity();
      return { newSecretKey };
    },
    [state.user, touchActivity]
  );

  const setIdleMinutes = React.useCallback((minutes: 5 | 15) => {
    setState((prev) => ({
      ...prev,
      idleMinutes: minutes,
      secondsRemaining: minutes * 60
    }));
  }, []);

  React.useEffect(() => {
    if (getApiMode() === 'demo') {
      void ensureDemoVaultSeeded();
    }
  }, []);

  return (
    <VaultSessionContext.Provider
      value={{
        ...state,
        setIdleMinutes,
        unlockWithCredentials,
        registerAccount,
        completeOnboardingSession,
        beginRecoveryByKey,
        finalizeRecoveryRotation,
        initializeX25519Keys,
        lockVault,
        triggerPanicLock,
        refreshVaultItems,
        createVaultSecret,
        updateVaultSecret,
        deleteVaultSecret,
        uploadEncryptedFile,
        downloadDecryptedFile,
        rotateVaultKeys,
        touchActivity
      }}
    >
      {children}
    </VaultSessionContext.Provider>
  );
}

export function useVaultSession(): VaultSessionContextValue {
  const ctx = React.useContext(VaultSessionContext);
  if (!ctx) {
    throw new Error('useVaultSession must be used within VaultSessionProvider');
  }
  return ctx;
}
