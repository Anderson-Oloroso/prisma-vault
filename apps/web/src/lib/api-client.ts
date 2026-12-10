import type {
  ActiveSessionDto,
  AuditLogDto,
  AuthSessionResponse,
  ClaimTrustedGrantResponse,
  CreateTrustedGrantRequest,
  CreateVaultItemRequest,
  EncryptedDocumentDto,
  EncryptedVaultItemDto,
  LoginRequest,
  LookupTrustedContactResponse,
  PreloginResponse,
  PublishX25519KeysRequest,
  RecoveryCompleteRequest,
  RecoveryInitResponse,
  RecoveryVerifyResponse,
  RegisterCompleteRequest,
  RegisterInitResponse,
  TrustedGrantDto,
  UpdateVaultItemRequest
} from '@prisma-vault/shared';
import { KDF_DEFAULTS, SCHEMA_VERSION } from '@prisma-vault/shared';
import { cryptoClient } from './crypto-client';

export type ApiMode = 'demo' | 'live';

export function getApiMode(): ApiMode {
  return import.meta.env.VITE_API_MODE === 'live' ? 'live' : 'demo';
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:4000/api/v1';

// In-memory state for Demo mode (zero localStorage/sessionStorage secrets!)
interface DemoGrantRecord {
  grant: TrustedGrantDto;
  encryptedGrantDek: string | null;
  ephemeralPublicKey: string | null;
  grantNonce: string | null;
}

interface DemoStore {
  initialized: boolean;
  email: string;
  userId: string;
  vaultId: string;
  userServerSaltB64: string;
  authSaltB64: string;
  authProofB64: string;
  encryptedDekB64: string;
  kekNonceB64: string;
  recoveryKdfSaltB64: string;
  recoveryAuthSaltB64: string;
  recoveryAuthProofB64: string;
  recoveryEncryptedDekB64: string;
  recoveryKekNonceB64: string;
  recoveryKeyVersion: number;
  publicKeyX25519B64: string | null;
  encryptedPrivateKeyX25519B64: string | null;
  privateKeyNonceB64: string | null;
  pubkeyFingerprintSas: string | null;
  panicLocked: boolean;
  recoveryCodes: string[];
  webauthnKeys: Array<{
    id: string;
    credentialId: string;
    deviceLabel: string;
    lastUsedAt: string | null;
    revokedAt: string | null;
  }>;
  sessions: ActiveSessionDto[];
  items: EncryptedVaultItemDto[];
  documents: EncryptedDocumentDto[];
  documentChunks: Map<string, ArrayBuffer[]>;
  auditLogs: AuditLogDto[];
  trustedGrants: DemoGrantRecord[];
}

export const DEMO_ACCOUNT = {
  email: 'henrik@prisma-vault.local',
  masterPassword: 'PrismaVault-ZeroKnowledge-2026!',
  recoveryCode: '7K9M-2P4X-8Q3R-5W6N'
} as const;

let demoSecretKeyCache = '';
let demoRecoveryMnemonicCache = '';

function randomBase64(length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

const demoStore: DemoStore = {
  initialized: false,
  email: DEMO_ACCOUNT.email,
  userId: '11111111-1111-4111-8111-111111111111',
  vaultId: '22222222-2222-4222-8222-222222222222',
  userServerSaltB64: randomBase64(32),
  authSaltB64: randomBase64(32),
  authProofB64: '',
  encryptedDekB64: '',
  kekNonceB64: '',
  recoveryKdfSaltB64: randomBase64(32),
  recoveryAuthSaltB64: randomBase64(32),
  recoveryAuthProofB64: '',
  recoveryEncryptedDekB64: '',
  recoveryKekNonceB64: '',
  recoveryKeyVersion: 1,
  publicKeyX25519B64: null,
  encryptedPrivateKeyX25519B64: null,
  privateKeyNonceB64: null,
  pubkeyFingerprintSas: null,
  panicLocked: false,
  recoveryCodes: [
    DEMO_ACCOUNT.recoveryCode,
    '3B8V-6H2J-9C4D-1F7G',
    '4M2N-8P5Q-7R9S-2T6W',
    '9X3Y-4Z7A-2B5C-8D1E',
    '6F2G-3H8J-5K9M-4N7P',
    '2Q6R-9S3T-7V4W-1X8Y',
    '5Z1A-8B4C-3D7E-6F2G',
    '8H4J-2K6M-9N3P-5Q1R',
    '1S7T-4V9W-6X2Y-3Z8A',
    '4B9C-7D2E-1F5G-8H3J'
  ],
  webauthnKeys: [
    {
      id: 'key-1',
      credentialId: 'cred-yubikey-usb-daily',
      deviceLabel: 'YubiKey 5C NFC (Uso Diario)',
      lastUsedAt: new Date(Date.now() - 3_600_000).toISOString(),
      revokedAt: null
    },
    {
      id: 'key-2',
      credentialId: 'cred-yubikey-safe-backup',
      deviceLabel: 'YubiKey Respaldo (Caja Fuerte)',
      lastUsedAt: new Date(Date.now() - 86_400_000 * 14).toISOString(),
      revokedAt: null
    }
  ],
  sessions: [
    {
      id: 'sess-current',
      familyId: 'fam-1',
      ipAddress: '127.0.0.1',
      userAgentSummary: 'Navegador Limpio Actual (Sesión Activa)',
      expiresAt: new Date(Date.now() + 86_400_000 * 7).toISOString(),
      createdAt: new Date().toISOString(),
      isCurrent: true
    },
    {
      id: 'sess-phone-stolen',
      familyId: 'fam-2',
      ipAddress: '181.174.92.14',
      userAgentSummary: 'Pixel 9 Pro · Chrome Mobile (Dispositivo Extraviado)',
      expiresAt: new Date(Date.now() + 86_400_000 * 5).toISOString(),
      createdAt: new Date(Date.now() - 7_200_000).toISOString(),
      isCurrent: false
    }
  ],
  items: [],
  documents: [],
  documentChunks: new Map(),
  auditLogs: [
    {
      id: '101',
      eventType: 'LOGIN_SUCCESS',
      severity: 'INFO',
      outcome: 'SUCCESS',
      ipAddress: '181.174.92.14',
      userAgentSummary: 'Pixel 9 Pro · Chrome Mobile',
      metadataSafe: { method: 'webauthn' },
      createdAt: new Date(Date.now() - 7_200_000).toISOString()
    },
    {
      id: '100',
      eventType: 'USER_REGISTERED',
      severity: 'INFO',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: 'Desktop Chromium',
      metadataSafe: { dualSecret: true },
      createdAt: new Date(Date.now() - 86_400_000 * 15).toISOString()
    }
  ],
  trustedGrants: []
};

export async function ensureDemoVaultSeeded(): Promise<{
  secretKey: string;
  recoveryMnemonic: string;
}> {
  if (demoStore.initialized && demoSecretKeyCache) {
    return { secretKey: demoSecretKeyCache, recoveryMnemonic: demoRecoveryMnemonicCache };
  }

  const prep = await cryptoClient.prepareRegistration({
    email: DEMO_ACCOUNT.email,
    masterPassword: DEMO_ACCOUNT.masterPassword,
    userServerSaltB64: demoStore.userServerSaltB64,
    authSaltB64: demoStore.authSaltB64,
    recoveryKdfSaltB64: demoStore.recoveryKdfSaltB64,
    recoveryAuthSaltB64: demoStore.recoveryAuthSaltB64,
    kdfParams: { ...KDF_DEFAULTS }
  });

  demoSecretKeyCache = prep.secretKey;
  demoRecoveryMnemonicCache = prep.recoveryMnemonic;
  demoStore.authProofB64 = prep.authProofB64;
  demoStore.encryptedDekB64 = prep.encryptedDekB64;
  demoStore.kekNonceB64 = prep.kekNonceB64;
  demoStore.recoveryAuthProofB64 = prep.recoveryAuthProofB64;
  demoStore.recoveryEncryptedDekB64 = prep.recoveryEncryptedDekB64;
  demoStore.recoveryKekNonceB64 = prep.recoveryKekNonceB64;
  demoStore.recoveryKeyVersion = 1;
  demoStore.publicKeyX25519B64 = prep.publicKeyX25519B64;
  demoStore.encryptedPrivateKeyX25519B64 = prep.encryptedPrivateKeyX25519B64;
  demoStore.privateKeyNonceB64 = prep.privateKeyNonceB64;
  demoStore.pubkeyFingerprintSas = prep.pubkeyFingerprintSas;

  const seedPayloads = [
    {
      id: '33333333-3333-4333-8333-333333333301',
      itemType: 'credential' as const,
      payload: {
        itemType: 'credential',
        title: 'Banco Industrial · Banca en Línea',
        username: 'henrik.oloroso@proton.me',
        password: 'Br!92$kLm#48xQp@71vZ',
        url: 'https://www.bi.com.gt',
        totpSecret: 'JBSWY3DPEHPK3PXP',
        recoveryCodes: ['BI-9921-4410', 'BI-7743-1208'],
        notes: 'Llamar al +502 2411-6000 inmediatamente ante robo de teléfono para bloqueo de token móvil.',
        tags: ['Banca', 'Crítico']
      }
    },
    {
      id: '33333333-3333-4333-8333-333333333302',
      itemType: 'credential' as const,
      payload: {
        itemType: 'credential',
        title: 'GitHub · Anderson-Oloroso',
        username: 'Anderson-Oloroso',
        password: 'Gh#88!nRt45$wYz20*Km',
        url: 'https://github.com/login',
        totpSecret: 'NB2W45DFOIZA====',
        recoveryCodes: ['GH-44910-AB21', 'GH-88231-CD90', 'GH-11092-EF44'],
        notes: 'Protegido con 2 YubiKeys + códigos de recuperación guardados en Prisma Vault.',
        tags: ['Desarrollo', 'Git']
      }
    },
    {
      id: '33333333-3333-4333-8333-333333333303',
      itemType: 'totp' as const,
      payload: {
        itemType: 'totp',
        title: 'Cloudflare Zero Trust & DNS',
        issuer: 'Cloudflare',
        accountName: 'henrikog4@gmail.com',
        secret: 'MFRGGZDFMZTWQ2LK',
        periodSeconds: 30,
        digits: 6,
        recoveryCodes: ['CF-1092-8831-4420']
      }
    },
    {
      id: '33333333-3333-4333-8333-333333333304',
      itemType: 'ssh_key' as const,
      payload: {
        itemType: 'ssh_key',
        title: 'VPS Producción Dokploy (Ed25519)',
        fingerprint: 'SHA256:9xK4mN2pQ8rT5vW1yZ7aB3cD6eF0gH4jL2mN8pQ1rT4',
        publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPrismaVaultDemoEd25519Key01 henrik@prisma-vault',
        privateKey:
          '-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-ENCRYPTED-IN-BROWSER-ONLY-NOT-REAL-KEY\n-----END OPENSSH PRIVATE KEY-----',
        passphrase: 'dokploy-infra-passphrase-2026',
        notes: 'Acceso SSH solo por VPN WireGuard / Bastion.'
      }
    },
    {
      id: '33333333-3333-4333-8333-333333333305',
      itemType: 'secure_note' as const,
      payload: {
        itemType: 'secure_note',
        title: 'Protocolo de Emergencia: Qué Hacer Ante Robo',
        body: '1. Ejecutar Panic Lock y revocar sesiones en /emergency.\n2. Bloquear IMEI y suspender SIM con operador.\n3. Rotar contraseñas de Gmail, GitHub y Banca.\n4. Descargar nueva Hoja de Emergencia tras rotar Secret Key.',
        isEmergencyChecklist: true
      }
    }
  ];

  const now = new Date().toISOString();
  const encryptedItems: EncryptedVaultItemDto[] = [];
  for (const entry of seedPayloads) {
    const encrypted = await cryptoClient.encryptVaultItem(JSON.stringify(entry.payload), {
      userId: demoStore.userId,
      vaultId: demoStore.vaultId,
      itemId: entry.id,
      itemVersion: 1,
      schemaVersion: SCHEMA_VERSION
    });
    encryptedItems.push({
      id: entry.id,
      userId: demoStore.userId,
      vaultId: demoStore.vaultId,
      itemType: entry.itemType,
      encryptedPayload: encrypted.encryptedPayloadB64,
      nonce: encrypted.nonceB64,
      itemVersion: 1,
      schemaVersion: SCHEMA_VERSION,
      deletedAt: null,
      createdAt: now,
      updatedAt: now
    });
  }

  // Encrypt 1 sample legal document with real 1 MiB chunk AEAD
  const docId = '44444444-4444-4444-8444-444444444401';
  const sampleLegalText = new TextEncoder().encode(
    'PRISMA VAULT - DOCUMENTO LEGAL DEMO CIFRADO CON XCHACHA20-POLY1305\nTitular: Henrik Anderson Oloroso Garcia\nEste PDF/documento de muestra fue cifrado chunk-by-chunk en tu navegador.'
  );
  const sampleDoc = await cryptoClient.encryptDocument(
    docId,
    sampleLegalText.buffer,
    JSON.stringify({
      filename: 'Escritura_Constitutiva_Demo.txt',
      mimeType: 'text/plain',
      plaintextBytes: sampleLegalText.byteLength
    })
  );

  demoStore.documents = [
    {
      id: docId,
      userId: demoStore.userId,
      vaultItemId: null,
      objectKey: `vault/${demoStore.userId}/${docId}.enc`,
      encryptedFileKey: sampleDoc.encryptedFileKeyB64,
      fileKeyNonce: sampleDoc.fileKeyNonceB64,
      encryptedMetadata: sampleDoc.encryptedMetadataB64,
      metadataNonce: sampleDoc.metadataNonceB64,
      totalCiphertextBytes: sampleDoc.totalCiphertextBytes,
      chunkCount: sampleDoc.chunks.length,
      chunkSizeBytes: 1_048_576,
      status: 'ACTIVE',
      checksumSha256: sampleDoc.checksumSha256,
      createdAt: now,
      updatedAt: now
    }
  ];
  demoStore.documentChunks.set(docId, sampleDoc.chunks);

  // Zeroize worker right after seeding so user must genuinely unlock
  await cryptoClient.zeroizeAndTerminate();
  demoStore.items = encryptedItems;
  demoStore.initialized = true;

  return { secretKey: demoSecretKeyCache, recoveryMnemonic: demoRecoveryMnemonicCache };
}

const COLD_START_STATUSES = new Set([502, 503, 504]);

async function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    window.setTimeout(resolve, ms);
  });
}

async function liveFetch<T>(
  path: string,
  options: RequestInit & { accessToken?: string | null; retryColdStart?: boolean } = {}
): Promise<T> {
  const { accessToken, retryColdStart = false, ...fetchInit } = options;
  const headers = new Headers(fetchInit.headers);
  headers.set('Content-Type', 'application/json');
  if (accessToken) {
    headers.set('Authorization', `Bearer ${accessToken}`);
  }

  const maxAttempts = retryColdStart ? 2 : 1;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const res = await fetch(`${API_BASE}${path}`, {
        ...fetchInit,
        headers,
        credentials: 'include'
      });

      if (!res.ok) {
        if (attempt < maxAttempts && COLD_START_STATUSES.has(res.status)) {
          await waitMs(2500);
          continue;
        }
        const errBody = (await res.json().catch(() => null)) as { detail?: string } | null;
        if (errBody?.detail) {
          throw new Error(errBody.detail);
        }
        if (COLD_START_STATUSES.has(res.status)) {
          throw new Error(
            `El servidor API (${res.status}) está despertando o reiniciándose; espera ~30 segundos e inténtalo de nuevo.`
          );
        }
        throw new Error(`HTTP ${res.status}`);
      }

      if (res.status === 204) {
        return undefined as T;
      }
      return (await res.json()) as T;
    } catch (err) {
      const isNetworkWakeError = err instanceof TypeError;
      if (attempt < maxAttempts && isNetworkWakeError) {
        await waitMs(2500);
        continue;
      }
      if (isNetworkWakeError) {
        throw new Error(
          'No se pudo conectar con la API (puede estar despertando en Render o bloqueada por red/CORS). Espera 30 segundos y vuelve a intentarlo.'
        );
      }
      throw err;
    }
  }

  throw new Error('Error inesperado de comunicación con la API.');
}

export const apiClient = {
  async registerInit(email: string): Promise<RegisterInitResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/auth/register/init', {
        method: 'POST',
        body: JSON.stringify({ email }),
        retryColdStart: true
      });
    }
    demoStore.email = email.trim().toLowerCase();
    demoStore.userServerSaltB64 = randomBase64(32);
    demoStore.authSaltB64 = randomBase64(32);
    demoStore.recoveryKdfSaltB64 = randomBase64(32);
    demoStore.recoveryAuthSaltB64 = randomBase64(32);
    return {
      registrationToken: randomBase64(24),
      userServerSalt: demoStore.userServerSaltB64,
      authSalt: demoStore.authSaltB64,
      recoveryKdfSalt: demoStore.recoveryKdfSaltB64,
      recoveryAuthSalt: demoStore.recoveryAuthSaltB64,
      kdfParams: { ...KDF_DEFAULTS }
    };
  },

  async registerComplete(payload: RegisterCompleteRequest): Promise<AuthSessionResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/auth/register/complete', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
    }
    demoStore.email = payload.email.trim().toLowerCase();
    demoStore.authProofB64 = payload.authProof;
    demoStore.encryptedDekB64 = payload.encryptedDek;
    demoStore.kekNonceB64 = payload.kekNonce;
    demoStore.recoveryAuthProofB64 = payload.recoveryAuthProof ?? '';
    demoStore.recoveryEncryptedDekB64 = payload.recoveryEncryptedDek ?? '';
    demoStore.recoveryKekNonceB64 = payload.recoveryKekNonce ?? '';
    demoStore.recoveryKeyVersion = payload.recoveryAuthProof ? 1 : 0;
    demoStore.publicKeyX25519B64 = payload.publicKeyX25519 ?? null;
    demoStore.encryptedPrivateKeyX25519B64 = payload.encryptedPrivateKeyX25519 ?? null;
    demoStore.privateKeyNonceB64 = payload.privateKeyNonce ?? null;
    demoStore.recoveryCodes = [...payload.recoveryCodes];
    demoStore.items = [];
    demoStore.documents = [];
    demoStore.documentChunks.clear();
    demoStore.trustedGrants = [];
    demoStore.initialized = true;
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'USER_REGISTERED',
      severity: 'INFO',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { dualSecret: true },
      createdAt: new Date().toISOString()
    });
    return {
      accessToken: `demo-jwt-${randomBase64(16)}`,
      expiresInSeconds: 600,
      user: {
        id: demoStore.userId,
        email: demoStore.email,
        vaultId: demoStore.vaultId,
        panicLocked: false,
        activeWebauthnCount: demoStore.webauthnKeys.filter((k) => !k.revokedAt).length
      },
      encryptedDek: demoStore.encryptedDekB64,
      kekNonce: demoStore.kekNonceB64,
      kdfParams: { ...KDF_DEFAULTS },
      recoveryKeyVersion: demoStore.recoveryKeyVersion,
      publicKeyX25519: demoStore.publicKeyX25519B64,
      encryptedPrivateKeyX25519: demoStore.encryptedPrivateKeyX25519B64,
      privateKeyNonce: demoStore.privateKeyNonceB64
    };
  },

  async prelogin(email: string): Promise<PreloginResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/auth/prelogin', {
        method: 'POST',
        body: JSON.stringify({ email }),
        retryColdStart: true
      });
    }
    await ensureDemoVaultSeeded();
    if (email.trim().toLowerCase() !== demoStore.email) {
      throw new Error('Cuenta no encontrada en modo Demo (usa el botón de credenciales Demo o regístrate)');
    }
    return {
      userServerSalt: demoStore.userServerSaltB64,
      authSalt: demoStore.authSaltB64,
      kdfParams: { ...KDF_DEFAULTS },
      webauthnChallenge: 'demo-webauthn-challenge',
      allowedCredentialIds: demoStore.webauthnKeys
        .filter((k) => !k.revokedAt)
        .map((k) => k.credentialId),
      totpEnabled: true
    };
  },

  async login(payload: LoginRequest, recoveryMode: boolean = false): Promise<AuthSessionResponse> {
    if (getApiMode() === 'live') {
      return liveFetch(recoveryMode ? '/auth/login/recovery' : '/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
    }
    if (payload.authProof !== demoStore.authProofB64) {
      throw new Error('Contraseña Maestra o Secret Key incorrecta');
    }
    if (payload.secondFactor.method === 'recovery_code') {
      const idx = demoStore.recoveryCodes.indexOf(payload.secondFactor.code.trim().toUpperCase());
      if (idx === -1) {
        throw new Error('Código de recuperación inválido o ya utilizado');
      }
      demoStore.recoveryCodes.splice(idx, 1);
    }
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: recoveryMode ? 'RECOVERY_LOGIN_SUCCESS' : 'LOGIN_SUCCESS',
      severity: recoveryMode ? 'WARN' : 'INFO',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { method: payload.secondFactor.method },
      createdAt: new Date().toISOString()
    });
    return {
      accessToken: `demo-jwt-${randomBase64(16)}`,
      expiresInSeconds: 600,
      user: {
        id: demoStore.userId,
        email: demoStore.email,
        vaultId: demoStore.vaultId,
        panicLocked: demoStore.panicLocked,
        activeWebauthnCount: demoStore.webauthnKeys.filter((k) => !k.revokedAt).length
      },
      encryptedDek: demoStore.encryptedDekB64,
      kekNonce: demoStore.kekNonceB64,
      kdfParams: { ...KDF_DEFAULTS },
      recoveryKeyVersion: demoStore.recoveryKeyVersion,
      publicKeyX25519: demoStore.publicKeyX25519B64,
      encryptedPrivateKeyX25519: demoStore.encryptedPrivateKeyX25519B64,
      privateKeyNonce: demoStore.privateKeyNonceB64
    };
  },

  async listVaultItems(accessToken: string): Promise<EncryptedVaultItemDto[]> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ items: EncryptedVaultItemDto[] }>('/vault/items', {
        accessToken
      });
      return data.items;
    }
    return demoStore.items.filter((i) => !i.deletedAt);
  },

  async createVaultItem(
    accessToken: string,
    payload: CreateVaultItemRequest
  ): Promise<EncryptedVaultItemDto> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ item: EncryptedVaultItemDto }>('/vault/items', {
        method: 'POST',
        accessToken,
        body: JSON.stringify(payload)
      });
      return data.item;
    }
    const now = new Date().toISOString();
    const created: EncryptedVaultItemDto = {
      id: payload.id ?? crypto.randomUUID(),
      userId: demoStore.userId,
      vaultId: payload.vaultId,
      itemType: payload.itemType,
      encryptedPayload: payload.encryptedPayload,
      nonce: payload.nonce,
      itemVersion: 1,
      schemaVersion: payload.schemaVersion,
      deletedAt: null,
      createdAt: now,
      updatedAt: now
    };
    demoStore.items.unshift(created);
    return created;
  },

  async updateVaultItem(
    accessToken: string,
    id: string,
    payload: UpdateVaultItemRequest
  ): Promise<EncryptedVaultItemDto> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ item: EncryptedVaultItemDto }>(`/vault/items/${id}`, {
        method: 'PUT',
        accessToken,
        body: JSON.stringify(payload)
      });
      return data.item;
    }
    const idx = demoStore.items.findIndex((i) => i.id === id);
    if (idx === -1) throw new Error('Ítem no encontrado');
    const current = demoStore.items[idx]!;
    if (current.itemVersion !== payload.expectedItemVersion) {
      throw new Error('Conflicto de versión (409): recarga el ítem antes de guardar');
    }
    const updated: EncryptedVaultItemDto = {
      ...current,
      itemType: payload.itemType ?? current.itemType,
      encryptedPayload: payload.encryptedPayload,
      nonce: payload.nonce,
      itemVersion: current.itemVersion + 1,
      updatedAt: new Date().toISOString()
    };
    demoStore.items[idx] = updated;
    return updated;
  },

  async deleteVaultItem(accessToken: string, id: string): Promise<void> {
    if (getApiMode() === 'live') {
      await liveFetch(`/vault/items/${id}`, { method: 'DELETE', accessToken });
      return;
    }
    demoStore.items = demoStore.items.filter((i) => i.id !== id);
  },

  async listDocuments(accessToken: string): Promise<EncryptedDocumentDto[]> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ documents: EncryptedDocumentDto[] }>('/documents', {
        accessToken
      });
      return data.documents;
    }
    return demoStore.documents.filter((d) => d.status === 'ACTIVE');
  },

  async uploadEncryptedDocumentDemoOrLive(
    accessToken: string,
    input: {
      fileId: string;
      encryptedFileKeyB64: string;
      fileKeyNonceB64: string;
      encryptedMetadataB64: string;
      metadataNonceB64: string;
      totalCiphertextBytes: number;
      checksumSha256: string;
      chunks: ArrayBuffer[];
    }
  ): Promise<EncryptedDocumentDto> {
    if (getApiMode() === 'live') {
      const initRes = await liveFetch<{
        fileId: string;
        uploadId: string;
        presignedUrls: Array<{ partNumber: number; url: string }>;
      }>('/documents/init-upload', {
        method: 'POST',
        accessToken,
        body: JSON.stringify({
          id: input.fileId,
          totalCiphertextBytes: input.totalCiphertextBytes,
          chunkCount: input.chunks.length,
          chunkSizeBytes: 1_048_576,
          encryptedFileKey: input.encryptedFileKeyB64,
          fileKeyNonce: input.fileKeyNonceB64,
          encryptedMetadata: input.encryptedMetadataB64,
          metadataNonce: input.metadataNonceB64
        })
      });

      const etags: Array<{ partNumber: number; etag: string }> = [];
      for (let i = 0; i < initRes.presignedUrls.length; i += 1) {
        const part = initRes.presignedUrls[i]!;
        const chunkBuf = input.chunks[i]!;
        const putRes = await fetch(part.url, { method: 'PUT', body: chunkBuf });
        if (!putRes.ok) throw new Error(`Error subiendo chunk ${part.partNumber}`);
        etags.push({
          partNumber: part.partNumber,
          etag: putRes.headers.get('etag') ?? `"part-${part.partNumber}"`
        });
      }

      const done = await liveFetch<{ document: EncryptedDocumentDto }>(
        `/documents/${initRes.fileId}/complete?uploadId=${encodeURIComponent(initRes.uploadId)}`,
        {
          method: 'POST',
          accessToken,
          body: JSON.stringify({ checksumSha256: input.checksumSha256, etags })
        }
      );
      return done.document;
    }

    const now = new Date().toISOString();
    const doc: EncryptedDocumentDto = {
      id: input.fileId,
      userId: demoStore.userId,
      vaultItemId: null,
      objectKey: `vault/${demoStore.userId}/${input.fileId}.enc`,
      encryptedFileKey: input.encryptedFileKeyB64,
      fileKeyNonce: input.fileKeyNonceB64,
      encryptedMetadata: input.encryptedMetadataB64,
      metadataNonce: input.metadataNonceB64,
      totalCiphertextBytes: input.totalCiphertextBytes,
      chunkCount: input.chunks.length,
      chunkSizeBytes: 1_048_576,
      status: 'ACTIVE',
      checksumSha256: input.checksumSha256,
      createdAt: now,
      updatedAt: now
    };
    demoStore.documents.unshift(doc);
    demoStore.documentChunks.set(input.fileId, input.chunks);
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'DOCUMENT_UPLOAD_COMPLETED',
      severity: 'INFO',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { chunkCount: input.chunks.length },
      createdAt: now
    });
    return doc;
  },

  async fetchEncryptedDocumentChunks(
    accessToken: string,
    doc: EncryptedDocumentDto
  ): Promise<ArrayBuffer[]> {
    if (getApiMode() === 'live') {
      const res = await liveFetch<{ downloadUrl: string }>(`/documents/${doc.id}/download`, {
        accessToken
      });
      const blobRes = await fetch(res.downloadUrl);
      if (!blobRes.ok) throw new Error('Error descargando documento cifrado');
      const full = await blobRes.arrayBuffer();
      const stride = doc.chunkSizeBytes + 40;
      const out: ArrayBuffer[] = [];
      for (let off = 0; off < full.byteLength; off += stride) {
        out.push(full.slice(off, Math.min(off + stride, full.byteLength)));
      }
      return out;
    }
    return demoStore.documentChunks.get(doc.id) ?? [];
  },

  async listSessions(accessToken: string): Promise<ActiveSessionDto[]> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ sessions: ActiveSessionDto[] }>('/emergency/sessions', {
        accessToken
      });
      return data.sessions;
    }
    return [...demoStore.sessions];
  },

  async listAuditLogs(accessToken: string): Promise<AuditLogDto[]> {
    if (getApiMode() === 'live') {
      const data = await liveFetch<{ logs: AuditLogDto[] }>('/emergency/audit-logs', {
        accessToken
      });
      return data.logs;
    }
    return [...demoStore.auditLogs];
  },

  getDemoWebauthnKeys() {
    return demoStore.webauthnKeys.filter((k) => !k.revokedAt);
  },

  registerDemoWebauthnKey(deviceLabel: string): Promise<void> {
    demoStore.webauthnKeys.push({
      id: `key-${Date.now()}`,
      credentialId: `cred-${randomBase64(8)}`,
      deviceLabel,
      lastUsedAt: null,
      revokedAt: null
    });
    return Promise.resolve();
  },

  async revokeDeviceAndSessions(
    accessToken: string,
    credentialId?: string,
    revokeAllSessions: boolean = true
  ): Promise<{ revokedCredentials: number; revokedSessions: number }> {
    if (getApiMode() === 'live') {
      return liveFetch('/emergency/revoke-device', {
        method: 'POST',
        accessToken,
        body: JSON.stringify({ credentialId, revokeAllSessions })
      });
    }
    let revokedCreds = 0;
    if (credentialId) {
      const found = demoStore.webauthnKeys.find((k) => k.credentialId === credentialId && !k.revokedAt);
      if (found) {
        found.revokedAt = new Date().toISOString();
        revokedCreds = 1;
      }
    }
    const prevCount = demoStore.sessions.length;
    if (revokeAllSessions) {
      demoStore.sessions = demoStore.sessions.filter((s) => s.isCurrent);
    }
    const revokedSess = prevCount - demoStore.sessions.length;
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'EMERGENCY_DEVICE_REVOKED',
      severity: 'CRITICAL',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { credentialRevoked: Boolean(credentialId), revokedSessions: revokedSess },
      createdAt: new Date().toISOString()
    });
    return { revokedCredentials: revokedCreds, revokedSessions: revokedSess };
  },

  async triggerPanicLock(accessToken: string, reason: string = 'stolen_phone') {
    if (getApiMode() === 'live') {
      await liveFetch('/emergency/panic-lock', {
        method: 'POST',
        accessToken,
        body: JSON.stringify({ reason })
      });
      return;
    }
    demoStore.panicLocked = true;
    demoStore.sessions = [];
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'PANIC_LOCK_ACTIVATED',
      severity: 'CRITICAL',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { reason },
      createdAt: new Date().toISOString()
    });
  },

  rotateDemoAuthSecret(newSecretKey: string, authProofB64: string, encryptedDekB64: string, kekNonceB64: string) {
    demoSecretKeyCache = newSecretKey;
    demoStore.authProofB64 = authProofB64;
    demoStore.encryptedDekB64 = encryptedDekB64;
    demoStore.kekNonceB64 = kekNonceB64;
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'KEK_ROTATED_IN_O1',
      severity: 'WARN',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { rewrappedDekOnly: true },
      createdAt: new Date().toISOString()
    });
  },

  getRemainingDemoRecoveryCodesCount(): number {
    return demoStore.recoveryCodes.length;
  },

  rotateDemoRecoveryCodes(newCodes: string[]): void {
    demoStore.recoveryCodes = [...newCodes];
  },

  async recoveryInit(email: string): Promise<RecoveryInitResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/recovery/init', { method: 'POST', body: JSON.stringify({ email }) });
    }
    await ensureDemoVaultSeeded();
    if (email.trim().toLowerCase() !== demoStore.email) {
      throw new Error('Cuenta no encontrada en modo Demo');
    }
    return {
      recoveryKdfSalt: demoStore.recoveryKdfSaltB64,
      recoveryAuthSalt: demoStore.recoveryAuthSaltB64,
      kdfParams: { ...KDF_DEFAULTS },
      recoveryKeyVersion: demoStore.recoveryKeyVersion
    };
  },

  async recoveryVerify(payload: {
    email: string;
    recoveryAuthProof: string;
  }): Promise<RecoveryVerifyResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/recovery/verify', { method: 'POST', body: JSON.stringify(payload) });
    }
    if (
      payload.email.trim().toLowerCase() !== demoStore.email ||
      payload.recoveryAuthProof !== demoStore.recoveryAuthProofB64
    ) {
      throw new Error('Recovery Key incorrecta');
    }
    const newUserServerSalt = randomBase64(32);
    const newAuthSalt = randomBase64(32);
    const newRecoveryKdfSalt = randomBase64(32);
    const newRecoveryAuthSalt = randomBase64(32);
    demoStore.userServerSaltB64 = newUserServerSalt;
    demoStore.authSaltB64 = newAuthSalt;
    demoStore.recoveryKdfSaltB64 = newRecoveryKdfSalt;
    demoStore.recoveryAuthSaltB64 = newRecoveryAuthSalt;
    return {
      recoveryResetToken: randomBase64(32),
      recoveryEncryptedDek: demoStore.recoveryEncryptedDekB64,
      recoveryKekNonce: demoStore.recoveryKekNonceB64,
      recoveryKeyVersion: demoStore.recoveryKeyVersion,
      newUserServerSalt,
      newAuthSalt,
      newRecoveryKdfSalt,
      newRecoveryAuthSalt,
      kdfParams: { ...KDF_DEFAULTS }
    };
  },

  async recoveryComplete(payload: RecoveryCompleteRequest): Promise<AuthSessionResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/recovery/complete', { method: 'POST', body: JSON.stringify(payload) });
    }
    demoStore.authProofB64 = payload.newAuthProof;
    demoStore.encryptedDekB64 = payload.newEncryptedDek;
    demoStore.kekNonceB64 = payload.newKekNonce;
    demoStore.recoveryAuthProofB64 = payload.newRecoveryAuthProof;
    demoStore.recoveryEncryptedDekB64 = payload.newRecoveryEncryptedDek;
    demoStore.recoveryKekNonceB64 = payload.newRecoveryKekNonce;
    demoStore.recoveryKeyVersion += 1;
    if (payload.newRecoveryCodes) {
      demoStore.recoveryCodes = [...payload.newRecoveryCodes];
    }
    demoStore.panicLocked = false;
    demoStore.auditLogs.unshift({
      id: String(Date.now()),
      eventType: 'RECOVERY_KEY_USED_AND_ROTATED',
      severity: 'CRITICAL',
      outcome: 'SUCCESS',
      ipAddress: '127.0.0.1',
      userAgentSummary: navigator.userAgent.slice(0, 60),
      metadataSafe: { newRkVersion: demoStore.recoveryKeyVersion },
      createdAt: new Date().toISOString()
    });
    return {
      accessToken: `demo-jwt-${randomBase64(16)}`,
      expiresInSeconds: 600,
      user: {
        id: demoStore.userId,
        email: demoStore.email,
        vaultId: demoStore.vaultId,
        panicLocked: false,
        activeWebauthnCount: demoStore.webauthnKeys.filter((k) => !k.revokedAt).length
      },
      encryptedDek: demoStore.encryptedDekB64,
      kekNonce: demoStore.kekNonceB64,
      kdfParams: { ...KDF_DEFAULTS },
      recoveryKeyVersion: demoStore.recoveryKeyVersion,
      publicKeyX25519: demoStore.publicKeyX25519B64,
      encryptedPrivateKeyX25519: demoStore.encryptedPrivateKeyX25519B64,
      privateKeyNonce: demoStore.privateKeyNonceB64
    };
  },

  async publishX25519Keys(
    accessToken: string,
    payload: PublishX25519KeysRequest
  ): Promise<{ pubkeyFingerprintSha256: string }> {
    if (getApiMode() === 'live') {
      return liveFetch('/emergency-access/keys', {
        method: 'POST',
        accessToken,
        body: JSON.stringify(payload)
      });
    }
    demoStore.publicKeyX25519B64 = payload.publicKeyX25519;
    demoStore.encryptedPrivateKeyX25519B64 = payload.encryptedPrivateKeyX25519;
    demoStore.privateKeyNonceB64 = payload.privateKeyNonce;
    return { pubkeyFingerprintSha256: demoStore.pubkeyFingerprintSas ?? 'DEMO-SAS-KEY' };
  },

  async lookupTrustedContact(
    accessToken: string,
    email: string
  ): Promise<LookupTrustedContactResponse> {
    if (getApiMode() === 'live') {
      return liveFetch('/emergency-access/lookup-contact', {
        method: 'POST',
        accessToken,
        body: JSON.stringify({ email })
      });
    }
    return {
      userId: '99999999-9999-4999-8999-999999999999',
      email: email.trim().toLowerCase(),
      publicKeyX25519: demoStore.publicKeyX25519B64 ?? randomBase64(32),
      pubkeyFingerprintSha256: demoStore.pubkeyFingerprintSas ?? 'AAAA-BBBB-CCCC-DDDD-1111-2222-3333-4444'
    };
  },

  async listEmergencyGrants(
    accessToken: string
  ): Promise<{ asOwner: TrustedGrantDto[]; asContact: TrustedGrantDto[] }> {
    if (getApiMode() === 'live') {
      return liveFetch('/emergency-access/grants', { accessToken });
    }
    return {
      asOwner: demoStore.trustedGrants.map((g) => g.grant),
      asContact: []
    };
  },

  async createEmergencyGrant(
    accessToken: string,
    payload: CreateTrustedGrantRequest
  ): Promise<{ grant: TrustedGrantDto }> {
    if (getApiMode() === 'live') {
      return liveFetch('/emergency-access/grants', {
        method: 'POST',
        accessToken,
        body: JSON.stringify(payload)
      });
    }
    const grant: TrustedGrantDto = {
      id: crypto.randomUUID(),
      ownerUserId: demoStore.userId,
      ownerEmail: demoStore.email,
      contactUserId: '99999999-9999-4999-8999-999999999999',
      contactEmailSnapshot: payload.contactEmail.trim().toLowerCase(),
      pubkeyFingerprintSha256: payload.pubkeyFingerprintSha256,
      waitPeriodHours: payload.waitPeriodHours,
      status: 'ACTIVE',
      requestedAt: null,
      unlockAt: null,
      resolvedAt: null,
      createdAt: new Date().toISOString()
    };
    demoStore.trustedGrants.unshift({
      grant,
      encryptedGrantDek: payload.encryptedGrantDek,
      ephemeralPublicKey: payload.ephemeralPublicKey,
      grantNonce: payload.grantNonce
    });
    return { grant };
  },

  async requestEmergencyAccess(
    accessToken: string,
    grantId: string
  ): Promise<{ grant: TrustedGrantDto }> {
    if (getApiMode() === 'live') {
      return liveFetch(`/emergency-access/grants/${grantId}/request`, {
        method: 'POST',
        accessToken
      });
    }
    const found = demoStore.trustedGrants.find((g) => g.grant.id === grantId);
    if (!found) throw new Error('Grant no encontrado');
    found.grant.status = 'WAITING';
    found.grant.requestedAt = new Date().toISOString();
    found.grant.unlockAt = new Date(
      Date.now() + found.grant.waitPeriodHours * 3_600_000
    ).toISOString();
    return { grant: found.grant };
  },

  async rejectEmergencyAccess(
    accessToken: string,
    grantId: string
  ): Promise<{ grant: TrustedGrantDto }> {
    if (getApiMode() === 'live') {
      return liveFetch(`/emergency-access/grants/${grantId}/reject`, {
        method: 'POST',
        accessToken
      });
    }
    const found = demoStore.trustedGrants.find((g) => g.grant.id === grantId);
    if (!found) throw new Error('Grant no encontrado');
    found.grant.status = found.grant.status === 'WAITING' ? 'REJECTED' : 'REVOKED';
    found.grant.resolvedAt = new Date().toISOString();
    found.encryptedGrantDek = null;
    found.ephemeralPublicKey = null;
    found.grantNonce = null;
    return { grant: found.grant };
  },

  async claimEmergencyAccess(
    accessToken: string,
    grantId: string
  ): Promise<ClaimTrustedGrantResponse> {
    if (getApiMode() === 'live') {
      return liveFetch(`/emergency-access/grants/${grantId}/claim`, { accessToken });
    }
    throw new Error('La reclamación requiere modo Live entre dos cuentas reales');
  }
};
