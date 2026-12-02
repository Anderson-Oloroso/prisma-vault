# Prisma Vault (`prisma-vault`) — Arquitectura Técnica y Modelo de Datos

> **Estándar:** Metodología `Anderson-Oloroso` (*Data & Spec First*, Monorepo pnpm 10, ESM estricto, capas desacopladas)  
> **Runtime:** Node.js 22 LTS (ESM) + React 19 + PostgreSQL 17 + Redis 7 + MinIO / Cloudflare R2

---

## 1. Arquitectura General Zero-Knowledge

La arquitectura de Prisma Vault impone una frontera criptográfica estricta entre el **Plano de Confianza del Cliente** (navegador + Web Worker aislado) y el **Plano No Confiable de Infraestructura** (API Express, PostgreSQL, Redis, MinIO/R2). El servidor actúa únicamente como verificador de `AuthProof` re-hasheada (`auth_verifier_hash`), guardián de sesión/2FA y almacén autenticado de *ciphertexts*.

```mermaid
flowchart TD
    U["Usuario (Navegador Limpio)"] --> UI["React 19 + Vite 6 + shadcn/ui (RAM Volatil)"]
    UI -->|"postMessage sin bloqueo UI"| WW["Web Worker Aislado (crypto.worker.ts)"]
    WW -->|"Ejecuta primitivas puras"| PC["packages/crypto (Argon2id + HKDF + XChaCha20-Poly1305)"]
    WW -->|"Deriva AuthProof + KEK y desenvuelve Vault DEK"| UI

    UI -->|"HTTPS TLS 1.3 + Access JWT (EdDSA) + Cookie Refresh"| CF["Cloudflare DNS/WAF + Traefik Reverse Proxy"]
    CF --> API["apps/api (Node.js 22 ESM + Express 5)"]

    subgraph BackendLayers["Capas Backend apps/api"]
        R["routes/ (auth, vault, documents, emergency, health)"] --> MW["middleware/ (jwt, csrf-origin, rate-limit, zod, error)"]
        MW --> C["controllers/ (Orquestacion HTTP y DTOs)"]
        C --> S["services/ (auth, webauthn, vault, blob, emergency)"]
        S --> REPO["repositories/ (Prisma ORM + Redis Client)"]
    end

    API --> R
    REPO -->|"Ciphertexts, hashes Argon2id, RLS"| PG["PostgreSQL 17 (DB Relacional)"]
    REPO -->|"Refresh Token Families y Rate Limiting"| RD["Redis 7 (Cache y Sesiones)"]
    S -->|"Genera URLs Prefirmadas S3"| OBJ["MinIO (Local) / Cloudflare R2 (Produccion)"]
    UI -->|"Upload/Download Streaming Chunks 1 MiB Cifrados"| OBJ
```

### Frontera Crítica de Paquetes
- `packages/crypto`: Solo puede ser importado por `apps/web` (idealmente solo dentro de `apps/web/src/workers/crypto.worker.ts` y pruebas unitarias/KAT). Una regla ESLint (`no-restricted-imports`) bloquea cualquier importación de `@prisma-vault/crypto` dentro de `apps/api`.
- `packages/shared`: Contiene esquemas **Zod**, contratos de DTO *ciphertext-only*, códigos de error tipados y constantes de protocolo compartidas entre cliente y servidor.

---

## 2. Flujos Criptográficos y de Red (Diagramas de Secuencia)

### 2.1 Registro Dual-Secret y Derivación KDF en Cliente

```mermaid
sequenceDiagram
    autonumber
    actor User as Usuario
    participant Web as React UI (apps/web)
    participant Worker as Web Worker (crypto.worker.ts)
    participant API as Express API (apps/api)
    participant DB as PostgreSQL 17

    User->>Web: Ingresa Email + Master Password (>= 16 chars)
    Web->>API: POST /api/v1/auth/register/init (normalized_email)
    API-->>Web: Retorna user_server_salt (256-bit), auth_salt (256-bit) y challenge
    Web->>Worker: Solicita generar Secret Key + KDF + Vault DEK
    Worker->>Worker: Genera SK (128-bit Base32 Crockford PV1-XXXXXXX-...)
    Worker->>Worker: salt = SHA-256(email || user_server_salt || SK)
    Worker->>Worker: MasterKey = Argon2id(MP, salt, 64 MiB, t=3, p=1)
    Worker->>Worker: HKDF-SHA-256(MasterKey) -> AuthKey + KEK
    Worker->>Worker: AuthProof = Argon2id(AuthKey, auth_salt)
    Worker->>Worker: Genera Vault DEK (256-bit) y la envuelve con KEK (XChaCha20-Poly1305)
    Worker->>Worker: Genera 10 codigos de recuperacion offline + zeroize(MasterKey, AuthKey, KEK)
    Worker-->>Web: Retorna AuthProof, encrypted_dek, kek_nonce, recovery_codes, SK
    Web->>Web: Genera Emergency Kit PDF en memoria (SK + 10 codigos)
    Web->>API: POST /api/v1/auth/register/complete (email, AuthProof, encrypted_dek, kek_nonce, recovery_codes)
    API->>API: Re-hashea AuthProof y recovery_codes con @node-rs/argon2
    API->>DB: Inserta user, encrypted_dek, recovery_codes y audit_log
    API-->>Web: 201 Created + Access JWT (EdDSA) + Cookie Refresh HttpOnly
```

### 2.2 Desbloqueo y Sincronización Cifrada de Ítems (`vault_items`)

```mermaid
sequenceDiagram
    autonumber
    actor User as Usuario
    participant Web as React UI (Navegador Limpio)
    participant Worker as Web Worker (crypto.worker.ts)
    participant API as Express API (apps/api)
    participant Redis as Redis 7
    participant DB as PostgreSQL 17

    User->>Web: Ingresa Email + Master Password + Secret Key
    Web->>API: POST /api/v1/auth/prelogin (email)
    API->>DB: Consulta user_server_salt, auth_salt, kdf_params y credenciales WebAuthn
    API-->>Web: user_server_salt + auth_salt + kdf_params + webauthn_challenge
    Web->>Worker: Deriva MasterKey (Argon2id) -> AuthKey -> AuthProof + KEK
    User->>Web: Firma challenge con Llave FIDO2/WebAuthn
    Web->>API: POST /api/v1/auth/login (email, AuthProof, webauthn_assertion)
    API->>DB: Verifica AuthProof (@node-rs/argon2 vs auth_verifier_hash) y credencial FIDO2
    API->>Redis: Crea familia de Refresh Token + TTL
    API-->>Web: Access JWT (10m) + Refresh Cookie + encrypted_dek + kek_nonce
    Web->>Worker: Desenvuelve Vault DEK con KEK y zeroize(KEK, AuthKey)
    Web->>API: GET /api/v1/vault/items (Authorization Bearer JWT)
    API->>DB: SELECT ciphertexts WHERE user_id = sub AND deleted_at IS NULL
    API-->>Web: Lista de items cifrados (nonce, ciphertext, item_version, schema_version)
    Web->>Worker: Descifra items con Vault DEK + AAD (user_id||vault_id||item_id||version||schema)
    Worker-->>Web: Items en claro solo en memoria React
```

### 2.3 Streaming Cifrado de Documentos Legales (Chunks 1 MiB hacia MinIO/R2)

```mermaid
sequenceDiagram
    autonumber
    actor User as Usuario
    participant Web as React UI
    participant Worker as Web Worker (crypto.worker.ts)
    participant API as Express API (apps/api)
    participant S3 as MinIO / Cloudflare R2
    participant DB as PostgreSQL 17

    User->>Web: Selecciona PDF/Escaneo (<= 50 MB)
    Web->>API: POST /api/v1/documents/init-upload (size_bytes, chunk_count)
    API->>DB: Crea registro pendiente en encrypted_documents (status=UPLOADING)
    API->>S3: Solicita UploadId y URLs prefirmadas por parte
    API-->>Web: file_id + presigned_urls[]
    Web->>Worker: Inicia cifrado de archivo con FileKey aleatoria (256-bit)
    Worker->>Worker: Envuelve FileKey y metadatos reales con Vault DEK
    loop Para cada chunk_index de 0 a N-1 (1 MiB)
        Web->>Worker: Envia chunk binario
        Worker->>Worker: Cifra con XChaCha20-Poly1305 (FileKey, AAD=file_id||chunk_index||is_final)
        Worker-->>Web: Chunk cifrado (nonce + ciphertext + tag)
        Web->>S3: PUT chunk cifrado directo a URL prefirmada
    end
    Worker->>Worker: zeroize(FileKey)
    Web->>API: POST /api/v1/documents/:id/complete (encrypted_file_key, encrypted_metadata, etags)
    API->>S3: CompleteMultipartUpload
    API->>DB: Actualiza encrypted_documents (status=ACTIVE) + audit_log
    API-->>Web: 200 OK Documento almacenado
```

### 2.4 Protocolo de Emergencia por Robo de Teléfono o Laptop

```mermaid
sequenceDiagram
    autonumber
    actor User as Propietario (Equipo Confiable)
    participant Web as React UI (Navegador Limpio)
    participant API as Express API (apps/api)
    participant Redis as Redis 7
    participant DB as PostgreSQL 17

    User->>Web: Abre Prisma Vault desde navegador limpio
    User->>Web: Ingresa Email + MP + SK (Hoja de Emergencia)
    User->>Web: Selecciona contingencia (Codigo Offline o 2da Llave WebAuthn)
    Web->>API: POST /api/v1/auth/login/recovery (email, AuthProof, recovery_code)
    API->>DB: Verifica AuthProof y hash Argon2id del recovery_code
    API->>DB: Marca recovery_code.used_at = NOW() (un solo uso)
    API-->>Web: Access JWT temporal + encrypted_dek + kek_nonce + acceso a /emergency
    User->>Web: Activa Panic Lock y revoca dispositivo robado
    Web->>API: POST /api/v1/emergency/revoke-device (credential_id, revoke_all_sessions=true)
    API->>Redis: Elimina todas las familias de Refresh Token del usuario
    API->>DB: Marca sessions.revoked_at = NOW() y webauthn_credentials.revoked_at = NOW()
    API->>DB: Inserta evento CRITICAL en audit_logs (inmutable)
    API-->>Web: 200 OK Sesiones y credencial robada revocadas globalmente
```

---

## 3. Árbol de Directorios Exacto (Monorepo pnpm 10)

```text
prisma-vault/
├── .github/workflows/          # ci.yml (lint, typecheck, vitest, KATs, playwright, gitleaks, pnpm audit)
├── apps/
│   ├── web/                    # React 19 + Vite 6 + TypeScript 5.7 + Tailwind CSS v4 + shadcn/ui
│   │   ├── src/
│   │   │   ├── app/            # Router, providers (TanStack Query, Theme light/dark, VaultSession)
│   │   │   ├── features/       # auth/, vault/, documents/, emergency/, settings/
│   │   │   ├── workers/        # crypto.worker.ts (Web Worker aislado para Argon2id/XChaCha20/DEK)
│   │   │   ├── components/ui/  # Componentes shadcn/ui accesibles (WCAG AA)
│   │   │   └── lib/            # api-client.ts, emergency-kit-pdf.ts, zeroize.ts
│   │   └── Dockerfile
│   └── api/                    # Node.js 22 LTS (ESM) + Express 5 + TypeScript 5.7
│       ├── prisma/             # schema.prisma + migrations/
│       ├── src/
│       │   ├── config/         # env.ts (validación estricta Zod), logger.ts (Pino redactado)
│       │   ├── routes/         # auth.routes.ts, vault.routes.ts, documents.routes.ts, emergency.routes.ts, health.routes.ts
│       │   ├── controllers/    # Orquestación HTTP y DTOs
│       │   ├── services/       # auth.service.ts, webauthn.service.ts, vault.service.ts, blob.service.ts, emergency.service.ts
│       │   ├── repositories/   # Acceso Prisma/PostgreSQL y Redis
│       │   ├── middleware/     # auth-jwt.ts, csrf-origin.ts, rate-limit.ts, validate.ts, error-handler.ts, security-headers.ts
│       │   └── server.ts
│       └── Dockerfile
├── packages/
│   ├── crypto/                 # Motor criptográfico puro cliente (NUNCA importado por apps/api — regla ESLint)
│   │   ├── src/                # kdf.ts (Argon2id), hkdf.ts, aead.ts (XChaCha20-Poly1305), envelope.ts (KEK/DEK), chunks.ts, secret-key.ts, zeroize.ts
│   │   └── tests/              # kat.test.ts (Known Answer Tests RFC 9106 / RFC 5869 / draft-irtf-cfrg-xchacha)
│   └── shared/                 # Esquemas Zod compartidos, contratos API, códigos de error, tipos ciphertext-only
├── database/
│   ├── ddl/                    # 01_extensions.sql, 02_tables.sql, 03_indexes.sql, 04_rls_policies.sql
│   ├── dml/                    # 01_functions_triggers.sql (updated_at, audit_log inmutable)
│   └── dql/                    # 01_audit_queries.sql, 02_integrity_checks.sql
├── bruno/                      # Colección HTTP versionada (auth/, vault/, documents/, emergency/, health/)
├── e2e/                        # Pruebas Playwright (registro, unlock, clean-browser stolen-phone recovery)
├── infra/
│   ├── docker/                 # docker-compose.yml (local: pg17, redis7, minio, mailpit), docker-compose.prod.yml
│   └── backups/                # pg_dump cifrado con age/GPG + sincronización a R2 off-site
├── docs/                       # Los 8 documentos maestros de planificación y arquitectura
├── .env.example                # Plantilla de variables sin secretos
├── .gitignore                  # Reglas estrictas contra fugas (.env*, *.pem, *.key, backups/)
├── pnpm-workspace.yaml
└── README.md
```

---

## 4. Arquitectura de Capas en Backend (`apps/api`)

El backend sigue estrictamente el patrón `routes -> controllers -> services -> repositories`, ejecutando en **Node.js 22 LTS con ES Modules nativos**:

1. **`middleware/` (Frontera de Seguridad):**
   - `security-headers.ts`: Helmet estricto, `HSTS`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, CSP restrictiva.
   - `csrf-origin.ts`: Verificación estricta de cabeceras `Origin` / `Referer` en mutaciones protegidas por cookie `SameSite=Strict`.
   - `rate-limit.ts`: Limitador distribuido respaldado por Redis 7 (ventanas diferenciadas para `prelogin`, `login`, `recovery`, `documents` y API general).
   - `validate.ts`: Validación de `body`, `params` y `query` contra esquemas Zod de `packages/shared` (rechaza campos desconocidos con `.strict()`).
   - `auth-jwt.ts`: Verificación de Access JWT (`jose`, EdDSA/Ed25519) y contexto de usuario (`req.auth.userId`).
   - `error-handler.ts`: Captura centralizada que transforma errores de dominio en respuestas RFC 9457 / JSON estructurado sin filtrar *stack traces* ni secretos en producción, usando logger Pino con redacción de campos (`authorization`, `cookie`, `authProof`, `recoveryCode`).

2. **`routes/` (Enrutamiento Declarativo):**
   - `health.routes.ts`: Liveness (`/health/live`) y Readiness (`/health/ready` verificando PG 17, Redis 7 y MinIO/R2).
   - `auth.routes.ts`: Registro, prelogin, login FIDO2/TOTP/Recovery, refresh rotatorio, logout.
   - `vault.routes.ts`: CRUD de ítems cifrados y actualización optimista por versión (`If-Match` / `item_version`).
   - `documents.routes.ts`: Inicialización multiparte, emisión de URLs prefirmadas S3, confirmación y eliminación lógica/física.
   - `emergency.routes.ts`: Panic Lock, revocación masiva de sesiones, revocación de credenciales WebAuthn comprometidas y regeneración de códigos de recuperación.

3. **`controllers/` (Orquestación HTTP y DTOs):**
   - Extraen parámetros validados, invocan el servicio correspondiente y mapean DTOs *ciphertext-only* con códigos HTTP precisos (`200`, `201`, `204`, `409 Conflict` en colisiones de versión, `423 Locked` en cuentas bajo bloqueo de pánico).

4. **`services/` (Lógica de Negocio Pura):**
   - `auth.service.ts`: Re-hashing de `AuthProof` con `@node-rs/argon2`, rotación de Refresh Tokens y detección de reutilización (*token family revocation*).
   - `webauthn.service.ts`: Registro y verificación de credenciales FIDO2 con `@simplewebauthn/server`, gestión de `sign_count` anti-clonación y retos temporales en Redis.
   - `vault.service.ts`: Control de concurrencia optimista (`item_version`), manejo de `encrypted_dek` y sincronización incremental.
   - `blob.service.ts`: Emisión de URLs prefirmadas hacia MinIO/R2, control de cuota (50 MB máx. por archivo) y limpieza de cargas huérfanas.
   - `emergency.service.ts`: Ejecución atómica de revocación de sesiones en Redis + PostgreSQL y emisión de eventos críticos en `audit_logs`.

5. **`repositories/` (Persistencia y Transacciones):**
   - Encapsulan llamadas a **Prisma ORM / PostgreSQL 17** (ejecutando bajo contexto RLS `SET LOCAL app.current_user_id`) y comandos atómicos en **Redis 7** (`MULTI/EXEC`, Lua scripts si aplica).

---

## 5. Modelo de Datos Relacional (PostgreSQL 17 — SQL-First)

Los scripts maestros residen en `database/ddl/`, `database/dml/` y `database/dql/`, sincronizados con `apps/api/prisma/schema.prisma`.

```mermaid
erDiagram
    users ||--o{ webauthn_credentials : "posee >= 2"
    users ||--o{ recovery_codes : "genera 10"
    users ||--o{ sessions : "mantiene familias"
    users ||--o{ vault_items : "almacena cifrados"
    users ||--o{ encrypted_documents : "referencia blobs R2"
    users ||--o{ audit_logs : "registra eventos"

    users {
        uuid id PK
        citext email UK
        text auth_verifier_hash
        bytea user_server_salt
        bytea auth_salt
        jsonb kdf_params
        bytea encrypted_dek
        bytea kek_nonce
        text totp_secret_encrypted
        boolean panic_locked
        timestamptz created_at
        timestamptz updated_at
    }

    webauthn_credentials {
        uuid id PK
        uuid user_id FK
        text credential_id UK
        bytea public_key
        bigint counter
        text device_label
        text_array transports "text[]"
        timestamptz last_used_at
        timestamptz revoked_at
        timestamptz created_at
    }

    recovery_codes {
        uuid id PK
        uuid user_id FK
        text code_hash
        smallint batch_version
        timestamptz used_at
        timestamptz created_at
    }

    sessions {
        uuid id PK
        uuid user_id FK
        uuid family_id
        text refresh_token_hash UK
        inet ip_address
        text user_agent_summary
        timestamptz expires_at
        timestamptz revoked_at
        timestamptz created_at
    }

    vault_items {
        uuid id PK
        uuid user_id FK
        uuid vault_id
        text item_type
        bytea encrypted_payload
        bytea nonce
        integer item_version
        smallint schema_version
        timestamptz deleted_at
        timestamptz created_at
        timestamptz updated_at
    }

    encrypted_documents {
        uuid id PK
        uuid user_id FK
        uuid vault_item_id FK
        text object_key UK
        bytea encrypted_file_key
        bytea file_key_nonce
        bytea encrypted_metadata
        bytea metadata_nonce
        bigint total_ciphertext_bytes
        integer chunk_count
        integer chunk_size_bytes
        text status
        text checksum_sha256
        timestamptz deleted_at
        timestamptz created_at
        timestamptz updated_at
    }

    audit_logs {
        bigint id PK
        uuid user_id FK
        text event_type
        text severity
        text outcome
        inet ip_address
        text user_agent_summary
        jsonb metadata_safe
        timestamptz created_at
    }
```

### Garantías de Integridad en PostgreSQL 17
- **Row-Level Security (`database/ddl/04_rls_policies.sql`):** Políticas activadas en `vault_items`, `encrypted_documents`, `webauthn_credentials`, `recovery_codes` y `sessions` garantizando aislamiento por `user_id = current_setting('app.current_user_id', true)::uuid`.
- **Inmutabilidad de Auditoría (`database/dml/01_functions_triggers.sql`):** Trigger `BEFORE UPDATE OR DELETE ON audit_logs` que lanza excepción SQL (`RAISE EXCEPTION 'audit_logs is append-only'`) para impedir alteración forense incluso con credenciales de aplicación.
- **Actualización Automática de Timestamps:** Trigger genérico `set_updated_at()` en `users`, `vault_items` y `encrypted_documents`.
- **Índices (`database/ddl/03_indexes.sql`):** Índices parciales `WHERE deleted_at IS NULL` para sincronización rápida de bóveda activa y `WHERE revoked_at IS NULL` en sesiones/llaves activas.

---

## 6. Detalle de Primitivas Criptográficas (`packages/crypto`)

| Módulo | Algoritmo / Estándar | Parámetros Exactos | Propósito |
| :--- | :--- | :--- | :--- |
| `secret-key.ts` | Base32 Crockford + Checksum | 128 bits + 12-bit checksum (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`, 28 chars) | Segundo secreto físico impreso en Emergency Kit |
| `kdf.ts` | Argon2id (`hash-wasm` en Web Worker) | `m=65536` (64 MiB), `t=3`, `p=1`, `len=32`, sal `SHA-256(email \|\| server_salt \|\| SK)` | Derivación resistente a GPU/ASIC de `MasterKey` y `AuthProof` |
| `hkdf.ts` | HKDF-SHA-256 (`@noble/hashes`) | Info strings diferenciados (`prisma-vault:v1:auth-key`, `prisma-vault:v1:vault-wrap-key`) | Separación criptográfica estricta `AuthKey` vs `VaultWrapKey (KEK)` |
| `envelope.ts` | XChaCha20-Poly1305 (`@noble/ciphers`) | Clave 256-bit, Nonce 192-bit aleatorio por operación | Envoltura de `Vault DEK` y `FileKey` |
| `aead.ts` | XChaCha20-Poly1305 (`@noble/ciphers`) | `AAD = user_id \|\| vault_id \|\| item_id \|\| item_version \|\| schema_version` | Cifrado autenticado de `vault_items` |
| `chunks.ts` | XChaCha20-Poly1305 por bloque | Chunks de `1 MiB`, `AAD = file_id \|\| chunk_index \|\| is_final_chunk` | Streaming cifrado de documentos hasta 50 MB |
| `zeroize.ts` | Limpieza explícita en RAM | `Uint8Array.fill(0)` + invalidación de referencias | Minimización de ventana de exposición en memoria JS |
