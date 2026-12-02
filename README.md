# Prisma Vault (`prisma-vault`)

> Bóveda personal **Zero-Knowledge (E2EE en cliente)** accesible desde cualquier navegador limpio para resguardar credenciales, semillas TOTP/códigos 2FA, llaves SSH/criptográficas y documentos legales críticos (hasta **50 MB** por archivo), diseñada para resistir el robo o pérdida de teléfono o laptop sin depender de SMS ni de un único dispositivo.

**Estado actual:** Documentación maestra, arquitectura criptográfica, modelo de amenazas y hoja de ruta aprobadas (`v0.1.1`). Listo para iniciar implementación (**Fase 0 / Bloque 1** en [`docs/TASK.md`](docs/TASK.md)).

---

## Objetivo y Principio de Seguridad

Prisma Vault aplica estrictamente el **Principio de Kerckhoffs** (cero seguridad por oscuridad): aunque un adversario conozca todo el código fuente, los scripts SQL o la URL de despliegue, el servidor **nunca** conoce la `Master Password`, la `Secret Key` ni ninguna llave capaz de descifrar los datos.

- **Aislamiento cliente/servidor:** Toda derivación (`Argon2id` + `HKDF-SHA-256`) y todo cifrado/descifrado (`XChaCha20-Poly1305`) ocurre exclusivamente en el **Web Worker** del navegador (`apps/web/src/workers/crypto.worker.ts`) mediante `packages/crypto`. El backend (`apps/api`) tiene prohibido importar `@prisma-vault/crypto` mediante regla bloqueante de ESLint.
- **Autenticación Dual-Secret + 2FA sin SMS:** `Master Password` (`>= 16` chars) + `Secret Key` física (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`, 28 símbolos Base32 Crockford: 128 bits + checksum de 12 bits) + **WebAuthn/FIDO2** (`>= 2` llaves recomendadas) + **10 códigos de recuperación offline** (`Argon2id`) + **TOTP RFC 6238** opcional.
- **Protocolo de Emergencia por robo:** Acceso desde cualquier navegador limpio con la **Hoja de Emergencia (*Emergency Kit PDF*)** para ejecutar **Panic Lock**, revocar sesiones en Redis 7/PostgreSQL 17 y revocar credenciales WebAuthn del dispositivo robado.

---

## Tecnologías y Criptografía

| Capa | Stack Seleccionado |
|---|---|
| **Monorepo y Tooling** | `pnpm` 10 Workspaces (`strictDepBuilds: true`), TypeScript 5.7 estricto, ESLint 9 |
| **Frontend Web** | React 19 + Vite 6 + Tailwind CSS v4 + `shadcn/ui` (bitema claro/oscuro, Mobile-First, WCAG AA) + TanStack Query v5 + React Hook Form + Zod v4 |
| **Criptografía Cliente (`packages/crypto`)** | `hash-wasm` (`Argon2id` 64 MiB, `t=3`, `p=1`, `32 B`), `@noble/hashes` (`HKDF-SHA-256`, `SHA-256`), `@noble/ciphers` (`XChaCha20-Poly1305`, nonce 192-bit), jerarquía `VaultWrapKey -> Vault DEK -> FileKey`, streaming en chunks de `1 MiB` con `AAD`, `Uint8Array.fill(0)` |
| **Backend API (`apps/api`)** | Node.js 22 LTS (ESM nativo) + Express 5 (`routes -> controllers -> services -> repositories`) + Zod v4 + Pino 10 (`redact`) + Helmet 8 + CORS + `express-rate-limit` / `rate-limit-redis` |
| **Auth y Sesiones en Servidor** | `@node-rs/argon2` (`auth_verifier_hash` sobre `AuthProof` y `recovery_codes`), `@simplewebauthn/server` & `browser`, `otpauth` (TOTP opcional), `jose` (`EdDSA` / `Ed25519` JWT 10 min en RAM) + Refresh Token rotatorio en cookie `__Secure-pv_refresh` (`HttpOnly; Secure; SameSite=Strict`) |
| **Datos y Almacenamiento** | PostgreSQL 17 (SQL-First `database/{ddl,dml,dql}` + RLS + Prisma ORM 7) + Redis 7 + MinIO (local) / Cloudflare R2 (producción) |
| **Infraestructura y Backups** | Docker (multi-stage no-root) + Docker Compose + Dokploy + Traefik (TLS 1.3) + Cloudflare WAF/DNS + backups diarios `pg_dump` cifrados con `age` hacia R2 off-site |
| **QA y AppSec** | Vitest 5 (incluyendo KATs RFC 9106 / RFC 5869 / `draft-irtf-cfrg-xchacha`), Playwright (`e2e/`), Bruno (`bruno/`), Gitleaks, `pnpm audit` |

---

## Estructura de Directorios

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
│   │   ├── src/                # kdf.ts, hkdf.ts, aead.ts, envelope.ts, chunks.ts, secret-key.ts, zeroize.ts
│   │   └── tests/              # kat.test.ts (RFC 9106 / RFC 5869 / draft-irtf-cfrg-xchacha)
│   └── shared/                 # Esquemas Zod compartidos, contratos API, códigos de error, tipos ciphertext-only
├── database/
│   ├── ddl/                    # 01_extensions.sql, 02_tables.sql, 03_indexes.sql, 04_rls_policies.sql
│   ├── dml/                    # 01_functions_triggers.sql (updated_at, audit_logs inmutable)
│   └── dql/                    # 01_audit_queries.sql, 02_integrity_checks.sql
├── bruno/                      # Colección HTTP versionada (auth/, vault/, documents/, emergency/, health/)
├── e2e/                        # Pruebas Playwright (registro, unlock, clean-browser stolen-phone recovery)
├── infra/
│   ├── docker/                 # docker-compose.yml (local: pg17, redis7, minio, mailpit), docker-compose.prod.yml
│   └── backups/                # pg_dump cifrado con age + sincronización a R2 off-site
├── docs/                       # Documentación maestra (8 archivos)
├── .env.example                # Plantilla de variables sin secretos
├── .gitignore                  # Reglas estrictas contra fugas (.env*, *.pem, *.key, backups/)
├── CHANGELOG.md
├── LICENSE
├── pnpm-workspace.yaml
└── README.md
```

---

## Flujos Críticos y Endpoints Base

1. **Registro Dual-Secret + Emergency Kit PDF:** `POST /api/v1/auth/register/init` → generación local de `SK` + `MasterKey` (`Argon2id`) + `AuthProof` + `VaultWrapKey -> Vault DEK` + impresión offline de Hoja de Emergencia → `POST /api/v1/auth/register/complete`.
2. **Desbloqueo en Navegador Limpio:** `POST /api/v1/auth/prelogin` → derivación local con `MP + SK` → `POST /api/v1/auth/login` (`AuthProof` + WebAuthn FIDO2 / TOTP) → `GET /api/v1/vault/items` (descifrado únicamente en RAM).
3. **Documentos Legales (hasta 50 MB):** `POST /api/v1/documents/init-upload` → cifrado en chunks de `1 MiB` con `FileKey` aleatoria (`XChaCha20-Poly1305`) directo hacia MinIO/R2 vía URLs prefirmadas → `POST /api/v1/documents/:id/complete`.
4. **Protocolo de Emergencia por Robo:** `POST /api/v1/auth/login/recovery` (con 2ª llave FIDO2 o código de recuperación offline) → `POST /api/v1/emergency/revoke-device` / `POST /api/v1/emergency/panic-lock`.

---

## Documentación Maestra (`docs/`)

| Documento | Propósito |
|---|---|
| [`docs/IA_CONTENT.md`](docs/IA_CONTENT.md) | Resumen ejecutivo, alcance V1/V2+, flujos críticos y guía de 2 minutos |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Diagramas Mermaid, árbol exacto, capas ESM y modelo relacional PostgreSQL 17 |
| [`docs/STACK_TECH.md`](docs/STACK_TECH.md) | Inventario tecnológico, parámetros criptográficos y justificación comparativa |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Principio de Kerckhoffs, STRIDE, regla `.env`/`.gitignore`, CSP, Hoja de Emergencia y runbook de robo |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Registro de Decisiones de Arquitectura (`ADR-001` a `ADR-008`) |
| [`docs/TASK.md`](docs/TASK.md) | Hoja de ruta técnica accionable por fases (Fases 0 a 4) |
| [`docs/AGENTS.md`](docs/AGENTS.md) | Roles de agentes de IA, modelos `ROCAV-L` y compuertas de seguridad |
| [`docs/SKILLS.md`](docs/SKILLS.md) | Estándares de ingeniería, pruebas KAT/Bruno/Playwright y GitFlow Superatómico |

---

## Cómo Ejecutarlo

> [!IMPORTANT]
> **Regla estricta de secretos:** Este repositorio se encuentra actualmente en fase de planificación documentada (`v0.1.1`). Al implementar la **Fase 0**, copia siempre `.env.example` hacia `.env` de forma local y **nunca** subas `.env`, llaves privadas (`*.pem`, `*.key`, `*.agekey`) ni secretos de bóveda al repositorio Git (consulta [`docs/SECURITY.md`](docs/SECURITY.md)).

### Clonación inicial

```bash
git clone https://github.com/Anderson-Oloroso/prisma-vault.git
cd prisma-vault
```

### Entorno local con Docker Compose *(disponible al completar Fase 0 de [`docs/TASK.md`](docs/TASK.md))*

```bash
cp .env.example .env
docker compose -f infra/docker/docker-compose.yml up -d
pnpm install --frozen-lockfile
pnpm --filter @prisma-vault/api prisma migrate deploy
pnpm --filter @prisma-vault/api dev
pnpm --filter @prisma-vault/web dev
```

### Entorno local sin Docker (motores PostgreSQL 17, Redis 7 y MinIO propios)

```bash
cp .env.example .env
# Configurar DATABASE_URL, REDIS_URL y S3_* en .env apuntando a tus servicios locales
pnpm install --frozen-lockfile
pnpm -r typecheck && pnpm -r lint && pnpm test
pnpm --filter @prisma-vault/api dev
pnpm --filter @prisma-vault/web dev
```

---

## Autoría y Licencia

- **Autor:** Henrik Anderson Oloroso García ([`Anderson-Oloroso`](https://github.com/Anderson-Oloroso))
- **Historial de cambios:** [`CHANGELOG.md`](CHANGELOG.md)
- **Licencia:** Distribuido bajo licencia **MIT** — ver [`LICENSE`](LICENSE).
