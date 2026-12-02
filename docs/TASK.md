# Prisma Vault (`prisma-vault`) — Hoja de Ruta Técnica Ejecutable (`TASK.md`)

> **Regla de Ejecución:** Cada fase culmina en un **Checkpoint de Verificación**. No se inicia la fase siguiente si fallan las pruebas, linters o validaciones del checkpoint actual.  
> **Metodología:** `Anderson-Oloroso` (*Data & Spec First*, GitFlow Superatómico, ESM estricto, capas `routes -> controllers -> services -> repositories`, `bruno/`, Docker Compose).

---

## Fase 0: Bootstrap, GitFlow, Docker Compose y Data-First SQL

**Objetivo:** Establecer el esqueleto del monorepo pnpm 10, reglas anti-fugas, infraestructura local reproducible y esquema relacional PostgreSQL 17 completo antes de escribir endpoints o componentes React.

### 0.1 Repositorio, GitFlow y Gobernanza
- [x] Inicializar repositorio `prisma-vault` con rama `main` protegida y rama `develop` como base de integración (`ADR-008`).
- [x] Configurar `pnpm-workspace.yaml` (pnpm 10), `package.json` raíz, `tsconfig.base.json` estricto (`strict: true`, `noUncheckedIndexedAccess: true`, ESM `NodeNext`) y ESLint 9 flat config.
- [x] Agregar regla ESLint `no-restricted-imports` en `apps/api` prohibiendo importar `@prisma-vault/crypto` (`ADR-005`).
- [x] Configurar `.gitignore` estricto bloqueando `.env*` (excepto `.env.example`), `*.pem`, `*.key`, `backups/`, `*.age`, `dist/`, `coverage/` y artefactos temporales.
- [x] Redactar `.env.example` completo con variables documentadas y vacías de secretos reales (PG, Redis, MinIO/R2, JWT Ed25519 paths/PEM placeholders, WebAuthn RP ID/Origin, CORS Origin).
- [x] Configurar `.github/workflows/ci.yml` con jobs iniciales: `gitleaks`, `pnpm audit --audit-level=high`, `lint`, `typecheck`.

### 0.2 Infraestructura Local Reproducible (`infra/docker/`)
- [x] Crear `infra/docker/docker-compose.yml` con servicios aislados y healthchecks:
  - `postgres` (PostgreSQL 17 Alpine, volumen persistente)
  - `redis` (Redis 7 Alpine, AOF activado)
  - `minio` (servidor S3 local + job `minio-init` para crear bucket `prisma-vault-dev`)
  - `mailpit` (captura SMTP local para pruebas operativas no-OTP/notificaciones de seguridad)
- [x] Crear `apps/api/Dockerfile` y `apps/web/Dockerfile` multi-stage con usuario no-root.

### 0.3 Data-First SQL (`database/`) y Contratos (`packages/shared`)
- [x] Escribir `database/ddl/01_extensions.sql` (`pgcrypto`, `citext`).
- [x] Escribir `database/ddl/02_tables.sql` con las 7 tablas exactas (`users`, `webauthn_credentials`, `recovery_codes`, `sessions`, `vault_items`, `encrypted_documents`, `audit_logs`) con constraints `CHECK`, `NOT NULL` y `FK ON DELETE CASCADE` (excepto auditoría).
- [x] Escribir `database/ddl/03_indexes.sql` con índices B-Tree compuestos y parciales (`deleted_at IS NULL`, `revoked_at IS NULL`).
- [x] Escribir `database/ddl/04_rls_policies.sql` habilitando Row-Level Security en tablas de dominio por `app.current_user_id`.
- [x] Escribir `database/dml/01_functions_triggers.sql` (`set_updated_at()` y trigger de inmutabilidad append-only para `audit_logs`).
- [x] Escribir `database/dql/01_audit_queries.sql` y `database/dql/02_integrity_checks.sql`.
- [x] Sincronizar `apps/api/prisma/schema.prisma` mediante introspección/validación contra `database/ddl/` y generar primera migración limpia.
- [x] Definir en `packages/shared/src/` esquemas Zod *ciphertext-only*, códigos de error estándar y DTOs compartidos.

### Checkpoint Fase 0
- **Criterios de Aceptación:**
  - `docker compose -f infra/docker/docker-compose.yml up -d` levanta `pg17`, `redis7`, `minio` y `mailpit` en estado `healthy`.
  - Los scripts `database/ddl/*.sql` y `database/dml/*.sql` ejecutan sin errores en PostgreSQL 17 limpio y el trigger bloquea `UPDATE`/`DELETE` sobre `audit_logs`.
  - `gitleaks` detecta 0 secretos en el historial.
- **Comandos de verificación:**
  ```bash
  docker compose -f infra/docker/docker-compose.yml up -d
  docker compose -f infra/docker/docker-compose.yml ps
  pnpm -r typecheck
  pnpm -r lint
  ```

---

## Fase 1: MVP Core Zero-Knowledge (Crypto + API + Bruno + Web/Worker)

**Objetivo:** Construir el motor criptográfico puro verificado con KATs, la API ESM completa con colección Bruno reproducible y la interfaz web funcional capaz de registrar, emitir Hoja de Emergencia, desbloquear en navegador limpio, gestionar ítems y subir/descargar documentos de hasta 50 MB por chunks.

### 1.1 Motor Criptográfico Cliente (`packages/crypto`)
- [x] Implementar `secret-key.ts`: generador CSPRNG de 128 bits + checksum de 12 bits en Base32 Crockford `PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX` (28 símbolos) y parser tolerante a guiones/espacios.
- [x] Implementar `kdf.ts`: derivación `Argon2id` vía `hash-wasm` (`64 MiB`, `t=3`, `p=1`, `32 bytes`) usando sal `SHA-256(normalized_email || user_server_salt || SK)`, más derivación cliente `AuthProof = Argon2id(AuthKey, auth_salt)`.
- [x] Implementar `hkdf.ts`: derivación `HKDF-SHA-256` (`@noble/hashes`) con dominios separados `"prisma-vault:v1:auth-key"` (`AuthKey`) y `"prisma-vault:v1:vault-wrap-key"` (`VaultWrapKey / KEK`).
- [x] Implementar `envelope.ts` y `aead.ts`: envoltura/desenvoltura de `Vault DEK` (256 bits) y `FileKey` (256 bits) más cifrado/descifrado `XChaCha20-Poly1305` (`@noble/ciphers`) con validación estricta de `AAD = user_id || vault_id || item_id || item_version || schema_version`.
- [x] Implementar `chunks.ts`: segmentación y cifrado/descifrado por bloques de **1 MiB** con `AAD = file_id || chunk_index || is_final_chunk`.
- [x] Implementar `zeroize.ts`: limpieza determinista `Uint8Array.fill(0)` y utilidades seguras para buffers temporales.
- [x] Implementar `packages/crypto/tests/kat.test.ts` cubriendo vectores oficiales (*Known Answer Tests*) de **RFC 9106** (Argon2id), **RFC 5869** (HKDF-SHA-256) y **draft-irtf-cfrg-xchacha** (XChaCha20-Poly1305), más pruebas de rechazo ante manipulación de 1 bit en `AAD` o truncamiento de chunks.

### 1.2 Backend API ESM (`apps/api`) y Colección `bruno/`
- [x] Configurar `config/env.ts` (Zod estricto que aborta el arranque ante variables faltantes) y `config/logger.ts` (Pino con `redact` para headers, cookies, `authProof`, `recoveryCode` y tokens).
- [x] Implementar `middleware/`: `error-handler.ts`, `validate.ts`, `auth-jwt.ts` (`jose` EdDSA/Ed25519), `security-headers.ts`.
- [x] Implementar `repositories/` para PostgreSQL 17 (Prisma con contexto RLS) y Redis 7.
- [x] Implementar `services/auth.service.ts`: registro Dual-Secret, re-hash de `AuthProof` con `@node-rs/argon2` (`auth_verifier_hash`), emisión de Access JWT (10 min) y Refresh Token rotatorio con *token family revocation* en Redis.
- [x] Implementar `services/webauthn.service.ts` (`@simplewebauthn/server`): registro y verificación FIDO2, además de soporte TOTP opcional (`otpauth`) y consumo atómico de `recovery_codes`.
- [x] Implementar `services/vault.service.ts`: CRUD de `vault_items` con control optimista `item_version` (`409 Conflict` ante desfase) y `soft delete`.
- [x] Implementar `services/blob.service.ts`: emisión de URLs prefirmadas hacia MinIO/R2, validación de tamaño máximo 50 MB y cierre de carga multiparte en `encrypted_documents`.
- [x] Conectar `controllers/` y `routes/` (`auth`, `vault`, `documents`, `health`) y validar arranque en `server.ts`.
- [x] Crear colección HTTP versionada en `bruno/` (`health/`, `auth/`, `vault/`, `documents/`, `emergency/`) con scripts de aserción y entornos `local.bru`.

### 1.3 Frontend Web (`apps/web`) y Web Worker
- [x] Configurar React 19 + Vite 6 + TypeScript 5.7 + Tailwind CSS v4 + `shadcn/ui` con soporte **bitema** (Light/Dark) y diseño **Mobile-First** accesible (WCAG AA).
- [x] Implementar `src/workers/crypto.worker.ts` y puente tipado RPC sin filtrar claves al hilo principal salvo la sesión estrictamente necesaria.
- [x] Implementar `src/lib/emergency-kit-pdf.ts` generando offline el **Emergency Kit PDF** imprimible con `Secret Key`, `Email` y los 10 códigos de recuperación offline.
- [x] Implementar `src/app/` (`Router`, `TanStack Query`, `ThemeProvider`, `VaultSessionProvider` con JWT solo en memoria y auto-lock configurable con `zeroize.ts`).
- [x] Implementar `src/features/auth/` (Registro Dual-Secret + onboarding Emergency Kit + Prelogin/Login en navegador limpio + WebAuthn browser).
- [x] Implementar `src/features/vault/` (CRUD de credenciales, TOTP con contador visual RFC 6238 en vivo, llaves SSH/cripto, notas seguras y búsqueda local en memoria).
- [x] Implementar `src/features/documents/` (subida y descarga en streaming por chunks de 1 MiB con barra de progreso, validación <= 50 MB y descifrado local).

### Checkpoint Fase 1
- **Criterios de Aceptación:**
  - 100% de KATs (`RFC 9106`, `RFC 5869`, `draft-irtf-cfrg-xchacha`) y tests unitarios de `packages/crypto` en verde.
  - Colección `bruno/` ejecuta flujo completo `health -> register -> login -> CRUD vault_items -> upload/download document -> refresh rotation` con éxito.
  - Ninguna tabla en PostgreSQL contiene textos planos, `Secret Key` ni contraseñas en claro (verificable vía `database/dql/02_integrity_checks.sql`).
  - El build de `apps/api` falla si alguien intenta importar `@prisma-vault/crypto`.
- **Comandos de verificación:**
  ```bash
  pnpm --filter @prisma-vault/crypto test
  pnpm --filter @prisma-vault/api test
  pnpm --filter @prisma-vault/web build
  (cd bruno && npx @usebruno/cli run --env local -r)
  ```

---

## Fase 2: Endurecimiento de Seguridad y Protocolo de Emergencia

**Objetivo:** Cerrar vectores de ataque web, garantizar resiliencia ante abuso automatizado, habilitar WebAuthn multi-llave obligatorio/guiado y completar el Protocolo de Emergencia ante robo de teléfono o laptop.

### 2.1 Endurecimiento HTTP, CSP y Rate-Limiting
- [ ] Configurar `middleware/rate-limit.ts` respaldado por Redis 7 con límites estrictos por IP y por cuenta normalizada en `/auth/prelogin`, `/auth/login`, `/auth/recovery` y `/documents/init-upload`.
- [ ] Implementar `middleware/csrf-origin.ts` validando estrictamente `Origin`/`Referer` + política `SameSite=Strict; Secure; HttpOnly` en cookies de refresh.
- [ ] Configurar **Content-Security-Policy (CSP)** estricta en el servidor estático de `apps/web` / Traefik / Cloudflare (para la SPA y el Web Worker) y cabeceras de seguridad en `apps/api` (`default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, `connect-src 'self' <API_ORIGIN> <R2_ENDPOINT>`, `frame-ancestors 'none'`).
- [ ] Validar redacción completa en Pino (`logger.ts`) frente a cuerpos malformados o headers de autorización.

### 2.2 WebAuthn Multi-Llave y Protocolo de Emergencia (`/emergency`)
- [ ] Implementar flujo en `features/settings/` para registrar **>= 2 llaves FIDO2/WebAuthn** con etiquetas descriptivas (`Llave USB Principal`, `Llave Respaldo Caja Fuerte`) y alerta UX si solo existe 1 llave activa.
- [ ] Implementar `services/emergency.service.ts` y `routes/emergency.routes.ts`:
  - **Panic Lock:** bloquea temporalmente operaciones sensibles y revoca de inmediato todas las sesiones activas (`sessions` en PG + familias en Redis).
  - **Revocación selectiva de dispositivo robado:** revoca `webauthn_credentials.revoked_at` de la llave comprometida y cierra sus sesiones activas.
  - **Regeneración de lote de códigos offline:** invalida los códigos restantes previos y emite 10 nuevos códigos Argon2id descargables en un nuevo Emergency Kit PDF.
- [ ] Implementar flujo en `features/emergency/` accesible tras autenticación de contingencia (con código offline o segunda llave física desde navegador limpio).
- [ ] Implementar auditoría visual en `settings/` consultando `audit_logs` (solo lectura, con IP, dispositivo y severidad).

### 2.3 Módulo de Recuperación Resiliente en 3 Capas (Recovery Key, Hoja Física y Contacto de Confianza)

**Objetivo:** Implementar el sistema completo de recuperación Zero-Knowledge en 3 capas sin re-cifrar la bóveda (O(1)), con verificación obligatoria en onboarding, rotación automática de Recovery Key y acceso opcional por Contacto de Confianza.

#### Capa 1 — Recovery Key (BIP-39 24 palabras) + Key Wrapping Independiente
- [x] Agregar `@scure/bip39` y `@noble/curves` en `packages/crypto` (manteniendo bloqueado el import desde `apps/api` vía regla ESLint).
- [x] Implementar `packages/crypto/src/recovery-key.ts`: generación CSPRNG de 24 palabras BIP-39 (256-bit), validación estricta de checksum, derivación `Argon2id (64 MiB, t=3, p=1)` + `HKDF-SHA-256` (`RecoveryAuthKey` vs `RK_KEK`), envoltura/desenvoltura `XChaCha20-Poly1305` de `Vault DEK` con `AAD = user_email || rk_version`, y KATs/unit tests en `packages/crypto/tests/recovery-key.test.ts`.
- [x] Extender `database/ddl/02_tables.sql`, `04_rls_policies.sql` y `apps/api/prisma/schema.prisma` (+ migración SQL) con columnas de Recovery Key en `users` (`recovery_kdf_salt`, `recovery_auth_salt`, `recovery_verifier_hash`, `recovery_encrypted_dek`, `recovery_kek_nonce`, `recovery_key_version`) y par X25519 (`public_key_x25519`, `encrypted_private_key_x25519`, `private_key_nonce`).
- [x] Definir contratos Zod estrictos en `packages/shared/src/recovery.schema.ts` para `POST /api/v1/recovery/init`, `POST /api/v1/recovery/verify` y `POST /api/v1/recovery/complete` (exigiendo `expectedRecoveryKeyVersion` y nuevo par de envelopes `encryptedDek` + `recoveryEncryptedDek`).
- [x] Implementar `apps/api/src/services/recovery.service.ts`, `controllers/recovery.controller.ts` y `routes/recovery.routes.ts` con rate-limit estricto en Redis, token efímero `recovery_reset_token` (TTL 300 s, un solo uso), rotación atómica de `recovery_key_version++`, revocación global de sesiones activas y evento `RECOVERY_KEY_USED_AND_ROTATED` en `audit_logs`.
- [x] Exponer RPCs de Recovery Key en `apps/web/src/workers/crypto.worker.ts` y `src/lib/crypto-client.ts` asegurando `zeroize()` inmediato tras envolver/desenvolver `Vault DEK`.
- [x] Implementar flujo UI `apps/web/src/features/auth/RecoverMasterPasswordPage.tsx` (accesible desde `UnlockPage`): ingreso de email + 24 palabras -> derivación en Worker -> definición de nueva `Master Password` -> generación obligatoria + verificación de 3 palabras de la nueva Recovery Key -> guardado O(1) sin re-cifrar ítems ni documentos.

#### Capa 2 — Hoja de Emergencia Física 100 % Client-Side + Compuerta de Verificación
- [x] Refactorizar `apps/web/src/features/auth/EmergencyKitModal.tsx` y `src/lib/emergency-kit-pdf.ts` para incluir: URL exacta de la bóveda, email normalizado, fecha ISO + `rk_version`, `Secret Key`, bloque numerado `01..24` de la `Recovery Key` y los 10 códigos 2FA.
- [x] Añadir en `EmergencyKitModal.tsx` el interruptor **"Imprimir Recovery Key en blanco (para escribir a mano)"** que oculta las 24 palabras exclusivamente en la vista `@media print` dejando casillas numeradas vacías, manteniendo cero llamadas de red y cero persistencia en `localStorage`/`IndexedDB`.
- [x] Implementar `apps/web/src/features/auth/RecoveryKeyVerifyStep.tsx`: compuerta bloqueante obligatoria en el onboarding de `RegisterPage` y en `RecoverMasterPasswordPage` que selecciona 3 índices aleatorios (`crypto.getRandomValues`) y bloquea la finalización hasta validar las 3 palabras exactas en RAM.

#### Capa 3 — Acceso de Emergencia por Contacto de Confianza (X25519 + Dead Man's Switch)
- [x] Implementar `packages/crypto/src/asymmetric-grant.ts`: generación de par `X25519`, cálculo de fingerprint SAS (SHA-256 corto), envoltura efímera `X25519 + HKDF-SHA-256 + XChaCha20-Poly1305` de `Vault DEK` y pruebas unitarias en `packages/crypto/tests/asymmetric-grant.test.ts`.
- [x] Crear tabla `trusted_emergency_grants` en `database/ddl/02_tables.sql`, índices en `03_indexes.sql`, políticas RLS (`owner_user_id` / `contact_user_id`) en `04_rls_policies.sql` y modelo Prisma + migración.
- [x] Implementar endpoints `apps/api/src/routes/emergency-access.routes.ts` + servicio `emergency-access.service.ts`:
  - `POST /api/v1/emergency-access/grants` (designar contacto con `waitPeriodHours` in `{48, 168, 336}`, guardar sobre cifrado en estado `ACTIVE`).
  - `POST /api/v1/emergency-access/grants/:id/request` (contacto inicia espera -> estado `WAITING`, `unlock_at = NOW() + wait_period_hours`, dispara alerta SMTP inmediata vía Mailpit/SMTP + registro `CRITICAL` en `audit_logs`).
  - `POST /api/v1/emergency-access/grants/:id/reject` (propietario rechaza y purga `encrypted_grant_dek` al instante).
  - `GET /api/v1/emergency-access/grants/:id/claim` (libera `encrypted_grant_dek` solo cuando PostgreSQL confirma `status IN ('WAITING', 'APPROVED_TIMEOUT') AND NOW() >= unlock_at`).
- [x] Implementar interfaz en `apps/web/src/features/emergency/TrustedContactsPanel.tsx`: alta de contacto con verificación visual de fingerprint SAS, selector de periodo de espera (48h / 7d / 14d), banner de alerta crítica con botón **"Rechazar acceso ahora"** para el propietario, y vista de solicitud/descifrado para el contacto autorizado.
- [ ] Añadir colección HTTP `bruno/recovery/` y prueba E2E Playwright verificando: (a) onboarding bloqueado hasta confirmar 3 palabras, (b) recuperación por olvido de `Master Password` con acceso intacto a ítems previos sin re-cifrarlos + rechazo inmediato de la Recovery Key vieja, y (c) rechazo instantáneo y liberación tras vencimiento de solicitud de Contacto de Confianza. (`bruno/recovery/` ya versionada; suite formal `e2e/` Playwright en Fase 3.2).

### Checkpoint Fase 2
- **Criterios de Aceptación:**
  - Prueba de reutilización de Refresh Token revoca instantáneamente toda la familia en Redis y responde `401`.
  - Prueba de ráfaga en `/auth/login` dispara `429 Too Many Requests` desde Redis.
  - Al revocar un dispositivo robado vía `/emergency`, su Refresh Token queda rechazado inmediatamente y el evento queda sellado en `audit_logs`.
- **Comandos de verificación:**
  ```bash
  pnpm --filter @prisma-vault/api test:security
  (cd bruno && npx @usebruno/cli run emergency --env local)
  pnpm audit --audit-level=high
  ```

---

## Fase 3: Pruebas de Estrés, Benchmarks KDF y E2E Playwright

**Objetivo:** Verificar rendimiento real del KDF en Web Worker, estabilidad bajo carga de documentos de 50 MB y flujos críticos end-to-end en navegadores limpios reales.

### 3.1 Benchmarks KDF y Pruebas de Estrés de Streaming
- [ ] Escribir benchmark en `packages/crypto` midiendo latencia de `Argon2id (64 MiB, t=3, p=1)` y throughput de `XChaCha20-Poly1305` para 50 chunks de 1 MiB (50 MB) dentro de Chromium/Web Worker.
- [ ] Verificar uso máximo de memoria en navegador al cifrar/descifrar un PDF de **50 MB** asegurando liberación vía `zeroize.ts` y ausencia de fugas de RAM o congelamiento de UI (`main thread` libre).
- [ ] Ejecutar pruebas de concurrencia optimista sobre `vault_items` (dos pestañas editando el mismo ítem -> segunda recibe `409 Conflict` sin sobrescribir silenciosamente).

### 3.2 Suite E2E Playwright (`e2e/`)
- [ ] Escenario E2E 1: Registro Dual-Secret completo, descarga verificada del **Emergency Kit PDF** y creación de 1 credencial, 1 semilla TOTP y 1 llave SSH.
- [ ] Escenario E2E 2: Carga y descarga cifrada de documento PDF de 50 MB (verificando integridad SHA-256 bit-a-bit tras descifrado y confirmando que el objeto almacenado en MinIO es ininteligible sin `FileKey`).
- [ ] Escenario E2E 3 (**Clean-Browser Stolen-Phone Recovery**): Simulación de navegador completamente limpio (nuevo `BrowserContext` sin storage/cookies) usando `Email + Master Password + Secret Key + Código de Recuperación Offline`, activación de `Panic Lock`, revocación de credencial WebAuthn robada y verificación de acceso íntegro a bóveda y documentos.
- [ ] Integrar suite Playwright completa en `.github/workflows/ci.yml`.

### Checkpoint Fase 3
- **Criterios de Aceptación:**
  - 100% de los escenarios Playwright pasan en Chromium limpio en CI sin *flaky retries*.
  - Cifrado/subida y descarga/descifrado de archivo de 50 MB completa dentro de presupuesto de memoria estable sin crashear el Web Worker.
  - Todo el pipeline CI (`lint`, `typecheck`, `vitest + KATs`, `bruno`, `playwright`, `gitleaks`, `pnpm audit`) en verde.
- **Comandos de verificación:**
  ```bash
  pnpm test
  pnpm --filter @prisma-vault/crypto bench
  pnpm exec playwright test
  ```

---

## Fase 4: Despliegue Producción (Dokploy / Traefik / Cloudflare) y Backups `age` a R2

**Objetivo:** Poner Prisma Vault en producción endurecida sobre VPS con Dokploy, Traefik y Cloudflare, con respaldo cifrado off-site automatizado y prueba real de restauración.

### 4.1 Hardening de Producción (`infra/docker/docker-compose.prod.yml`)
- [ ] Crear `infra/docker/docker-compose.prod.yml` con límites de CPU/RAM, redes internas aisladas (PG 17 y Redis 7 sin puertos expuestos a Internet), `security_opt: no-new-privileges:true` y variables inyectadas desde secretos de Dokploy.
- [ ] Configurar servicio **Cloudflare R2** (bucket privado, CORS restringido exactamente al dominio productivo de `apps/web`, bloqueo de acceso público directo).
- [ ] Configurar **Traefik + Cloudflare** (TLS Full Strict, HSTS preload-ready, reglas WAF y rate-limit perimetral en Cloudflare complementario al de Redis).
- [ ] Desplegar `release/v1.0.0` vía Dokploy desde rama `main` etiquetada y verificar `/api/v1/health/ready`.

### 4.2 Backups Cifrados Off-Site (`infra/backups/`) y Runbook
- [ ] Implementar script `infra/backups/backup-pg.sh`: ejecuta `pg_dump --format=custom` sobre PostgreSQL 17, cifra el dump localmente con llave pública **`age`** (llave privada guardada exclusivamente offline por el propietario) y sincroniza a un bucket R2 de respaldos con retención rotativa (7 diarios, 4 semanales, 3 mensuales).
- [ ] Implementar script `infra/backups/restore-verify.sh` para validar descifrado con `age` y restauración en una instancia PostgreSQL efímera de prueba.
- [ ] Redactar `README.md` raíz definitivo (*Objetivo -> Tecnologías -> Árbol/Arquitectura -> Endpoints/Flujos -> Ejecución Local con y sin Docker -> Autoría*) y verificar que `docs/` contiene los 8 documentos maestros completos.

### Checkpoint Fase 4 (Go-Live)
- **Criterios de Aceptación:**
  - Aplicación accesible vía HTTPS con TLS 1.3 válido, WebAuthn operando sobre el RP ID productivo y cargas R2 funcionando end-to-end.
  - Primer backup `pg_dump` cifrado con `.age` subido a R2 y **restaurado con éxito** en contenedor limpio de verificación.
  - Escaneo externo de cabeceras de seguridad (CSP, HSTS, Referrer-Policy, X-Frame-Options) y prueba final de humo en producción desde navegador limpio.
- **Comandos de verificación:**
  ```bash
  curl -fsS https://<tu-dominio>/api/v1/health/ready
  ./infra/backups/backup-pg.sh --dry-run
  ./infra/backups/restore-verify.sh <archivo-backup.dump.age>
  ```
