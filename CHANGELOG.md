# Changelog

Todos los cambios relevantes de **Prisma Vault (`prisma-vault`)** se documentan en este archivo.

El formato está basado en [Keep a Changelog 1.1.0](https://keepachangelog.com/es-ES/1.1.0/) y este proyecto sigue [Semantic Versioning 2.0.0](https://semver.org/lang/es/).

## [Unreleased]

### Planned
- **Fase 3:** Suite formal E2E con Playwright, validación continua en producción (`prisma-vault.lotusneo.dev` + `api.vault.lotusneo.dev`) y hardening adicional.

## [0.3.2] - 2026-12-10

### Fixed
- **Registro y estabilidad en Render Free 512 MB (`apps/api`):** reemplazado el hasheo paralelo `Promise.all` de 10 códigos de recuperación por `hashRecoveryCodesSequentially` (evita picos Argon2id nativos simultáneos de >256 MiB en `auth.service.ts`, `recovery.service.ts` y `emergency.service.ts`).
- **Validación temprana y normalización de llaves Ed25519 (`apps/api` + `scripts/generate-prod-secrets.mjs`):** `normalizePemEnv` elimina comillas exteriores accidentales y normaliza `\n`; `server.ts` y `completeRegistration` validan las llaves antes de crear usuarios en PostgreSQL, y `error-handler.ts` mapea `P2002` a `409 Conflict`.
- **Seguridad `same-site` y UX de arranque (`security-headers.ts` + `apps/web/src/lib/api-client.ts`):** `Cross-Origin-Resource-Policy: same-site` y reintento automático único + mensajes claros en español ante *cold start* `502/503/504` en Render Free.

## [0.3.1] - 2026-12-02

### Changed
- **Refracción cálida amarillo/dorado + naranja + carmesí (`apps/web`):** añadidos tokens `--pv-accent-warm` (`#ea580c` / `#ff6b35`) y `--pv-accent-gold` (`#eab308` / `#ffd166`) en `globals.css`, degradado en botones primarios (`Button`), barra de progreso (`Progress`), franja superior de `AppShell`, badges y refracción tricolor en las 3 facetas de `PrismaVaultLogo` y `favicon.svg`.

## [0.3.0] - 2026-12-02

### Changed
- **Identidad cromática Lotus Neo Deep Crimson (`apps/web`):** paleta de tokens en `src/styles/globals.css`, `public/favicon.svg` adaptativo y `<meta name="theme-color">` alineados con la base oscura de Lotus Neo (`#0b0f19`) y rojo carmesí profundo intenso (`#c81d38` en oscuro / `#8f1128` en claro).

## [0.2.2] - 2026-12-02

### Changed
- Alineación del dominio público de frontend en `render.yaml` (`APP_WEB_ORIGIN`, `CORS_ALLOWED_ORIGINS`, `WEBAUTHN_RP_ID`, `WEBAUTHN_EXPECTED_ORIGIN`) y `docs/DEPLOY_LOTUSNEO.md` hacia **`prisma-vault.lotusneo.dev`** manteniendo `api.vault.lotusneo.dev` para la API.

## [0.2.1] - 2026-12-02

### Fixed
- **Docker / Render (`apps/api/Dockerfile` + `.dockerignore` + `render.yaml`):** agregado `.dockerignore` raíz para evitar sobrescribir `node_modules` del contenedor ni copiar `.env` o `.git` en el contexto Docker; añadido `openssl` en Alpine (`base` y `runtime`) requerido por Prisma 6; e incluidos `packages/shared/node_modules` y `apps/api/node_modules` en la etapa `runtime`.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** ejecución de build de `@prisma-vault/shared`, `@prisma-vault/crypto` y `prisma generate` previa a `pnpm lint` y `pnpm -r typecheck`, además de `prisma generate` antes de `test-crypto-and-api`.

## [0.2.0] - 2026-12-02

### Added
- **Monorepo completo (`pnpm@10.12.1`):** paquetes `packages/shared`, `packages/crypto`, `apps/api` y `apps/web`, más esquema SQL-First PostgreSQL 17 (`database/{ddl,dml,dql}`) con Row-Level Security (RLS) en 6 tablas y trigger inmutable `trg_audit_logs_immutable`, Prisma 6.19.3 y entorno Docker local (`postgres`, `redis`, `minio`, `mailpit`).
- **Criptografía Zero-Knowledge 100% cliente e interfaz web:** `Argon2id` + `HKDF-SHA-256` + `XChaCha20-Poly1305` con streaming de documentos por chunks de 1 MiB en Web Worker, 2FA sin SMS (WebAuthn/FIDO2 + TOTP), API Express 5 ESM con JWT Ed25519 + rotación de refresh tokens, y bóveda React 19 + Vite 6 + Tailwind v4 (contraseñas, códigos TOTP, llaves SSH, notas seguras y documentos cifrados).
- **Módulo de Recuperación Resiliente Zero-Knowledge en 3 Capas (`ROCAV-L`):**
  - *Recovery Key* BIP-39 de 24 palabras con *Key Wrapping* O(1) de la `DEK` y rotación obligatoria tras cada uso (`v1 -> v2`).
  - Generador 100% client-side de Hoja de Emergencia imprimible (con interruptor para dejar el campo de Recovery Key en blanco y escribirla a mano) y compuerta obligatoria de verificación de 3 palabras durante el registro.
  - Acceso de Emergencia por Contacto de Confianza (`X25519 + HKDF-SHA-256 + XChaCha20-Poly1305`) con *Dead Man's Switch* configurable (`48h`, `7d`, `14d`) y verificación de huella SAS.
- **Identidad visual propia (`PrismaVaultLogo` + `favicon.svg`):** emblema geométrico facetado de prisma hexagonal sin escudo genérico, adaptable a modo claro y oscuro.
- **Despliegue separado para `lotusneo.dev`:** `netlify.toml` (CSP estricta sin `'unsafe-inline'`, `theme-init.js` externo y SPA fallback), `render.yaml` (blueprint Docker con `buildFilter`), soporte TLS `rediss://` para Upstash Redis, alertas HTTPS vía Resend (`RESEND_API_KEY`), generador `pnpm secrets:gen` y guía `docs/DEPLOY_LOTUSNEO.md`.

### Changed
- Alineación de documentación maestra (`docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/DECISIONS.md`, `docs/TASK.md`) con `ADR-009` a `ADR-011` y modelo de amenazas del módulo de recuperación resiliente.

### Fixed
- Contratos *live* entre frontend y API (`fileId` AAD en documentos cifrados, guard CSRF `same-site` y flujo live de autenticación WebAuthn `startAuthentication`).
- Auditoría de dependencias con `0` vulnerabilidades conocidas (`pnpm audit --audit-level=low`) tras actualizar `vitest` y fijar `pnpm.overrides` (`deepmerge-ts`, `effect`).
- Eliminación de marca UTF-8 BOM (`EF BB BF`) en `apps/api/prisma/migrations/migration_lock.toml` y `20261201000000_init/migration.sql` que provocaba `Error: P3019` en Prisma.

## [0.1.1] - 2026-12-01

### Added
- `README.md` raíz con visión ejecutiva, tabla de tecnologías Zero-Knowledge, árbol oficial de directorios, enlaces a `docs/` y guía de ejecución con/sin Docker.
- `CHANGELOG.md` siguiendo Keep a Changelog 1.1.0 y SemVer.
- `LICENSE` oficial bajo licencia **MIT**.

## [0.1.0] - 2026-12-01

### Added
- Documentación maestra inicial bajo `docs/` siguiendo GitFlow Superatómico (`docs/*` → `develop` → `release/v0.1.0` → `main`):
  - `docs/IA_CONTENT.md`: resumen ejecutivo, alcance V1/V2+, flujos críticos y guía de 2 minutos.
  - `docs/ARCHITECTURE.md`: arquitectura Zero-Knowledge, 6 diagramas Mermaid, árbol monorepo, capas Express 5 ESM y modelo relacional PostgreSQL 17.
  - `docs/STACK_TECH.md`: inventario de dependencias, parámetros Argon2id / HKDF-SHA-256 / XChaCha20-Poly1305, matriz comparativa y estrategia KATs.
  - `docs/SECURITY.md`: Principio de Kerckhoffs, modelo STRIDE, regla `.env`/`.gitignore`, 2FA sin SMS, CSP, Hoja de Emergencia y runbook de robo de dispositivo.
  - `docs/DECISIONS.md`: registros arquitectónicos `ADR-001` a `ADR-008`.
  - `docs/TASK.md`: hoja de ruta accionable en Fases 0 a 4 con checkpoints.
  - `docs/AGENTS.md`: gobernanza de agentes especialistas, matriz `ROCAV-L` y agente ad-hoc `zk-crypto-architect`.
  - `docs/SKILLS.md`: catálogo de skills, convenciones de código TypeScript/ESM/crypto y estándar GitFlow Superatómico.

### Fixed
- Alineación cruzada entre los 8 documentos en `fix/docs-coherence` (`AuthProof`, formato `Secret Key` de 28 símbolos Base32 Crockford con checksum de 12 bits, esquema PostgreSQL 17 unificado, excepción de migraciones Prisma en `.gitignore` y sintaxis `erDiagram` en Mermaid).

[Unreleased]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.3.2...HEAD
[0.3.2]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Anderson-Oloroso/prisma-vault/releases/tag/v0.1.0
