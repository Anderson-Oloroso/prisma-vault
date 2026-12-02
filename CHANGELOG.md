# Changelog

Todos los cambios relevantes de **Prisma Vault (`prisma-vault`)** se documentan en este archivo.

El formato está basado en [Keep a Changelog 1.1.0](https://keepachangelog.com/es-ES/1.1.0/) y este proyecto sigue [Semantic Versioning 2.0.0](https://semver.org/lang/es/).

## [Unreleased]

### Planned
- **Fase 0 / Bloque 1:** Bootstrap del monorepo `pnpm 10`, `.gitignore`, `.env.example`, ESLint `no-restricted-imports`, `infra/docker/docker-compose.yml`, scripts SQL-First (`database/{ddl,dml,dql}`) y diseño base en `apps/web`.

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

[Unreleased]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Anderson-Oloroso/prisma-vault/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Anderson-Oloroso/prisma-vault/releases/tag/v0.1.0
