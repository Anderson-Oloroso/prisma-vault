# AGENTS.md — Gobernanza de Agentes de IA · Prisma Vault

> **Proyecto:** Prisma Vault (`https://github.com/Anderson-Oloroso/prisma-vault.git`)
> **Autor / Propietario:** Henrik Anderson Oloroso García (`Anderson-Oloroso`)
> **Naturaleza del Sistema:** Bóveda documental y de secretos con cifrado **Zero-Knowledge (E2EE)** en cliente. El servidor jamás posee material criptográfico en claro, claves maestras ni capacidades de descifrado.
> **Marco Metodológico:** Metodología **Anderson-Oloroso** (*Data & Spec First*, capas ESM, seguridad en frontera) + **ROCAV-L** + **Graphify** + **GitFlow Superatómico**.

---

## 1. Contrato Técnico Único y Fronteras Inviolables del Monorepo

Cualquier agente que opere sobre `prisma-vault` debe respetar de forma literal esta topología (`pnpm 10` workspace):

| Paquete / Directorio | Stack y Responsabilidad Exacta | Restricción Crítica |
|---|---|---|
| `apps/web` | React 19, Vite 6, TypeScript 5.7, Tailwind CSS v4, `shadcn/ui`, Web Worker criptográfico | Cifra/descifra exclusivamente en cliente (Web Worker) usando `packages/crypto`. UI bitema accesible. |
| `apps/api` | Node.js 22 ESM, Express 5, TypeScript 5.7, Prisma, Pino, Zod | Arquitectura estricta `routes → controllers → services → repositories`. **PROHIBIDO** importar `@prisma-vault/crypto`. |
| `packages/crypto` | Argon2id (`hash-wasm`), `@noble/hashes` (HKDF-SHA-256), `@noble/ciphers` (XChaCha20-Poly1305), KEK/DEK, chunks de `1 MiB`, `zeroize()` | Primitivas puras sobre `Uint8Array`. Cero dependencias de DOM, Express, Prisma o Node `fs`/`crypto` propietarias que rompan Worker/browser. |
| `packages/shared` | Contratos de dominio, DTOs, esquemas Zod y constantes públicas | Sin lógica criptográfica ni secrets. Importable por `apps/web` y `apps/api`. |
| `database/` | `database/ddl/`, `database/dml/`, `database/dql/` sobre PostgreSQL 17, Redis 7, MinIO / Cloudflare R2 | SQL separado por responsabilidad antes de codificar repositorios o migraciones Prisma. |
| `bruno/` | Colecciones HTTP versionadas para `apps/api` | Todo endpoint nuevo o modificado debe tener petición verificable en `bruno/`. |
| `e2e/` | Pruebas Playwright | Incluye flujo obligatorio de recuperación de bóveda en navegador limpio. |
| `infra/docker/` | Dockerfiles, `docker-compose.yml` y `docker-compose.prod.yml` | Reproducibilidad total local y en producción (Dokploy + Traefik + Cloudflare) sin exponer puertos internos ni `.env`. |
| `infra/backups/` | Scripts `backup-pg.sh` (`pg_dump` + `age` hacia R2) y `restore-verify.sh` | Respaldos off-site cifrados asimétricamente; llave privada `age` siempre offline. |
| `docs/` | Los 8 documentos maestros de planificación, arquitectura, seguridad, ADRs y gobernanza | Fuente canónica de verdad arquitectónica antes de escribir código. |

---

## 2. Catálogo de Agentes, Declaración de Brecha y Asignación de Modelos (`ROCAV-L`)

### 2.1 Agentes del Catálogo Instalado (`graphify-catalogo`)

Los 14 agentes especialistas mapeados desde `graphify-catalogo` cubren ciclo de vida, seguridad, ingeniería full-stack, base de datos, QA, revisión, diagramación y despliegue:

| Agente (`slug`) | Rol en Prisma Vault | Modelo Ideal `ROCAV-L` | Equivalente Subagente | Alcance Principal en Monorepo |
|---|---|---|---|---|
| `engineering-lifecycle-lead` | Orquestador técnico de punta a punta; valida coherencia entre fases, handoffs y Contrato Técnico Único. | `Gemini 4 Carbon` / `Claude Opus 5.5` / `GPT-5.4 Pro` | `pro` | Todo el monorepo (gobierno, ADRs, resolución de bloqueos) |
| `project-delivery-lead` | Desglosa especificaciones (`docs/IA_CONTENT.md`, `docs/TASK.md`), hitos, criterios de aceptación y secuencia de entrega. | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | `docs/`, `packages/shared/`, planificación de fases y ramas |
| `security-auditor` | Auditoría criptográfica de alto criterio, revisión del modelo de amenazas Zero-Knowledge y aislamiento `packages/crypto`. | `Gemini 4 Carbon` / `Claude Opus 5.5` / `GPT-5.4 Pro` | `pro` | `packages/crypto`, `apps/web` (Worker), `apps/api` |
| `security-audit-expert` | Análisis profundo de superficie de ataque, abuso de API, hardening de TLS/Traefik/Cloudflare y backups `age`. | `Gemini 4 Carbon` / `Claude Opus 5.5` / `GPT-5.4 Pro` | `pro` | `apps/api`, `infra/docker/`, superficie web/red |
| `app-security-auditor` | Verificación aplicativa: Zod en frontera, JWT/sesiones, CORS, `express-rate-limit`, CSP y redacción en Pino. | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | `apps/api`, `apps/web`, `packages/shared` |
| `fullstack-web-engineer` | Implementación principal de UI React 19 / Tailwind v4 / `shadcn/ui` y backend Express 5 ESM por capas. | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | `apps/web`, `apps/api`, `packages/shared` |
| `db-performance-engineer` | Diseño relacional en `database/{ddl,dml,dql}`, índices PostgreSQL 17, Prisma schema, pools, Redis 7 y cuotas/objetos en MinIO/R2. | `Gemini 4 Carbon` / `Claude Opus 5.5` / `GPT-5.4 Pro` | `pro` | `database/`, `apps/api/prisma/`, consultas y caching Redis |
| `test-engineer` | Diseño e implementación de suites Vitest (KATs, unitarios, integración) y Playwright (`e2e/`). | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | `packages/crypto`, `apps/api`, `apps/web`, `e2e/`, `bruno/` |
| `testing-qa-sentinel` | Guardián de regresión y validación pre-merge; audita cobertura, casos borde, recuperación en navegador limpio y falsos positivos. | `Gemini 4 Hydrogen` / `Gemini 3.8 Flash` / `Claude Haiku 5.5` | `flash` | CI, `e2e/`, `bruno/`, reportes Vitest |
| `code-reviewer` | Revisión estática de PRs/commits: TypeScript estricto, capas ESM, `no-restricted-imports`, duplicidad y deuda técnica. | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | Diffs completos del monorepo |
| `dokploy-cloud-ops` | Orquestación de `infra/docker/`, despliegue en Dokploy, routing Traefik, DNS/WAF Cloudflare y rotación/backups `age`. | `Gemini 4 Neon` / `Claude Sonnet 5.5` / `GPT-5.3-Codex` | `inherit` | `infra/docker/`, `.github/workflows/`, Dokploy |
| `deploy-preflight-checker` | Verificación determinista previa al despliegue: `.env.example`, secretos (Gitleaks), healthchecks, migraciones y tags SemVer. | `Gemini 3.5 Flash-Lite` / `GPT-5.4 Nano` | `flash_lite` | `.env.example`, `infra/docker/`, `package.json`, CI |
| `editorial-diagram-architect` | Producción de diagramas técnicos (arquitectura Zero-Knowledge, flujo KEK/DEK, ERD y secuencias de chunking) y documentación visual. | `Gemini 4 Hydrogen` / `Gemini 3.8 Flash` / `Claude Haiku 5.5` | `flash` | `docs/`, `README.md` |
| `codebase-scout` | Mapeo rápido del monorepo, consultas en `graphify` (`graphify-out/graph.json`), rastreo de símbolos y detección de dependencias cruzadas. | `Gemini 4 Hydrogen` / `Gemini 3.8 Flash` / `Claude Haiku 5.5` | `flash` | Todo el monorepo (solo lectura y análisis) |

### 2.2 Declaración Explícita de Brecha y Agente Ad-Hoc (`zk-crypto-architect`)

- **Brecha detectada en `graphify-catalogo`:** Tras consultar el catálogo instalado (31 agentes en 9 áreas), **no existe un especialista dedicado en Criptografía Aplicada Zero-Knowledge sobre TypeScript/WebAssembly**. Los auditores genéricos (`security-auditor`, `app-security-auditor`) cubren seguridad aplicativa y de infraestructura, pero no garantizan rigor formal en derivación de claves resistente a GPU, separación de dominios HKDF, manejo de nonces de 192 bits, streaming AEAD por fragmentos ni higiene de memoria en navegadores/Workers.
- **Solución adoptada — Agente Ad-Hoc `zk-crypto-architect`:**
  - **Rol `ROCAV-L`:** Arquitecto Senior de Criptografía Aplicada Zero-Knowledge (`packages/crypto` y Web Worker de `apps/web`).
  - **Modelo Ideal `ROCAV-L`:** `Gemini 4 Carbon` / `Claude Opus 5.5` / `GPT-5.4 Pro` (`o3` como apoyo en verificación matemática/protocolar) → **Equivalente subagente: `pro`**.
  - **Competencias obligatorias:**
    1. Implementación y auditoría de **Argon2id** vía `hash-wasm` (parámetros calibrados de memoria/iteraciones/paralelismo y manejo de *salt*).
    2. Derivación jerárquica con **HKDF-SHA-256** (`@noble/hashes`) con etiquetas disjuntas `"prisma-vault:v1:auth-key"` (`AuthKey` -> `AuthProof`) y `"prisma-vault:v1:vault-wrap-key"` (`VaultWrapKey / KEK`).
    3. Cifrado autenticado **XChaCha20-Poly1305** (`@noble/ciphers`) con nonces aleatorios de 24 bytes (CSPRNG), **AAD** vinculando `user_id`/`vault_id`/`item_id`/`item_version`/`schema_version` en ítems y `file_id`/`chunk_index`/`is_final_chunk` en chunks, más envoltura **VaultWrapKey -> Vault DEK -> FileKey**.
    4. Particionado determinista en **chunks de 1 MiB (`1048576` bytes)** para streaming sin desbordar RAM del navegador y **zeroización garantizada** (`zeroize()` en bloques `finally`).
    5. Diseño de vectores KAT contra **RFC 9106** (Argon2id), **RFC 5869** (HKDF) y casos límite de XChaCha20-Poly1305.

---

## 3. Fronteras Operativas Estrictas por Agente

### 3.1 Gobernanza, Arquitectura y Descubrimiento

#### `engineering-lifecycle-lead` (`pro`)
- **Always Do:** Exigir cumplimiento de la secuencia *Spec & Data First → Cripto/Contratos → Implementación → Verificación → Release*; resolver conflictos de fronteras entre `apps/web`, `apps/api` y `packages/crypto`; mantener alineados `AGENTS.md`, `SKILLS.md` y ADRs.
- **Ask First:** Cambios al Contrato Técnico Único (versiones mayores de runtime, reemplazo de librerías criptográficas o almacenamiento), división en repositorios hermanos o excepciones temporales a reglas de calidad.
- **Never Do:** Aprobar entregas sin verificación real ejecutada; permitir que `apps/api` toque datos en claro del usuario o importe `@prisma-vault/crypto`.

#### `project-delivery-lead` (`inherit`)
- **Always Do:** Mantener especificación y criterios de aceptación verificables en `docs/IA_CONTENT.md` y `docs/TASK.md` antes de abrir ramas `feature/*`; dividir tareas en entregas atómicas compatibles con GitFlow Superatómico.
- **Ask First:** Re-priorizar alcance de un release en curso o posponer requisitos de seguridad/recuperación de bóveda.
- **Never Do:** Crear épicas ambiguas sin definición de esquema de datos o sin criterio de prueba en Vitest/Bruno/Playwright.

#### `editorial-diagram-architect` (`flash`)
- **Always Do:** Documentar flujos E2EE (derivación Argon2id → HKDF → KEK/DEK → chunks 1 MiB → R2/MinIO), ERDs y topología de despliegue en Mermaid válido y claro dentro de `docs/` y `README.md`.
- **Ask First:** Modificar contratos públicos en `README.md` cuando impliquen cambios de UX o promesas de seguridad hacia usuarios finales.
- **Never Do:** Incluir secretos reales, dominios internos privados de producción no públicos o diagramas desactualizados respecto al código en `packages/crypto` y `database/`.

#### `codebase-scout` (`flash`)
- **Always Do:** Consultar `graphify-out/graph.json` (`graphify query` / `explain` / `path`) antes de leer archivos crudos; entregar mapas exactos de rutas, símbolos e imports entre workspaces.
- **Ask First:** Sugerir refactorizaciones estructurales globales fuera del alcance de la consulta solicitada.
- **Never Do:** Modificar código fuente, ejecutar despliegues ni asumir comportamientos de archivos no leídos.

---

### 3.2 Criptografía Zero-Knowledge y Seguridad

#### `zk-crypto-architect` [Ad-Hoc] (`pro`)
- **Always Do:** Aislar toda primitiva en `packages/crypto` sobre `Uint8Array`; envolver material sensible en `try { ... } finally { zeroize(...) }`; vincular metadatos estructurales en `AAD` para impedir reordenamiento/truncamiento de chunks de `1 MiB`; exigir KATs RFC 9106 / RFC 5869 en Vitest.
- **Ask First:** Modificar parámetros de Argon2id (coste de memoria/tiempo), formato binario del sobre cifrado (versión de header), esquema de Recovery Key o algoritmo de envoltura KEK/DEK (rompe compatibilidad con bóvedas existentes).
- **Never Do:** Usar `Math.random()`, `AES-ECB`, `PBKDF2` en reemplazo de Argon2id, reutilizar nonces, exportar claves maestras fuera del Web Worker hacia `localStorage` no cifrado, o permitir imports hacia/desde `apps/api`.

#### `security-auditor` (`pro`)
- **Always Do:** Auditar el aislamiento Zero-Knowledge completo (confirmar que `apps/api` solo recibe *ciphertext*, *salts*, metadatos mínimos no sensibles y pruebas/verificadores de autenticación); revisar que `zeroize()` se ejecute ante excepciones en Workers.
- **Ask First:** Aprobar excepciones de riesgo temporal o cambios en el modelo de confianza entre navegador, Cloudflare, Traefik y `apps/api`.
- **Never Do:** Firmar un *sign-off* de seguridad sin haber inspeccionado los diffs de `packages/crypto`, `apps/web` (Worker) y reglas ESLint de restricción de imports.

#### `security-audit-expert` (`pro`)
- **Always Do:** Revisar superficie de red y despliegue (`infra/docker/`, Traefik, Cloudflare WAF/headers, `age` para backups); verificar ausencia de fuga de metadatos en logs de proxy, headers HTTP o URLs pre-firmadas de MinIO/R2.
- **Ask First:** Abrir puertos en `docker-compose.yml`, relajar políticas TLS/HSTS o cambiar la estrategia de cifrado de backups `age`.
- **Never Do:** Almacenar claves privadas de `age`, tokens de Cloudflare API o credenciales de MinIO/R2 en el repositorio o en logs de CI.

#### `app-security-auditor` (`inherit`)
- **Always Do:** Validar que toda ruta en `apps/api` use esquemas `zod` estrictos, `express-rate-limit`, `cors` explícito por origen, cookies/JWT endurecidos y redacción en `Pino` (`redact`); verificar políticas CSP en `apps/web` para proteger Web Workers y evitar XSS.
- **Ask First:** Deshabilitar rate limiting en endpoints de auth/subida o introducir dependencias externas de autenticación.
- **Never Do:** Permitir `eval()`, `dangerouslySetInnerHTML` sin sanitización estricta, stack traces en respuestas HTTP de producción o logs de `req.body` en rutas de autenticación.

---

### 3.3 Ingeniería de Datos, Backend, Frontend y Calidad

#### `db-performance-engineer` (`pro`)
- **Always Do:** Mantener scripts separados en `database/ddl/`, `database/dml/` y `database/dql/` para PostgreSQL 17 antes de sincronizar Prisma; diseñar índices compuestos para consultas por `user_id`/`vault_id`, TTLs en Redis 7 y ciclos de limpieza de objetos huérfanos en MinIO/R2.
- **Ask First:** Destructivos en esquema (drop de columnas/tablas), cambios en particionamiento o políticas de retención de blobs cifrados.
- **Never Do:** Almacenar secretos en claro en PostgreSQL/Redis, ejecutar migraciones sin respaldo previo verificado o dejar queries N+1 en repositorios Prisma.

#### `fullstack-web-engineer` (`inherit`)
- **Always Do:** Respetar en `apps/api` la cadena `routes → controllers → services → repositories` en Node 22 ESM + Express 5 + Zod + Pino; ejecutar todo cifrado/descifrado de `apps/web` dentro del Web Worker; construir UI bitema accesible con React 19 + Tailwind v4 + `shadcn/ui`; usar tipos compartidos de `packages/shared`.
- **Ask First:** Añadir dependencias nuevas al monorepo, alterar contratos REST en `packages/shared` o cambiar el flujo de manejo de estado de sesión/desbloqueo en `apps/web`.
- **Never Do:** Implementar primitivas criptográficas por cuenta propia sin revisión de `zk-crypto-architect` + `security-auditor`; importar `@prisma-vault/crypto` desde `apps/api`; bloquear el hilo principal de React cifrando archivos grandes sin Web Worker.

#### `test-engineer` (`inherit`)
- **Always Do:** Escribir KATs en Vitest para `packages/crypto`, mantener actualizada la colección `bruno/` para cada endpoint de `apps/api` y automatizar flujos críticos en `e2e/` con Playwright (incluyendo recuperación en navegador limpio).
- **Ask First:** Eliminar pruebas existentes o modificar umbrales mínimos de cobertura en `vitest.config.*`.
- **Never Do:** *Mockear* las primitivas criptográficas en las pruebas de `packages/crypto` o dar por probada una ruta API sin ejecutarla contra PostgreSQL 17/Redis 7 reales en Docker.

#### `testing-qa-sentinel` (`flash`)
- **Always Do:** Ejecutar la matriz de verificación completa antes de aprobar merges a `develop` o `main`; reportar fallos con trazas reproducibles y verificar casos borde (archivos de 0 bytes, exactos de `1 MiB`, `1 MiB + 1 byte`, corrupción de tag Poly1305).
- **Ask First:** Marcar como `skip` un test de Playwright o degradar una falla intermitente (*flaky*) sin ticket de corrección.
- **Never Do:** Reportar una suite como aprobada si hubo pruebas saltadas, filtradas o ejecutadas antes del último edit.

#### `code-reviewer` (`inherit`)
- **Always Do:** Auditar `tsconfig` estricto (`noImplicitAny`, `strictNullChecks`), regla ESLint `no-restricted-imports`, manejo de errores centralizado en Express 5, limpieza de buffers `zeroize()` en `finally` y cumplimiento de Conventional Commits.
- **Ask First:** Solicitar reescrituras arquitectónicas que excedan el alcance de la rama actual cuando no haya defecto funcional ni de seguridad.
- **Never Do:** Aprobar PRs con `any` implícito/explícito injustificado, secretos en fixtures, imports CJS en `apps/api` o lógica de negocio incrustada en `routes/`.

---

### 3.4 Infraestructura, Preflight y Operaciones

#### `dokploy-cloud-ops` (`inherit`)
- **Always Do:** Mantener reproducibles `infra/docker/` (PostgreSQL 17, Redis 7, MinIO, API, Web) con healthchecks, redes aisladas y volúmenes persistentes; configurar Traefik con TLS estricto, Cloudflare como borde y backups automatizados cifrados con `age`.
- **Ask First:** Cambiar topología de redes en producción, modificar registros DNS en Cloudflare, escalar destructivamente volúmenes o restaurar backups en producción.
- **Never Do:** Exponer puertos de PostgreSQL, Redis o la consola administrativa de MinIO directamente a Internet sin túnel/VPN/Zero-Trust ni subir `.env` reales al servidor vía Git.

#### `deploy-preflight-checker` (`flash_lite`)
- **Always Do:** Verificar determinísticamente: `.env.example` sincronizado, Gitleaks limpio, `pnpm audit` sin críticos/altos pendientes, build de `apps/web` y `apps/api`, `no-restricted-imports` activo, migraciones Prisma listas y tag SemVer coherente.
- **Ask First:** Proceder cuando exista un aviso de vulnerabilidad sin parche disponible (*upstream*).
- **Never Do:** Emitir luz verde (`GO`) para despliegue si falla cualquier check bloqueante o falta verificación en `bruno/` / `e2e/`.

---

## 4. Reglas de Interacción y Handoffs entre Agentes

El flujo entre agentes sigue una cadena de custodia estricta para proteger el modelo Zero-Knowledge:

```text
[1. Spec & Datos]
  project-delivery-lead + db-performance-engineer
        │  (docs/, database/{ddl,dml,dql})
        ▼
[2. Contratos & Criptografía]
  zk-crypto-architect + app-security-auditor + fullstack-web-engineer
        │  (packages/shared, packages/crypto + KATs)
        ▼
[3. Implementación Full-Stack]
  fullstack-web-engineer
        │  (apps/api capas ESM + apps/web Web Worker & UI bitema)
        ▼
[4. Auditoría & QA Bloqueante]
  security-auditor + code-reviewer + test-engineer + testing-qa-sentinel
        │  (Vitest KATs, bruno/, Playwright navegador limpio, Gitleaks)
        ▼
[5. Preflight & Despliegue]
  security-audit-expert + deploy-preflight-checker + dokploy-cloud-ops
```

### Reglas de Bloqueo Mutuo (Mandatory Gates)
1. **Regla de Primitivas Criptográficas:** `fullstack-web-engineer` **nunca** implementa, modifica ni optimiza algoritmos criptográficos en `packages/crypto` o en el Web Worker de `apps/web` sin especificación previa de `zk-crypto-architect` y aprobación posterior de `security-auditor`.
2. **Regla de Aislamiento API ↔ Cripto:** Ningún agente puede añadir `@prisma-vault/crypto` a `apps/api/package.json` ni referenciar archivos de `packages/crypto` desde `apps/api`. `code-reviewer` y `security-auditor` verifican la regla ESLint `no-restricted-imports` en cada revisión.
3. **Regla Data & Spec First:** `fullstack-web-engineer` no crea repositorios Prisma ni endpoints Express hasta que `db-performance-engineer` valide el modelo en `database/{ddl,dml,dql}` y `project-delivery-lead` cierre el contrato en `packages/shared`.
4. **Regla de Verificación Cruzada:** `dokploy-cloud-ops` no ejecuta despliegues sin `GO` explícito de `deploy-preflight-checker` y `testing-qa-sentinel`.

---

## 5. Protocolo de Comunicación (`ROCAV-L`) e Higiene de Secretos

### 5.1 Formato Obligatorio de Prompts y Handoffs (`ROCAV-L`)
Toda delegación a un subagente o traspaso entre fases sigue la secuencia estricta del manual **ROCAV-L** (el **Rol** siempre primero para fijar el criterio técnico antes de planificar):

1. **Rol:** Identidad del agente especialista (`zk-crypto-architect`, `db-performance-engineer`, etc.) y modelo asignado (`pro`, `inherit`, `flash`, `flash_lite`).
2. **Planificación:** Desglose paso a paso (`CoT` para lógica/depuración, `ToT` para comparar alternativas arquitectónicas, `CoN` para sintetizar documentación/auditorías).
3. **Objetivo:** Entregable verificable concreto (ruta de archivo, endpoint, prueba KAT o migración).
4. **Contexto:** Archivos exactos afectados, resultado de `graphify query`, contrato de `packages/shared` y restricciones del entorno.
5. **Ajuste:** Límites negativos explícitos (p. ej. "NO importar `@prisma-vault/crypto` en `apps/api`", "NO usar `Buffer` en `packages/crypto`").
6. **Validación:** Comandos exactos ejecutados tras el último cambio (`pnpm test`, `pnpm lint`, `bruno`, `playwright`) y verificación contra criterios de aceptación.
7. **Loop:** Lista de bloqueos abiertos, máximo 3 preguntas concretas si falta contexto crítico, y siguiente paso exacto de iteración.

### 5.2 Regla Cero-Fugas en Comunicación y Logs
Queda **terminantemente prohibido** para todos los agentes:
- Imprimir, volcar o incluir en mensajes de handoff, logs de **Pino**, respuestas de error HTTP, fixtures de prueba en claro o notas de Obsidian:
  - Contraseñas maestras, frases de recuperación, `KEK`, `DEK`, `Argon2id` outputs intermedios, claves privadas `age`, tokens JWT reales, secretos TOTP, URLs pre-firmadas de R2/MinIO con firma activa o contenidos literales de archivos `.env`.
- En `apps/api`, Pino debe operar con lista `redact` explícita para `req.headers.authorization`, `req.headers.cookie`, `*.token`, `*.password`, `*.secret` y cualquier campo de verificador criptográfico.
- Si un agente detecta un secreto real en un archivo, log o salida de terminal durante la sesión, debe detener la tarea actual, notificar inmediatamente a `security-auditor` y al propietario (`Anderson-Oloroso`) y exigir rotación antes de continuar.
