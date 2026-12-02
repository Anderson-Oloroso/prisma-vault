# SKILLS.md — Catálogo de Skills, Estándares de Ingeniería, QA y GitFlow Superatómico · Prisma Vault

> **Proyecto:** Prisma Vault (`https://github.com/Anderson-Oloroso/prisma-vault.git`)
> **Autor / Propietario:** Henrik Anderson Oloroso García (`Anderson-Oloroso`)
> **Workspace:** Monorepo `pnpm 10` (`apps/web`, `apps/api`, `packages/crypto`, `packages/shared`, `database/`, `bruno/`, `e2e/`, `infra/docker/`, `infra/backups/`, `docs/`)

---

## 1. Catálogo de Skills Técnicas Instaladas Aplicables (28 Skills)

Antes de ejecutar cualquier tarea en el monorepo, el agente asignado debe activar y leer las skills correspondientes de esta matriz:

### 1.1 Especificación, Planificación, Documentación y Grafo
| Skill | Cuándo se activa en Prisma Vault | Ruta / Paquete Objetivo | Entregable / Criterio Exigido |
|---|---|---|---|
| `spec-driven-development` | Antes de diseñar cualquier endpoint, tabla o módulo criptográfico. | `docs/`, `packages/shared` | Especificación funcional, modelo de amenazas y criterios de aceptación trazables. |
| `planning-and-task-breakdown` | Al descomponer épicas (auth Zero-Knowledge, chunking 1 MiB, recuperación) en subtareas atómicas. | `docs/TASK.md`, backlog de ramas | Tareas acotadas a 1 responsabilidad y 1 rama efímera. |
| `documentation-and-adrs` | Al registrar decisiones irreversibles (parámetros Argon2id, formato de sobre KEK/DEK, R2 vs MinIO) o cerrar `README.md`. | `docs/DECISIONS.md`, `README.md` | ADR estructurado (*Contexto → Decisión → Consecuencias*) y README ejecutable. |
| `graphify` | Antes de explorar el repositorio o tras editar código fuente en cualquier paquete. | `graphify-out/graph.json` | Consulta previa (`graphify query`) y actualización AST (`graphify update .`). |

### 1.2 Seguridad y Auditoría
| Skill | Cuándo se activa en Prisma Vault | Ruta / Paquete Objetivo | Entregable / Criterio Exigido |
|---|---|---|---|
| `security-and-hardening` | Al configurar cabeceras HTTP, CSP para Web Workers, CORS, rate limiting, redacción Pino y backups `age`. | `apps/api`, `apps/web`, `infra/docker/` | Controles preventivos en frontera y `.env.example` sin valores secretos. |
| `security-audit` | En revisiones de aislamiento Zero-Knowledge, flujos KEK/DEK, recuperación y pre-release. | `packages/crypto`, `apps/api`, `apps/web` | Reporte de hallazgos con severidad, prueba de impacto y remediación verificada. |

### 1.3 Backend, APIs y Datos (PostgreSQL 17 + Redis 7 + MinIO/R2)
| Skill | Cuándo se activa en Prisma Vault | Ruta / Paquete Objetivo | Entregable / Criterio Exigido |
|---|---|---|---|
| `nodejs-backend-patterns` | Al construir servicios, repositorios, manejo centralizado de errores y logging estructurado. | `apps/api/src/` | Capas limpias `routes → controllers → services → repositories` en Node 22 ESM. |
| `nodejs-express-server` | Al configurar Express 5, middleware global, graceful shutdown y healthchecks. | `apps/api/src/server.ts` | Servidor Express 5 ESM tipado, sin fugas de stack trace y con apagado ordenado. |
| `api-and-interface-design` | Al definir endpoints REST, paginación, códigos HTTP, subida multiparte/pre-firmada y errores RFC-style. | `packages/shared`, `apps/api`, `bruno/` | Contrato consistente entre API, Web y colección `bruno/`. |
| `supabase-postgres-best-practices` | Al modelar esquemas, índices, transacciones, locks y consultas eficientes en PostgreSQL 17. | `database/{ddl,dml,dql}`, `apps/api/prisma/` | Scripts SQL separados (`ddl/`, `dml/`, `dql/`) e índices verificados contra N+1. |
| `postgres-docker-devops-doc` | Al parametrizar contenedores de PostgreSQL 17, Redis 7, MinIO, backups `age` y volúmenes. | `infra/docker/`, `infra/backups/` | `Dockerfile` + `docker-compose.yml` reproducibles con healthchecks reales. |

### 1.4 Frontend React 19, UI Bitema y Tipado Estricto
| Skill | Cuándo se activa en Prisma Vault | Ruta / Paquete Objetivo | Entregable / Criterio Exigido |
|---|---|---|---|
| `frontend-ui-engineering` | Al diseñar vistas de bóveda, estado de desbloqueo, progreso de cifrado en Worker y manejo de errores. | `apps/web/src/` | Componentes desacoplados, estados de carga/error claros y cero bloqueo de UI. |
| `vercel-react-best-practices` | Al optimizar renderizados en React 19, memoización, carga diferida y comunicación con Web Workers. | `apps/web/src/` | Sin *waterfalls* innecesarios ni fugas de listeners/Workers sin terminar. |
| `tailwind-css-patterns` | Al definir sistema de tokens de color, espaciado y tema claro/oscuro en Tailwind CSS v4. | `apps/web/src/styles/` | Bitema nativo consistente sin FOUC ni colores hardcoded fuera de tokens. |
| `shadcn` | Al componer modales, formularios, tablas de bóveda, diálogos destructivos y notificaciones. | `apps/web/src/components/ui/` | Primitivas `shadcn/ui` accesibles y personalizadas al tema de Prisma Vault. |
| `react-hook-form` | Al implementar formularios de registro, login, desbloqueo, cambio de master password y recovery key. | `apps/web/src/features/` | Validación controlada sin re-renders excesivos ni exposición de inputs en logs. |
| `zod` | En validación estricta de formularios cliente, variables de entorno y payloads HTTP en `apps/api`. | `packages/shared`, `apps/api`, `apps/web` | Esquemas únicos reutilizables y parseo seguro (`safeParse`) en toda frontera. |
| `typescript-advanced-types` | Al diseñar tipos discriminados de sobre cifrado, resultados `Result<T, E>` y contratos de Worker. | `packages/crypto`, `packages/shared`, `apps/*` | Tipado estricto de extremo a extremo sin `any` ni aserciones inseguras. |
| `accessibility` | En toda pantalla interactiva, modal de confirmación, visor de secretos y selector de tema. | `apps/web/src/` | Navegación completa por teclado, foco visible, `aria-*` correcto y contraste WCAG AA. |

### 1.5 Pruebas, Calidad, CI/CD y Entrega
| Skill | Cuándo se activa en Prisma Vault | Ruta / Paquete Objetivo | Entregable / Criterio Exigido |
|---|---|---|---|
| `test-driven-development` | Al implementar primitivas de `packages/crypto`, reglas de negocio críticas y bugfixes. | `packages/crypto`, `apps/api`, `apps/web` | Ciclo `Red → Green → Refactor` comenzando por el caso de fallo o vector KAT. |
| `vitest` | Para pruebas unitarias, KATs criptográficos e integración rápida de servicios/repositorios. | `packages/*`, `apps/*` | Suites deterministas con verificación explícita de `zeroize()` y bordes binarios. |
| `playwright` | Para flujos E2E reales en navegador, Web Worker, descarga descifrada y recuperación en navegador limpio. | `e2e/` | Tests sin sleeps arbitrarios y verificación en `browser.newContext()` limpio. |
| `code-review-and-quality` | Antes de mergear cualquier rama efímera hacia `develop` o `release/*`. | Todo el monorepo | Auditoría de complejidad, duplicidad, ESLint, tipos estrictos y fronteras. |
| `verification-before-completion` | Antes de reportar cualquier tarea o PR como terminada. | Todo el monorepo | Evidencia directa de comandos ejecutados tras el último edit (0 afirmaciones sin salida). |
| `git-workflow-and-versioning` | Al crear ramas efímeras, preparar `release/*` / `hotfix/*`, fusionar con `--no-ff` y etiquetar SemVer. | `.git`, `package.json`, `docs/` | Historial lineal por rama trazable y tags `vX.Y.Z` consistentes. |
| `commit-push-convention` | En cada commit y push dentro del monorepo. | Todo el repositorio | Mensajes Conventional Commits atómicos y validación previa al push. |
| `ci-cd-and-automation` | Al configurar pipelines de lint, typecheck, Vitest, Playwright, Gitleaks y builds Docker. | `.github/workflows/` | Pipelines reproducibles con fallo rápido ante violación de reglas de aislamiento. |
| `shipping-and-launch` | Al promover `release/*` a `main`, ejecutar preflight en Dokploy/Traefik/Cloudflare y verificar producción. | `infra/docker/`, `README.md` | Checklist de salida completo, backups `age` verificados y rollback documentado. |

---

## 2. Convenciones de Código Obligatorias

### 2.1 TypeScript 5.7 Estricto (Todo el Monorepo)
`tsconfig.base.json` y los `tsconfig.json` de cada workspace deben mantener como mínimo:
- `"strict": true`
- `"noImplicitAny": true`
- `"strictNullChecks": true`
- `"noUncheckedIndexedAccess": true`
- `"noImplicitReturns": true`
- `"noFallthroughCasesInSwitch": true`
- `"verbatimModuleSyntax": true`

Prohibido silenciar errores de compilación con `@ts-ignore` o casts `as any`. En casos excepcionales de interoperabilidad externa, usar `unknown` + validación **Zod** o *type guards* explícitos.

### 2.2 Node.js 22 ESM y Resolución de Módulos
- Todos los paquetes (`apps/api`, `packages/shared`, `packages/crypto`, `apps/web`) operan en **ES Modules nativos** (`"type": "module"` en `package.json`).
- **En `apps/api` (Node.js 22 ESM directo / `tsc`):** usar `module: "NodeNext"` y `moduleResolution: "NodeNext"`, escribiendo **extensiones `.js` explícitas** en todos los imports relativos (`import { vaultRouter } from './routes/vault.routes.js';`).
- **En `apps/web` (Vite 6) y paquetes consumidos vía bundler:** usar resolución `"bundler"` consistente y export maps explícitos (`exports`) en `packages/shared/package.json` y `packages/crypto/package.json` sin rutas internas opacas.
- Prohibido mezclar `require()`, `module.exports` o `__dirname` sin `import.meta.url`.

### 2.3 Arquitectura por Capas en `apps/api` (Express 5 + Prisma + Pino + Zod)
Estructura obligatoria dentro de `apps/api/src/`:

```text
apps/api/src/
├── config/          # Validación Zod de env y clientes (Prisma, Redis, S3/R2, Pino)
├── middleware/      # auth-jwt, csrf-origin, rate-limit, validate, error-handler, security-headers
├── routes/          # Definición de endpoints HTTP y enlace de middleware
├── controllers/     # Extracción de req validado, invocación a service, respuesta HTTP
├── services/        # Reglas de negocio (cuotas, estados de blobs, tokens, metadatos, emergency)
├── repositories/    # Acceso exclusivo a Prisma (PostgreSQL 17), Redis 7 y MinIO/R2
└── server.ts        # Arranque ESM + graceful shutdown (SIGINT/SIGTERM)
```

Reglas de dependencia entre capas:
1. `routes` solo conecta `middleware/` (`zod`, `rate-limit`, `auth-jwt`, `csrf-origin`) con `controllers`. Prohibido consultar Prisma o Redis desde `routes`.
2. `controllers` no contienen lógica de negocio ni queries SQL/Prisma.
3. `services` coordinan `repositories` y lanzan errores tipados de dominio capturados por el middleware centralizado de errores en Express 5.
4. **Pino** debe configurarse con `redact` para suprimir `req.headers.authorization`, `req.headers.cookie`, `*.password`, `*.authProof`, `*.recoveryCode`, `*.token` y `*.secret`.

### 2.4 Aislamiento Absoluto `apps/api` ↔ `packages/crypto` (ESLint)
La regla `no-restricted-imports` es **obligatoria y bloqueante en CI** dentro de `apps/api`:

```js
// apps/api/eslint.config.js (extracto normativo)
{
  rules: {
    'no-restricted-imports': [
      'error',
      {
        patterns: [
          {
            group: [
              '@prisma-vault/crypto',
              '@prisma-vault/crypto/*',
              '**/packages/crypto/**'
            ],
            message:
              'VIOLACIÓN ZERO-KNOWLEDGE: apps/api tiene estrictamente prohibido importar packages/crypto.'
          }
        ]
      }
    ]
  }
}
```
Adicionalmente, `apps/api/package.json` **no debe listar** `@prisma-vault/crypto` en `dependencies`, `devDependencies` ni `peerDependencies`.

### 2.5 Criptografía en Memoria (`packages/crypto` y Web Worker en `apps/web`)
- **Tipos binarios:** Usar exclusivamente `Uint8Array` (y `DataView` para encabezados binarios en big-endian). Prohibido depender de `Buffer` de Node.js en `packages/crypto` o en el Web Worker.
- **Primitivas únicas permitidas:**
  - KDF de contraseña: **Argon2id** vía `hash-wasm`.
  - Expansión/separación de claves: **HKDF-SHA-256** vía `@noble/hashes/hkdf` + `@noble/hashes/sha2`.
  - Cifrado autenticado: **XChaCha20-Poly1305** vía `@noble/ciphers/chacha` con nonce aleatorio de **24 bytes** (`crypto.getRandomValues`).
- **Jerarquía KEK/DEK/FileKey y Chunking:**
  - `VaultWrapKey (KEK)` envuelve la **`Vault DEK` (256 bits aleatoria)** que cifra los `vault_items` con `AAD = user_id || vault_id || item_id || item_version || schema_version`.
  - Cada documento legal genera su propia **`FileKey` aleatoria de 256 bits** envuelta con `Vault DEK`, y se procesa en flujo (*streaming*) en **chunks de exactamente `1 MiB` (`1_048_576` bytes)** de texto claro (último chunk `<= 1 MiB`), vinculando en **AAD** (`file_id`, `chunk_index`, `is_final_chunk`) para detectar truncamiento o reordenamiento.
- **Limpieza determinista (`zeroize`):** Todo buffer temporal con contraseña, salida Argon2id, KEK o DEK en claro debe limpiarse con `zeroize(buf)` (`buf.fill(0)`) dentro de un bloque `try { ... } finally { zeroize(...); }`.
- **Ejecución fuera del hilo principal:** Ningún cifrado/descifrado o derivación Argon2id se ejecuta en el hilo principal de React; toda operación pesada corre dentro del **Web Worker** de `apps/web` transfiriendo `ArrayBuffer` cuando corresponda para evitar copias residuales.

### 2.6 UI Bitema Accesible (`apps/web`)
- React 19 + Vite 6 + Tailwind CSS v4 + `shadcn/ui`.
- **Bitema obligatorio (claro / oscuro):** tokens semánticos CSS (`--background`, `--foreground`, `--surface`, `--border`, `--accent`, `--destructive`) aplicados desde `<head>` antes del primer pintado para evitar FOUC y respetando `prefers-color-scheme` + preferencia persistida del usuario.
- **Accesibilidad:** HTML5 semántico (`main`, `nav`, `section`, `dialog`), cierre con `Escape` y trampa de foco en modales de bóveda, etiquetas `<label>` explícitas en formularios `react-hook-form`, mensajes `aria-live="polite"` para progreso de cifrado por chunks y contraste mínimo **WCAG 2.1 AA**.

---

## 3. Estrategia de Verificación y Compuertas de Calidad

Ninguna rama `feature/*`, `fix/*`, `security/*` o `release/*` puede fusionarse sin superar estos 4 niveles de verificación:

### 3.1 KATs Criptográficos y Pruebas Unitarias (`Vitest`)
Ubicación: `packages/crypto/tests/` y suites unitarias por paquete.
1. **KATs RFC 9106 (Argon2id):** Vectores oficiales de referencia verificando salida exacta ante `salt`, memoria, iteraciones y paralelismo definidos.
2. **KATs RFC 5869 (HKDF-SHA-256):** Vectores de extracción y expansión (`PRK` y `OKM`) + prueba de separación de dominio entre `info` distintos (`prisma-vault:v1:auth-key` vs `prisma-vault:v1:vault-wrap-key`).
3. **KATs XChaCha20-Poly1305:** Vectores conocidos para cifrado/descifrado, verificación de rechazo inmediato ante modificación de 1 bit en *ciphertext*, *nonce*, *tag* Poly1305 o `AAD`.
4. **Pruebas estructurales de bóveda:**
   - Envoltura y desenvoltura **KEK/DEK** (incluyendo cambio de contraseña sin re-cifrar todos los blobs cuando aplica rotación de KEK).
   - **Chunking de `1 MiB` (`1048576` B):** pruebas en fronteras exactas (`0 B`, `1 B`, `1048575 B`, `1048576 B`, `1048577 B`, múltiples chunks) y detección de chunks reordenados o truncados.
   - **Verificación de `zeroize()`:** confirmar que los buffers sensibles quedan rellenos de `0x00` tanto en rutas exitosas como cuando ocurre un error dentro del bloque `try/finally`.

### 3.2 Integración de API (`Bruno` + Docker PostgreSQL 17 / Redis 7 / MinIO)
1. Levantar dependencias reales con `docker compose -f infra/docker/docker-compose.yml up -d` (PostgreSQL 17, Redis 7, MinIO).
2. Ejecutar migraciones y scripts `database/{ddl,dml,dql}` verificando que la API responde sin errores de esquema.
3. Correr la colección versionada en `bruno/` (CLI `bru run`) cubriendo:
   - Registro/autenticación con verificador opaco (confirmar que ningún payload contiene contraseña ni KEK en claro).
   - Emisión de URLs pre-firmadas / subida y descarga de blobs cifrados en MinIO.
   - Límites de tamaño, errores Zod `400`/`422`, rate limiting `429` y acceso no autorizado `401`/`403`.

### 3.3 E2E en Navegador Real (`Playwright` en `e2e/`)
Ejecución obligatoria contra el stack integrado (`apps/web` + `apps/api` + PostgreSQL + Redis + MinIO):
1. Creación de cuenta, desbloqueo de bóveda en Web Worker, subida de archivo multi-chunk (`> 1 MiB`) y descarga con integridad byte-a-byte verificada.
2. Cambio entre modo claro y modo oscuro + verificación de navegación por teclado y atributos ARIA críticos.
3. **Prueba obligatoria de recuperación en navegador limpio:** abrir un `browser.newContext()` completamente aislado (sin `localStorage`, `sessionStorage`, `IndexedDB` ni cookies previas), ejecutar el flujo de recuperación usando credenciales/Recovery Key, recuperar la KEK/DEK y descifrar con éxito un archivo subido previamente.

### 3.4 Seguridad Continua y Higiene de Repositorio
- **Gitleaks:** escaneo sobre árbol de trabajo e historial de commits en cada PR y pre-commit (0 hallazgos permitidos).
- **Auditoría de dependencias:** `pnpm audit --audit-level=high` sin vulnerabilidades `high` o `critical` sin mitigación documentada.
- **Aislamiento de módulos:** `pnpm --filter @prisma-vault/api lint` validando `no-restricted-imports` y revisión de `apps/api/package.json`.

---

## 4. GitFlow Superatómico

### 4.1 Modelo de Ramas
- **Ramas permanentes (protegidas, prohibido push directo y force-push):**
  - `main`: código en producción, cada estado corresponde a un tag SemVer `vX.Y.Z`.
  - `develop`: rama de integración continua; recibe únicamente merges revisados vía `--no-ff`.
- **Ramas efímeras (se crean desde `develop` salvo `hotfix/*`):**
  - `docs/<tema>`: documentos maestros en `docs/` y `README.md`.
  - `feature/<alcance>`: nuevas capacidades funcionales (`feature/crypto-chunk-stream`, `feature/web-vault-unlock`).
  - `fix/<alcance>`: correcciones de bugs no críticos detectados en `develop`.
  - `security/<alcance>`: endurecimiento, parches de dependencias, reglas CSP/rate-limit o correcciones criptográficas.
  - `chore/<alcance>`: mantenimiento de workspace, Docker, CI o dependencias (`chore/docker-compose-local`).
  - `release/vX.Y.Z`: congelación de características, bumping de versión y QA final antes de pasar a `main` y re-integrar en `develop`.
  - `hotfix/vX.Y.Z`: creada **desde `main`** para corregir incidentes críticos en producción; se fusiona con `--no-ff` en `main` **y** en `develop`.

### 4.2 Commits Atómicos (Conventional Commits)
Cada commit debe representar **un único cambio lógico compilable y verificable**, usando exclusivamente estos tipos principales:
- `feat(scope):` nueva funcionalidad (ej. `feat(crypto): implement 1 MiB XChaCha20-Poly1305 chunk stream`).
- `fix(scope):` corrección de defecto (ej. `fix(api): enforce zod schema on presigned upload route`).
- `docs(scope):` documentación, ADRs, diagramas o especificaciones (ej. `docs(database): add initial ddl schema for vaults and blobs`).
- `sec(scope):` endurecimiento, redacción de logs, CSP, parches de seguridad o isolation checks (ej. `sec(api): forbid crypto package import via eslint`).
- `test(scope):` pruebas KAT, Vitest, Bruno o Playwright (ej. `test(e2e): verify clean-browser vault recovery flow`).
- `chore(scope):` mantenimiento de workspace, Docker, CI o dependencias (ej. `chore(docker): configure age encrypted postgres backup job`).

Scopes válidos recomendados: `crypto`, `shared`, `api`, `web`, `database`, `bruno`, `e2e`, `docker`, `ci`, `docs`, `repo`.

### 4.3 Política de Merge y Versionado SemVer
- **Merge obligatorio con `--no-ff`:**
  ```bash
  git checkout develop
  git merge --no-ff feature/<alcance>
  ```
  Preserva la historia agrupada de cada rama efímera sin aplastar la trazabilidad ni reescribir commits compartidos.
- **Tags SemVer (`vX.Y.Z`):**
  - `MAJOR` (`X`): cambio incompatible en formato de sobre cifrado KEK/DEK o contrato de API pública.
  - `MINOR` (`Y`): nueva capacidad compatible hacia atrás.
  - `PATCH` (`Z`): `fix/*`, `security/*` o `hotfix/*` compatible hacia atrás.
  - Etiquetado exclusivo sobre `main` al cerrar `release/vX.Y.Z` o `hotfix/vX.Y.Z`:
    ```bash
    git tag -a vX.Y.Z -m "release(prisma-vault): vX.Y.Z"
    ```

### 4.4 Checklist Pre-Commit y Pre-Merge Obligatorio
Antes de cada commit o apertura de PR hacia `develop` / `main`, verificar en orden:
1. `[ ]` El cambio pertenece estrictamente al alcance de la rama efímera actual (sin archivos mezclados de otras tareas).
2. `[ ]` `pnpm typecheck` pasa sin errores bajo TypeScript 5.7 estricto (`noImplicitAny`, `strictNullChecks`).
3. `[ ]` `pnpm lint` pasa en todos los workspaces afectados, incluyendo `no-restricted-imports` en `apps/api`.
4. `[ ]` Si se modificó `packages/crypto` o Web Worker: los KATs RFC 9106/5869/XChaCha20-Poly1305 y pruebas de `zeroize()` pasan en Vitest.
5. `[ ]` Si se modificaron endpoints de `apps/api`: la colección `bruno/` está actualizada y validada contra Docker local.
6. `[ ]` Si se modificaron flujos de bóveda/recuperación: `e2e/` Playwright pasa incluyendo el escenario de navegador limpio.
7. `[ ]` Gitleaks detecta `0` secretos, `.env` no está trackeado y `.env.example` refleja cualquier variable nueva.
8. `[ ]` Si el repo usa `graphify-out/graph.json` y cambió código fuente: ejecutado `graphify update .`.
