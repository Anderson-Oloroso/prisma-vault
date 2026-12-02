# Stack Tecnológico y Arquitectura Criptográfica — Prisma Vault (`prisma-vault`)

> **Proyecto:** Prisma Vault (`prisma-vault`)  
> **Repositorio:** `https://github.com/Anderson-Oloroso/prisma-vault.git`  
> **Autor:** Henrik Anderson Oloroso García (`Anderson-Oloroso`)  
> **Naturaleza del sistema:** Bóveda personal **Zero-Knowledge** accesible desde cualquier navegador limpio para resguardar credenciales, códigos de recuperación 2FA/semillas TOTP, llaves SSH/criptográficas y documentos legales críticos (PDF/escaneos de hasta **50 MB** por archivo), resistente al robo o pérdida simultánea de teléfono y laptop sin depender de SMS ni de un único dispositivo.

---

## 1. Principios de Diseño del Stack

La selección tecnológica de **Prisma Vault** responde a cuatro invariantes de ingeniería:

1. **Aislamiento Zero-Knowledge verificable estáticamente:** Todo material criptográfico en claro (`Master Password`, `Secret Key`, `MK`, `VaultWrapKey`, `Vault DEK`, `FileKey` y payloads descifrados) se procesa únicamente dentro de un **Web Worker dedicado** en el navegador (`apps/web/src/workers/crypto.worker.ts`) usando `packages/crypto`. El backend (`apps/api`) tiene prohibido importar `packages/crypto` mediante regla ESLint (`no-restricted-imports`) y separación de dependencias en `pnpm` workspaces.
2. **Resiliencia ante robo de dispositivo sin SMS:** La autenticación fuerte descansa en **WebAuthn / FIDO2** (mínimo 2 llaves independientes) y **10 códigos de recuperación offline** (>= 80 bits) impresos en la Hoja de Emergencia física, más **TOTP RFC 6238** opcional. El canal SMS queda explícitamente prohibido.
3. **Estandarización criptográfica auditada:** Solo se emplean primitivas modernas con especificación formal (RFC 9106, RFC 5869, RFC 8439, `draft-irtf-cfrg-xchacha`, RFC 8037/8032, RFC 6238, RFC 8446, W3C WebAuthn), implementadas en librerías auditadas y sin dependencias opacas.
4. **Arquitectura desacoplada y reproducible:** Monorepo `pnpm` 10 en TypeScript 5.7 + Node.js 22 LTS (ESM), backend por capas estrictas (`routes -> controllers -> services -> repositories`), datos separados en `database/{ddl,dml,dql}` + Prisma ORM sobre PostgreSQL 17, y despliegue containerizado multi-stage no-root con Docker Compose (local) y Dokploy + Traefik TLS 1.3 detrás de Cloudflare (producción).

---

## 2. Arquitectura del Monorepo (`pnpm` 10 Workspaces)

```text
prisma-vault/
├── .github/workflows/           # ci.yml (lint, typecheck, vitest, KATs, playwright, gitleaks, pnpm audit)
├── apps/
│   ├── web/                     # SPA React 19 + Vite 6 + TypeScript 5.7 + Tailwind v4 + shadcn/ui
│   │   ├── src/workers/
│   │   │   └── crypto.worker.ts # Web Worker aislado (Argon2id, HKDF, XChaCha20-Poly1305)
│   │   └── Dockerfile
│   └── api/                     # Backend Node.js 22 LTS (ESM) + Express 5 + TypeScript 5.7
│       ├── prisma/              # schema.prisma + migrations/
│       ├── src/
│       │   ├── config/          # env.ts (validación Zod), logger.ts (Pino redactado)
│       │   ├── middleware/      # auth-jwt, csrf-origin, rate-limit, validate, error-handler, security-headers
│       │   ├── routes/          # Enrutamiento HTTP declarativo
│       │   ├── controllers/     # Adaptación HTTP req/res (sin lógica de negocio)
│       │   ├── services/        # Orquestación auth, sesiones, bóveda cifrada, R2/MinIO, emergency
│       │   ├── repositories/    # Acceso a PostgreSQL 17 (Prisma) y Redis 7
│       │   └── server.ts
│       └── Dockerfile
├── packages/
│   ├── crypto/                  # Motor criptográfico cliente-only (NUNCA importado por apps/api)
│   └── shared/                  # Esquemas Zod públicos, tipos DTO ciphertext-only y constantes de contrato
├── database/
│   ├── ddl/                     # Definición de esquemas, tablas, PK/FK, índices y RLS PostgreSQL 17
│   ├── dml/                     # Funciones, triggers de auditoría/updated_at y semillas base
│   └── dql/                     # Consultas parametrizadas de verificación y auditoría
├── bruno/                       # Colección HTTP versionada para pruebas reproducibles de API
├── e2e/                         # Pruebas Playwright (incluye recuperación en navegador limpio)
├── infra/
│   ├── docker/                  # docker-compose.yml (local: pg17, redis7, minio, mailpit), docker-compose.prod.yml
│   └── backups/                 # Scripts pg_dump cifrados con age + sincronización off-site R2
├── docs/                        # Los 8 documentos maestros de planificación y arquitectura
├── .env.example                 # Plantilla de variables sin secretos
├── .gitignore                   # Reglas estrictas contra fugas (.env*, *.pem, *.key, backups/)
├── pnpm-workspace.yaml          # Definición de workspaces + política strictDepBuilds / allowBuilds
└── README.md
```

### Frontera Estática Cliente/Servidor

- **`packages/crypto` -> exclusivo de `apps/web`:** `apps/api/package.json` no declara `@prisma-vault/crypto` como dependencia y la configuración raíz de ESLint impone `no-restricted-imports` bloqueando cualquier referencia directa o relativa hacia `packages/crypto` desde `apps/api/**`.
- **Control de scripts en `pnpm` 10:** El monorepo fija `"packageManager": "pnpm@10.x"` y configura `strictDepBuilds: true` junto con una lista explícita `allowBuilds` en `pnpm-workspace.yaml` para aprobar únicamente scripts nativos auditados (ej. compilación/binarios de `@node-rs/argon2` o `prisma`), ejecutando instalaciones en CI con `--frozen-lockfile`.

---

## 3. Inventario Completo del Stack Tecnológico

| Capa | Tecnología / Librería | Línea / Versión Objetivo | Rol Exacto en Prisma Vault | Justificación Técnica |
| :--- | :--- | :--- | :--- | :--- |
| **Gestor y Monorepo** | `pnpm` Workspaces | `10.x` | Gestión de `apps/web`, `apps/api`, `packages/crypto`, `packages/shared` | Deduplicación estricta sin dependencias fantasma, bloqueo determinista (`pnpm-lock.yaml`) y control de lifecycle scripts (`strictDepBuilds`, `allowBuilds`). |
| **Lenguaje y Runtime** | `Node.js` LTS (ESM) + `TypeScript` | `22.x LTS` + `5.7.x` | Runtime backend ESM nativo y tipado estricto compartido en todo el monorepo | Soporte de compilación caché V8, WebCrypto estándar en Node/navegador, ESM puro y verificación estática estricta (`strict: true`). |
| **Frontend UI** | `React` + `Vite` | `19.x` + `6.x` | SPA rápida, árbol de componentes reactivo y empaquetado ESM de Worker dedicado | React 19 provee auto-escaping contra XSS en JSX y gestión limpia de formularios; Vite 6 compila `crypto.worker.ts` como módulo aislado sin `blob:` en producción. |
| **Estilos y Accesibilidad** | `Tailwind CSS` + `shadcn/ui` | `4.x` + componentes locales | Sistema de diseño bitema (modo claro / modo noche), Mobile-First, WCAG AA | Cero CSS-in-JS inseguro en runtime; primitivas accesibles (foco por teclado, roles ARIA, contraste AA) sin dependencias externas opacas. |
| **Estado Remoto y Formularios** | `TanStack Query` + `React Hook Form` + `Zod` | `5.x` + `7.x` + `4.x` | Caché de blobs cifrados (nunca llaves), manejo de formularios y validación | TanStack Query controla ciclos de vida e invalidación al bloquear sesión; RHF + Zod evitan re-renders innecesarios y validan entradas antes de enviarlas al Worker. |
| **Backend HTTP** | `Express` | `5.x` | Servidor HTTP modular por capas (`routes -> controllers -> services -> repositories`) | Manejo nativo de errores en handlers `async` sin wrappers frágiles, madurez de middleware y compatibilidad directa con ecosistemas Helmet/CORS/rate-limit. |
| **Validación y Logging** | `zod` + `pino` | `4.x` + `10.x` | Validación estricta de DTOs en frontera HTTP y logs JSON estructurados | Zod tipa y rechaza cargas malformadas (422); Pino ofrece bajo overhead con `redact` nativo para censurar cookies, `Authorization`, `authProof` y datos WebAuthn. |
| **Hardening HTTP y Abuso** | `helmet` + `cors` + `express-rate-limit` + `rate-limit-redis` | `8.x` + `2.x` + `8.x` + `6.x` | Cabeceras CSP/HSTS, lista blanca CORS y limitación distribuida | `rate-limit-redis` sincroniza contadores en Redis 7 entre réplicas para frenar fuerza bruta en auth y pre-login sin depender de memoria por instancia. |
| **KDF Cliente (WASM)** | `hash-wasm` (`argon2id`) | `4.x` | Derivación de `MK` y `AuthProof` dentro de `crypto.worker.ts` (RFC 9106) | WebAssembly empaquetado con ejecución memory-hard determinista (~100–300 ms con 64 MiB) sin bloquear el hilo principal de la UI. |
| **HKDF & Primitivas Hash** | `@noble/hashes` (`hkdf`, `sha256`) | `2.x` | Sal compuesta (`SHA-256`) y expansión de dominios (`HKDF-SHA-256`, RFC 5869) | Auditoría independiente, cero dependencias transitivas, implementación en tiempo constante y tree-shaking granular (`@noble/hashes/hkdf.js`, `sha2.js`). |
| **Cifrado AEAD Cliente** | `@noble/ciphers` (`xchacha20poly1305`) | `2.x` | Cifrado autenticado de `Vault DEK`, ítems y chunks de documentos de hasta 50 MB | Soporta nonces aleatorios de 192 bits sin riesgo de colisión multi-dispositivo (`draft-irtf-cfrg-xchacha`) y supera la ausencia de XChaCha20 en WebCrypto nativo. |
| **KDF Servidor** | `@node-rs/argon2` | `2.x` | Segundo hashing de `AuthProof` -> `auth_verifier_hash` y códigos de recuperación | Binding nativo N-API en Rust de Argon2id sin dependencias C++ frágiles de compilación y alta velocidad controlada en servidor. |
| **2FA sin SMS** | `@simplewebauthn/server` + `@simplewebauthn/browser` + `otpauth` | `14.x` + `14.x` + `9.x` | Registro/autenticación FIDO2 (>= 2 llaves) y TOTP RFC 6238 opcional | WebAuthn vincula la firma al origen (`rpID`), neutralizando phishing; `otpauth` provee soporte estándar RFC 6238 sin dependencia de SMS ni proveedor externo. |
| **Tokens de Sesión** | `jose` (`EdDSA` / `Ed25519`) | `6.x` | Firma y verificación de Access Tokens JWT (TTL 10 min, en RAM JS) | Curva Edwards `Ed25519` (RFC 8037 / RFC 8032): firmas compactas y rápidas, resistentes a ataques de padding o confusión de algoritmo RSA/HMAC. |
| **Base de Datos Relacional** | `PostgreSQL` + `Prisma ORM` | `17.x` + `7.x` | Persistencia ACID de cuentas, credenciales, sesiones, ítems cifrados y `audit_logs` | Soporte robusto de `JSONB` (`kdf_params`), `BYTEA`, UUIDs, consultas parametrizadas vía Prisma y scripts explícitos en `database/{ddl,dml,dql}`. |
| **Estado Efímero / Caché** | `Redis` | `7.x` | Familias de refresh tokens, retos WebAuthn con TTL y `rate-limit-redis` | Operaciones atómicas en memoria con expiración TTL nativa para revocación instantánea de familias de tokens comprometidos. |
| **Almacenamiento de Objetos** | `MinIO` (local) / `Cloudflare R2` (prod) | S3 API compatible | Almacenamiento de blobs binarios cifrados por chunks (documentos hasta 50 MB) | Mantiene archivos pesados fuera de PostgreSQL; cero tarifas de egreso en R2; aislamiento de metadatos mediante claves de objeto opacas (`file_id`). |
| **Contenedores y Proxy** | `Docker` (no-root) + `Dokploy` + `Traefik` + `Cloudflare` | Compose v2 / Traefik v3 | Empaquetado reproducible, terminación TLS 1.3 (RFC 8446), WAF y DDoS | Multi-stage builds reducen superficie de ataque; Cloudflare + Traefik garantizan TLS 1.3 extremo-a-borde y headers de seguridad uniformes. |
| **Respaldos Off-Site** | `pg_dump` + `age` -> bucket `R2` separado | `PostgreSQL 17` + `age` v1.x | Respaldo diario automatizado y cifrado asimétricamente fuera del servidor | El servidor solo posee la llave pública `age1...`; ni comprometiendo el host de producción pueden descifrarse respaldos históricos. |
| **Testing y AppSec CI** | `Vitest` + `Playwright` + `Bruno` + `Gitleaks` + `pnpm audit` | `5.x` + `1.x` + CLI/GUI | Pruebas unitarias/KATs, E2E navegador real, contratos HTTP y escaneo de secretos | Valida vectores criptográficos oficiales (KATs), flujos Zero-Knowledge en navegador real, contratos API reproducibles (`bruno/`) e higiene de repositorio. |

> [!NOTE]
> Las versiones indicadas representan las líneas estables objetivo del proyecto; la versión exacta resuelta en cada entorno queda fijada de forma determinista por `pnpm-lock.yaml` en la raíz del monorepo.

---

## 4. Arquitectura Criptográfica y Parámetros Justificados

### 4.1 Modelo Dual-Secret y Construcción de la Sal Compuesta

Prisma Vault nunca confía la seguridad de la bóveda únicamente a una contraseña memorizable:

- **`Master Password (MP)`:** Passphrase elegida por el usuario con longitud mínima obligatoria de **16 caracteres** (`>= 16 chars`). Permanece siempre en el cliente.
- **`Secret Key (SK)`:** Secreto aleatorio de **128 bits** generado mediante el CSPRNG del navegador (`crypto.getRandomValues(new Uint8Array(16))`), protegido con un **checksum de 12 bits** (`140` bits totales = `28` símbolos en alfabeto **Base32 Crockford**, excluyendo `I`, `L`, `O`, `U`) bajo el formato canónico **`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`** y resguardado en la **Hoja de Emergencia física**. El servidor jamás recibe ni almacena `SK`.

> [!NOTE]
> **Exactitud matemática Base32 Crockford (128 bits íntegros + checksum):** Cada símbolo Base32 Crockford codifica 5 bits (`28 * 5 = 140` bits). Los primeros 128 bits corresponden íntegros a la entropía CSPRNG y los 12 bits restantes actúan como dígito verificador de integridad (`CRC-12` / `SHA-256` truncado), permitiendo detectar errores de transcripción al instante en el navegador limpio antes de ejecutar Argon2id.

Antes de invocar Argon2id, el cliente solicita `user_server_salt` (32 bytes aleatorios por cuenta almacenados en `users`) y los parámetros `kdf_params` mediante pre-login, y construye una **sal compuesta de 32 bytes**:

```text
normalized_email = lowercase(trim(email))
salt = SHA-256(normalized_email || user_server_salt || canonical_bytes(SK))
```

La concatenación se codifica con delimitadores/longitudes canónicas en `packages/crypto` para impedir colisiones por ambigüedad de fronteras. Esto vincula la derivación criptográfica a tres factores independientes: identidad de la cuenta, sal aleatoria de servidor y secreto físico `SK`.

### 4.2 KDF en Web Worker y Separación de Dominios

```mermaid
flowchart TD
    MP["Master Password (MP >= 16 chars)"] --> Worker
    SK["Secret Key (SK 128-bit Base32 Crockford)"] --> SaltHash
    Email["normalized_email + user_server_salt"] --> SaltHash
    SaltHash["SHA-256 -> salt (32 bytes)"] --> Worker["Web Worker: Argon2id via hash-wasm (m=65536 KiB, t=3, p=1)"]
    Worker --> MK["Master Key (MK, 32 bytes en RAM Worker)"]

    MK -->|"HKDF-Expand: prisma-vault:v1:auth-key"| AuthKey["AuthKey (32 bytes)"]
    MK -->|"HKDF-Expand: prisma-vault:v1:vault-wrap-key"| KEK["VaultWrapKey / KEK (32 bytes en RAM Worker)"]

    AuthKey -->|"Argon2id(AuthKey, auth_salt)"| AuthProof["AuthProof -> TLS 1.3 -> API"]
    AuthProof -->|"@node-rs/argon2 en API"| Verifier["auth_verifier_hash en PostgreSQL"]

    KEK -->|"XChaCha20-Poly1305 Unwrap/Wrap"| DEK["Vault DEK (256-bit aleatoria)"]
    DEK -->|"AAD = user_id || vault_id || item_id || item_version || schema_version"| Items["vault_items (payloads JSON cifrados)"]
    DEK -->|"Wrap FileKey"| FileKey["FileKey (256-bit aleatoria por archivo)"]
    FileKey -->|"Chunks 1 MiB + AAD = file_id || chunk_index || is_final_chunk"| Chunks["Blobs opacos en MinIO / Cloudflare R2"]
```

#### Parámetros Argon2id (`hash-wasm`, RFC 9106 versión `v=19`)

| Parámetro | Valor Configurado | Campo `kdf_params` | Justificación de Seguridad y Eficiencia |
| :--- | :--- | :--- | :--- |
| **Algoritmo** | `Argon2id` | `algorithm: "argon2id"` | Combina resistencia contra ataques side-channel (fase `i`) y contra cracking GPU/ASIC (fase `d`), recomendado por RFC 9106 y OWASP. |
| **Memoria (`m`)** | `65536` KiB (**64 MiB**) | `memoryKiB: 65536` | Supera más de 3x el mínimo baseline OWASP (19 MiB) sin provocar cierres OOM en móviles de gama media dentro de un Web Worker. |
| **Iteraciones (`t`)** | `3` pasadas | `iterations: 3` | Eleva el coste temporal sobre memorias rápidas manteniendo una latencia usable en navegador (~80–120 ms en escritorio, ~180–350 ms en móvil). |
| **Paralelismo (`p`)** | `1` lane | `parallelism: 1` | Evita requerir múltiples hilos WASM (`SharedArrayBuffer` + cabeceras COOP/COEP restrictivas), asegurando portabilidad total en cualquier navegador limpio. |
| **Longitud (`T`)** | `32` bytes (256 bits) | `hashLength: 32` | Alimenta directamente `MK` con 256 bits uniformes para expansión HKDF-SHA-256. |
| **Versionado** | JSONB por usuario | `version: 1` | Permite endurecer parámetros (`memoryKiB` / `iterations`) de forma progresiva al iniciar sesión sin romper cuentas heredadas. |

#### Separación de Dominios HKDF-SHA-256 (RFC 5869 vía `@noble/hashes`)

Dado que `MK` ya posee 256 bits de entropía uniforme derivados por Argon2id, se invoca `expand(sha256, MK, domainLabel, 32)` con etiquetas de dominio disjuntas:

1. **`AuthKey = HKDF-Expand(MK, "prisma-vault:v1:auth-key")`:**
   - El cliente deriva `AuthProof = Argon2id(AuthKey, auth_salt)` (sal de autenticación independiente) y lo transmite únicamente sobre **TLS 1.3** (RFC 8446).
   - El servidor **vuelve a hashear** `AuthProof` mediante **`@node-rs/argon2`** antes de persistir o verificar contra `auth_verifier_hash` en PostgreSQL.
   - **Propiedad Zero-Knowledge:** Ni con acceso total a la memoria del servidor o a un volcado de PostgreSQL es posible invertir `AuthProof` hacia `AuthKey`, ni de `AuthKey` hacia `MK` o `VaultWrapKey`.
2. **`VaultWrapKey (KEK) = HKDF-Expand(MK, "prisma-vault:v1:vault-wrap-key")`:**
   - Reside exclusivamente en la RAM del Web Worker.
   - Envuelve y desenvuelve la **`Vault DEK` (256 bits aleatoria)** almacenada como `encrypted_dek` en PostgreSQL.
   - **Eficiencia operativa:** Permite rotar `MP` o `SK` re-derivando únicamente `MK -> VaultWrapKey` y re-envolviendo `encrypted_dek`, sin descargar ni re-cifrar cientos de ítems o gigabytes de documentos legales.

### 4.3 Cifrado Autenticado AEAD: XChaCha20-Poly1305 (`@noble/ciphers`)

Todos los datos de bóveda usan **AEAD XChaCha20-Poly1305** (`draft-irtf-cfrg-xchacha` sobre RFC 8439) con **nonces aleatorios de 192 bits (24 bytes)** generados con CSPRNG (`randomBytes(24)`).

- **Ítems estructurados (`vault_items`):**
  - Cifrados con `Vault DEK` y **Datos Autenticados Asociados (AAD)** canónicos:
    ```text
    AAD_item = canonicalEncode(user_id, vault_id, item_id, item_version, schema_version)
    ```
  - **Protección:** Vincula criptográficamente el texto cifrado al propietario, a la bóveda, al identificador del registro y a su versión de esquema/registro, bloqueando ataques de trasplante entre usuarios (IDOR a nivel de base de datos) y rollback silencioso de versiones antiguas.

- **Documentos legales hasta 50 MB (`encrypted_documents`):**
  - Cada documento recibe una **`FileKey` aleatoria de 256 bits** generada en el Web Worker y envuelta con `Vault DEK` (`encrypted_file_key`, `file_key_nonce`).
  - El archivo se lee y cifra por **streaming en chunks de 1 MiB (`1,048,576` bytes)**, cada uno con nonce aleatorio de 24 bytes y AAD específico por fragmento:
    ```text
    AAD_chunk = canonicalEncode(file_id, chunk_index, is_final_chunk)
    ```
  - **Protección:** Impide que un almacenamiento S3/R2 comprometido reordene chunks, elimine bloques intermedios o trunque el final de un PDF legal sin provocar fallo inmediato de verificación del tag Poly1305 de 128 bits.
  - **Privacidad de metadatos:** El nombre original del archivo, extensión y tipo MIME viven cifrados dentro de `encrypted_metadata` (con `Vault DEK`) y/o en `vault_items`; en PostgreSQL y en MinIO/Cloudflare R2 únicamente existen identificadores opacos (`object_key` UUID), tamaños cifrados y digests de integridad de chunks.

### 4.4 Higiene de Memoria en Cliente

- **Aislamiento de almacenamiento:** Prohibición absoluta de persistir `MP`, `SK`, `MK`, `VaultWrapKey`, `DEK`, `FileKey` o Access Tokens JWT en `localStorage`, `sessionStorage`, `IndexedDB`, cookies accesibles por JS o estado global de React.
- **Borrado activo (`Uint8Array.fill(0)`):** El Web Worker mantiene referencias a todos los buffers de llaves activas y ejecuta puesta a cero explícita (`fill(0)`) y terminación/limpieza ante:
  1. Expiración del temporizador de inactividad (**5 min** o **15 min**, configurable por usuario).
  2. Evento de descarga/ocultación de pestaña o cierre del navegador (`pagehide`).
  3. Activación manual del **Panic Lock** en la barra superior de la UI.

---

## 5. Capas Backend, Autenticación sin SMS y Modelo de Datos

### 5.1 Flujo de Capas Express 5 (`routes -> controllers -> services -> repositories`)

1. **`routes/`:** Registra middleware global (`helmet`, `cors` con orígenes explícitos, límite de tamaño JSON, `rate-limit-redis`), valida el payload con `zod` y exige `Origin` + `Sec-Fetch-Site` en rutas mutables y de cookie.
2. **`controllers/`:** Extrae datos validados, invoca al servicio correspondiente y serializa respuestas HTTP limpias sin exponer stack traces ni detalles internos de SQL/Prisma.
3. **`services/`:** Ejecuta la lógica de dominio: ceremonia de pre-login/login con `@node-rs/argon2`, validación WebAuthn (`@simplewebauthn/server`), verificación de `recovery_codes` o TOTP (`otpauth`), emisión EdDSA (`jose`) y rotación/detección de reuso en Redis 7, generación de URLs firmadas S3 para MinIO/R2.
4. **`repositories/`:** Encapsula Prisma ORM y consultas SQL parametrizadas garantizando filtrado por `user_id` autenticado en cada lectura o mutación.

### 5.2 Sesiones y 2FA Resistente al Robo de Teléfono

- **2FA Primario — WebAuthn / FIDO2:** Registro obligatorio de **al menos 2 llaves independientes** (ej. YubiKey USB-C/NFC diaria + llave física de respaldo en lugar seguro). Validación estricta de `rpID`, `origin`, contador de firmas (`counter`) y `userVerification`.
- **2FA de Respaldo sin teléfono:**
  - **10 códigos de recuperación de un solo uso** con entropía `>= 80 bits` generados en el onboarding/rotación, impresos en la Hoja de Emergencia física y almacenados en PostgreSQL (`recovery_codes`) como hashes Argon2id (`@node-rs/argon2`) con bandera `used_at` atómica.
  - **TOTP RFC 6238 (`otpauth`) opcional** como factor secundario adicional si el usuario lo habilita y respalda su semilla offline.
- **Arquitectura Dual-Token:**
  - **Access Token:** JWT firmado con **`EdDSA` (`Ed25519`, RFC 8037)** vía `jose`, TTL de **10 minutos**, almacenado solo en memoria JS del cliente y enviado vía `Authorization: Bearer <token>`.
  - **Refresh Token:** Token opaco CSPRNG (>= 256 bits) en cookie `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth`, rotado en cada uso y rastreado por familia en **Redis 7** + tabla `sessions` de PostgreSQL. La reutilización de un refresh token ya rotado revoca instantáneamente toda la familia.

### 5.3 Esquema de Datos (`PostgreSQL 17` + `database/{ddl,dml,dql}`)

Las entidades de persistencia siguen la separación estricta `ddl/`, `dml/` y `dql/` sincronizada con Prisma ORM (esquema maestro en `docs/ARCHITECTURE.md` §5):

- `users`: `id`, `email`, `auth_verifier_hash`, `user_server_salt`, `auth_salt`, `kdf_params` (JSONB), `encrypted_dek`, `kek_nonce`, `totp_secret_encrypted`, `panic_locked`, `created_at`, `updated_at`.
- `webauthn_credentials`: `id`, `user_id`, `credential_id`, `public_key`, `counter`, `device_label`, `transports` (`text[]`), `last_used_at`, `revoked_at`, `created_at`.
- `recovery_codes`: `id`, `user_id`, `code_hash` (Argon2id), `batch_version`, `used_at`, `created_at`.
- `sessions`: `id`, `user_id`, `family_id`, `refresh_token_hash`, `ip_address`, `user_agent_summary`, `expires_at`, `revoked_at`, `created_at`.
- `vault_items`: `id`, `user_id`, `vault_id`, `item_type`, `encrypted_payload`, `nonce` (24 bytes), `item_version`, `schema_version`, `deleted_at`, `created_at`, `updated_at`.
- `encrypted_documents`: `id` (`file_id`), `user_id`, `vault_item_id`, `object_key` (UUID opaco en MinIO/R2), `encrypted_file_key`, `file_key_nonce`, `encrypted_metadata`, `metadata_nonce`, `total_ciphertext_bytes`, `chunk_count`, `chunk_size_bytes` (`1 MiB`), `status`, `checksum_sha256`, `deleted_at`, `created_at`, `updated_at`.
- `audit_logs`: `id`, `user_id`, `event_type`, `severity`, `outcome`, `ip_address`, `user_agent_summary`, `metadata_safe` (JSONB redactado, cero secretos), `created_at`.

---

## 6. Matriz Comparativa: Por qué Este Stack Maximiza Seguridad y Eficiencia

| Decisión Elegida en Prisma Vault | Alternativa Descartada | Ventaja en Seguridad (Por qué gana) | Ventaja en Eficiencia / Operación |
| :--- | :--- | :--- | :--- |
| **Argon2id (`hash-wasm`, 64 MiB, `t=3`, `p=1`)** | PBKDF2-HMAC-SHA256 / bcrypt / scrypt en JS | Resistencia superior a aceleración GPU/ASIC (RFC 9106) frente a PBKDF2 y límite de 72 bytes de bcrypt. | `hash-wasm` en Web Worker con `p=1` ejecuta en ~100–300 ms sin congelar React ni requerir `SharedArrayBuffer` / COOP-COEP. |
| **Modelo Dual-Secret (`MP >= 16` + `SK 128-bit`)** | Única Master Password | Un volcado offline de PostgreSQL no puede atacarse por diccionario aunque la `MP` tenga entropía humana moderada, al faltar `SK`. | `SK` se guarda en papel/PDF offline una vez y no exige escribir contraseñas de 40 caracteres en cada móvil. |
| **HKDF-SHA-256 + `AuthProof` doble Argon2id** | Enviar hash directo de `MP` al servidor | Separación criptográfica estricta: comprometer `AuthProof` o `auth_verifier_hash` no revela `MK` ni `VaultWrapKey`. | Primitiva HKDF nativa en `@noble/hashes` de coste en microsegundos tras un único Argon2id pesado de desbloqueo. |
| **Jerarquía `VaultWrapKey -> DEK -> FileKey`** | Cifrar todo directamente con `MK` | Rotar `MP` o `SK`, o revocar una copia de archivo, no obliga a reutilizar llaves de larga duración sobre todo el almacén. | Cambio de contraseña o rotación de `SK` en **O(1)** re-envolviendo solo `encrypted_dek` (32 bytes), sin re-subir 50 MB por archivo. |
| **XChaCha20-Poly1305 (`@noble/ciphers`, nonce 192-bit)** | AES-256-GCM (WebCrypto, nonce 96-bit) | Nonces aleatorios de 192 bits hacen estadísticamente despreciable cualquier colisión multi-dispositivo; inmunidad frente a ataques timing de caché AES sin hardware AES-NI. | Generación stateless de nonces sin contadores sincronizados entre múltiples navegadores limpios. |
| **Streaming Chunks 1 MiB + `AAD` posicional** | Cifrar PDF de 50 MB en un único bloque en RAM | Impide truncamiento o reordenamiento de bloques en S3/R2 gracias a `AAD = file_id \|\| chunk_index \|\| is_final_chunk`. | Consumo acotado de memoria en navegadores móviles al cifrar/descifrar en buffers de 1 MiB en vez de duplicar 50–150 MB en el heap. |
| **WebAuthn/FIDO2 (>= 2 llaves) + 10 códigos (>= 80-bit) + TOTP** | SMS OTP o WebAuthn de única llave | Inmune a SIM swapping, SS7 y phishing (origin-bound); sobrevivir al robo del teléfono/llave diaria usando llave de respaldo o códigos físicos. | Recuperación inmediata en cualquier navegador limpio sin esperar soporte humano ni acceso a línea telefónica. |
| **JWT `EdDSA` (`jose`, 10 min RAM) + Cookie Refresh `SameSite=Strict` en Redis** | JWT de larga duración en `localStorage` | Un XSS no puede exfiltrar el Refresh Token (`HttpOnly`); la detección de reutilización en Redis revoca toda la familia al instante. | Verificación stateless rápida durante 10 min en peticiones API sin golpear PostgreSQL en cada lectura de ítems. |
| **`pnpm` 10 + aislamiento `packages/crypto` por ESLint** | Monorepo plano donde backend comparte crypto | Elimina regresiones accidentales donde el servidor importe rutinas de descifrado o maneje secretos en claro en SSR/API. | Un solo `packages/shared` valida contratos Zod entre Web y API sin duplicar esquemas DTO. |
| **MinIO/R2 opaco + `pg_dump` cifrado con `age` off-site** | Blobs en PostgreSQL + backups sin cifrar | Separa metadatos SQL de binarios pesados y protege backups históricos con criptografía asimétrica (`age` llave privada offline). | Coste predecible en R2 (cero egreso), restauraciones limpias y menor carga de I/O sobre PostgreSQL 17. |

---

## 7. Verificación Criptográfica y Garantías de Calidad

Todo cambio en `packages/crypto`, `apps/api` o `apps/web` debe superar la matriz de verificación antes de integrarse:

1. **Known-Answer Tests (KATs) en `Vitest`:**
   - Vectores de prueba oficiales de **RFC 9106** para Argon2id (`hash-wasm` y `@node-rs/argon2`).
   - Vectores oficiales de **RFC 5869** para HKDF-SHA-256 (`@noble/hashes`).
   - Vectores de referencia de **`draft-irtf-cfrg-xchacha`** y **RFC 8439** para XChaCha20-Poly1305 (`@noble/ciphers`), además de pruebas negativas de manipulación de tag y `AAD` (`item_version`, `chunk_index`, `is_final_chunk`).
2. **Pruebas E2E en navegador real (`Playwright`):**
   - Registro, generación de `SK` + Hoja de Emergencia, cifrado/descifrado de archivos de prueba multi-chunk, bloqueo por inactividad (`Uint8Array.fill(0)`), rotación de Refresh Token y rechazo ante reutilización.
3. **Contratos HTTP reproducibles (`bruno/`):**
   - Colección versionada con flujos completos de pre-login, registro WebAuthn mock/test, rotación de tokens y CRUD cifrado de bóveda.
4. **Higiene de repositorio y Supply-Chain:**
   - `gitleaks detect` en pre-commit y CI para bloquear fugas de `.env` o llaves.
   - `pnpm install --frozen-lockfile` + `pnpm audit` antes de cada despliegue en Dokploy.
