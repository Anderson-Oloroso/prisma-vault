# Política de Seguridad, Modelo de Amenazas y Recuperación — Prisma Vault (`prisma-vault`)

> **Proyecto:** Prisma Vault (`prisma-vault`)  
> **Repositorio:** `https://github.com/Anderson-Oloroso/prisma-vault.git`  
> **Autor:** Henrik Anderson Oloroso García (`Anderson-Oloroso`)  
> **Alcance:** Controles criptográficos Zero-Knowledge, modelo de amenazas STRIDE, gestión estricta de secretos, endurecimiento AppSec y runbook de recuperación sin SMS ante robo físico de dispositivos.

---

## 1. Principio de Kerckhoffs (Cero Seguridad por Oscuridad)

**Prisma Vault** cumple estrictamente el **Principio de Kerckhoffs**: la seguridad del sistema permanece intacta aunque un adversario conozca el 100 % del diseño, el código fuente completo (`apps/web`, `apps/api`, `packages/crypto`, `packages/shared`), los scripts SQL (`database/{ddl,dml,dql}`), las etiquetas HKDF, los formatos de `AAD` y los parámetros de Argon2id.

| Categoría | Elementos Públicos por Diseño (Sin Impacto si se Divulgan) | Secretos Reales (Única Base de Confidencialidad) |
| :--- | :--- | :--- |
| **Criptografía de Usuario** | Código de `packages/crypto`, esquema de derivación Argon2id + HKDF-SHA-256, algoritmo XChaCha20-Poly1305, estructura `AAD`, `user_server_salt`, `auth_salt` y `kdf_params`. | `Master Password (MP)` (>= 16 chars), `Secret Key (SK)` (128 bits + 12-bit checksum Base32 Crockford `PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`), llaves derivadas en RAM (`MK`, `VaultWrapKey`, `Vault DEK`, `FileKey`), llaves privadas FIDO2 y los 10 códigos de recuperación offline. |
| **Infraestructura y API** | Código de `apps/api`, esquemas Prisma, endpoints `bruno/`, cabeceras HTTP, configuración `Dockerfile` / `docker-compose.yml` y `.env.example`. | Archivo `.env` de runtime, llave privada `Ed25519` para JWT (`EdDSA`), credenciales de PostgreSQL 17 / Redis 7 / MinIO / Cloudflare R2 y llave privada `age` de respaldos off-site. |

**Regla operativa:** Ninguna decisión de seguridad en Prisma Vault se apoya en ocultar rutas, ofuscar código cliente, usar sales fijas hardcodeadas o confiar en validaciones ejecutadas solo en el navegador.

---

## 2. Modelo de Amenazas STRIDE

### 2.1 Límites de Confianza (*Trust Boundaries*)

1. **TB-1 (DOM / React vs. Web Worker):** El DOM y el árbol React (`apps/web`) se tratan como superficie expuesta a extensiones y eventual XSS; las llaves vivas (`MK`, `VaultWrapKey`, `DEK`, `FileKey`) residen exclusivamente en el Worker aislado (`src/workers/crypto.worker.ts`).
2. **TB-2 (Navegador Limpio vs. Edge/Red):** Tráfico entre usuario y servidor atraviesa redes potencialmente hostiles (Wi-Fi público, ISP) hacia **Cloudflare** y **Traefik** bajo **TLS 1.3** (RFC 8446).
3. **TB-3 (API Express 5 vs. Persistencia):** `apps/api` es un intermediario **no confiable para texto plano de bóveda**; nunca posee `packages/crypto` ni material de descifrado.
4. **TB-4 (Código Fuente Git/CI vs. Secretos Runtime):** El repositorio Git y los logs (`pino`) jamás contienen secretos operativos.
5. **TB-5 (Dispositivo Físico vs. Bóveda en la Nube):** Un teléfono o laptop robado puede ser inspeccionado físicamente o tener su SIM clonada; ningún factor crítico depende del teléfono único ni de SMS.

### 2.2 Matriz STRIDE por Superficie

| Amenaza | Vector Concreto en Prisma Vault | Mitigación Arquitectónica Implementada |
| :--- | :--- | :--- |
| **S — Spoofing** (Suplantación) | Robo de credenciales `AuthProof`, phishing de login, reuso de Refresh Token o suplantación SIM/SMS. | Modelo Dual-Secret (`MP + SK`) para derivar `AuthProof`; WebAuthn/FIDO2 vinculado al `rpID` (anti-phishing); prohibición de SMS; Refresh Token rotatorio con detección de reutilización en Redis 7. |
| **T — Tampering** (Manipulación) | Alteración de ítems cifrados en PostgreSQL, reordenamiento o truncamiento de chunks en R2, manipulación de peticiones CSRF. | AEAD XChaCha20-Poly1305 (tag 128-bit) con `AAD` posicional y de propietario (`user_id \|\| vault_id \|\| item_id \|\| item_version \|\| schema_version` y `file_id \|\| chunk_index \|\| is_final_chunk`); cookies `SameSite=Strict` + validación `Origin` y `Sec-Fetch-Site`. |
| **R — Repudiation** (Repudio) | Negación de inicios de sesión, uso de códigos de recuperación, revocación de llaves o descargas masivas. | Tabla inmutable `audit_logs` con eventos de autenticación, fallos 2FA, rotación de `SK`/`MP`, revocación de sesiones y operaciones de documentos (sin registrar secretos ni payloads). |
| **I — Information Disclosure** (Divulgación) | Volcado de PostgreSQL/R2, inspección de `localStorage` tras robo de laptop, fuga en logs `pino` o metadatos de archivos legales. | Cifrado cliente previo a subida; nombres de archivo y MIME cifrados dentro de `encrypted_metadata` y `vault_items` (objetos R2 con `object_key` UUID opaco); cero llaves en `localStorage`/`IndexedDB`; `Uint8Array.fill(0)` al bloquear; `pino` redactando cabeceras y campos sensibles. |
| **D — Denial of Service** (Denegación) | Fuerza bruta contra endpoints Argon2id (`@node-rs/argon2`) o WebAuthn, subida abusiva de blobs > 50 MB. | `express-rate-limit` respaldado por `rate-limit-redis` en Redis 7; Cloudflare WAF/DDoS delante de Traefik; límites estrictos de cuerpo JSON y tamaño máximo de archivo (50 MB) validados con `zod` y políticas de URL firmada. |
| **E — Elevation of Privilege** (Escalamiento) | Acceso IDOR a ítems/documentos de otro `user_id`, importación accidental de `packages/crypto` en API, scripts maliciosos en dependencias. | Filtro obligatorio por `user_id` del JWT verificado en `repositories/`; `AAD` ligado a `user_id` (doble barrera criptográfica); regla ESLint bloqueando `packages/crypto` en `apps/api`; Docker no-root; `pnpm` 10 `strictDepBuilds: true`. |

### 2.3 Análisis de Escenarios Críticos

#### A. Servidor Comprometido (RCE en `apps/api` o Control del Host Dokploy)
- **Qué obtiene el atacante:** `user_server_salt`, `auth_salt`, `kdf_params`, `auth_verifier_hash` (resultado de `@node-rs/argon2` sobre `AuthProof`), `encrypted_dek`, `kek_nonce`, `vault_items` cifrados y blobs opacos en MinIO/R2, además de las llaves de sesión JWT `EdDSA` activas en memoria.
- **Qué NO puede hacer el atacante:** No puede invertir `auth_verifier_hash` ni interceptar `AuthProof` en tránsito interno para derivar `MK` o `VaultWrapKey` (por separación unidireccional HKDF-SHA-256 + Argon2id), y carece de `MP` y `SK` para abrir `encrypted_dek` o los blobs de 50 MB.
- **Limitación honesta del modelo web (Principio de Transparencia Técnica):** Un servidor comprometido en vivo **sí puede** observar metadatos operacionales (IPs si no están detrás de proxy, timestamps, tamaño y frecuencia de ítems/documentos) y, en futuros inicios de sesión mientras siga comprometido, podría intentar servir código JS/WASM troyanizado en `apps/web` para capturar `MP`/`SK` cuando el usuario los teclee. De igual modo, podría intentar borrar datos en disco vivo, riesgo mitigado mediante respaldos diarios `pg_dump` cifrados con **`age`** en un bucket R2 off-site cuya llave privada reside **fuera del servidor**.

#### B. Ataque Offline a Volcado de PostgreSQL 17 y/o Bucket Cloudflare R2
- Aunque un atacante obtenga el dump completo de PostgreSQL y de R2, romper `encrypted_dek` exige atacar **conjuntamente** `MP` (>= 16 caracteres) y `SK` (128 bits CSPRNG) a través de **Argon2id (64 MiB, `t=3`, `p=1`)** por cada intento, usando además `user_server_salt` único por usuario. Con una entropía combinada superior a 128 bits, un ataque offline por diccionario o fuerza bruta distribuida es computacionalmente inviable incluso frente a GPUs/ASICs dedicados.
- En R2 no existen nombres originales ni tipos MIME de documentos legales: los blobs son secuencias de chunks de 1 MiB cifrados con `FileKey` aleatoria de 256 bits y XChaCha20-Poly1305.

#### C. Robo Físico o Pérdida de Teléfono y/o Laptop
- **Dispositivo bloqueado / navegador cerrado:** No hay material criptográfico en `localStorage`, `sessionStorage` ni `IndexedDB`. El cierre (`pagehide`), el auto-lock (5 o 15 min) o el Panic Lock ejecutan `Uint8Array.fill(0)` sobre las llaves en RAM del Worker.
- **Dispositivo robado con sesión abierta:** Como no existe autenticación por SMS, el ladrón no puede interceptar códigos 2FA en la pantalla bloqueada del teléfono ni hacer SIM swapping. Desde cualquier navegador limpio, el propietario legítimo puede autenticarse con su **Hoja de Emergencia** + **llave FIDO2 de respaldo** (o código de recuperación) y revocar todas las sesiones activas en `sessions`/Redis de inmediato.

#### D. Cross-Site Scripting (XSS)
- El aislamiento en `crypto.worker.ts` impide que un script lea `VaultWrapKey` o `DEK` directamente desde el estado React o `window`. Sin embargo, si un payload XSS llegara a ejecutarse en el origen mientras la bóveda está desbloqueada, podría enviar mensajes al Worker para solicitar descifrados. Por ello la prevención de XSS se trata como frontera crítica mediante CSP estricta (sin `'unsafe-inline'` ni `'unsafe-eval'`), auto-escaping de React 19, prohibición de `dangerouslySetInnerHTML` y bloqueo de lifecycle scripts en `pnpm`.

#### E. Man-in-the-Middle (MitM) y Phishing de Dominio
- Terminación obligatoria **TLS 1.3** (RFC 8446) en Cloudflare + Traefik, HSTS con `includeSubDomains; preload` y cookies `Secure`.
- Aun si un atacante montara un proxy inverso fraudulento en un dominio similar (`typosquatting`), **WebAuthn/FIDO2** verifica criptográficamente el `rpID` y `origin` en el navegador y la llave física, bloqueando el inicio de sesión automáticamente.

---

## 3. Regla Estricta de Secretos, `.env.example`, `.gitignore` y Rotación

### 3.1 Política Cero Secretos en Git y Obsidian

- **`.env` jamás entra en Git:** Todo archivo `.env`, `.env.local`, `.env.production` o equivalente con credenciales reales está prohibido en commits, issues, logs de `pino` y notas de Obsidian.
- **Separación estricta:** El servidor jamás recibe ni configura en `.env` los secretos de bóveda del usuario (`MP`, `SK`, `MK`, `VaultWrapKey`, `DEK`, `FileKey`) ni la llave privada `age` de descifrado de respaldos off-site.
- **Verificación automática:** `gitleaks detect` se ejecuta en pre-commit y como paso bloqueante de CI sobre todo el historial diferencial antes de cualquier merge o despliegue.

### 3.2 Plantilla `.env.example` Completa y Documentada

```dotenv
# ==============================================================================
# Prisma Vault (prisma-vault) — Plantilla Oficial de Variables de Entorno
# ==============================================================================
# REGLA CRÍTICA:
#   1. Copia este archivo a `.env` localmente (NUNCA lo subas a Git).
#   2. Sustituye todos los valores `CHANGE_ME_*` con secretos únicos de alta entropía.
#   3. NUNCA agregues aquí Master Password (MP), Secret Key (SK), DEKs ni llaves
#      privadas `age` de descifrado de backups.
# ==============================================================================

# --- Entorno General y Red ---
NODE_ENV=development
PORT=4000
LOG_LEVEL=info
APP_WEB_ORIGIN=http://localhost:5173
CORS_ALLOWED_ORIGINS=http://localhost:5173

# --- Frontend Build-Time (apps/web — solo valores públicos, CERO secretos) ---
VITE_API_BASE_URL=http://localhost:4000/api/v1
VITE_IDLE_LOCK_DEFAULT_MINUTES=5

# --- PostgreSQL 17 (Prisma ORM + database/{ddl,dml,dql}) ---
POSTGRES_USER=prisma_vault_app
POSTGRES_PASSWORD=CHANGE_ME_STRONG_POSTGRES_PASSWORD
POSTGRES_DB=prisma_vault
DATABASE_URL=postgresql://prisma_vault_app:CHANGE_ME_STRONG_POSTGRES_PASSWORD@postgres:5432/prisma_vault?schema=public&sslmode=prefer

# --- Redis 7 (Token Family Revocation, WebAuthn Challenges, Rate Limiting) ---
REDIS_PASSWORD=CHANGE_ME_STRONG_REDIS_PASSWORD
REDIS_URL=redis://:CHANGE_ME_STRONG_REDIS_PASSWORD@redis:6379/0

# --- Sesiones JWT EdDSA (Ed25519 vía `jose`, RFC 8037) ---
# Llave privada PKCS#8 y pública SPKI codificadas en base64 o PEM de una línea (\n)
JWT_EDDSA_KEY_ID=pv-ed25519-2026-01
JWT_EDDSA_PRIVATE_KEY_PEM="CHANGE_ME_PKCS8_ED25519_PRIVATE_KEY"
JWT_EDDSA_PUBLIC_KEY_PEM="CHANGE_ME_SPKI_ED25519_PUBLIC_KEY"
JWT_ISSUER=https://vault.example.com
JWT_AUDIENCE=prisma-vault-web
ACCESS_TOKEN_TTL_SECONDS=600
REFRESH_TOKEN_TTL_SECONDS=604800

# --- Cookie de Refresh Token ---
COOKIE_DOMAIN= # Dejar vacío en producción para cookie host-only (mayor aislamiento)
COOKIE_SECURE=false # true obligatorio en staging/producción sobre HTTPS TLS 1.3

# --- Autenticación 2FA sin SMS (WebAuthn / FIDO2 + TOTP Opcional) ---
WEBAUTHN_RP_NAME=Prisma Vault
WEBAUTHN_RP_ID=localhost
WEBAUTHN_EXPECTED_ORIGIN=http://localhost:5173
WEBAUTHN_CHALLENGE_TTL_SECONDS=300
# Clave simétrica (32 bytes hex/base64) exclusiva del servidor para cifrar en reposo
# semillas TOTP opcionales en `users` (NO protege secretos de bóveda Zero-Knowledge)
SERVER_TOTP_ENCRYPTION_KEY=CHANGE_ME_64_HEX_CHARS_32_BYTES

# --- Object Storage S3-Compatible (MinIO local / Cloudflare R2 producción) ---
S3_PROVIDER=minio # minio | r2
S3_ENDPOINT=http://minio:9000
S3_REGION=auto
S3_BUCKET=prisma-vault-dev
S3_ACCESS_KEY_ID=CHANGE_ME_MINIO_OR_R2_ACCESS_KEY
S3_SECRET_ACCESS_KEY=CHANGE_ME_MINIO_OR_R2_SECRET_KEY
S3_FORCE_PATH_STYLE=true # true para MinIO local, false para Cloudflare R2
S3_PRESIGNED_URL_TTL_SECONDS=120
MAX_PLAINTEXT_DOCUMENT_BYTES=52428800 # 50 MiB máximo en texto claro por documento
MAX_ENCRYPTED_DOCUMENT_BYTES=52430800 # 50 MiB + 2000 B de overhead AEAD exacto (50 chunks * 40 B: 24 B nonce + 16 B tag)

# --- SMTP Local / Notificaciones Operativas (NO-OTP: solo alertas de seguridad) ---
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_SECURE=false
SMTP_FROM="Prisma Vault Security <security@vault.local>"

# --- Rate Limiting Distribuido (express-rate-limit + rate-limit-redis) ---
RATE_LIMIT_GLOBAL_WINDOW_MS=900000
RATE_LIMIT_GLOBAL_MAX=300
RATE_LIMIT_AUTH_WINDOW_MS=900000
RATE_LIMIT_AUTH_MAX=10

# --- Respaldos Diarios Off-Site (`pg_dump` + `age` hacia bucket R2 separado) ---
# ÚNICAMENTE la llave pública `age1...`; la llave privada `AGE-SECRET-KEY-...`
# debe permanecer OFFLINE fuera del servidor.
BACKUP_AGE_PUBLIC_KEY=age1CHANGE_ME_PUBLIC_AGE_RECIPIENT_KEY
BACKUP_R2_ENDPOINT=https://CHANGE_ME_ACCOUNT_ID.r2.cloudflarestorage.com
BACKUP_R2_BUCKET=prisma-vault-backups-offsite
BACKUP_R2_ACCESS_KEY_ID=CHANGE_ME_BACKUP_WRITE_ONLY_ACCESS_KEY
BACKUP_R2_SECRET_ACCESS_KEY=CHANGE_ME_BACKUP_WRITE_ONLY_SECRET_KEY
```

### 3.3 Reglas Exactas de `.gitignore`

```gitignore
# --- Secretos y Variables de Entorno (NUNCA versionar) ---
.env
.env.*
!.env.example
.envrc

# --- Material Criptográfico, Certificados y Llaves ---
*.pem
*.key
*.crt
*.cer
*.p12
*.pfx
*.agekey
*id_ed25519*
*id_rsa*
secrets/
certs/

# --- Dependencias y Gestor pnpm ---
node_modules/
.pnpm-store/
*.tsbuildinfo

# --- Compilación y Salidas de Apps / Packages ---
dist/
build/
.vite/
apps/web/dist/
apps/api/dist/
packages/*/dist/

# --- Datos Locales de Infraestructura y Backups ---
postgres-data/
redis-data/
minio-data/
backups/
*.sql
!database/ddl/*.sql
!database/dml/*.sql
!database/dql/*.sql
!apps/api/prisma/migrations/
!apps/api/prisma/migrations/**/*.sql
*.dump
*.age

# --- Logs, Pruebas, Reportes y Temporales ---
logs/
*.log
npm-debug.log*
pnpm-debug.log*
coverage/
playwright-report/
test-results/
.DS_Store
Thumbs.db
```

### 3.4 Protocolo de Rotación Inmediata si un Secreto Llega a Git

Todo secreto que alcance cualquier commit o rama remota se considera **comprometido desde el instante del push**. El orden de ejecución es inalterable (**rotar primero, limpiar historial después**):

1. **Contener y Rotar Inmediatamente en Producción (Minuto 0–15):**
   - Si se expuso `DATABASE_URL` / `POSTGRES_PASSWORD`: rotar contraseña en PostgreSQL 17 y reiniciar servicios en Dokploy.
   - Si se expuso `REDIS_PASSWORD`: rotar contraseña en Redis 7 y vaciar familias de sesiones si hubo acceso externo.
   - Si se expuso `S3_SECRET_ACCESS_KEY` o `BACKUP_R2_SECRET_ACCESS_KEY`: revocar el token inmediatamente en el panel de Cloudflare R2 / MinIO y generar uno nuevo con alcance mínimo.
   - Si se expuso `JWT_EDDSA_PRIVATE_KEY_PEM`: generar un nuevo par `Ed25519` con nuevo `JWT_EDDSA_KEY_ID`, desplegarlo de inmediato (invalidando todos los Access Tokens previos en <= 10 min) y revocar sesiones activas en Redis/PostgreSQL.
   - Si se expuso `SERVER_TOTP_ENCRYPTION_KEY`: rotar clave y re-cifrar semillas TOTP de servidor o forzar re-enrolamiento TOTP.
2. **Purgar el Historial Git:**
   - Eliminar el archivo o cadena comprometida en todo el árbol histórico usando `git filter-repo` (reemplazando `BFG` / `filter-branch`), ejecutar `git push --force-with-lease --all` y exigir re-clonación limpia al equipo.
3. **Auditoría Forense:**
   - Revisar `audit_logs` en PostgreSQL, logs de acceso en Cloudflare R2 y logs de Traefik desde la hora exacta del commit expuesto en busca de lecturas anómalas.
4. **Cierre Preventivo:**
   - Verificar historial completo con `gitleaks detect --source . --verbose` antes de reabrir integraciones o despliegues.

---

## 4. Autenticación sin SMS, Sesiones, Cabeceras CSP y Defensas AppSec

### 4.1 Política de Autenticación sin SMS

- **SMS estrictamente prohibido:** No existen flujos de verificación, login ni recuperación vía SMS debido a vulnerabilidades estructurales de SIM swapping, intercepción SS7 y dependencia física de la línea telefónica.
- **2FA Principal — WebAuthn / FIDO2 (`@simplewebauthn/server` + `@simplewebauthn/browser`):**
  - Se requiere registrar **al menos 2 llaves independientes** (ej. llave de seguridad FIDO2 principal de uso diario + llave física de respaldo en custodia segura).
  - La verificación en `apps/api` valida estrictamente `expectedRPID`, `expectedOrigin`, desafío efímero de un solo uso almacenado en Redis 7 con TTL de 300 s, y el contador anti-clonación (`counter`).
- **2FA de Respaldo sin Teléfono:**
  - **10 códigos de recuperación de un solo uso:** Cada código posee `>= 80 bits` de entropía CSPRNG, se muestra una única vez para imprimirse en la Hoja de Emergencia offline y se almacena en `recovery_codes` como hash Argon2id (`@node-rs/argon2`). Al validarse, se marca `used_at` en transacción atómica para impedir carreras de reuso.
  - **TOTP RFC 6238 (`otpauth`) opcional:** Disponible como factor adicional si el usuario lo habilita y guarda la semilla en su respaldo offline; nunca reemplaza el requisito de llaves o códigos de recuperación.

### 4.2 Gestión de Sesiones y Protección CSRF

| Mecanismo | Configuración Obligatoria | Defensa Específica |
| :--- | :--- | :--- |
| **Access Token (JWT)** | Algoritmo `EdDSA` (`Ed25519` vía `jose`, RFC 8037/8032), TTL **10 minutos**, almacenado **únicamente en RAM JS**, enviado en header `Authorization: Bearer`. | Corta ventana ante robo efímero; inmune a ataques CSRF porque el navegador nunca adjunta cabeceras `Authorization` automáticamente en envíos cross-site. |
| **Refresh Token (Cookie)** | Valor CSPRNG >= 256 bits en cookie `__Secure-pv_refresh` (prod) con flags `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth` (prefijo `__Secure-` compatible con `Path` acotado según RFC 6265bis). | Inaccesible desde JavaScript ante XSS (`HttpOnly`); restringido a rutas `/api/v1/auth` y bloqueado en navegaciones cross-site (`SameSite=Strict`). |
| **Rotación y Detección de Reuso** | Cada `/api/v1/auth/refresh` invalida el token previo y emite uno nuevo dentro de la misma `family_id` en **Redis 7** + PostgreSQL `sessions`. | Si un Refresh Token ya rotado vuelve a presentarse (indicio de robo), el backend revoca **toda la familia de tokens** en Redis y PostgreSQL al instante y registra alerta en `audit_logs`. |
| **Validación `Origin` y `Sec-Fetch-Site`** | Middleware obligatorio en endpoints mutables y de sesión: exige `Sec-Fetch-Site: same-origin` (W3C Fetch Metadata) cuando el navegador lo envía y valida `Origin` contra la lista blanca exacta de `APP_WEB_ORIGIN`. | Bloquea peticiones CSRF incluso ante navegadores antiguos o configuraciones de proxy complejas. |

### 4.3 Cabeceras HTTP de Seguridad (Helmet + Traefik / Cloudflare)

```http
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://api.vault.example.com https://*.r2.cloudflarestorage.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), publickey-credentials-get=(self), publickey-credentials-create=(self)
Cache-Control: no-store
```

> [!IMPORTANT]
> **Por qué `'wasm-unsafe-eval'` sin `'unsafe-eval'`:** `hash-wasm` compila su binario Argon2id en WebAssembly dentro del Web Worker (`crypto.worker.ts`). La directiva `'wasm-unsafe-eval'` habilita exclusivamente la compilación WebAssembly sin reabrir `eval()` ni `new Function()` en JavaScript. Adicionalmente, Vite 6 empaqueta el Worker como módulo dedicado en `'self'`, evitando requerir `blob:` en `worker-src`.

### 4.4 Matriz de Defensas contra Vulnerabilidades Web (OWASP Top 10:2025)

| Clase de Ataque | Categoría OWASP 2025 | Controles Aplicados en Prisma Vault |
| :--- | :--- | :--- |
| **XSS (Cross-Site Scripting)** | `A05:2025` / `A02:2025` | Auto-escaping de React 19; prohibición de `dangerouslySetInnerHTML`, `innerHTML` y `eval`; CSP sin `'unsafe-inline'` ni `'unsafe-eval'`; Worker aislado para llaves criptográficas; `HttpOnly` en cookie Refresh. |
| **CSRF** | `A01:2025` | Cookie `SameSite=Strict; Path=/api/v1/auth` + verificación estricta de `Origin` y `Sec-Fetch-Site: same-origin` + Access Token en header `Authorization` desde memoria JS. |
| **SQL Injection (SQLi)** | `A05:2025` | Consultas exclusivamente parametrizadas mediante **Prisma ORM** y scripts estructurados en `database/dql/`; validación previa de esquemas con `zod` en cada ruta. |
| **IDOR / Broken Access Control** | `A01:2025` | Cada consulta de `vault_items`, `encrypted_documents`, `webauthn_credentials` y `sessions` filtra explícitamente por `user_id` extraído del JWT EdDSA verificado. Además, el `AAD` criptográfico liga cada ciphertext a `user_id`: incluso ante un fallo lógico en DB, otro usuario no podría descifrar el registro. |
| **Supply-Chain & Dependencias** | `A03:2025` | `pnpm-lock.yaml` único autoritativo (`--frozen-lockfile`), `strictDepBuilds: true` + lista blanca mínima `allowBuilds`, `pnpm audit` bloqueante en CI para hallazgos críticos/altos alcanzables, revisión manual de paquetes criptográficos (`hash-wasm`, `@noble/*`) y escaneo `Gitleaks`. |

---

## 5. Plan de Recuperación Offline y Runbook ante Robo de Dispositivo

### 5.1 Hoja de Emergencia Offline (*Emergency Kit PDF*)

Durante el alta de cuenta (y tras cualquier rotación de `SK` o códigos de recuperación), `apps/web` genera una **Hoja de Emergencia** optimizada para impresión y guardado en PDF local:

- **Generación 100 % local:** Se renderiza exclusivamente en cliente mediante vista de impresión aislada (`@media print` / `window.print()` -> *Guardar como PDF*) con cabecera `Cache-Control: no-store` y **cero llamadas de red**. Nunca se sube a MinIO/R2 ni pasa por `apps/api`.
- **Contenido exacto del Emergency Kit:**
  1. Correo electrónico normalizado de la cuenta (`normalized_email`) y URL canónica oficial de Prisma Vault.
  2. **`Secret Key (SK)` completa** (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`, 28 símbolos Base32 Crockford: 128 bits + 12-bit checksum).
  3. Espacio reservado en blanco para anotar **a mano** fuera de línea una pista segura o confirmación de la `Master Password (MP)` (recomendado almacenar la `MP` memorizada o en una ubicación física separada de la Hoja impresa).
  4. Lista numerada de los **10 códigos de recuperación 2FA de un solo uso** (>= 80 bits cada uno).
  5. Etiquetas de las **>= 2 llaves WebAuthn/FIDO2** registradas (ej. *YubiKey USB-C Llaveros* y *YubiKey Respaldo Caja Fuerte*) y respaldo opcional de la semilla TOTP si el usuario activó RFC 6238.
- **Regla de custodia física:** Imprimir al menos una copia en papel y/o guardar el PDF en una unidad USB cifrada offline en ubicación física segura (caja fuerte o domicilio de confianza), sin enviarlo jamás por correo electrónico, WhatsApp ni sincronización en nube sin cifrar.

---

### 5.2 Runbook Paso a Paso: Robo de Teléfono y/o Laptop desde un Navegador Limpio

**Escenario:** El usuario sufrió el robo físico de su teléfono móvil y/o su laptop (donde tal vez tenía su llave FIDO2 diaria o app TOTP opcional) y necesita acceder inmediatamente a credenciales, llaves SSH/cripto y documentos legales críticos desde **cualquier computadora de confianza con un navegador limpio**, sin acceso a su teléfono ni a SMS.

#### Fase 0 — Verificación del Navegador Limpio
1. Abrir una ventana privada/incógnito en un equipo confiable y actualizado (sin extensiones de terceros activas en modo incógnito).
2. Verificar manualmente la URL oficial exacta de Prisma Vault y confirmar el certificado **TLS 1.3** válido emitido para el dominio oficial (nunca acceder mediante enlaces en correos o búsquedas patrocinadas).

#### Fase 1 — Autenticación Zero-Knowledge con Dual-Secret
1. Introducir el **email** de la cuenta en la pantalla de inicio de sesión -> el navegador solicita `user_server_salt` y `kdf_params` mediante el endpoint pre-login.
2. Recuperar la **Hoja de Emergencia física (Emergency Kit)** e ingresar:
   - **`Master Password (MP)`**
   - **`Secret Key (SK)`** (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`)
3. El Web Worker (`src/workers/crypto.worker.ts`) ejecuta localmente `SHA-256` -> `Argon2id (64 MiB, t=3, p=1)` -> `HKDF-SHA-256` -> `AuthProof` y lo envía sobre TLS 1.3 para verificación de primer factor (`@node-rs/argon2`).

#### Fase 2 — Superación del Segundo Factor (2FA) sin el Teléfono Robado
Elegir una de las dos rutas independientes del teléfono perdido:
- **Ruta A (Preferida — Llave FIDO2 de Respaldo):** Conectar la **segunda llave WebAuthn/FIDO2 de respaldo** (guardada en casa/oficina/caja fuerte) y completar la ceremonia criptográfica `@simplewebauthn/browser`.
- **Ruta B (Sin llave física disponible en ese momento):** Seleccionar *"Usar código de recuperación offline"*, introducir **uno de los 10 códigos de un solo uso** de la Hoja de Emergencia y confirmar el acceso. Tachar inmediatamente ese código en la hoja impresa indicando la fecha de uso.

#### Fase 3 — Contención Inmediata (Primeros 5 Minutos Post-Acceso)
1. Abrir **Configuración -> Sesiones Activas** y ejecutar **"Revocar todas las demás sesiones"**:
   - Elimina de **Redis 7** todas las familias de Refresh Tokens activas y marca `revoked_at` en PostgreSQL `sessions`, expulsando al dispositivo robado en un máximo de <= 10 minutos (expiración del Access Token `EdDSA`).
2. Abrir **Configuración -> Seguridad 2FA**:
   - **Eliminar la credencial WebAuthn** vinculada al teléfono o laptop robados en `webauthn_credentials`.
   - Si el teléfono robado contenía la app **TOTP opcional**, desactivar o **rotar inmediatamente la semilla TOTP** para invalidar códigos futuros del dispositivo robado.
   - Si se consumieron varios códigos de recuperación o la Hoja de Emergencia viajaba dentro de la mochila robada, **regenerar un nuevo lote de 10 códigos de recuperación** (invalidando los anteriores inmediatamente).

#### Fase 4 — Evaluación de Exposición y Rotación de Llaves de Bóveda
- **Caso 1: La laptop robada estaba apagada o la bóveda estaba bloqueada (auto-lock 5/15 min):**
  - El ladrón no pudo extraer llaves de RAM ni de `localStorage`. Si solo se perdió el dispositivo, basta con mantener la contención de la Fase 3 y registrar una nueva llave FIDO2 de reemplazo en cuanto esté disponible.
- **Caso 2: La bóveda estaba desbloqueada en la laptop robada o se sospecha compromiso de la Hoja de Emergencia:**
  1. Rotar inmediatamente **`Master Password (MP)`** y **`Secret Key (SK)`**: el Web Worker deriva nuevas `MK_new -> VaultWrapKey_new`, re-envuelve `encrypted_dek` en **O(1)** (o genera una nueva `Vault DEK` y re-cifra los ítems/claves críticas) y actualiza `auth_verifier_hash` en el servidor.
  2. Cambiar las contraseñas, llaves SSH, tokens API y semillas críticas almacenadas dentro de la bóveda para servicios externos.
  3. Descargar/imprimir la **nueva Hoja de Emergencia PDF** y destruir físicamente la hoja anterior una vez validado el acceso con los nuevos secretos.

#### Fase 5 — Auditoría y Cierre Seguro
1. Revisar **Configuración -> Registro de Auditoría (`audit_logs`)** para verificar si existieron accesos, intentos 2FA fallidos o descargas de `encrypted_documents` posteriores al momento del robo.
2. Activar **Panic Lock** en Prisma Vault (ejecuta `Uint8Array.fill(0)` sobre `MK`, `VaultWrapKey`, `DEK`, `FileKey` y limpia el JWT en memoria JS), cerrar la sesión en el servidor y cerrar por completo la ventana privada del navegador limpio.


---

## 6. Modelo de Amenazas y Reglas del Módulo de Recuperación en 3 Capas

### 6.1 Cobertura Explícita de los 3 Fallos Humanos

| Fallo Humano | Capa que lo Resuelve | Garantía Zero-Knowledge |
| :--- | :--- | :--- |
| **Olvido de Master Password** | **Capa 1 (`Recovery Key` + Key Wrapping)** | La `Recovery Key` (24 palabras, 256 bits) nunca se envía en claro al servidor; desenvuelve `Vault DEK` en el Web Worker y permite establecer nueva `MP` en **O(1)** sin re-cifrar ítems ni documentos. |
| **Olvido de correo de acceso o URL oficial** | **Capa 2 (Hoja de Emergencia Física 100 % Client-Side)** | La hoja impresa/PDF offline incluye URL canónica verificada, correo normalizado, fecha/versión, `Secret Key`, bloque de `Recovery Key` (impreso o en blanco para manuscrito) y códigos 2FA. |
| **Pérdida/robo de dispositivo 2FA (teléfono + llave FIDO2) o incapacidad del titular** | **Capa 2 (10 códigos 2FA offline) + Capa 3 (Contacto de Confianza asimétrico)** | Ningún flujo usa SMS. Ante robo se usan códigos 2FA offline o 2da llave FIDO2; ante pérdida total/incapacidad, el Contacto de Confianza solicita la liberación tras el periodo de espera (48h / 7d / 14d) sujeto a veto inmediato del propietario. |

### 6.2 Matriz de Amenazas STRIDE del Módulo de Recuperación

| Amenaza | Vector de Ataque | Mitigación Obligatoria |
| :--- | :--- | :--- |
| **Robo físico de Hoja impresa / cola de impresora** | Un tercero inspecciona una impresora compartida o escanea la hoja. | Modo **"Imprimir Recovery Key en blanco para escritura a mano"** activable en el generador client-side; cero llamadas de red; `Cache-Control: no-store`; recomendación explícita de separar físicamente `Master Password` y Hoja impresa. |
| **Reuso o compromiso silencioso de Recovery Key** | Un atacante obtiene una Recovery Key vieja tras una recuperación anterior. | **Rotación automática obligatoria:** usar la Recovery Key invalida de inmediato la versión previa (`recovery_key_version++`, sobrescritura atómica de `recovery_verifier_hash` y `recovery_encrypted_dek`), revoca todas las sesiones en Redis/PostgreSQL y exige confirmar 3 palabras de la nueva Recovery Key antes de confirmar el reset. |
| **Fuerza bruta contra `/api/v1/recovery/verify`** | Intentos automatizados contra cuentas objetivo. | Rate-limiting ultra estricto en Redis (`max 3 intentos / 15 min` en producción por IP y por cuenta normalizada), `Argon2id` en cliente + re-hash `@node-rs/argon2` en servidor, y entropía mínima de **256 bits** (24 palabras BIP-39). |
| **Servidor malicioso sustituyendo la llave pública del Contacto de Confianza (MitM)** | Un servidor comprometido entrega su propia `public_key_x25519` al propietario cuando este designa un contacto, intentando capturar `Vault DEK`. | La UI muestra obligatoriamente el **Fingerprint SAS (SHA-256 corto)** de `public_key_x25519` y exige confirmación explícita de verificación fuera de banda (llamada/en persona) antes de ejecutar el cifrado de `encrypted_grant_dek`. |
| **Solicitud maliciosa o prematura del Contacto de Confianza** | El contacto (o alguien que comprometa la cuenta del contacto) solicita acceso sin emergencia real. | **Ventana de espera obligatoria** (`48h`, `7d` o `14d`) evaluada contra reloj autoritativo de PostgreSQL (`NOW() >= unlock_at`), notificación inmediata multi-canal al propietario con recordatorios periódicos y **botón de rechazo/revocación instantánea** que purga `encrypted_grant_dek`. |
| **Fuga en memoria/storage del navegador durante onboarding o recuperación** | Persistencia accidental de las 24 palabras en `localStorage`, `sessionStorage`, Redux persistido, IndexedDB o logs `pino`. | Prohibición estricta de persistencia en navegador; las palabras viven solo en estado efímero en RAM durante el modal y se limpian (`zeroize` de `Uint8Array` + limpieza de estado React) al cerrar el flujo o disparar `pagehide`. Pino redacta `recoveryAuthProof`, `newRecoveryAuthProof`, `recoveryKey`, `encryptedGrantDek` y `privateKey`. |

### 6.3 Reglas Inalterables de Onboarding y Rotación

1. **Bloqueo duro de registro (Onboarding Gate):** `RegisterPage` **no permite** completar el alta ni navegar a la bóveda hasta que el usuario supere la verificación de **3 palabras aleatorias** de su `Recovery Key` (índices generados con `crypto.getRandomValues`, sin pistas en el DOM).
2. **Invalidación inmediata tras uso:** `POST /api/v1/recovery/complete` valida el `recovery_reset_token` de un solo uso y `expectedRecoveryKeyVersion` en transacción atómica; cualquier intento de reutilizar la `Recovery Key` previa falla con `401` y registra alerta `CRITICAL` en `audit_logs`.
3. **Revocación preventiva de grants tras rotación de DEK:** Si el propietario rota la propia `Vault DEK` (por sospecha de compromiso de RAM), el sistema marca como `REVOKED` los grants previos en `trusted_emergency_grants` y notifica la necesidad de re-emitir el sobre cifrado para el contacto.
