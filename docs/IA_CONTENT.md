# Prisma Vault (`prisma-vault`) — Contexto Ejecutivo y Guía de Dominio

> **Producto:** Prisma Vault (`prisma-vault`)  
> **Repositorio:** `https://github.com/Anderson-Oloroso/prisma-vault.git`  
> **Autor / Mantenedor:** Henrik Anderson Oloroso García (`Anderson-Oloroso`)  
> **Modelo de Seguridad:** Bóveda Personal Zero-Knowledge (Cifrado End-to-End en Cliente)  
> **Metodología:** `Anderson-Oloroso` (*Data & Spec First*, Monorepo pnpm 10, capas ESM `routes -> controllers -> services -> repositories`, `database/{ddl,dml,dql}`, `bruno/`, Docker Compose)

---

## 1. Resumen Ejecutivo

**Prisma Vault** es una bóveda personal **Zero-Knowledge** accesible desde cualquier navegador web limpio (sin extensiones obligatorias ni aplicaciones nativas previas) diseñada para resguardar activos digitales críticos: credenciales de acceso, semillas y códigos 2FA/TOTP, llaves privadas SSH/cripto y documentos legales sensibles (PDF o escaneos de hasta **50 MB**).

El sistema parte de una premisa operativa hostil: **el teléfono o la laptop principal pueden ser robados, confiscados o destruidos en cualquier momento**. Por ello, Prisma Vault:

1. **No almacena ni deriva secretos en texto plano en el servidor:** Toda derivación de llaves (`Argon2id` + `HKDF-SHA-256`) y todo cifrado/descifrado (`XChaCha20-Poly1305`) ocurre exclusivamente dentro de un **Web Worker aislado** (`apps/web/src/workers/crypto.worker.ts`) en el navegador del usuario, usando el paquete puro cliente `packages/crypto` (prohibido en `apps/api` mediante regla estricta de ESLint).
2. **Elimina la vulnerabilidad de punto único de fallo y prohíbe SMS:** Reemplaza el 2FA por SMS (vulnerable a *SIM swapping*) con autenticación **Dual-Secret** (`Master Password >= 16 caracteres` + `Secret Key` de 128 bits + 12-bit checksum en Base32 Crockford `PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`) combinada con **WebAuthn/FIDO2** (mínimo 2 llaves de seguridad registradas), **10 códigos de recuperación offline** con hash Argon2id y **TOTP RFC 6238** opcional (`otpauth`).
3. **Permite recuperación inmediata desde un navegador limpio:** Con la Hoja de Emergencia impresa (*Emergency Kit PDF*) + la Contraseña Maestra + un código de recuperación offline o llave física de respaldo, el propietario puede iniciar sesión desde un equipo ajeno confiable, revocar sesiones comprometidas (*Panic Lock*) y acceder de inmediato a sus credenciales y documentos cifrados.

---

## 2. Propósito y Modelo de Amenaza Cubierto

### 2.1 Problema que Resuelve
La mayoría de los gestores convencionales o bóvedas improvisadas (notas cifradas en la nube, drives personales, autenticadores atados a un único teléfono) fallan en al menos uno de dos escenarios críticos:
- **Pérdida o robo del dispositivo único:** Si el teléfono con el autenticador TOTP o la app de notas muere o es robado, el usuario queda bloqueado fuera de sus cuentas bancarias, servidores e infraestructura, o expuesto si el atacante accede al dispositivo desbloqueado.
- **Compromiso del servidor o almacenamiento en la nube:** Si el proveedor sufre una brecha de base de datos, bucket S3/R2 o backups, un cifrado meramente *server-side* (SSE/KMS) expone toda la información al operador o al atacante.

### 2.2 Garantías Criptográficas Fundamentales
- **Confidencialidad y Autenticidad Zero-Knowledge:** El servidor PostgreSQL 17 y el almacenamiento de objetos (MinIO local / Cloudflare R2 producción) únicamente persisten *ciphertexts*, *nonces* de 192 bits, *tags* Poly1305 y metadatos mínimos no sensibles vinculados mediante **AAD** (*Additional Authenticated Data*).
- **Aislamiento de Dominio de Llaves:** La `Master Password` y la `Secret Key` nunca abandonan el navegador. Con `HKDF-SHA-256` (`prisma-vault:v1:auth-key` y `prisma-vault:v1:vault-wrap-key`) se separan criptográficamente `AuthKey` (desde la cual el Worker deriva `AuthProof = Argon2id(AuthKey, auth_salt)`, re-hasheada en el servidor con `@node-rs/argon2` como `auth_verifier_hash`) y `VaultWrapKey (KEK)`, de modo que el servidor jamás puede derivar la `Vault DEK` (256 bits) ni siquiera interceptando `AuthProof`.
- **Resistencia a Ataques de Reordenamiento, Truncado y Sustitución:** Cada ítem de bóveda vincula `AAD = user_id || vault_id || item_id || item_version || schema_version`, y cada fragmento (*chunk* de 1 MiB) de documento legal cifra con una `FileKey` aleatoria única vinculada por `AAD = file_id || chunk_index || is_final_chunk`.
- **Higiene de Memoria:** Buffers sensibles (`Uint8Array`) se limpian explícitamente con `zeroize()` (`Uint8Array.fill(0)`) tras completar operaciones criptográficas o al expirar/bloquear la sesión.

---

## 3. Alcance del Producto

### 3.1 In-Scope (Versión 1.0 — Producción Inicial)
- **Autenticación Dual-Secret + Multi-Factor Fuerte:**
  - Registro con `Master Password` (>= 16 caracteres) y generación cliente de `Secret Key` (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`, 28 símbolos Base32 Crockford: 128 bits + 12-bit checksum).
  - Generación offline en navegador de **Emergency Kit PDF** (`emergency-kit-pdf.ts`) para impresión física.
  - Autenticación FIDO2/WebAuthn (`@simplewebauthn/server` + `@simplewebauthn/browser`) exigiendo >= 2 credenciales de respaldo recomendadas y registro/verificación multi-llave.
  - 10 códigos de recuperación offline de un solo uso almacenados en servidor como hashes Argon2id (`recovery_codes`).
  - Soporte TOTP RFC 6238 opcional (`otpauth`) integrado dentro de la bóveda para secretos de terceros y como factor secundario opcional.
  - Sesiones con **Access JWT** (`jose`, EdDSA, TTL 10 min solo en memoria React) + **Refresh Token rotatorio** en cookie `HttpOnly; Secure; SameSite=Strict` con detección de reuso y revocación completa de familia de tokens en Redis 7.
- **Bóveda Cifrada (`vault_items`):**
  - CRUD completo para 4 tipos de secretos: credenciales web/sistema, semillas/códigos TOTP, llaves SSH/criptográficas y notas seguras.
  - Búsqueda y filtrado 100% en memoria del cliente tras descifrado de la bóveda; el servidor solo ve *ciphertexts* y control de concurrencia optimista (`item_version`).
  - Generador local criptográficamente seguro de contraseñas y passphrases.
- **Bóveda de Documentos Legales (`encrypted_documents`):**
  - Carga y descarga en *streaming* por chunks de **1 MiB** hasta **50 MB** por archivo (PDF, PNG, JPG/WebP escaneados).
  - Cifrado por chunk con `FileKey` aleatoria de 256 bits (envuelta por `Vault DEK`) y subida/descarga directa mediante URLs prefirmadas hacia MinIO (dev) o Cloudflare R2 (prod).
- **Protocolo de Emergencia y Pánico:**
  - Bloqueo instantáneo (*Panic Lock*) y revocación total de sesiones activas en PostgreSQL + Redis.
  - Flujo de recuperación desde navegador limpio utilizando `Email + Master Password + Secret Key` + `Código de Recuperación Offline` (o llave WebAuthn física portátil).
  - Auditoría inmutable (`audit_logs`) protegida por triggers SQL contra `UPDATE`/`DELETE`.
- **Interfaz Web Bitema y Accesible:**
  - React 19 + Vite 6 + TypeScript 5.7 + Tailwind CSS v4 + shadcn/ui (WCAG AA), enfoque *Mobile-First* y soporte **modo claro y modo oscuro**.

### 3.2 Out-of-Scope (Diferido a V2+)
- **SMS / Email OTP** como segundo factor (prohibido permanentemente por política de seguridad ante *SIM swapping* e interceptación).
- **Compartición multiusuario / bóvedas de equipo / RBAC organizacional** (V1 es estrictamente bóveda personal monousuario por cuenta).
- **Extensiones de navegador (Chrome/Firefox/Safari) y apps móviles nativas (iOS/Android)** (V1 prioriza acceso universal desde cualquier navegador limpio sin dependencias de tienda).
- **Autocompletado OS-level o integración Passkey PRF experimental** como único mecanismo (evaluado para V2 tras consolidar compatibilidad universal).
- **Búsqueda *full-text* server-side o indexación semántica de documentos** (incompatible sin comprometer Zero-Knowledge puro en V1).
- **Recuperación social (*Shamir's Secret Sharing* / contactos de confianza)** (planificado como extensión opcional en V2).

---

## 4. Flujos Críticos del Sistema

### 4.1 Flujo 1: Registro Dual-Secret + Emisión de Hoja de Emergencia
1. El usuario introduce correo electrónico normalizado y una `Master Password` (>= 16 caracteres, validada localmente por entropía).
2. El frontend solicita al API `user_server_salt` y `auth_salt` mediante `POST /api/v1/auth/register/init`, y genera localmente en `crypto.worker.ts` una `Secret Key` aleatoria de 128 bits formateada en Base32 Crockford con checksum de 12 bits (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`).
3. El Web Worker calcula `salt = SHA-256(normalized_email || user_server_salt || SK)` y ejecuta `Argon2id` (`64 MiB`, `t=3`, `p=1`, `32 bytes`) obteniendo la `MasterKey`.
4. Con `HKDF-SHA-256`, `MasterKey` se divide en:
   - `AuthKey` (`prisma-vault:v1:auth-key`) -> el Worker deriva `AuthProof = Argon2id(AuthKey, auth_salt)` y lo envía por HTTPS al API, donde `@node-rs/argon2` genera `auth_verifier_hash` persistido en `users`.
   - `VaultWrapKey (KEK)` (`prisma-vault:v1:vault-wrap-key`) -> envuelve con `XChaCha20-Poly1305` una `Vault DEK` aleatoria de 256 bits recién generada (`encrypted_dek` + `kek_nonce`).
5. El cliente genera 10 códigos de recuperación offline (envía solo los códigos en el registro inicial sobre TLS para ser hasheados con Argon2id en el servidor y guardados en `recovery_codes`, o bien hashes derivados según contrato, descartando inmediatamente cualquier copia en claro del servidor).
6. El navegador genera localmente en memoria el **Emergency Kit PDF** (`emergency-kit-pdf.ts`) que contiene correo, `Secret Key`, espacio manuscrito para recordar la pista/contraseña y los 10 códigos de recuperación offline. El usuario confirma la descarga/impresión antes de habilitar el uso completo.
7. Se registra la primera credencial **WebAuthn/FIDO2** (y se recomienda registrar inmediatamente una segunda llave de respaldo).

### 4.2 Flujo 2: Desbloqueo en Navegador Limpio (Zero-Trust / Equipo Ajeno)
1. El usuario abre Prisma Vault en modo incógnito o navegador recién instalado. No existe estado previo en `localStorage` ni `IndexedDB`.
2. Ingresa `Email`, `Master Password` y `Secret Key` (tecleada desde la Hoja de Emergencia impresa).
3. El cliente solicita al API los parámetros públicos de KDF (`user_server_salt`, `auth_salt`, `kdf_params`) mediante `POST /api/v1/auth/prelogin`.
4. `crypto.worker.ts` deriva `MasterKey` (`Argon2id`) -> `AuthKey` -> `AuthProof` y `VaultWrapKey (KEK)` en memoria aislada.
5. El cliente envía `AuthProof` junto con la aserción WebAuthn/FIDO2 (o TOTP / código de recuperación offline si perdió su llave física).
6. El servidor verifica `AuthProof` (`@node-rs/argon2` contra `auth_verifier_hash`), valida el segundo factor, emite un **Access JWT** (EdDSA, 10 min, mantenido solo en RAM) y una cookie **Refresh Token** (`HttpOnly; Secure; SameSite=Strict`) registrada por familia en Redis 7.
7. El servidor entrega `encrypted_dek`, `kek_nonce` y los `vault_items` cifrados; el Web Worker desenvuelve `Vault DEK` usando `KEK` y descifra los ítems únicamente en memoria volátil.
8. Al pulsar **Bloquear / Panic Lock** o cerrar la pestaña, la sesión RAM y `Vault DEK` se destruyen con `zeroize()` (`Uint8Array.fill(0)`).

### 4.3 Flujo 3: Carga y Descarga Cifrada de Documentos Legales (Hasta 50 MB)
- **Carga (*Upload*):**
  1. El usuario selecciona un PDF o imagen (<= 50 MB). El cliente valida MIME, tamaño y solicita un ticket de carga al API (`POST /api/v1/documents/init-upload`), obteniendo `file_id` y URLs prefirmadas de subida multiparte / por chunks hacia MinIO/R2.
  2. El Web Worker genera una `FileKey` aleatoria de 256 bits y una clave/metadato envuelto con `Vault DEK` (`XChaCha20-Poly1305`).
  3. El archivo se segmenta en **chunks de 1 MiB** (`1,048,576` bytes). Cada chunk se cifra con `FileKey` usando `XChaCha20-Poly1305` y `AAD = file_id || chunk_index || is_final_chunk`.
  4. Cada bloque cifrado (`nonce || ciphertext || poly1305_tag`) se sube directamente al objeto en MinIO/R2 sin pasar el contenido por la memoria de Node.js.
  5. El cliente confirma al API (`POST /api/v1/documents/:id/complete`) enviando la `encrypted_file_key`, `encrypted_metadata` (nombre real, MIME real, tamaño original cifrados con `Vault DEK`), número total de chunks y checksum de integridad del ciphertext.
- **Descarga (*Download*):**
  1. El cliente solicita URL prefirmada de lectura (`GET /api/v1/documents/:id/download`), descarga el flujo cifrado en bloques de `1 MiB + overhead AEAD (nonce + tag)`, verifica cada chunk con `FileKey` y el `AAD` esperado (detectando truncamiento o alteración de orden al instante), reconstruye el `Blob` en memoria del navegador y dispara la descarga local, limpiando `FileKey` y buffers temporales con `zeroize()`.

### 4.4 Flujo 4: Protocolo de Emergencia por Robo de Teléfono o Laptop
1. **Escenario:** El propietario sufre el robo de su teléfono (donde tenía una llave de acceso o sesión) o su laptop.
2. **Paso 1 — Acceso desde navegador limpio:** Desde cualquier computadora confiable, abre Prisma Vault e ingresa `Email + Master Password + Secret Key` (de su Emergency Kit físico).
3. **Paso 2 — Autenticación de contingencia:** Al no contar con el dispositivo robado, selecciona *"Usar llave física de respaldo"* o *"Código de recuperación offline"* (consume 1 de los 10 códigos Argon2id de un solo uso).
4. **Paso 3 — Activación de Panic / Revocación Global:** Ejecuta `POST /api/v1/emergency/revoke-device` (con `revoke_all_sessions: true`) o activa `POST /api/v1/emergency/panic-lock` desde `/emergency`:
   - Invalida todas las familias de Refresh Tokens en Redis 7 (`revoked_at` en `sessions`).
   - Revoca específicamente la credencial WebAuthn asociada al dispositivo robado en `webauthn_credentials`.
   - Registra evento crítico en `audit_logs` con IP, User-Agent y marca temporal UTC.
5. **Paso 4 — Rotación preventiva de DEK / Credenciales críticas:** Opcionalmente rota la `Vault DEK` o la `Master Password` (re-envolviendo ítems si hay cambio de contraseña) y actualiza las contraseñas de servicios críticos almacenados en la bóveda (banca, correo principal, DNS/Cloudflare, SSH).

---

## 5. Guía de Lectura en 2 Minutos para IAs y Desarrolladores

Si te incorporas al repositorio `prisma-vault` como desarrollador o agente IA, sigue este orden estricto antes de tocar código:

| Tiempo | Qué leer / inspeccionar | Propósito clave |
| :--- | :--- | :--- |
| **0:00 – 0:30** | `docs/IA_CONTENT.md` (este archivo) | Comprender el modelo de amenaza, Dual-Secret, flujos críticos y límites V1/V2. |
| **0:30 – 1:00** | `docs/ARCHITECTURE.md` | Revisar el árbol exacto del monorepo pnpm, separación `packages/crypto` vs `apps/api`, capas ESM y esquema PostgreSQL 17. |
| **1:00 – 1:30** | `docs/DECISIONS.md` (`ADR-001` a `ADR-008`) | Evitar proponer cambios prohibidos (ej. SMS 2FA, cifrado en servidor, importar `packages/crypto` en `apps/api`, push directo a `main`). |
| **1:30 – 2:00** | `database/ddl/*.sql` + `packages/shared/` + `docs/TASK.md` | Verificar el esquema real (*Data & Spec First*), contratos Zod ciphertext-only y la fase/tarea activa del checklist. |

### Reglas Inviolables para Cualquier Agente o Contribuidor
1. **Regla de Oro Zero-Knowledge:** `apps/api` nunca debe importar `packages/crypto`, nunca debe recibir `Master Password`, `Secret Key`, `VaultWrapKey`, `Vault DEK` ni `FileKey` en claro, y nunca debe registrar tokens o cuerpos de bóveda en Pino (`logger.ts`).
2. **Capa Backend Estricta:** Toda nueva ruta en `apps/api` respeta `routes -> controllers -> services -> repositories`, validación Zod previa y actualización paralela en `bruno/`.
3. **Verificación Criptográfica Obligatoria:** Cualquier cambio en `packages/crypto` debe pasar los *Known Answer Tests* (`kat.test.ts` contra RFC 9106, RFC 5869 y `draft-irtf-cfrg-xchacha`) antes de tocar UI o backend.
4. **Higiene de Git y Secretos:** Flujo GitFlow superatómico (`ADR-008`), cero secretos en commits (`.env.example` siempre vacío de credenciales reales, validado por `gitleaks` en CI).
