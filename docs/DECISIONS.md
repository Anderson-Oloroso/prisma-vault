# Prisma Vault (`prisma-vault`) — Registro de Decisiones Arquitectónicas (ADRs)

Este documento registra las 8 decisiones arquitectónicas fundamentales de **Prisma Vault (`prisma-vault`)**. Cualquier cambio sobre estas decisiones requiere un nuevo ADR de reemplazo aprobado explícitamente antes de modificar código o infraestructura.

---

## ADR-001: Cifrado Zero-Knowledge en Cliente vs. Cifrado en Servidor (SSE / KMS)

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Prisma Vault almacenará credenciales críticas, semillas TOTP, llaves privadas SSH/cripto y documentos legales personales (hasta 50 MB). El sistema se despliega en infraestructura self-hosted (Docker/Dokploy) respaldada por almacenamiento de objetos (MinIO/Cloudflare R2) y PostgreSQL 17. Si el servidor VPS, los backups o el bucket fueran comprometidos o requeridos por terceros, el operador técnico no debe tener capacidad matemática para descifrar el contenido.
- **Decisión:** Implementar **arquitectura Zero-Knowledge estricta en el cliente**. Toda derivación de llaves (`Argon2id` + `HKDF-SHA-256`) y todo cifrado/descifrado (`XChaCha20-Poly1305`) ocurre exclusivamente dentro de un **Web Worker aislado** en el navegador usando `packages/crypto`. El servidor solo recibe `AuthProof = Argon2id(AuthKey, auth_salt)` (que además re-hashea con `@node-rs/argon2` como `auth_verifier_hash`) y almacena blobs opacos (*ciphertexts* + *nonces* + metadatos mínimos de integridad).
- **Alternativas Descartadas:**
  - *Cifrado en Servidor con KMS (AWS KMS / Vault Transit / SSE-S3):*
    - **Pros:** Permite búsqueda *full-text* en servidor, recuperación de contraseña por correo y menor carga computacional en dispositivos móviles modestos.
    - **Contras:** Rompe el principio Zero-Knowledge; cualquier atacante con acceso al runtime del servidor o credenciales KMS descifra todas las bóvedas. Inaceptable para el modelo de amenaza del producto.
  - *Cifrado Híbrido (metadatos en claro en DB, secretos cifrados):*
    - **Pros:** Facilita filtrado y ordenamiento SQL sin descargar toda la bóveda.
    - **Contras:** Filtra títulos, dominios bancarios, nombres de documentos legales y etiquetas sensibles en caso de brecha SQL o fuga de logs/backups.
- **Consecuencias:**
  - **Positivas:** Garantía matemática de confidencialidad incluso ante compromiso total de VPS, PostgreSQL, Redis o R2; aislamiento reforzado prohibiendo `packages/crypto` en `apps/api` mediante ESLint.
  - **Negativas / Riesgos:** No existe "recuperar contraseña" tradicional; si el usuario pierde tanto su `Master Password` como su `Secret Key` sin copias impresas, los datos son irrecuperables. La búsqueda de ítems ocurre exclusivamente en memoria cliente tras desbloquear.
  - **Mitigación:** Emisión obligatoria del **Emergency Kit PDF** (`emergency-kit-pdf.ts`) durante el registro y pruebas E2E explícitas de recuperación desde navegador limpio.

---

## ADR-002: Primitivas Criptográficas (Argon2id + HKDF-SHA-256 + XChaCha20-Poly1305 + KEK/DEK) vs. PBKDF2 / AES-256-GCM / libsodium

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** El motor criptográfico correrá en navegadores web modernos (incluyendo sesiones limpias/incógnito y dispositivos móviles) sobre `WebAssembly` y JS moderno. Se requiere resistencia a ataques de fuerza bruta por GPU/ASIC, inmunidad práctica a colisión de nonces aleatorios y separación limpia entre autenticación y cifrado, con verificación determinista mediante *Known Answer Tests* (KATs).
- **Decisión:** Adoptar el conjunto moderno auditado:
  1. **KDF:** `Argon2id` vía `hash-wasm` en Web Worker (`64 MiB`, `t=3`, `p=1`, `32 bytes`), con sal `SHA-256(normalized_email || user_server_salt || SK)`, más derivación cliente de `AuthProof = Argon2id(AuthKey, auth_salt)`. En servidor, re-hash de `AuthProof` y `recovery_codes` vía `@node-rs/argon2`.
  2. **Expansión de Llaves:** `HKDF-SHA-256` (`@noble/hashes`) con etiquetas disjuntas `"prisma-vault:v1:auth-key"` (`AuthKey`) y `"prisma-vault:v1:vault-wrap-key"` (`VaultWrapKey / KEK`).
  3. **Jerarquía KEK/DEK:** `VaultWrapKey (KEK)` envuelve una `Vault DEK` (256 bits), y cada documento usa una `FileKey` aleatoria de 256 bits envuelta por `Vault DEK`.
  4. **AEAD:** `XChaCha20-Poly1305` (`@noble/ciphers`) con nonces de 192 bits y `AAD` estricto por registro o chunk.
- **Alternativas Descartadas:**
  - *PBKDF2-HMAC-SHA256 + AES-256-GCM (WebCrypto API nativo):*
    - **Pros:** Cero dependencias externas, aceleración AES-NI nativa.
    - **Contras:** `PBKDF2` no es *memory-hard* (vulnerable a GPU/ASIC masivos). `AES-GCM` usa nonces de 96 bits con límite seguro de ~2^32 mensajes aleatorios y riesgo catastrófico de reutilización de nonce en sesiones distribuidas sin contador global.
  - *libsodium-wrappers (WASM monolítico):*
    - **Pros:** Primitivas excelentes y probadas.
    - **Contras:** Bundle WASM más pesado, problemas históricos de inicialización en ciertos bundlers Vite/ESM/Workers y menor modularidad tree-shakeable frente a `@noble/hashes` + `@noble/ciphers` + `hash-wasm`.
- **Consecuencias:**
  - **Positivas:** Nonces aleatorios de 192 bits seguros sin estado compartido; rotación futura de `Master Password` sin re-cifrar archivos de 50 MB (solo se re-envuelve la `Vault DEK`); código auditable en TypeScript puro + WASM enfocado exclusivamente en Argon2id.
  - **Negativas / Riesgos:** Consumo puntual de 64 MiB RAM durante 400–900 ms al derivar la llave en dispositivos de gama baja; ausencia de aceleración hardware AES-NI (compensada por velocidad constante de ChaCha20 en CPUs ARM/x64 sin riesgo de *cache-timing*).
  - **Mitigación:** Ejecución obligatoria en `crypto.worker.ts` para no congelar el hilo UI y benchmarks de KDF en Fase 3.

---

## ADR-003: Modelo Dual-Secret (`Master Password + Secret Key`) vs. Solo Contraseña Maestra

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Si un atacante obtiene el dump de la base de datos (`encrypted_dek` + `user_server_salt` + `auth_salt` + `auth_verifier_hash`), podría intentar ataques de diccionario offline contra contraseñas maestras débiles o reutilizadas. Adicionalmente, en un modelo web accesible desde cualquier navegador limpio, la defensa no puede depender solo de la entropía humana.
- **Decisión:** Exigir un esquema **Dual-Secret**: `Master Password` (>= 16 caracteres) combinada criptográficamente en la sal del KDF con una `Secret Key` de 128 bits protegida con checksum de 12 bits, generada localmente en formato Base32 Crockford legible (`PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX`, 28 símbolos). La `Secret Key` nunca se almacena en el servidor y se entrega al usuario en el **Emergency Kit PDF**.
- **Alternativas Descartadas:**
  - *Solo Contraseña Maestra (modelo Bitwarden/KeePass básico):*
    - **Pros:** Menor fricción inicial al iniciar sesión en un equipo nuevo.
    - **Contras:** Ante fuga del blob cifrado en servidor, la seguridad total queda reducida a la entropía memorizable por el humano, susceptible a cracking offline distribuido.
  - *Archivo Keyfile binario obligatorio en disco:*
    - **Pros:** Alta entropía.
    - **Contras:** Imposible de teclear manualmente desde un papel impreso en un navegador limpio tras perder la laptop y el teléfono.
- **Consecuencias:**
  - **Positivas:** Eleva la entropía efectiva de ataque offline en +128 bits adicionales; el formato Base32 Crockford evita ambigüedades visuales (`0/O`, `1/I/L`) al transcribir desde papel en emergencias.
  - **Negativas / Riesgos:** Mayor fricción en un dispositivo nuevo sin caché (requiere teclear 28 símbolos alfanuméricos tras `PV1-` desde la Hoja de Emergencia).
  - **Mitigación:** Diseño UX limpio con auto-formato en bloques de 7 caracteres, validación inmediata del checksum de 12 bits en cliente antes de ejecutar Argon2id y guía clara de resguardo físico offline.

---

## ADR-004: Autenticación 2FA sin SMS (WebAuthn/FIDO2 + Códigos de Recuperación Offline) vs. SMS / Email OTP

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** El requisito central de Prisma Vault es resistir el **robo o pérdida del teléfono** y evitar depender de un único dispositivo o de redes telefónicas vulnerables. En escenarios reales de robo físico o *SIM swapping*, el SMS 2FA y el correo electrónico en sesión abierta en el teléfono robado se convierten en el vector principal de secuestro de cuenta.
- **Decisión:** Prohibir categóricamente el 2FA por SMS y Email OTP. Implementar **WebAuthn/FIDO2** (`@simplewebauthn/server` + `@simplewebauthn/browser`) fomentando el registro de **>= 2 llaves de seguridad** (ej. YubiKey/llave USB-C principal + llave física de respaldo en casa), complementado con **10 códigos de recuperación offline de un solo uso** (almacenados en `recovery_codes` como hashes Argon2id) y soporte **TOTP RFC 6238** opcional (`otpauth`).
- **Alternativas Descartadas:**
  - *SMS OTP:*
    - **Pros:** Familiaridad para usuarios finales.
    - **Contras:** Vulnerable a *SIM swapping*, ataques SS7, clonación de eSIM y acceso directo en pantalla bloqueada tras robo físico del teléfono. Además genera dependencia de pasarelas de pago externas (Twilio).
  - *Email Magic Links / Email OTP:*
    - **Pros:** Sin hardware adicional.
    - **Contras:** Si el correo principal está logueado en el teléfono o laptop robada, el atacante supera el segundo factor de inmediato; además crea dependencia circular si las credenciales del correo están dentro de la bóveda.
- **Consecuencias:**
  - **Positivas:** Resistencia real contra phishing (vinculación de origen FIDO2), inmunidad a *SIM swapping* y recuperación garantizada sin teléfono mediante llaves físicas de respaldo o código impreso en el Emergency Kit.
  - **Negativas / Riesgos:** Requiere educar al usuario para mantener su Emergency Kit físico en un lugar seguro y registrar al menos dos llaves o métodos de respaldo.
  - **Mitigación:** Flujo guiado en onboarding y avisos persistentes en `settings/` si el usuario solo tiene 1 credencial WebAuthn activa.

---

## ADR-005: Monorepo pnpm con `packages/crypto` Aislado por ESLint vs. Repositorios Separados

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** La metodología `Anderson-Oloroso` contempla repositorios hermanos cuando la escala o equipos independientes lo exigen, o un diseño modular estricto cuando el acoplamiento de contrato debe verificarse atómicamente. En Prisma Vault, los contratos *ciphertext-only* (`packages/shared`), el backend Express (`apps/api`), el frontend React (`apps/web`), los scripts SQL (`database/`) y los tests E2E (`e2e/`) evolucionan de forma sincronizada en cada feature.
- **Decisión:** Utilizar un **Monorepo gestionado con pnpm 10 workspaces** (`apps/web`, `apps/api`, `packages/crypto`, `packages/shared`) manteniendo el aislamiento lógico mediante reglas estrictas de ESLint (`no-restricted-imports` prohibiendo `@prisma-vault/crypto` dentro de `apps/api`) y *boundaries* verificados en CI.
- **Alternativas Descartadas:**
  - *Repositorios hermanos separados (`prisma-vault-frontend`, `prisma-vault-backend`, `prisma-vault-crypto`):*
    - **Pros:** Despliegues y permisos Git totalmente independientes por equipo.
    - **Contras:** Desincronización frecuente de esquemas Zod entre frontend/backend, sobrecarga de publicación privada de paquetes npm para `shared` y dificultad para correr E2E de Playwright + Bruno en un solo pipeline atómico por PR.
- **Consecuencias:**
  - **Positivas:** Contratos Zod compartidos sin latencia de publicación, validación unificada en CI (KATs + unit + API + Playwright + `gitleaks`) y compilación independiente en Dockerfiles separados para `apps/web` y `apps/api`.
  - **Negativas / Riesgos:** Posibilidad accidental de mezclar dependencias de servidor en cliente o primitivas cliente en servidor si no se vigila el grafo de imports.
  - **Mitigación:** Reglas ESLint bloqueantes en `.github/workflows/ci.yml` y revisión de `tsconfig.json` por paquete. *(Nota UI: se integran utilidades estándar de Tailwind v4 / shadcn/ui / RHF: `@tailwindcss/vite`, `lucide-react`, `clsx`, `tailwind-merge` y `@hookform/resolvers`).*

---

## ADR-006: PostgreSQL 17 + Prisma ORM + SQL-First (`ddl/dml/dql`) + Redis 7 + R2/MinIO vs. MongoDB / SQLite / Blobs en DB

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Prisma Vault maneja datos relacionales críticos (sesiones con familias de tokens, credenciales WebAuthn, códigos de recuperación de un solo uso, auditoría inmutable, concurrencia optimista en ítems cifrados) junto con documentos binarios cifrados de hasta **50 MB** por archivo.
- **Decisión:** Combinar **PostgreSQL 17** con enfoque **SQL-First** (`database/{ddl,dml,dql}`) y **Prisma ORM** para consultas tipadas, **Redis 7** para estado efímero (rate-limiting, challenges WebAuthn, token family revocation), y almacenamiento de objetos compatible S3 (**MinIO** en local mediante las imágenes públicas compatibles `pgsty/silo` + `pgsty/mc` tras el retiro de `minio/minio` en Docker Hub, y **Cloudflare R2** en producción) para chunks binarios cifrados.
- **Alternativas Descartadas:**
  - *Almacenar documentos de 50 MB como `BYTEA` o Large Objects dentro de PostgreSQL:*
    - **Pros:** Backups en un único artefacto (`pg_dump`).
    - **Contras:** Infla el tamaño de la base de datos, degrada el WAL/autovacuum, fuerza a proxyficar 50 MB a través de Node.js consumiendo RAM y bloqueando *event loop/sockets* en lugar de streaming directo con URLs prefirmadas.
  - *SQLite / LibSQL o MongoDB:*
    - **Pros:** Setup mínimo inicial (SQLite) o flexibilidad de esquema (MongoDB).
    - **Contras:** SQLite carece de RLS nativo robusto y concurrencia multi-contenedor en producción distribuida; MongoDB carece de triggers SQL declarativos y RLS por fila tan maduros como PostgreSQL 17 para auditoría inmutable.
- **Consecuencias:**
  - **Positivas:** Aislamiento por Row-Level Security (RLS), triggers de inmutabilidad en `audit_logs`, descargas y subidas paralelas de chunks de 1 MiB directo contra R2/MinIO sin saturar el API Node.js, y paridad fiel entre entorno local Docker y producción.
  - **Negativas / Riesgos:** Dos superficies de respaldo a coordinar (PostgreSQL + objetos R2) y necesidad de mantener sincronizados `database/ddl/` con `prisma/schema.prisma`.
  - **Mitigación:** Script de verificación de integridad en CI/DQL y pipeline automatizado de backups `pg_dump` cifrado con `age` hacia R2 off-site. *(Nota de implementación: se fija `@prisma/client` / `prisma` en `6.19.x` por estabilidad directa con PostgreSQL `citext`/RLS sin requerir adaptadores experimentales de driver, y `zod >= 4.6.6` alineado con `STACK_TECH.md`. Además, para mantener `pnpm audit --audit-level=low` en 0 vulnerabilidades, se actualiza `vitest` a `^5.1.2` y se fijan `pnpm.overrides` en `package.json` raíz para `deepmerge-ts >= 8.0.2` y `effect >= 3.22.1 < 4.0.0` usados por `@prisma/config`).*

---

## ADR-007: Despliegue Self-Hosted Docker + Dokploy + Traefik + Cloudflare vs. Serverless / PaaS Gestionado

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** El autor mantiene infraestructura propia con **Dokploy** y contenedores Docker, y el producto debe ser reproducible de extremo a extremo con `docker compose up -d` en desarrollo local y en VPS de producción sin *vendor lock-in* ni límites de timeout en cargas o streaming.
- **Decisión:** Empaquetar `apps/web` y `apps/api` como imágenes Docker multi-stage independientes orquestadas con **Dokploy + Traefik** (TLS automático Let's Encrypt / Cloudflare Origin Certs) detrás de **Cloudflare** (DNS, mitigación DDoS/WAF, y R2 para objetos cifrados).
- **Alternativas Descartadas:**
  - *Serverless Functions (Vercel Functions / Netlify Functions / AWS Lambda):*
    - **Pros:** Cero administración de servidor VPS.
    - **Contras:** Cold starts notables al inicializar `@node-rs/argon2`, ausencia de conexiones TCP persistentes óptimas sin poolers externos para PostgreSQL/Redis, límites de payload y complejidad para replicar exactamente el mismo entorno en local con Docker Compose.
  - *PaaS acoplado propietario (ej. Firebase / Supabase Auth):*
    - **Pros:** Acelera prototipos iniciales.
    - **Contras:** Acopla la capa de autenticación a esquemas externos incompatibles con nuestro flujo Dual-Secret + `AuthProof` + WebAuthn personalizado y rompe el control total Zero-Knowledge sobre los flujos de sesión.
- **Consecuencias:**
  - **Positivas:** Control total de red, headers, Redis local sin latencia WAN, paridad dev/prod con `docker-compose.yml` y costos predecibles con egress gratuito en Cloudflare R2.
  - **Negativas / Riesgos:** Responsabilidad operativa sobre parches de sistema operativo, renovación de certificados y verificación periódica de restauración de backups.
  - **Mitigación:** `docker-compose.prod.yml` endurecido (`no-new-privileges`, `read_only` donde aplique), healthchecks integrados y pruebas mensuales de restore desde archivos `.age`.

---

## ADR-008: GitFlow Superatómico (`main`, `develop`, `docs/*`, `feature/*`, `release/*`, `hotfix/*`) + Conventional Commits vs. Push Directo a `main`

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Un proyecto criptográfico Zero-Knowledge no tolera commits mezclados que alteren simultáneamente primitivas KDF, migraciones SQL y estilos UI sin trazabilidad ni revisión. Además, se requiere mantener la rama `main` siempre desplegable y protegida por gates automáticos en GitHub Actions.
- **Decisión:** Adoptar **GitFlow Superatómico** con **Conventional Commits**:
  - Ramas permanentes: `main` (producción etiquetada SemVer) y `develop` (integración continua).
  - Ramas efímeras atómicas por unidad lógica: `docs/*`, `feature/*`, `fix/*`, `security/*`, `chore/*`, `release/*`, `hotfix/*`.
  - Commits pequeños, cohesivos y verificables (`feat(crypto): ...`, `fix(api): ...`, `docs(adr): ...`) con PRs obligatorios hacia `develop` y `main` respaldados por `ci.yml`.
- **Alternativas Descartadas:**
  - *Trunk-Based con push directo a `main`:*
    - **Pros:** Velocidad bruta en prototipos unipersonales descartables.
    - **Contras:** Alto riesgo de romper producción, imposibilidad de aislar cambios críticos de `packages/crypto` de cambios cosméticos y ausencia de historial limpio para auditoría de seguridad.
- **Consecuencias:**
  - **Positivas:** Trazabilidad exacta de cada cambio criptográfico o de esquema SQL, reversión quirúrgica ante regresiones y validación CI obligatoria (KATs, E2E, `gitleaks`, `pnpm audit`) antes de fusionar a `main`.
  - **Negativas / Riesgos:** Ligera sobrecarga administrativa al abrir ramas por cada bloque de trabajo.
  - **Mitigación:** Plantilla de ramas y checklist por fase en `docs/TASK.md` para avanzar de forma fluida y ordenada.


---

## ADR-009: Key Wrapping Independiente con Recovery Key BIP-39 (24 Palabras) vs. Re-cifrado de Bóveda / Shamir Obligatorio

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Bajo el esquema Dual-Secret inicial (`Master Password + Secret Key`), olvidar la `Master Password` implica la pérdida irreversible de la bóveda. Se requiere un mecanismo autónomo de recuperación que nunca exponga secretos al servidor y que permita cambiar la `Master Password` sin re-cifrar cientos de ítems ni documentos de 50 MB en Cloudflare R2.
- **Decisión:** Implementar **Key Wrapping Independiente** con una **Recovery Key BIP-39 de 24 palabras (256 bits de entropía + 8 bits de checksum)** (`@scure/bip39`), derivando en `crypto.worker.ts` una llave independiente (`RK_KEK`) y un verificador de autenticación separado (`RecoveryAuthProof`) vía `Argon2id` + `HKDF-SHA-256`, para envolver una segunda copia exacta de `Vault DEK` (`users.recovery_encrypted_dek`). Cada uso fuerza rotación atómica obligatoria de la Recovery Key (`recovery_key_version++`).
- **Alternativas Descartadas:**
  - *Restablecimiento de contraseña por enlace de correo (modelo tradicional):* Inviable en Zero-Knowledge; implicaría que el servidor custodie `Vault DEK` o destruya los datos al resetear.
  - *Re-cifrar toda la bóveda al recuperar la contraseña:* Costoso en ancho de banda/CPU con archivos de hasta 50 MB y propenso a estados corruptos a mitad de migración; innecesario gracias a la indirección de `Vault DEK` (**O(1)**).
  - *Shamir's Secret Sharing (M-de-N) como único mecanismo obligatorio:* Excelente para custodias institucionales, pero introduce alta fricción operativa en uso personal si dos custodios pierden su fragmento. Se reserva como posible extensión futura, no como barrera del MVP resiliente.
- **Consecuencias:**
  - **Positivas:** Recuperación en O(1) sin re-cifrar datos; 24 palabras estándar son mucho menos propensas a error tipográfico manual que 64 caracteres hexadecimales aleatorios y traen checksum nativo; permite validación interactiva de 3 palabras en el onboarding.
  - **Negativas / Riesgos:** Añade una segunda puerta criptográfica que debe custodiarse físicamente con el mismo rigor que la bóveda.
  - **Mitigación:** Derivación con `Argon2id (64 MiB)` + sal por usuario, rotación automática obligatoria tras cada uso y rate-limiting estricto en `/api/v1/recovery/*`.

---

## ADR-010: Generador de Hoja de Emergencia 100 % Client-Side con Modo Manuscrito en Blanco y Verificación de 3 Palabras

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** Generar PDFs de recuperación en backend viola el principio Zero-Knowledge (el servidor vería la `Recovery Key` y los códigos 2FA en claro). Además, imprimir la `Recovery Key` en impresoras compartidas o conectadas a la nube puede dejar copias en la memoria spool/NVRAM de la impresora, y muchos usuarios cierran el modal de respaldo sin guardar realmente la frase.
- **Decisión:** Mantener la generación de la **Hoja de Emergencia Física 100 % en el navegador** (`@media print` / PDF local con cero peticiones HTTP), incorporando:
  1. Un interruptor explícito **"Imprimir Recovery Key en blanco (escribir a mano)"** que sustituye las 24 palabras por casillas numeradas vacías en la salida impresa mientras las muestra solo en pantalla.
  2. Una **compuerta de verificación obligatoria en onboarding y recuperación** que exige introducir correctamente **3 palabras aleatorias** de la frase antes de activar la cuenta o finalizar el reset.
- **Alternativas Descartadas:**
  - *Generación de PDF en `apps/api` (Puppeteer / PDFKit en servidor):* Descartada de plano por romper Zero-Knowledge y crear riesgo de fugas en `/tmp` o logs.
  - *Checkbox simple "Confirmo que la guardé":* Insuficiente frente a comportamiento humano real (*click-through fatigue*); conduce a pérdidas evitables de cuenta.
- **Consecuencias:**
  - **Positivas:** Cero exposición de secretos en red o impresoras si el usuario elige llenado manual; drástica reducción de registros sin respaldo verificado.
  - **Negativas / Riesgos:** Añade ~30 segundos al flujo de registro inicial.
  - **Mitigación:** UX clara paso a paso con indicador de progreso y validación instantánea palabra por palabra en RAM.

---

## ADR-011: Acceso de Emergencia por Contacto de Confianza con X25519 + Ventana de Espera Configurable (Dead Man's Switch)

- **Estado:** Aceptada
- **Fecha:** 2026-12-02
- **Contexto:** En escenarios extremos (pérdida simultánea de dispositivos y hoja física, hospitalización o fallecimiento), una bóveda personal estricta puede dejar a la familia sin acceso a documentos legales críticos y cuentas bancarias.
- **Decisión:** Implementar un módulo opcional de **Contacto de Confianza** basado en **X25519 + HKDF-SHA-256 + XChaCha20-Poly1305** (`@noble/curves` + `@noble/ciphers`), donde la `Vault DEK` del propietario se cifra hacia la llave pública `X25519` del contacto (con verificación fuera de banda de fingerprint SAS) y se retiene bloqueada en `trusted_emergency_grants` bajo una ventana configurable de **48 horas, 7 días o 14 días** con alertas inmediatas y veto instantáneo del propietario.
- **Alternativas Descartadas:**
  - *Compartir directamente la `Master Password` o la Hoja de Emergencia con un familiar:* Permite acceso silencioso sin notificación ni revocación remota si cambia la relación de confianza.
  - *RSA-OAEP (WebCrypto):* Llaves mucho más grandes y menor ergonomía que `X25519` de 32 bytes dentro del ecosistema `@noble/*` ya auditado en `packages/crypto`.
- **Consecuencias:**
  - **Positivas:** El servidor nunca conoce `Vault DEK`; el contacto no puede abrir la bóveda sin disparar alerta y superar el periodo de espera sin rechazo del propietario; revocable en 1 clic.
  - **Negativas / Riesgos:** Requiere que el contacto tenga una cuenta (par X25519) en Prisma Vault y un canal confiable de alertas operacionales (SMTP / correo real en producción) para que el propietario pueda ejercer el veto a tiempo.
  - **Mitigación:** Verificación obligatoria de canal de notificación activo antes de activar un grant y recordatorios periódicos durante toda la ventana `WAITING`.
