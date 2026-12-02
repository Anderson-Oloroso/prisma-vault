# Guía de Despliegue Separado desde Monorepo — `prisma-vault.lotusneo.dev` (Plan \$0 / Permanente)

Esta guía despliega **Prisma Vault** en producción desde este mismo monorepo (sin dividir repositorios), dejando tu landing actual en `lotusneo.dev` intacta y publicando el frontend y backend de forma independiente en los planes gratuitos más duraderos.

---

## Arquitectura de Despliegue Separado (`same-site` sobre `lotusneo.dev`)

```mermaid
flowchart LR
    U["Navegador Limpio (Usuario)"] -->|"HTTPS TLS 1.3 (same-site)"| WEB["prisma-vault.lotusneo.dev\nNetlify Free (apps/web)"]
    WEB -->|"API HTTPS + EdDSA JWT + Cookie Secure"| API["api.vault.lotusneo.dev\nRender Free Docker (apps/api)"]
    U -->|"PUT/GET Chunks 1 MiB Cifrados (URLs Prefirmadas)"| R2["Cloudflare R2 Free\n(10 GB permanentes)"]

    API -->|"PostgreSQL 17 + RLS + Triggers"| PG["Neon Free Serverless\n(Scale-to-Zero, 100h/mes)"]
    API -->|"rediss:// TLS (Rate Limit, Families, WebAuthn)"| RD["Upstash Redis Free\n(500k cmds/mes)"]
    API -->|"Alertas HTTPS Dead Man's Switch"| RS["Resend Free\n(3,000 emails/mes)"]
```

- **Por qué funciona sin tocar `lotusneo.dev`:** tanto `prisma-vault.lotusneo.dev` como `api.vault.lotusneo.dev` comparten el dominio registrable `lotusneo.dev` (comprado en **Porkbun**), por lo que el navegador los clasifica como **`same-site`** y WebAuthn (`WEBAUTHN_RP_ID=prisma-vault.lotusneo.dev`) + CSRF guard (`Sec-Fetch-Site: same-site`) funcionan sin bloqueos.

---

## Paso 1 — Crear Bases y Almacenamiento Gratuitos

### 1.1 PostgreSQL 17 en Neon (`https://neon.tech`)
1. Crea un proyecto gratuito (PostgreSQL 17). Copia la cadena `DATABASE_URL` (`postgresql://...?sslmode=require`).
2. Ejecuta los scripts **SQL-First** y migraciones una sola vez contra tu base productiva en Neon (desde PowerShell usando el `psql` de tu contenedor Docker `prisma-vault-postgres`, sin necesidad de instalar PostgreSQL en Windows ni guardar esa URL en Git). Envuélvela siempre entre **comillas simples `'...'`** si la URL incluye `&`:
   ```powershell
   $env:DATABASE_URL='postgresql://<usuario>:<password>@<endpoint-neon>/neondb?sslmode=require'
   Get-Content `
     database/ddl/01_extensions.sql, `
     database/ddl/02_tables.sql, `
     database/ddl/03_indexes.sql, `
     database/ddl/04_rls_policies.sql, `
     database/dml/01_functions_triggers.sql |
     docker exec -i prisma-vault-postgres psql -v ON_ERROR_STOP=1 "$env:DATABASE_URL"
   Get-Content database/dql/02_integrity_checks.sql |
     docker exec -i prisma-vault-postgres psql "$env:DATABASE_URL"
   pnpm --filter @prisma-vault/api exec prisma migrate resolve --applied 20261201000000_init
   pnpm --filter @prisma-vault/api exec prisma migrate resolve --applied 20261202080000_resilient_recovery_3_layers
   pnpm --filter @prisma-vault/api exec prisma migrate status
   Remove-Item Env:DATABASE_URL
   ```
   *(Alternativa sin Docker: pega y ejecuta esos 5 archivos SQL en orden dentro del **SQL Editor** de Neon Console y ejecuta luego en PowerShell únicamente los 3 comandos de `prisma migrate ...`. Confirma que `02_integrity_checks.sql` muestra `rls_enabled = t` en las 6 tablas y el trigger `trg_audit_logs_immutable` activo).*

### 1.2 Redis TLS en Upstash (`https://upstash.com`)
1. Crea una base **Redis** en plan **Free** en la región más cercana a Render (`US-East` u `Oregon`).
2. Copia el endpoint con prefijo **`rediss://default:<password>@<host>.upstash.io:6379`**. `apps/api/src/config/redis.ts` habilita TLS automáticamente al detectar `rediss://`.

### 1.3 Cloudflare R2 (`https://dash.cloudflare.com`, opcional para documentos hasta 50 MB)
1. Crea un bucket privado `prisma-vault-prod`.
2. Configura la política **CORS** del bucket exactamente para `https://prisma-vault.lotusneo.dev`:
   ```json
   [
     {
       "AllowedOrigins": ["https://prisma-vault.lotusneo.dev"],
       "AllowedMethods": ["GET", "PUT", "HEAD"],
       "AllowedHeaders": ["Content-Type"],
       "ExposeHeaders": ["ETag"],
       "MaxAgeSeconds": 300
     }
   ]
   ```
3. Genera un API Token de **Object Read & Write** restringido solo al bucket `prisma-vault-prod` y anota `S3_ENDPOINT`, `S3_ACCESS_KEY_ID` y `S3_SECRET_ACCESS_KEY`. *(Si aún no activas R2, puedes poner valores temporales en Render y la bóveda de contraseñas/TOTP/SSH/notas funcionará al 100 % mientras tanto).*

### 1.4 Resend Free (`https://resend.com`, alertas de Contacto de Confianza)
1. Crea una cuenta gratuita (3 000 correos/mes) y genera una API Key (`re_...`) para `RESEND_API_KEY`.
2. Verifica el dominio `lotusneo.dev` en Resend si quieres enviar desde `security@lotusneo.dev` a cualquier correo externo.

---

## Paso 2 — Generar Secretos Únicos de Producción

Ejecuta en tu PC (jamás guardes la salida dentro del repositorio):
```powershell
pnpm secrets:gen
```
Copia `JWT_EDDSA_PRIVATE_KEY_PEM`, `JWT_EDDSA_PUBLIC_KEY_PEM` y `SERVER_TOTP_ENCRYPTION_KEY` directamente en el panel de Render.

---

## Paso 3 — Desplegar el Backend Independiente en Render Free (`render.yaml`)

1. En **Render** (`https://dashboard.render.com`), selecciona **New → Blueprint** y conecta tu repo `Anderson-Oloroso/prisma-vault` (rama `develop` o `main`).
2. Render leerá [render.yaml](file:///C:/Users/Henrik/Music/Projects/prisma-vault/render.yaml), construirá exclusivamente [apps/api/Dockerfile](file:///C:/Users/Henrik/Music/Projects/prisma-vault/apps/api/Dockerfile) gracias a `buildFilter` y te pedirá únicamente las variables marcadas `sync: false`:
   - `DATABASE_URL` (Neon)
   - `REDIS_URL` (Upstash `rediss://...`)
   - `JWT_EDDSA_PRIVATE_KEY_PEM`, `JWT_EDDSA_PUBLIC_KEY_PEM`, `SERVER_TOTP_ENCRYPTION_KEY` (de `pnpm secrets:gen`)
   - `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` (Cloudflare R2)
   - `RESEND_API_KEY` (Resend)
3. En Render → **Settings → Custom Domains**, agrega **`api.vault.lotusneo.dev`** y anota el destino `CNAME` (`*.onrender.com`) que te indique Render.

---

## Paso 4 — Desplegar el Frontend Independiente en Netlify (`netlify.toml`)

1. En **Netlify** (`https://app.netlify.com`), importa `Anderson-Oloroso/prisma-vault` como nuevo sitio (sin tocar tus otros sitios).
2. Netlify detectará automáticamente [netlify.toml](file:///C:/Users/Henrik/Music/Projects/prisma-vault/netlify.toml):
   - Compila solo `@prisma-vault/shared`, `@prisma-vault/crypto` y `@prisma-vault/web` hacia `apps/web/dist`.
   - Aplica automáticamente la **CSP estricta**, `HSTS`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` y `VITE_API_MODE=live` hacia `https://api.vault.lotusneo.dev/api/v1`.
3. En **Domain management → Add custom domain**, añade **`prisma-vault.lotusneo.dev`** y anota el destino `CNAME` (`<tu-sitio>.netlify.app`).

---

## Paso 5 — Configurar Subdominios DNS en Porkbun (`lotusneo.dev`)

En el panel DNS de **Porkbun** para `lotusneo.dev` (**sin borrar tus registros actuales** del dominio raíz `@` ni `www`):

| Tipo | Host | Valor / Destino | Propósito |
| :--- | :--- | :--- | :--- |
| **CNAME** | `prisma-vault` | `<tu-sitio>.netlify.app` | Interfaz web HTTPS en `prisma-vault.lotusneo.dev` |
| **CNAME** | `api.vault` | `<tu-servicio>.onrender.com` *(o el target que muestre Render)* | API HTTPS en `api.vault.lotusneo.dev` |

Una vez propagado DNS y emitidos los certificados TLS en Netlify y Render:
1. Comprueba `https://api.vault.lotusneo.dev/api/v1/health/ready` → debe responder HTTP `200` (`{"status":"ready","postgres":"ok","redis":"ok"}`).
2. Abre `https://prisma-vault.lotusneo.dev`, verifica que aparece el badge **`Live TLS`**, crea tu bóveda real, descarga/imprime tu **Hoja de Emergencia** y registra al menos **2 llaves FIDO2/WebAuthn** en **Seguridad**.
