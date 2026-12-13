# Configuración de konnectere-auth-bff

Todas las variables se validan al arrancar en `src/config/app-config.ts` (Zod) y `src/config/providers-config.ts`.
Si algo falla, el proceso termina con `Configuración inválida:` listando **todos** los problemas.

Convenciones de la tabla:

- **Req.**: `sí` = obligatoria; `condicional` = obligatoria bajo la condición indicada.
- Los valores de ejemplo son ficticios (`example.test`, `localhost`, placeholders). Nunca copiar secretos reales.

## 1. Servidor y URLs

| Variable                                                           | Tipo                                    | Default                                              | Req.                   | Descripción                                                                                                                                                                                                                                                                                                                                                                                                        | Ejemplo                                                                               |
| ------------------------------------------------------------------ | --------------------------------------- | ---------------------------------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| `NODE_ENV`                                                         | `development` \| `test` \| `production` | `development`                                        | no                     | En `production`: `COOKIE_SECURE` no puede ser `false`, los issuers OIDC deben ser `https` y sin `ALLOW_INSECURE`, y Swagger queda apagado por defecto.                                                                                                                                                                                                                                                             | `NODE_ENV=production`                                                                 |
| `PORT`                                                             | int 1–65535                             | `3001` (imagen: `3000`)                              | no                     | Puerto de escucha. La imagen Docker fija `PORT=3000`.                                                                                                                                                                                                                                                                                                                                                              | `PORT=3001`                                                                           |
| `LOG_LEVEL`                                                        | `fatal`…`trace`, `silent`               | `info`                                               | no                     | Nivel de pino. Redacta cookies, headers de auth, tokens y passwords.                                                                                                                                                                                                                                                                                                                                               | `LOG_LEVEL=info`                                                                      |
| `TRUST_PROXY`                                                      | boolean                                 | `false`                                              | no                     | Activar detrás de ingress/proxy para que `req.ip` y `Secure` funcionen bien.                                                                                                                                                                                                                                                                                                                                       | `TRUST_PROXY=true`                                                                    |
| `SWAGGER_ENABLED`                                                  | boolean                                 | `!production`                                        | no                     | Publica `/api/auth/v1/docs`.                                                                                                                                                                                                                                                                                                                                                                                       | `SWAGGER_ENABLED=false`                                                               |
| `APP_BASE_URL`                                                     | URL                                     | `http://localhost:5173`                              | no                     | Origen del shell (en dev, el servidor de Vite). Base de `returnTo` y del enlace de reset.                                                                                                                                                                                                                                                                                                                          | `APP_BASE_URL=http://localhost:5173`                                                  |
| `PUBLIC_API_URL`                                                   | URL                                     | `http://localhost:${PORT}`                           | no                     | Base pública de este BFF; arma el `redirect_uri` por defecto.                                                                                                                                                                                                                                                                                                                                                      | `PUBLIC_API_URL=https://app.example.test`                                             |
| `ALLOWED_RETURN_ORIGINS`                                           | lista separada por comas                | origen de `APP_BASE_URL`                             | no                     | Orígenes absolutos permitidos para `returnTo`.                                                                                                                                                                                                                                                                                                                                                                     | `ALLOWED_RETURN_ORIGINS=http://localhost:5173`                                        |
| `POST_LOGOUT_REDIRECT_URI`                                         | URL                                     | `${APP_BASE_URL}/`                                   | no                     | A dónde vuelve el usuario tras el logout del IdP.                                                                                                                                                                                                                                                                                                                                                                  | `POST_LOGOUT_REDIRECT_URI=http://localhost:5173/`                                     |
| `NOTIFIER`                                                         | `log` \| `content`                      | `content` si hay `CONTENT_INTERNAL_URL`, si no `log` | no                     | Cómo se envían reset de contraseña, invitación y force-reset. `content` usa el servicio content por M2M (`POST {CONTENT_INTERNAL_URL}/messages`, plantilla `CONTENT_RESET_TEMPLATE`). **En `NODE_ENV=production` con `log` el arranque falla**, salvo `ALLOW_LOG_NOTIFIER=true`.                                                                                                                                   | `NOTIFIER=content`                                                                    |
| `CONTENT_INTERNAL_URL`                                             | URL                                     | —                                                    | con `NOTIFIER=content` | Debe terminar en `/api/content/v1/internal`.                                                                                                                                                                                                                                                                                                                                                                       | `http://content:3004/api/content/v1/internal`                                         |
| `CONTENT_API_KEY`                                                  | string                                  | —                                                    | con `NOTIFIER=content` | Clave en claro; content guarda su SHA-256 en `SERVICE_API_KEYS`. Va en `X-Api-Key`.                                                                                                                                                                                                                                                                                                                                |                                                                                       |
| `CONTENT_SECURITY_EVENTS`                                          | boolean                                 | `true`                                               | no                     | Con `NOTIFIER=content`: tras cada login exitoso llama a `POST /internal/security/device-seen` (dispositivo nuevo), tras el cambio de contraseña dispara `security.password-changed` (`POST /internal/notify-user/event`) y, si hay rutas de jerarquía, informa `PUT /internal/users/attributes`. Todo es best-effort y no bloquea el login. `false` lo apaga.                                                      |                                                                                       |
| `CONTENT_RESET_TEMPLATE` / `CONTENT_LOCALE` / `CONTENT_TIMEOUT_MS` | string / string / int                   | `password-reset` / `es` / `5000`                     | no                     | Plantilla (requiere `SEED_DEFAULT_TEMPLATES=true` en content o crearla), idioma y timeout.                                                                                                                                                                                                                                                                                                                         |                                                                                       |
| `ALLOW_LOG_NOTIFIER`                                               | bool                                    | `false`                                              | no                     | Permite `NOTIFIER=log` en producción (los correos no salen).                                                                                                                                                                                                                                                                                                                                                       |                                                                                       |
| `ADMIN_INTERNAL_URL` / `ADMIN_API_KEY`                             | URL / string                            | —                                                    | no (juntas)            | Origen de los settings `security.*` de admin-bff (`GET /internal/settings`, termina en `/api/admin/v1/internal`). Con él: `security.sessionIdleMinutes` define la inactividad (acotada por `SESSION_ABSOLUTE_TTL_SECONDS`) y `security.passwordMinLength` es un piso (gana el mayor con `AUTH_<ID>_PASSWORD_MIN_LENGTH`). Sin él rigen las variables de entorno. Si admin no responde se conserva el último valor. | `http://admin:3002/api/admin/v1/internal`                                             |
| `SETTINGS_CACHE_SECONDS`                                           | int ≥ 0                                 | `60`                                                 | no                     | Cache en memoria de esos settings.                                                                                                                                                                                                                                                                                                                                                                                 |                                                                                       |
| `PERMISSIONS_DB_RELOAD_SECONDS`                                    | int ≥ 0                                 | `300`                                                | no                     | Cada cuántos segundos `/session` vuelve a leer los permisos de la fuente `database` (un cambio de rol se ve en ese plazo). `0` = sólo login, refresh y `POST /session/permissions/refresh`.                                                                                                                                                                                                                        |                                                                                       |
| `PASSWORD_RESET_URL_TEMPLATE`                                      | string                                  | `${APP_BASE_URL}/auth/reset-password?token={token}`  | no                     | Plantilla del enlace de reset; `{token}` se reemplaza (URL-encoded).                                                                                                                                                                                                                                                                                                                                               | `PASSWORD_RESET_URL_TEMPLATE=http://localhost:5173/auth/reset-password?token={token}` |

## 2. Base de datos

| Variable       | Tipo              | Default | Req. | Descripción                                                                | Ejemplo                                                         |
| -------------- | ----------------- | ------- | ---- | -------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `DATABASE_URL` | string (Postgres) | —       | sí   | Conexión a la base de auth. Lo usan la app, el seed y el Job de migración. | `postgresql://<usuario>:<clave>@localhost:5432/konnectere_auth` |

## 3. Sesión

| Variable                       | Tipo                                                  | Default            | Req.                  | Descripción                                                                                                                         | Ejemplo                                 |
| ------------------------------ | ----------------------------------------------------- | ------------------ | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `SESSION_STRATEGY`             | `redis` \| `jwt`                                      | `redis`            | no                    | `redis`: cookie opaca + sesión en Redis (revocación inmediata). `jwt`: cookie JWE stateless (sin revocación server-side, ADR 0004). | `SESSION_STRATEGY=redis`                |
| `REDIS_URL`                    | URL                                                   | —                  | condicional (`redis`) | Redis de sesiones. Con `jwt` también se usa si está definido (fan-out).                                                             | `REDIS_URL=redis://localhost:6379`      |
| `SESSION_JWT_KEYS`             | `kid:secreto[,kid:secreto]` (secreto 32 bytes base64) | —                  | condicional (`jwt`)   | Claves para cifrar la cookie. **Todos los BFF que leen la sesión deben compartirlas.**                                              | `SESSION_JWT_KEYS=k1:<BASE64_32_BYTES>` |
| `SESSION_JWT_ACTIVE_KID`       | string                                                | primera clave      | no                    | `kid` usado para cifrar nuevas sesiones (rotación).                                                                                 | `SESSION_JWT_ACTIVE_KID=k1`             |
| `SESSION_JWT_MAX_BYTES`        | int > 0                                               | default de bff-kit | no                    | Tope de tamaño de la cookie JWE. El `.env.template` usa `3500`.                                                                     | `SESSION_JWT_MAX_BYTES=3500`            |
| `SESSION_IDLE_TTL_SECONDS`     | int > 0                                               | `1800`             | no                    | Inactividad máxima (desliza en cada `/session`).                                                                                    | `SESSION_IDLE_TTL_SECONDS=1800`         |
| `SESSION_ABSOLUTE_TTL_SECONDS` | int > 0                                               | `28800`            | no                    | Duración absoluta desde la creación. Se usa `max(absoluto, inactividad)`.                                                           | `SESSION_ABSOLUTE_TTL_SECONDS=28800`    |
| `TOKEN_REFRESH_SKEW_SECONDS`   | int ≥ 0                                               | `60`               | no                    | Refresca el access token del IdP cuando le faltan menos de N segundos.                                                              | `TOKEN_REFRESH_SKEW_SECONDS=60`         |
| `LOGIN_STATE_SECRET`           | string ≥ 32 caracteres                                | —                  | sí                    | Sella la cookie temporal `knx_login` del flujo OIDC (10 min). Generar 32 bytes aleatorios en base64.                                | `LOGIN_STATE_SECRET=<BASE64_32_BYTES>`  |
| `COOKIE_SECURE`                | boolean                                               | `true`             | no                    | Marca `Secure` en `knx_sid`, `knx_csrf` y `knx_login`. **Debe ser `true` en producción.**                                           | `COOKIE_SECURE=false` (sólo dev http)   |
| `COOKIE_DOMAIN`                | string                                                | —                  | no                    | Dominio de las cookies (vacío = host actual).                                                                                       | `COOKIE_DOMAIN=example.test`            |

## 4. Rate limit y hashing

| Variable                 | Tipo       | Default | Req. | Descripción                                                 | Ejemplo                     |
| ------------------------ | ---------- | ------- | ---- | ----------------------------------------------------------- | --------------------------- |
| `RATE_LIMIT_TTL_SECONDS` | int > 0    | `60`    | no   | Ventana del rate limit por IP.                              | `RATE_LIMIT_TTL_SECONDS=60` |
| `RATE_LIMIT_MAX`         | int > 0    | `300`   | no   | Peticiones por ventana (general).                           | `RATE_LIMIT_MAX=300`        |
| `RATE_LIMIT_AUTH_MAX`    | int > 0    | `20`    | no   | Peticiones por ventana en `login`, `callback` y `password`. | `RATE_LIMIT_AUTH_MAX=20`    |
| `ARGON2_MEMORY_KIB`      | int ≥ 1024 | `19456` | no   | Memoria de argon2id para contraseñas locales.               | `ARGON2_MEMORY_KIB=19456`   |
| `ARGON2_TIME_COST`       | int ≥ 1    | `2`     | no   | Iteraciones de argon2id.                                    | `ARGON2_TIME_COST=2`        |

En tests se bajan (`ARGON2_MEMORY_KIB=1024`, `ARGON2_TIME_COST=1`) para acelerar la suite. No hacerlo en producción.

## 5. API interna M2M

| Variable           | Tipo                          | Default | Req.                                           | Descripción                                                                                    | Ejemplo                                      |
| ------------------ | ----------------------------- | ------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `SERVICE_API_KEYS` | `id:sha256hex[,id:sha256hex]` | vacío   | no (si está vacío, `/internal/*` responde 401) | Hash SHA-256 (64 hex) de cada clave M2M. El consumidor envía la clave en claro en `X-Api-Key`. | `SERVICE_API_KEYS=admin-bff:<SHA256_HEX_64>` |

Generar el hash sin imprimir la clave en el historial del shell:

```bash
read -rs KEY && printf '%s' "$KEY" | sha256sum | cut -d' ' -f1 && unset KEY
```

El consumidor (por ejemplo `konnectere-admin-bff`) configura la clave en claro en su `AUTH_SERVICE_API_KEY` (mínimo 8 caracteres).

## 6. Proveedores de autenticación

`AUTH_PROVIDERS` lista los **ids** habilitados (`[a-z][a-z0-9-]{0,31}`, separados por coma, sin duplicados). Cada id tiene su bloque `AUTH_<ID>_*` (id en mayúsculas, `-` se convierte en `_`).

| Variable         | Tipo         | Default | Req. | Descripción                                    | Ejemplo                         |
| ---------------- | ------------ | ------- | ---- | ---------------------------------------------- | ------------------------------- |
| `AUTH_PROVIDERS` | lista de ids | `local` | no   | Instancias habilitadas. Ej.: `keycloak,local`. | `AUTH_PROVIDERS=keycloak,local` |

### 6.1 Claves comunes a todo proveedor (`AUTH_<ID>_*`)

| Sufijo               | Tipo                                              | Default                                         | Req.                  | Descripción                                                                        |
| -------------------- | ------------------------------------------------- | ----------------------------------------------- | --------------------- | ---------------------------------------------------------------------------------- |
| `TYPE`               | `oidc` \| `local`                                 | `local` si el id es `local`; si no, sin default | sí (salvo id `local`) | Tipo de proveedor.                                                                 |
| `DISPLAY_NAME`       | string                                            | el id                                           | no                    | Texto del botón en la UI (`GET /providers`).                                       |
| `ICON`               | string                                            | `key` (local) o el id                           | no                    | Ícono sugerido (`keycloak`, `google`, `microsoft`, `key`).                         |
| `PERMISSIONS_SOURCE` | lista: `claims`, `database`, `endpoint`, `merged` | `claims` (oidc) / `database` (local)            | no                    | Fuentes de permisos, en orden. `merged` = `claims,database`. Se unen.              |
| `LINK_BY_EMAIL`      | boolean                                           | `false`                                         | no                    | Vincula la identidad IdP a un usuario existente con el mismo email **verificado**. |

### 6.2 Proveedor OIDC (`TYPE=oidc`)

| Sufijo                   | Tipo                           | Default                                       | Req.                   | Descripción                                                                      | Ejemplo                                                                             |
| ------------------------ | ------------------------------ | --------------------------------------------- | ---------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `ISSUER`                 | URL                            | —                                             | sí                     | Issuer con discovery. En producción debe ser `https`.                            | `AUTH_KEYCLOAK_ISSUER=http://localhost:8081/realms/konnectere`                      |
| `CLIENT_ID`              | string                         | —                                             | sí                     | Client ID registrado en el IdP.                                                  | `AUTH_KEYCLOAK_CLIENT_ID=konnectere-auth-bff`                                       |
| `CLIENT_SECRET`          | string                         | —                                             | no                     | Secreto del cliente confidencial (si el IdP lo exige).                           | `AUTH_KEYCLOAK_CLIENT_SECRET=<SECRETO>`                                             |
| `REDIRECT_URI`           | URL                            | `${PUBLIC_API_URL}/api/auth/v1/callback/<id>` | no                     | `redirect_uri` registrado en el IdP.                                             | `AUTH_KEYCLOAK_REDIRECT_URI=https://app.example.test/api/auth/v1/callback/keycloak` |
| `SCOPES`                 | string (separado por espacios) | `openid profile email`                        | no                     | Scopes solicitados. Para refresh token: incluir `offline_access`.                | `AUTH_AUTH0_SCOPES=openid profile email offline_access`                             |
| `CLAIM_SUBJECT`          | string                         | `sub`                                         | no                     | Claim con el id externo.                                                         | —                                                                                   |
| `CLAIM_EMAIL`            | string                         | `email`                                       | no                     | Claim de email.                                                                  | —                                                                                   |
| `CLAIM_EMAIL_VERIFIED`   | string                         | `email_verified`                              | no                     | Claim de verificación (requerido para `LINK_BY_EMAIL`).                          | —                                                                                   |
| `CLAIM_NAME`             | string                         | `name`                                        | no                     | Nombre visible.                                                                  | —                                                                                   |
| `CLAIM_USERNAME`         | string                         | `preferred_username`                          | no                     | Username.                                                                        | —                                                                                   |
| `CLAIM_PICTURE`          | string                         | `picture`                                     | no                     | Avatar.                                                                          | —                                                                                   |
| `PERMISSIONS_CLAIM_PATH` | ruta JSONPath reducida         | —                                             | condicional (`claims`) | Dónde están los permisos `modulo:recurso.accion` dentro de los claims.           | `AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH=resource_access.*.roles`                      |
| `ROLES_CLAIM_PATH`       | ruta                           | —                                             | no                     | Roles informativos (`Session.roles`).                                            | `AUTH_KEYCLOAK_ROLES_CLAIM_PATH=realm_access.roles`                                 |
| `END_SESSION`            | boolean                        | `true`                                        | no                     | Devuelve `endSessionUrl` en `/logout` si el IdP lo soporta.                      | `AUTH_KEYCLOAK_END_SESSION=true`                                                    |
| `ALLOW_INSECURE`         | boolean                        | `false`                                       | no                     | Permite issuer `http://` (**sólo desarrollo**; en producción falla el arranque). | `AUTH_KEYCLOAK_ALLOW_INSECURE=true`                                                 |

| `TENANT_CLAIM_PATH` / `GROUP_CLAIM_PATH` / `UNIT_CLAIM_PATH` | ruta | — | no | **Opcional, sólo OIDC.** Dónde están el tenant, el grupo y la unidad del usuario en los claims. Si se define alguna, cada login informa esos valores a content (`PUT /internal/users/attributes`) para segmentar broadcasts y anuncios. Sin ellas auth-bff no informa nada (la identidad no modela esa jerarquía). | `AUTH_KEYCLOAK_TENANT_CLAIM_PATH=tenant_id` |

Sintaxis de rutas (`PERMISSIONS_CLAIM_PATH`, `ROLES_CLAIM_PATH`, `*_CLAIM_PATH` de jerarquía): `a.b.c`, comodín `a.*.c`, índice `a[0]`, `a[*]`, y claves con URL entre corchetes `['https://konnectere.test/permissions']`.

### 6.3 Proveedor local (`TYPE=local`)

Usuarios propios en Postgres (argon2id, lockout y reset por token). No admite la fuente `claims`.

| Sufijo                    | Tipo    | Default | Req. | Descripción                                                      |
| ------------------------- | ------- | ------- | ---- | ---------------------------------------------------------------- |
| `PASSWORD_MIN_LENGTH`     | int ≥ 8 | `12`    | no   | Largo mínimo de contraseña (también en reset y en alta por API). |
| `MAX_FAILED_ATTEMPTS`     | int ≥ 1 | `5`     | no   | Intentos fallidos antes del bloqueo.                             |
| `LOCKOUT_MINUTES`         | int ≥ 1 | `15`    | no   | Duración del bloqueo.                                            |
| `RESET_TOKEN_TTL_MINUTES` | int ≥ 1 | `30`    | no   | Vida del token de reset / invitación.                            |

Política de contraseña fija: largo mínimo `PASSWORD_MIN_LENGTH`, máximo 128 caracteres, mayúsculas **y** minúsculas, al menos un dígito y un símbolo. En el alta por API (`POST /internal/users` con `password`) además no puede contener el username ni la parte local del email. El reset por token (`POST /password/reset`) aplica el largo, la mezcla de mayúsculas, el dígito y el símbolo, pero no esa comprobación de identificadores.

### 6.4 Fuente `endpoint` (permisos desde una API externa)

Se activa cuando `PERMISSIONS_SOURCE` incluye `endpoint`. Requiere `ENDPOINT_URL`.

| Sufijo                 | Tipo                                                  | Default       | Descripción                                                                              |
| ---------------------- | ----------------------------------------------------- | ------------- | ---------------------------------------------------------------------------------------- |
| `ENDPOINT_URL`         | URL con `{subject}`, `{email}`, `{provider}`          | — (sí)        | Se codifican con `encodeURIComponent`.                                                   |
| `ENDPOINT_METHOD`      | `GET` \| `POST`                                       | `GET`         | `POST` envía `{subject,email,provider}` en JSON.                                         |
| `ENDPOINT_AUTH`        | `none` \| `bearer_user_token` \| `client_credentials` | `none`        | Sólo OIDC. `client_credentials` = el BFF obtiene token M2M del IdP.                      |
| `ENDPOINT_PATH`        | ruta                                                  | `permissions` | Lista de permisos dentro de la respuesta (`data.scopes`).                                |
| `ENDPOINT_MAP`         | JSON objeto `{"externo":"modulo:recurso.accion"}`     | `{}`          | Traduce nombres externos a permisos.                                                     |
| `ENDPOINT_TIMEOUT_MS`  | int ≥ 100                                             | `3000`        | Timeout por llamada.                                                                     |
| `ENDPOINT_RETRIES`     | int 0–3                                               | `1`           | Reintentos.                                                                              |
| `ENDPOINT_TTL_SECONDS` | int ≥ 0                                               | `300`         | Cache dentro de la sesión.                                                               |
| `ENDPOINT_ON_FAILURE`  | `deny` \| `fail_login`                                | `deny`        | `deny`: sin esos permisos (+ warn). `fail_login`: falla el login (sólo aplica al login). |

### 6.5 Ejemplos (sin credenciales reales)

```env
# Keycloak (dev, client roles modulo:recurso.accion)
AUTH_PROVIDERS=keycloak,local
AUTH_KEYCLOAK_TYPE=oidc
AUTH_KEYCLOAK_ISSUER=http://localhost:8081/realms/konnectere
AUTH_KEYCLOAK_CLIENT_ID=konnectere-auth-bff
AUTH_KEYCLOAK_CLIENT_SECRET=<SECRETO_DE_DESARROLLO>
AUTH_KEYCLOAK_ALLOW_INSECURE=true
AUTH_KEYCLOAK_PERMISSIONS_SOURCE=claims
AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH=resource_access.*.roles
AUTH_KEYCLOAK_ROLES_CLAIM_PATH=realm_access.roles
AUTH_KEYCLOAK_LINK_BY_EMAIL=false

# Auth0 (permisos en claim con namespace; offline_access para refresh)
AUTH_AUTH0_TYPE=oidc
AUTH_AUTH0_ISSUER=https://TENANT.auth0.example.test/
AUTH_AUTH0_CLIENT_ID=<CLIENT_ID>
AUTH_AUTH0_CLIENT_SECRET=<SECRETO>
AUTH_AUTH0_SCOPES=openid profile email offline_access
AUTH_AUTH0_PERMISSIONS_CLAIM_PATH=['https://konnectere.example.test/permissions']
AUTH_AUTH0_ROLES_CLAIM_PATH=['https://konnectere.example.test/roles']

# Google (sin roles en el token: permisos desde la base, vínculo por email verificado)
AUTH_GOOGLE_TYPE=oidc
AUTH_GOOGLE_ISSUER=https://accounts.google.com
AUTH_GOOGLE_CLIENT_ID=<CLIENT_ID>.apps.googleusercontent.com
AUTH_GOOGLE_CLIENT_SECRET=<SECRETO>
AUTH_GOOGLE_PERMISSIONS_SOURCE=database
AUTH_GOOGLE_LINK_BY_EMAIL=true

# Microsoft Entra ID (roles de aplicación en el claim roles)
AUTH_ENTRA_TYPE=oidc
AUTH_ENTRA_ISSUER=https://login.microsoftonline.com/<TENANT_ID>/v2.0
AUTH_ENTRA_CLIENT_ID=<CLIENT_ID>
AUTH_ENTRA_CLIENT_SECRET=<SECRETO>
AUTH_ENTRA_PERMISSIONS_CLAIM_PATH=roles

# Local (usuarios propios)
AUTH_LOCAL_TYPE=local
AUTH_LOCAL_PERMISSIONS_SOURCE=database
AUTH_LOCAL_PASSWORD_MIN_LENGTH=12
AUTH_LOCAL_MAX_FAILED_ATTEMPTS=5
AUTH_LOCAL_LOCKOUT_MINUTES=15
AUTH_LOCAL_RESET_TOKEN_TTL_MINUTES=30
```

## 7. Seed de desarrollo (`pnpm db:seed`)

| Variable              | Req.              | Descripción                                                      |
| --------------------- | ----------------- | ---------------------------------------------------------------- |
| `SEED_ADMIN_EMAIL`    | sí (para el seed) | Email del usuario administrador de desarrollo.                   |
| `SEED_ADMIN_PASSWORD` | sí (para el seed) | Contraseña inicial. Usar una de desarrollo; nunca en producción. |

El seed crea los roles de ejemplo `platform-admin`, `content-manager` (permisos `content:*` incluidos `broadcasts`, `announcements` y `events` `.read|.write`), `crm-manager` y `crm-viewer`. El seed (`src/cli/seed.ts`) **se niega** con `NODE_ENV=production`. Requiere `DATABASE_URL`.

## 8. Adaptadores y puntos de extensión

| Punto                                    | Cómo se elige                                                                                                                                                                                                                                                            | Estado en este repo                         |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------- |
| **IdP**                                  | Cada `AUTH_<ID>_TYPE=oidc` con su `ISSUER`. No hay "adaptador por proveedor": Keycloak, Auth0, Google y Entra ID son **instancias del mismo OIDC genérico** con distintos claims y rutas.                                                                                | Implementado (OIDC genérico con discovery). |
| **Proveedor local**                      | `AUTH_<ID>_TYPE=local`.                                                                                                                                                                                                                                                  | Implementado (Postgres + argon2id).         |
| **Fuente de permisos**                   | `AUTH_<ID>_PERMISSIONS_SOURCE`: `claims`, `database`, `endpoint`.                                                                                                                                                                                                        | Implementado.                               |
| **Notifier** (envío de reset/invitación) | `NOTIFIER=content` (servicio content por M2M) o `log`. `Notifier` es una clase abstracta en `src/providers/local.provider.ts`; implementaciones: `ContentNotifier` y `LogNotifier` (sólo registra; no envía). En producción `log` exige `ALLOW_LOG_NOTIFIER=true`.       | Implementado.                               |
| **Motor de sesión**                      | `SESSION_STRATEGY=redis` \| `jwt`.                                                                                                                                                                                                                                       | Implementado (bff-kit).                     |
| **Auditoría**                            | Cada evento de login se escribe en la tabla `login_event` (append-only por trigger). Consultable en `/me/login-events` y en `/internal/login-events`. No hay adaptador HTTP de auditoría en este BFF; la auditoría central la hace `konnectere-admin-bff` (ver su guía). | Local a la base de auth.                    |
| **FCM**                                  | No aplica a este BFF.                                                                                                                                                                                                                                                    | —                                           |

## 9. Build args de la imagen

| Build arg      | Default   | Descripción                                                |
| -------------- | --------- | ---------------------------------------------------------- |
| `NODE_VERSION` | `24`      | Imagen base Node.                                          |
| `PNPM_VERSION` | `12.29.0` | pnpm del build.                                            |
| `MODULE_ID`    | `auth`    | Usado por el `HEALTHCHECK` (`/api/<MODULE_ID>/v1/health`). |
| `WITH_FCM`     | `false`   | Sin dependencias opcionales en este BFF: no tiene efecto.  |

Token para dependencias privadas (`@josepanz/*` en GitHub Packages): `NPM_TOKEN` como secret de build (ver `implementacion.md`). No va en la imagen.
