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

| Variable                       | Tipo                                                  | Default                  | Req.                  | Descripción                                                                                                                                                                                                                                  | Ejemplo                                 |
| ------------------------------ | ----------------------------------------------------- | ------------------------ | --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `SESSION_STRATEGY`             | `redis` \| `jwt`                                      | `redis`                  | no                    | `redis`: cookie opaca + sesión en Redis (revocación inmediata). `jwt`: cookie JWE stateless (sin revocación server-side, ADR 0004).                                                                                                          | `SESSION_STRATEGY=redis`                |
| `REDIS_URL`                    | URL                                                   | —                        | condicional (`redis`) | Redis de sesiones. Con `jwt` también se usa si está definido (fan-out).                                                                                                                                                                      | `REDIS_URL=redis://localhost:6379`      |
| `SESSION_JWT_KEYS`             | `kid:secreto[,kid:secreto]` (secreto 32 bytes base64) | —                        | condicional (`jwt`)   | Claves para cifrar la cookie. **Todos los BFF que leen la sesión deben compartirlas.**                                                                                                                                                       | `SESSION_JWT_KEYS=k1:<BASE64_32_BYTES>` |
| `SESSION_JWT_ACTIVE_KID`       | string                                                | primera clave            | no                    | `kid` usado para cifrar nuevas sesiones (rotación).                                                                                                                                                                                          | `SESSION_JWT_ACTIVE_KID=k1`             |
| `SESSION_JWT_MAX_BYTES`        | int > 0                                               | default de bff-kit       | no                    | Tope de tamaño de la cookie JWE. El `.env.template` usa `3500`.                                                                                                                                                                              | `SESSION_JWT_MAX_BYTES=3500`            |
| `SESSION_IDLE_TTL_SECONDS`     | int > 0                                               | `1800`                   | no                    | Inactividad máxima (desliza en cada `/session`).                                                                                                                                                                                             | `SESSION_IDLE_TTL_SECONDS=1800`         |
| `SESSION_ABSOLUTE_TTL_SECONDS` | int > 0                                               | `28800`                  | no                    | Duración absoluta desde la creación. Se usa `max(absoluto, inactividad)`.                                                                                                                                                                    | `SESSION_ABSOLUTE_TTL_SECONDS=28800`    |
| `TOKEN_REFRESH_SKEW_SECONDS`   | int ≥ 0                                               | `60`                     | no                    | Refresca el access token del IdP cuando le faltan menos de N segundos.                                                                                                                                                                       | `TOKEN_REFRESH_SKEW_SECONDS=60`         |
| `LOGIN_STATE_SECRET`           | string ≥ 32 caracteres                                | —                        | sí                    | Sella la cookie temporal `knx_login` del flujo OIDC (10 min). Generar 32 bytes aleatorios en base64.                                                                                                                                         | `LOGIN_STATE_SECRET=<BASE64_32_BYTES>`  |
| `COOKIE_PREFIX`                | `^[a-z][a-z0-9]{1,15}$`                               | `knx`                    | no                    | Prefijo de las cookies: `<prefijo>_sid`, `<prefijo>_csrf`, `<prefijo>_login` y `<prefijo>_did`. Debe ser el mismo en auth-bff, en todos los BFFs y en el shell; cambiarlo cierra las sesiones abiertas. Un valor inválido frena el arranque. | `COOKIE_PREFIX=acme`                    |
| `COOKIE_SECURE`                | boolean                                               | `true`                   | no                    | Marca `Secure` en todas las cookies. Con `true` y sin `COOKIE_DOMAIN` la cookie CSRF se llama `__Host-<prefijo>_csrf` (sin `Domain`, `Path=/`). **Debe ser `true` en producción.**                                                           | `COOKIE_SECURE=false` (sólo dev http)   |
| `COOKIE_DOMAIN`                | string                                                | —                        | no                    | Dominio de las cookies (vacío = host actual, recomendado). Con dominio la CSRF pierde el prefijo `__Host-` (`<prefijo>_csrf`).                                                                                                               | `COOKIE_DOMAIN=acme.test`               |
| `ALLOWED_ORIGINS`              | CSV de orígenes                                       | origen de `APP_BASE_URL` | no                    | Orígenes aceptados en mutaciones con sesión (`/refresh`, `/session/permissions/refresh`, `/logout`), además del propio host. Ver [cookies y CSRF](#cookies-y-csrf). Un origen mal formado frena el arranque.                                 | `ALLOWED_ORIGINS=https://app.acme.test` |
| `CSRF_ALLOW_SAME_SITE`         | boolean                                               | `false`                  | no                    | Sin `Origin`, acepta `Sec-Fetch-Site: same-site` (subdominio hermano).                                                                                                                                                                       | `CSRF_ALLOW_SAME_SITE=true`             |

### Cookies y CSRF

auth-bff emite las cookies que leen todos los BFFs (`cookieNames` de `@konnectere/bff-kit`), así que `COOKIE_PREFIX`,
`COOKIE_SECURE` y `COOKIE_DOMAIN` deben ser iguales en toda la instancia:

| Configuración                              | Sesión            | CSRF               |
| ------------------------------------------ | ----------------- | ------------------ |
| `COOKIE_PREFIX=knx` (default), http local  | `knx_sid`         | `knx_csrf`         |
| `COOKIE_PREFIX=acme`, `COOKIE_SECURE=true` | `__Host-acme_sid` | `__Host-acme_csrf` |
| `COOKIE_PREFIX=acme` con `COOKIE_DOMAIN`   | `acme_sid`        | `acme_csrf`        |

`CsrfGuard` (en `/refresh`, `/session/permissions/refresh` y `/logout`) valida primero el origen y después el
double-submit, y acepta **solo** el nombre de cookie CSRF que corresponde a la configuración:

- `Origin` del propio host o de la allowlist (`ALLOWED_ORIGINS` o, si falta, el origen de `APP_BASE_URL`): pasa.
- Otro `Origin` (o `null`): `403`.
- Sin `Origin`: `Sec-Fetch-Site: same-origin`/`none` pasa; `same-site` solo con `CSRF_ALLOW_SAME_SITE=true`;
  `cross-site` es `403`.
- Sin ninguno de los dos y con cookie de sesión: `403`. La API interna (`@ServiceToService`, `X-Api-Key`) no pasa por
  esta validación.

Cada rechazo emite el evento de auditoría `CSRF_REJECTED` (`reason`: `origin-not-allowed`, `cross-site`,
`same-site-not-allowed`, `no-origin-with-session` o `token`). Contrato completo: `docs/guide/cookies-y-csrf.md` de
konnectere-platform.

### Reautenticación reforzada (step-up)

`GET /step-up` arranca un login contra el IdP de la sesión con `acr_values` y `max_age`, y el callback valida lo que
devuelve (ver [endpoints.md](endpoints.md#3bis-get-apiauthv1step-up)). Las variables son las mismas que lee
`@RequireStrongAuth` de bff-kit en los demás BFFs: conviene definirlas igual en toda la instancia. Un valor inválido
frena el arranque. Fuente: `src/auth/step-up.ts`.

| Variable                     | Por defecto                                                | Uso                                                                                             |
| ---------------------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `STEP_UP_ACR`                | `urn:guardian:acr:2`                                       | `acr` pedido cuando `GET /step-up` no trae `acr`.                                               |
| `STEP_UP_ACR_LEVELS`         | `urn:guardian:acr:1,urn:guardian:acr:2,urn:guardian:acr:3` | Niveles de menor a mayor. Solo se aceptan estos (o `STEP_UP_ACR`); uno más alto también cumple. |
| `STEP_UP_MAX_AGE_SECONDS`    | `900`                                                      | `max_age` cuando el pedido no trae `maxAge`; `none` = no se manda `max_age`.                    |
| `STEP_UP_CLOCK_SKEW_SECONDS` | `30`                                                       | Tolerancia de reloj al comparar `auth_time`.                                                    |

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

### 5.1 Refresh del token de sesión para el BFF proxy (`session-token`)

Un BFF proxy de bff-kit (`ProxyModule`, guía `bff-proxy.md` de konnectere-platform §4) en modo `PROXY_AUTH_MODE=session-token`
reenvía al core el access token del IdP guardado en la sesión. auth-bff es el **único escritor** de la sesión y el único que
conoce el secreto del IdP, así que el proxy le pide el token por M2M:

```
POST /api/auth/v1/internal/session/refresh        # PROXY_AUTH_BFF_URL del proxy
X-Api-Key: <clave del proxy>                      # entrada propia en SERVICE_API_KEYS (p. ej. acme-bff:<sha256>)
Content-Type: application/json
{ "sid": "<valor de la cookie knx_sid>" }

200 { "accessToken": "<token>", "accessTokenExpiresAt": <epoch ms> }   Cache-Control: no-store
```

| Caso                                                                    | Respuesta                                                                                                               |
| ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Token vigente (le faltan más de `TOKEN_REFRESH_SKEW_SECONDS`)           | `200` con el token actual, sin llamar al IdP                                                                            |
| Token vencido o por vencer, con refresh token                           | `200` con el token nuevo; refresca con la misma lógica (y deduplicación por sesión) que `/session` y persiste la sesión |
| `sid` ausente, vacío, de menos de 16 caracteres o con propiedades extra | `400` (validación del body)                                                                                             |
| Sesión inexistente o expirada                                           | `404`                                                                                                                   |
| Sesión de proveedor `local` (no tiene token de IdP)                     | `400` con un mensaje claro                                                                                              |
| Token vencido y la sesión no tiene refresh token                        | `401`                                                                                                                   |
| El IdP rechaza el refresh                                               | `401` genérico (sin detalles del IdP); la sesión se destruye y se registra `REFRESH_FAILED`                             |
| Sin `X-Api-Key` o clave inválida                                        | `401`                                                                                                                   |

El proxy traduce `400/401/404` a un `401` para el usuario y `5xx`/timeout a `502`. Detalles:

- **Sin CSRF ni cookie**: la ruta es `@ServiceToService()` (aplica `ServiceAuthGuard`); el `sid` viaja en el body, nunca como cookie.
- **No desliza el vencimiento** de la sesión: la actividad del usuario la desliza el shell con `/session`, no un servicio.
- **`SESSION_STRATEGY=jwt`**: el `sid` es el JWE de la cookie; auth-bff lo descifra y devuelve el token (refrescado si hacía
  falta), pero **no puede persistirlo** porque la cookie es el estado y el navegador no participa de la llamada. El proxy cachea el
  token en memoria por sesión hasta que vence; cuando vuelve a vencer, auth-bff vuelve a refrescar con el refresh token original
  de la cookie (si el IdP rota refresh tokens y revoca el anterior, conviene `redis`). El navegador recibe el token nuevo en su
  próximo `/session`.
- **Rate limit**: como el resto de `/internal/*`, no aplica el rate limit por IP (`@SkipThrottle`); lo protegen la API key y la red
  interna, y el proxy cachea por sesión.
- **Auditoría**: cada llamada emite `SESSION_TOKEN_REFRESHED` con actor `service:<id>` (ver 10.2).

## 6. Proveedores de autenticación

`AUTH_PROVIDERS` lista los **ids** habilitados (`[a-z][a-z0-9-]{0,31}`, separados por coma, sin duplicados). Cada id tiene su bloque `AUTH_<ID>_*` (id en mayúsculas, `-` se convierte en `_`).

| Variable         | Tipo         | Default | Req. | Descripción                                    | Ejemplo                         |
| ---------------- | ------------ | ------- | ---- | ---------------------------------------------- | ------------------------------- |
| `AUTH_PROVIDERS` | lista de ids | `local` | no   | Instancias habilitadas. Ej.: `keycloak,local`. | `AUTH_PROVIDERS=keycloak,local` |

### 6.1 Claves comunes a todo proveedor (`AUTH_<ID>_*`)

| Sufijo               | Tipo                                              | Default                                         | Req.                  | Descripción                                                                         |
| -------------------- | ------------------------------------------------- | ----------------------------------------------- | --------------------- | ----------------------------------------------------------------------------------- |
| `PRESET`             | `guardian`                                        | —                                               | no                    | Completa los defaults de un IdP conocido (sección 11). Lo explícito pisa al preset. |
| `TYPE`               | `oidc` \| `local`                                 | `local` si el id es `local`; si no, sin default | sí (salvo id `local`) | Tipo de proveedor.                                                                  |
| `DISPLAY_NAME`       | string                                            | el id                                           | no                    | Texto del botón en la UI (`GET /providers`).                                        |
| `ICON`               | string                                            | `key` (local) o el id                           | no                    | Ícono sugerido (`keycloak`, `google`, `microsoft`, `key`).                          |
| `PERMISSIONS_SOURCE` | lista: `claims`, `database`, `endpoint`, `merged` | `claims` (oidc) / `database` (local)            | no                    | Fuentes de permisos, en orden. `merged` = `claims,database`. Se unen.               |
| `LINK_BY_EMAIL`      | boolean                                           | `false`                                         | no                    | Vincula la identidad IdP a un usuario existente con el mismo email **verificado**.  |

### 6.2 Proveedor OIDC (`TYPE=oidc`)

| Sufijo                   | Tipo                                                 | Default                                       | Req.                                               | Descripción                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Ejemplo                                                                             |
| ------------------------ | ---------------------------------------------------- | --------------------------------------------- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `ISSUER`                 | URL                                                  | —                                             | sí                                                 | Issuer con discovery. En producción debe ser `https`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | `AUTH_KEYCLOAK_ISSUER=http://localhost:8081/realms/konnectere`                      |
| `CLIENT_ID`              | string                                               | —                                             | sí                                                 | Client ID registrado en el IdP.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `AUTH_KEYCLOAK_CLIENT_ID=konnectere-auth-bff`                                       |
| `CLIENT_SECRET`          | string                                               | —                                             | no                                                 | Secreto del cliente confidencial (si el IdP lo exige).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `AUTH_KEYCLOAK_CLIENT_SECRET=<SECRETO>`                                             |
| `REDIRECT_URI`           | URL                                                  | `${PUBLIC_API_URL}/api/auth/v1/callback/<id>` | no                                                 | `redirect_uri` registrado en el IdP.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `AUTH_KEYCLOAK_REDIRECT_URI=https://app.example.test/api/auth/v1/callback/keycloak` |
| `SCOPES`                 | string (separado por espacios)                       | `openid profile email`                        | no                                                 | Scopes solicitados. Para refresh token: incluir `offline_access`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `AUTH_AUTH0_SCOPES=openid profile email offline_access`                             |
| `CLAIM_SUBJECT`          | string                                               | `sub`                                         | no                                                 | Claim con el id externo.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | —                                                                                   |
| `CLAIM_EMAIL`            | string                                               | `email`                                       | no                                                 | Claim de email.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | —                                                                                   |
| `CLAIM_EMAIL_VERIFIED`   | string                                               | `email_verified`                              | no                                                 | Claim de verificación (requerido para `LINK_BY_EMAIL`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | —                                                                                   |
| `CLAIM_NAME`             | string                                               | `name`                                        | no                                                 | Nombre visible.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | —                                                                                   |
| `CLAIM_USERNAME`         | string                                               | `preferred_username`                          | no                                                 | Username.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | —                                                                                   |
| `CLAIM_PICTURE`          | string                                               | `picture`                                     | no                                                 | Avatar.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | —                                                                                   |
| `PERMISSIONS_CLAIM_PATH` | ruta JSONPath reducida                               | —                                             | condicional (`claims`)                             | Dónde están los permisos dentro de los claims del token que indique `CLAIMS_TOKEN`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH=resource_access.*.roles`                      |
| `CLAIMS_TOKEN`           | `both` \| `access` \| `id`                           | `both`                                        | no                                                 | De qué token salen permisos y roles (`PERMISSIONS_CLAIM_PATH`, `ROLES_CLAIM_PATH`). `both`: id token + access token decodificado **sin verificar** (comportamiento previo). `access`: solo el access token, **verificado** antes de leerlo (firma con el JWKS del `jwks_uri` del discovery, `iss` = issuer, `aud` ∈ `ACCESS_TOKEN_AUDIENCE`, `exp` obligatorio, 30 s de tolerancia); si no verifica, el login o el refresh fallan. Exige un access token JWT: con uno opaco el login falla con `token opaco` (usar `PERMISSIONS_SOURCE=endpoint`; la introspección RFC 7662 no está soportada). `id`: solo el id token. | `AUTH_GUARDIAN_CLAIMS_TOKEN=access`                                                 |
| `RESOURCE`               | URI absoluto sin fragmento (lista separada por coma) | —                                             | no (sí con `PRESET=guardian`)                      | Indicador de recurso (RFC 8707): se envía como `resource` en la autorización, en el canje del código y en el refresh (uno por valor). Se valida al arrancar. Varios recursos solo si el IdP los admite (guardian usa uno por token).                                                                                                                                                                                                                                                                                                                                                                                    | `AUTH_GUARDIAN_RESOURCE=https://api.acme.example`                                   |
| `ACCESS_TOKEN_AUDIENCE`  | lista de URIs separada por coma                      | `RESOURCE`                                    | condicional (`CLAIMS_TOKEN=access` sin `RESOURCE`) | `aud` aceptadas al verificar el access token (alcanza con que nombre una).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `AUTH_ACME_ACCESS_TOKEN_AUDIENCE=https://api.acme.example`                          |
| `ROLES_CLAIM_PATH`       | ruta                                                 | —                                             | no                                                 | Roles informativos (`Session.roles`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | `AUTH_KEYCLOAK_ROLES_CLAIM_PATH=realm_access.roles`                                 |
| `END_SESSION`            | boolean                                              | `true`                                        | no                                                 | Devuelve `endSessionUrl` en `/logout` si el IdP lo soporta.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `AUTH_KEYCLOAK_END_SESSION=true`                                                    |
| `ALLOW_INSECURE`         | boolean                                              | `false`                                       | no                                                 | Permite issuer `http://` (**sólo desarrollo**; en producción falla el arranque).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `AUTH_KEYCLOAK_ALLOW_INSECURE=true`                                                 |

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

### 6.4.1 Traductor global de permisos (`PERMISSIONS_MAP`)

| Variable          | Tipo                        | Default | Req. | Descripción                                                                                                                                                                | Ejemplo                                              |
| ----------------- | --------------------------- | ------- | ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| `PERMISSIONS_MAP` | JSON o ruta de archivo JSON | —       | no   | `PermissionMapper` de `@konnectere/contracts` (vía `permissionMapperFromEnv()` de bff-kit): `format`, `module`, `rules`, `roles`. Inválido o ilegible = falla el arranque. | `PERMISSIONS_MAP={"format":"colon","module":"acme"}` |

Formatos entrantes: `native` (`<mod>:<res>.<acc>`), `colon` (`orders:read`), `dot` (`orders.read`) y `scope` (OAuth `orders.read`
u `orders:read`); los tres últimos exigen `module`. `rules` (`from` texto o `/regex/flags`, `to` con `$1`; gana la primera) y
`roles` (rol del IdP → permisos nativos). Lo que no se traduce a un permiso válido nunca se otorga (se loguea en `debug`).

**Dónde se aplica**: solo a los permisos de **proveedores externos**, fuentes `claims` (con los roles de `ROLES_CLAIM_PATH` como
entrada de `roles`) y `endpoint`. **Nunca** a la fuente `database` ni al proveedor `local` (sus permisos ya se guardan en formato
nativo). Es global: aplica a todos los proveedores OIDC.

**Orden** (fuente `endpoint`): primero `AUTH_<ID>_ENDPOINT_MAP` del proveedor (traducción explícita y específica), después
`PERMISSIONS_MAP` sobre el resultado. Los permisos que ya son nativos (por ejemplo, la salida de `ENDPOINT_MAP`) pasan tal cual y
además se suma lo que el mapper traduzca; el resto se traduce con el mapper o se descarta. Sin `PERMISSIONS_MAP` el comportamiento es
el previo: solo quedan los permisos nativos.

```env
# IdP que emite `orders:read` y el rol `auditor`
PERMISSIONS_MAP={"format":"colon","module":"acme","rules":[{"from":"/^legacy_(\\w+)$/","to":"acme:legacy.$1"}],"roles":{"auditor":["admin:audit.read"]}}
# o en un archivo montado
PERMISSIONS_MAP=/etc/auth-bff/permissions-map.json
```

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

El seed crea los roles de ejemplo `platform-admin` (con `platform:admin` y, explícitos, `admin:audit.verify` y `admin:data-audit.read`), `admin-auditor` (`admin:audit.read`, `admin:audit.verify` y `admin:data-audit.read`: consulta y verifica la auditoría sin ser administrador total), `content-manager` (permisos `content:*` incluidos `broadcasts`, `announcements`, `events` y `rules` `.read|.write`; `content:rules.read|write` habilitan el motor de reglas de notificación de content-web: reglas, vista previa, prueba y ejecuciones), `crm-manager` y `crm-viewer`. El seed (`src/cli/seed.ts`) **se niega** con `NODE_ENV=production`. Requiere `DATABASE_URL`.

## 8. Adaptadores y puntos de extensión

| Punto                                    | Cómo se elige                                                                                                                                                                                                                                                                                                                       | Estado en este repo                         |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| **IdP**                                  | Cada `AUTH_<ID>_TYPE=oidc` con su `ISSUER`. No hay "adaptador por proveedor": Keycloak, Auth0, Google y Entra ID son **instancias del mismo OIDC genérico** con distintos claims y rutas.                                                                                                                                           | Implementado (OIDC genérico con discovery). |
| **Proveedor local**                      | `AUTH_<ID>_TYPE=local`.                                                                                                                                                                                                                                                                                                             | Implementado (Postgres + argon2id).         |
| **Fuente de permisos**                   | `AUTH_<ID>_PERMISSIONS_SOURCE`: `claims`, `database`, `endpoint`.                                                                                                                                                                                                                                                                   | Implementado.                               |
| **Notifier** (envío de reset/invitación) | `NOTIFIER=content` (servicio content por M2M) o `log`. `Notifier` es una clase abstracta en `src/providers/local.provider.ts`; implementaciones: `ContentNotifier` y `LogNotifier` (sólo registra; no envía). En producción `log` exige `ALLOW_LOG_NOTIFIER=true`.                                                                  | Implementado.                               |
| **Motor de sesión**                      | `SESSION_STRATEGY=redis` \| `jwt`.                                                                                                                                                                                                                                                                                                  | Implementado (bff-kit).                     |
| **Auditoría**                            | Tres capas (ver sección 10): `login_event` (append-only, consultable en `/me/login-events` y `/internal/login-events`), **auditoría de datos** por trigger en las tablas de identidad (`data_audit_log`, `/internal/data-audit/*`) y **eventos de seguridad** por outbox hacia `konnectere-admin-bff`. Todo opcional por variables. | Implementado (bff-kit 1.11).                |
| **FCM**                                  | No aplica a este BFF.                                                                                                                                                                                                                                                                                                               | —                                           |

## 9. Build args de la imagen

| Build arg      | Default   | Descripción                                                                                                                                                                             |
| -------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NODE_VERSION` | `24`      | Imagen base Node.                                                                                                                                                                       |
| `PNPM_VERSION` | `12.29.0` | pnpm del build.                                                                                                                                                                         |
| `MODULE_ID`    | `auth`    | Usado por el `HEALTHCHECK` (`/api/<MODULE_ID>/v1/health`).                                                                                                                              |
| `WITH_FCM`     | `false`   | Instala las dependencias opcionales (hoy solo las de OpenTelemetry).                                                                                                                    |
| `WITH_OTEL`    | `false`   | Incluye `@opentelemetry/*` para poder arrancar con `OTEL_ENABLED=true` ([observabilidad](https://github.com/konnectere/konnectere-platform/blob/develop/docs/guide/observabilidad.md)). |

Token para dependencias privadas (`@konnectere/*` en GitHub Packages): `NPM_TOKEN` como secret de build (ver `implementacion.md`). No va en la imagen.

## 10. Auditoría (eventos, datos y logs)

Auth-bff participa en las tres capas del ecosistema de auditoría (guía maestra: `konnectere-platform/docs/guia/guia-implementacion.md#auditoría-eventos-datos-y-logs`) y **todo es opcional**: sin variables no depende de ningún otro servicio ni deja de arrancar. La correlación entre capas es el `traceId` (el `X-Request-Id`).

| Capa       | Qué guarda aquí                                                                                 | Dónde                                                                         |
| ---------- | ----------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| A. Eventos | Catálogo de seguridad (tabla de abajo), con IP enmascarada y user-agent resumido                | Outbox `audit_event_outbox` en la base de auth, entregado a admin-bff         |
| B. Datos   | Antes/después de `user`, `user_identity`, `role`, `permission`, `role_permission` y `user_role` | `data_audit_log` (append-only) en la base de auth; relay opcional a admin-bff |
| C. Logs    | Los de pino, con el mismo `requestId`                                                           | stdout; `LOGS_URL_TEMPLATE` se define en admin-web                            |

### 10.1 Variables

| Variable                                                       | Default                                           | Descripción                                                                                                                                                                                  |
| -------------------------------------------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATA_AUDIT_ENABLED`                                           | `true` fuera de producción, `false` en producción | Registra el interceptor de contexto y monta `/internal/data-audit/*`. **En producción hay que habilitarla** (y haber aplicado la migración `data_audit`).                                    |
| `AUDIT_SOURCE_ID`                                              | `SERVICE_NAME` o `bff`                            | Id de esta fuente en admin-bff (`auth-bff` en el ConfigMap).                                                                                                                                 |
| `DATA_AUDIT_ANCHOR_INTERVAL_MS`                                | `3600000`                                         | Cada cuánto se crea el ancla global de la cadena (`DataAuditService.anchor()`); `0` lo desactiva; solo corre con `DATA_AUDIT_ENABLED=true`. Es seguro con varias réplicas (lock consultivo). |
| `DATA_AUDIT_RELAY_ENABLED`                                     | `false`                                           | Activa el relay de cambios de datos hacia admin-bff; exige `DATA_AUDIT_RELAY_URL`.                                                                                                           |
| `DATA_AUDIT_RELAY_URL`                                         | vacío                                             | `http://<admin-bff>/api/admin/v1/internal/data-changes`                                                                                                                                      |
| `DATA_AUDIT_RELAY_API_KEY`                                     | vacío                                             | Clave M2M en claro (`X-Api-Key`); su hash va en `SERVICE_API_KEYS` de admin-bff con id `auth-bff`. **Secret.**                                                                               |
| `DATA_AUDIT_RELAY_INTERVAL_MS` / `_BATCH_SIZE` / `_TIMEOUT_MS` | `5000` / `200` / `5000`                           | Cadencia, lote y timeout del relay.                                                                                                                                                          |
| `AUDIT_EVENTS_ENABLED`                                         | `false`                                           | Activa el outbox de eventos de seguridad; exige `AUDIT_EVENTS_INGEST_URL`. Sin esto `SecurityAudit` no emite nada.                                                                           |
| `AUDIT_EVENTS_INGEST_URL`                                      | vacío                                             | `http://<admin-bff>/api/admin/v1/internal/audit-events`                                                                                                                                      |
| `AUDIT_EVENTS_API_KEY`                                         | vacío                                             | Clave M2M en claro. **Secret.** Puede ser la misma que la del relay.                                                                                                                         |
| `AUDIT_EVENTS_INTERVAL_MS` / `_MAX_ATTEMPTS` / `_TIMEOUT_MS`   | `5000` / `10` / `3000`                            | Cadencia del despachador, intentos antes de marcar `dead` y timeout.                                                                                                                         |

Un booleano inválido hace fallar el arranque con un mensaje claro; una configuración incompleta (p. ej. relay habilitado sin URL) deja un aviso en el log y desactiva esa pieza.

Los endpoints `/internal/data-audit/*` son M2M: usan `SERVICE_API_KEYS` (la clave de `admin-bff` de la sección 5), no sesión.

### 10.2 Eventos de seguridad emitidos

Se emiten por `SecurityAudit` (`src/audit/security-audit.service.ts`) al outbox; son best-effort (un fallo se loguea y nunca cambia la respuesta). Ningún evento lleva contraseñas, tokens ni correos: solo ids internos, proveedor y motivos.

| Código                                          | Resultado | Cuándo                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ----------------------------------------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LOGIN_SUCCEEDED`                               | `success` | Login local u OIDC correcto                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `LOGIN_FAILED`                                  | `failure` | Credenciales inválidas, estado OIDC inválido, usuario deshabilitado o permisos no resueltos                                                                                                                                                                                                                                                                                                                                                    |
| `LOGIN_LOCKED`                                  | `denied`  | `detail.phase=just-locked` (este intento agotó los reintentos) o `while-locked` (intento con la cuenta bloqueada)                                                                                                                                                                                                                                                                                                                              |
| `LOGOUT`                                        | `success` | `POST /logout`                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `SESSION_EXPIRED`                               | `failure` | Falla del refresh de tokens OIDC (la sesión se destruye)                                                                                                                                                                                                                                                                                                                                                                                       |
| `SESSION_REVOKED`                               | `success` | API interna: revocar sesiones, deshabilitar usuario o reset forzado con revocación (`detail.reason`, `detail.count`)                                                                                                                                                                                                                                                                                                                           |
| `PASSWORD_RESET_REQUESTED`                      | `success` | `POST /password/forgot` de un usuario que existe (la respuesta HTTP sigue sin revelarlo) o reset forzado por admin                                                                                                                                                                                                                                                                                                                             |
| `PASSWORD_RESET_COMPLETED` / `PASSWORD_CHANGED` | `success` | `POST /password/reset` aplicado                                                                                                                                                                                                                                                                                                                                                                                                                |
| `IDENTITY_LINKED`                               | `success` | Vínculo por email verificado de una identidad OIDC a un usuario existente                                                                                                                                                                                                                                                                                                                                                                      |
| `IDENTITY_UNLINKED`                             | `success` | `DELETE /internal/users/:id/identities/:identityId`                                                                                                                                                                                                                                                                                                                                                                                            |
| `ROLE_ASSIGNED` / `ROLE_REVOKED`                | `success` | `PUT` / `DELETE /internal/users/:id/roles/:roleId` (`detail.role` = nombre del rol)                                                                                                                                                                                                                                                                                                                                                            |
| `NEW_DEVICE`                                    | `success` | Login cuya cookie `knx_did` no existía (primer login visto desde ese navegador)                                                                                                                                                                                                                                                                                                                                                                |
| `SESSION_TOKEN_REFRESHED`                       | varios    | `POST /internal/session/refresh` (proxy `session-token`). Actor `service:<id>`, recurso `user:<id>`, `detail.channel=m2m`, `detail.provider`. `success` con `detail.refreshed` (`true` si se llamó al IdP); `denied` con `detail.reason` `local_session` o `no_refresh_token`; `failure` con `not_found` o `refresh_failed`. Nunca lleva el token. Código propio de auth-bff (fuera del catálogo base de contracts: se muestra por su código). |
| `PERMISSION_DENIED`                             | `denied`  | Lo emite `PermissionsGuard` de bff-kit en los BFF que lo usan (crm-bff, content, admin-bff). Auth-bff no declara `@RequirePermissions` (su API interna es M2M), por lo que hoy no lo emite; si algún día lo usa, el sink ya está conectado.                                                                                                                                                                                                    |

Límites conocidos: la expiración **por inactividad o absoluta** de la sesión la resuelve el almacén de sesión de bff-kit sin pasar por auth-bff, así que no genera `SESSION_EXPIRED`; `NEW_DEVICE` es una aproximación local (la decisión autoritativa de "dispositivo nuevo" para notificar al usuario sigue siendo de content, sección 2.7 de implementacion.md).

El actor es `user:<id>`; en la API interna es `service:<id>` (p. ej. `service:admin-bff`); sin usuario conocido es `system:anonymous`.

### 10.3 Tablas con auditoría de datos

`user`, `user_identity`, `role`, `permission`, `role_permission` (clave `role_id+permission_id`) y `user_role` (clave `user_id+role_id`). **No** se auditan `password_reset_token` (secretos efímeros) ni `login_event` (ya es append-only) ni las sesiones (viven en Redis o en la cookie).

- **Redacción:** `user.password_hash` nunca llega al log (convención `*_hash` más fila explícita en `data_audit_redaction`); figura en `changed_columns` sin valor.
- **Volátiles:** `user.failed_attempts`, `user.locked_until` y `user.updated_at` no generan versión por sí solos cuando el cambio lo hace el sistema (sin actor); con actor (p. ej. `unlock` desde admin-bff) sí quedan registrados. El bloqueo por intentos queda cubierto por `LOGIN_LOCKED`.
- Cada tabla gana `created_by`, `last_changed_at`, `last_changed_by`, `changed_reason`, `aud_version`, `checksum` y `change_signature` (`created_at` ya existía). La migración es aditiva y compatible con la versión anterior de la app (ADR 0013).

## 11. guardian como proveedor de identidad (preset `guardian`)

[guardian](https://github.com/josepanz/guardian) es el servidor de identidad del grupo. auth-bff lo trae **preconfigurado**: con `AUTH_<ID>_PRESET=guardian` solo hacen falta el issuer, el client id, el client secret y el **recurso** (`RESOURCE`). La implementación está en `src/config/provider-presets.ts`. Los nombres de claims, scopes y parámetros salen de la guía de guardian (`04a-api-publica.md`: discovery, `/oauth2/authorize`, `/oauth2/token`, «Recursos y el claim `permissions`», `/oauth2/logout`; `04b-api-administracion.md` §17: clientes OAuth, §22: recursos).

```env
AUTH_PROVIDERS=guardian,local
AUTH_GUARDIAN_PRESET=guardian
AUTH_GUARDIAN_ISSUER=https://id.acme.example          # https obligatorio en producción
AUTH_GUARDIAN_CLIENT_ID=cl_EXAMPLE
AUTH_GUARDIAN_CLIENT_SECRET=<SECRETO>                 # Secret, nunca en el ConfigMap
AUTH_GUARDIAN_RESOURCE=https://api.acme.example       # identifier del recurso registrado en guardian
PERMISSIONS_MAP={"format":"colon","module":"acme"}    # orders:read -> acme:orders.read
```

**Cómo llegan los permisos.** guardian emite el claim `permissions` (arreglo `recurso:accion`, p. ej. `orders:read`) en el **access token** cuando se pide para un recurso registrado. auth-bff manda `resource=<RESOURCE>` en la autorización (y en el canje y el refresh), verifica el access token (firma con el JWKS de guardian, `iss`, `aud` = el recurso, `exp`) y recién entonces lee `permissions`. No usa `GET /v1/me`: en guardian ese endpoint exige un token con la audiencia `SELF_API_AUDIENCE` (`<issuer>/v1/me`), distinta de la del token que recibe auth-bff, y respondería 401.

### 11.1 Qué completa el preset

| Variable (`AUTH_<ID>_`)  | Valor del preset                             | Por qué                                                                                                                     |
| ------------------------ | -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `TYPE`                   | `oidc`                                       | guardian es un IdP OIDC (el preset no se puede combinar con `TYPE=local`).                                                  |
| `DISPLAY_NAME`, `ICON`   | `guardian`                                   | Botón de la UI.                                                                                                             |
| `SCOPES`                 | `openid profile email`                       | `email` y `profile` son los scopes que habilitan `email`/`email_verified` y `name`.                                         |
| `CLAIM_USERNAME`         | `email`                                      | El id token no trae `preferred_username`.                                                                                   |
| `PERMISSIONS_SOURCE`     | `claims`                                     | Los permisos viajan en el access token.                                                                                     |
| `CLAIMS_TOKEN`           | `access`                                     | Se leen solo del access token, **verificado**; el id token no aporta permisos.                                              |
| `PERMISSIONS_CLAIM_PATH` | `permissions`                                | Nombre del claim que emite guardian.                                                                                        |
| `RESOURCE`               | — (**obligatorio**)                          | El preset no lo puede adivinar: sin él el arranque falla con `Falta AUTH_<ID>_RESOURCE (lo exige el preset guardian: ...)`. |
| `ACCESS_TOKEN_AUDIENCE`  | = `RESOURCE`                                 | guardian pone el recurso en `aud` (y agrega el issuer cuando hay `openid`; alcanza con que coincida una).                   |
| `END_SESSION`            | `true`                                       | Logout RP-initiated contra el `end_session_endpoint` del discovery (`/oauth2/logout`).                                      |
| PKCE                     | siempre (S256)                               | auth-bff usa Authorization Code + PKCE con cualquier IdP; guardian lo exige.                                                |
| `REDIRECT_URI`           | `<PUBLIC_API_URL>/api/auth/v1/callback/<id>` | Default de auth-bff; **debe coincidir exacto** con el `redirectUris` registrado en guardian.                                |

Todo lo demás (`LINK_BY_EMAIL`, `ROLES_CLAIM_PATH`, `TENANT_CLAIM_PATH`...) sigue los defaults de las secciones 6.1 a 6.4. **Una variable explícita siempre pisa al preset** (p. ej. `AUTH_GUARDIAN_CLAIMS_TOKEN=id` o `AUTH_GUARDIAN_PERMISSIONS_SOURCE=database`); un valor vacío cuenta como no definido. `RESOURCE` se exige igual aunque se pisen las demás. Un preset desconocido (`AUTH_<ID>_PRESET=otro`) falla el arranque y lista los disponibles.

### 11.2 Paso a paso: registrar el recurso y el cliente en guardian

1. **Roles.** En guardian, con un usuario administrador, crear los roles del tenant (`POST /v1/admin/tenants/$T/roles`) y asignarlos a los usuarios. Los permisos de recurso se dan **solo por rol** (no hay permisos directos a usuarios).
2. **Registrar el recurso (tu API) con su catálogo de permisos** (guía de guardian 04b §22). El `identifier` es lo que va en `AUTH_GUARDIAN_RESOURCE` y en el `aud` del token:

   ```bash
   curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/resources" \
     -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"identifier":"https://api.acme.example","name":"Acme API",
          "permissions":[{"key":"orders:read"},{"key":"orders:write"}]}'
   # 201 {"id":"rs_...","identifier":"https://api.acme.example",...}
   ```

3. **Asignar permisos del recurso a cada rol** (reemplaza lo que el rol tenía de ese recurso; pide MFA reciente):

   ```bash
   curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/resources/$RESOURCE/roles/$ROLE/permissions" \
     -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"permissions":["orders:read","orders:write"]}'
   ```

4. **Crear el cliente OAuth** (`POST /v1/admin/tenants/$T/clients`, guía de guardian §17), confidencial, con `authorization_code` y `refresh_token`, y con el identifier del recurso en `audiences` (la allowlist: sin esto guardian responde `invalid_target`):

   ```bash
   curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/clients" \
     -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"name":"Acme auth-bff","type":"confidential",
          "grantTypes":["authorization_code","refresh_token"],
          "redirectUris":["https://app.acme.example/api/auth/v1/callback/guardian"],
          "postLogoutRedirectUris":["https://app.acme.example/"],
          "scopes":["openid","profile","email"],
          "audiences":["https://api.acme.example"]}'
   ```

   Si el cliente ya existe: `PATCH /v1/admin/tenants/$T/clients/$CLIENT` con `{"audiences":["https://api.acme.example"]}`. La respuesta del alta trae el `clientId` (`cl_...`) y el secreto **una sola vez**. `redirectUris` es de coincidencia exacta y sin comodines: tiene que ser la URL de callback de auth-bff (`<PUBLIC_API_URL>/api/auth/v1/callback/<id>`; en dev `http://localhost:5173/api/auth/v1/callback/guardian`, permitido solo hacia `localhost`). No hace falta declarar los permisos en `scopes`: si el `scope` pedido no nombra permisos del catálogo, guardian emite todos los del rol para ese recurso.

5. **Configurar auth-bff** con las variables de arriba (el secreto al Secret `konnectere-auth-bff-secrets` como `AUTH_GUARDIAN_CLIENT_SECRET`; `AUTH_GUARDIAN_RESOURCE` = el `identifier` del paso 2).
6. **Traducir permisos.** Las claves de guardian tienen formato `recurso:accion` (sin punto) y los BFF esperan `modulo:recurso.accion`. El traductor global `PERMISSIONS_MAP` (6.4.1) en formato `colon` convierte cualquier `recurso:accion` en `<module>:recurso.accion`:

   ```env
   PERMISSIONS_MAP={"format":"colon","module":"acme"}
   # orders:read -> acme:orders.read, orders:write -> acme:orders.write
   ```

   Con `rules` del mismo `PERMISSIONS_MAP` se resuelven excepciones puntuales (p. ej. llevar `audit:read` a `admin:audit.read`). Los permisos sin mapeo ni formato `modulo:recurso.accion` se descartan (deny por defecto). `ENDPOINT_MAP` ya no aplica con el preset (solo traduce la fuente `endpoint`).

7. **Verificar.** Reiniciar y comprobar: `GET /api/auth/v1/providers` lista `guardian`; el login redirige a `<issuer>/oauth2/authorize` con `code_challenge` y `resource=<RESOURCE>`; tras volver, `GET /api/auth/v1/session` muestra los permisos mapeados; `POST /logout` devuelve `endSessionUrl` hacia `<issuer>/oauth2/logout`. Si el login vuelve con `401`, el motivo queda en el log `Callback guardian falló: ...` (ver troubleshooting, sección B).

Alcance: el login con guardian es configuración; **administrar usuarios y roles de guardian desde admin-web no está incluido** (se administran en la consola de guardian). La auditoría de guardian en admin-bff es independiente de qué IdP se use para el login (ver la guía de admin-bff). Documentación de guardian: [`docs/guide`](https://github.com/josepanz/guardian/tree/master/docs/guide) en https://github.com/josepanz/guardian.

Los presets disponibles se listan en `PROVIDER_PRESETS` (`src/config/provider-presets.ts`); agregar uno es sumar un objeto con `values` (las mismas variables) y `required` (las que el preset no puede adivinar).
