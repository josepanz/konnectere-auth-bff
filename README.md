# konnectere-auth-bff

BFF de autenticación del ecosistema **Konnectere**. Es el único servicio que **escribe** la sesión: autentica con
proveedores **OIDC genéricos** (Keycloak, Auth0, Google, Entra ID o cualquier issuer con discovery) o con **usuarios
propios** en Postgres, resuelve los permisos del usuario y emite la cookie `knx_sid` (httpOnly). Los demás BFFs sólo la
leen con `@konnectere/bff-kit`. El token del IdP nunca llega al browser.

- NestJS 12 · Node 24 · TypeScript 7 · Prisma 7 (Postgres) · `openid-client` 6 · pino · Swagger.
- Prefijo global: `/api/auth/v1`. Errores: `application/problem+json` (RFC 9457). Correlación: `X-Request-Id`.
- Sesión por estrategia (`SESSION_STRATEGY`): `redis` (cookie opaca + Redis, revocación inmediata) o `jwt` (cookie JWE
  stateless). Ver ADR 0004 del platform.
- Decisiones de diseño: ADR 0003, 0004, 0005, 0009 de `konnectere-platform`.

> **Guía técnica completa** (endpoints, configuración, implementación, diagramas y troubleshooting): [`docs/guide/README.md`](./docs/guide/README.md).

## Flujo

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (shell / auth-web)
  participant A as auth-bff
  participant I as Proveedor OIDC
  participant S as Store de sesión (Redis | JWE)
  B->>A: GET /providers
  A-->>B: [{id,type,displayName,icon,flow}]
  B->>A: GET /login/:providerId?returnTo=/crm
  Note over A: valida returnTo (allowlist)<br/>state + nonce + PKCE sellados en cookie knx_login
  A-->>B: 302 authorize del IdP
  B->>I: login del usuario
  I-->>B: 302 /callback/:providerId?code&state
  B->>A: GET /callback/:providerId (cookie knx_login)
  A->>I: canje del code (PKCE) + valida id_token
  A->>A: usuario/identidad + permisos (claims | database | endpoint)
  A->>S: rotate(sid previo) -> nueva sesión
  A-->>B: 302 returnTo + Set-Cookie knx_sid (httpOnly) + knx_csrf
  B->>A: GET /session (cookie)
  A->>I: refresh si el access token está por vencer
  A-->>B: Session pública (sin tokens)
  B->>A: POST /logout (X-CSRF-Token)
  A->>S: destroy
  A-->>B: { endSessionUrl } (+ limpia cookies)
  B->>I: RP-initiated logout (si endSessionUrl)
```

Login local: `POST /login/local` (JSON) crea la sesión directamente y responde `{ session, returnTo }`.

## Endpoints (contrato)

Todos bajo `/api/auth/v1`. Los que cambian estado exigen `X-CSRF-Token` igual a la cookie `knx_csrf`.
`Session` es el tipo de `@konnectere/contracts`; esta API agrega `avatarUrl?`, y `acr?`/`authTime?` (epoch en segundos)
cuando el IdP los informa en el id_token.

| Método y ruta                         | Auth               | Descripción                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /providers`                      | pública            | Proveedores habilitados. `200 { providers: [{ id, type: 'oidc'\|'local', displayName, icon, flow: 'redirect'\|'credentials' }] }`                                                                                                                                                                                              |
| `GET /login/:providerId?returnTo=`    | pública (OIDC)     | `302` al authorize del IdP y cookie `knx_login` (10 min). `400` si `returnTo` no está permitido, `404` si el proveedor no existe o no es OIDC                                                                                                                                                                                  |
| `GET /callback/:providerId`           | cookie `knx_login` | Canjea el code, crea la sesión (con `acr` y `authTime` del id_token), setea `knx_sid`/`knx_csrf` y `302` a `returnTo`. `401` ante estado inválido/error del IdP o step-up no cumplido                                                                                                                                          |
| `GET /step-up?acr=&maxAge=&returnTo=` | sesión (OIDC)      | Reautenticación reforzada (RFC 9470): `302` al IdP con `acr_values` y `max_age`; el callback exige el mismo usuario, `acr` suficiente y `auth_time` reciente. `400` si `acr`, `maxAge` o `returnTo` no son válidos o la sesión es local. Ver `docs/guide/endpoints.md`                                                         |
| `POST /login/local`                   | pública            | Body `{ identifier, password, provider?, returnTo?, captchaToken? }`. Con `LOGIN_CAPTCHA_PROVIDER=guardian` exige `captchaToken` (`403` sin él o inválido, `503` si el verificador no responde). Tope 10/min por IP. `200 { session, returnTo }` + cookies. `401` genérico (credenciales o cuenta bloqueada), `400` validación |
| `POST /password/forgot`               | pública            | Body `{ identifier, provider? }`. Siempre `202 { accepted: true }`                                                                                                                                                                                                                                                             |
| `POST /password/reset`                | pública            | Body `{ token, password, provider? }`. `204`; `422` si la clave incumple la política; `401` token inválido/usado/vencido                                                                                                                                                                                                       |
| `GET /session`                        | sesión             | `200 Session`. Refresca tokens y permisos si hace falta y desliza el vencimiento. `401` problem+json                                                                                                                                                                                                                           |
| `POST /refresh`                       | sesión + CSRF      | Fuerza el refresh de tokens (sólo OIDC con refresh token) y devuelve `Session`. `400` si no aplica; `401` y destruye la sesión si el IdP lo rechaza (`invalid_grant`, 4xx); `503` y conserva la sesión si el IdP no responde (red, timeout, 5xx). Tope 20/min por sesión e IP                                                  |
| `POST /session/permissions/refresh`   | sesión + CSRF      | Recarga permisos (base de datos y endpoint). `200 Session`                                                                                                                                                                                                                                                                     |
| `POST /logout`                        | sesión + CSRF      | Destruye la sesión (en `jwt` con `REDIS_URL`, denylist por `jti` hasta su vencimiento), revoca el refresh token en el IdP (RFC 7009, si publica `revocation_endpoint`; best-effort, tope 3 s) y limpia cookies. `200 { endSessionUrl: string \| null }` (RP-initiated logout si el IdP lo soporta)                             |
| `GET /me/login-events?limit=&cursor=` | sesión             | Auditoría propia paginada: `{ items: [{ id, type, provider, method, ip, userAgent, createdAt }], nextCursor }`                                                                                                                                                                                                                 |
| `GET /health`                         | pública            | Liveness                                                                                                                                                                                                                                                                                                                       |
| `GET /health/ready`                   | pública            | Readiness: Postgres, Redis (si `redis`) y discovery de cada proveedor OIDC                                                                                                                                                                                                                                                     |
| `GET /docs`                           | pública            | Swagger (se desactiva con `SWAGGER_ENABLED=false`; apagado por defecto en producción)                                                                                                                                                                                                                                          |

Ejemplo de `Session`:

```json
{
  "userId": "01a26808-dbf6-7412-b5b3-2f4548b432bd",
  "provider": "keycloak",
  "authMethod": "oidc",
  "username": "demo.viewer",
  "email": "demo.viewer@example.test",
  "displayName": "Demo Viewer",
  "avatarUrl": "https://…",
  "roles": ["crm-viewer"],
  "permissions": ["crm:contacts.read", "crm:deals.read"],
  "expiresAt": 1797043677829
}
```

### Cookies

| Cookie                                                            | Contenido                                                   | Atributos                                                                                   |
| ----------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `__Host-knx_sid` (`knx_sid` sin `Secure` o con `COOKIE_DOMAIN`)   | id opaco (`redis`) o JWE (`jwt`)                            | `HttpOnly; SameSite=Lax; Path=/; Secure` (`COOKIE_SECURE`), `Max-Age` = vida absoluta       |
| `__Host-knx_csrf` (`knx_csrf` sin `Secure` o con `COOKIE_DOMAIN`) | token aleatorio (double-submit); enviarlo en `X-CSRF-Token` | legible por JS (sin `HttpOnly`); `SameSite=Lax; Path=/; Secure`, sin `Domain` con `__Host-` |
| `knx_login`                                                       | estado OIDC sellado (temporal, 10 min)                      | `HttpOnly; SameSite=Lax; Path=/api/auth/v1`                                                 |

Los nombres usan `COOKIE_PREFIX` (`knx` por defecto: `acme` da `acme_sid`, `__Host-acme_csrf`, `acme_login` y
`acme_did`). Las mutaciones con sesión validan además el origen (`Origin` del propio host o de `ALLOWED_ORIGINS`/
`APP_BASE_URL`, o `Sec-Fetch-Site: same-origin`); ver [configuración](docs/guide/configuracion.md#cookies-y-csrf).

El vencimiento de la sesión es deslizante (`SESSION_IDLE_TTL_SECONDS`) y acotado por `SESSION_ABSOLUTE_TTL_SECONDS`.
`expiresAt` (epoch ms) es el vencimiento vigente tras la última llamada a `/session`.

## API interna de administración (M2M)

Bajo `/api/auth/v1/internal`, para que `konnectere-admin-bff` (y otros servicios de confianza) administren usuarios,
roles y permisos de la base de datos de auth. **No** usa la sesión de usuario ni CSRF: exige el header
`X-Api-Key` validado por `ServiceAuthGuard` de `@konnectere/bff-kit` contra `SERVICE_API_KEYS`
(`id:sha256hex[,id:sha256hex]`; generar el hash con `printf '%s' "$KEY" | sha256sum`). Sin claves configuradas, todas
las rutas responden `401`. No se expone por el ingress público: sólo debe ser alcanzable desde la red interna.
Errores en problem+json: `400` validación, `401` clave, `404`, `409` unicidad/estado, `422` regla de negocio.
Las listas usan cursor (`nextCursor` = id del último ítem, orden por id descendente, uuidv7 = por tiempo).

| Método y ruta                                                                  | Descripción                                                                                                                                                                                           |
| ------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /internal/users?q=&status=&limit=&cursor=`                                | `{ items: UserSummary[], nextCursor }`. `q` busca en email, username y nombre. `limit` 1-100 (20)                                                                                                     |
| `GET /internal/users/:id`                                                      | `UserDetail`: resumen + `avatarUrl`, `failedAttempts`, `hasPassword`, `identities[]`, `roles[]`, `permissions[]` efectivos (nunca devuelve hashes)                                                    |
| `POST /internal/users`                                                         | Crea usuario local. Body `{ email?, username?, displayName?, password? \| invite: true, roleIds?: uuid[], provider? }`. `201 { user: UserDetail, invitation: { sent, expiresAt } \| null }`           |
| `PATCH /internal/users/:id`                                                    | `{ email?, username?, displayName? }` (null borra). `200 UserDetail`                                                                                                                                  |
| `POST /internal/users/:id/enable`                                              | `204`                                                                                                                                                                                                 |
| `POST /internal/users/:id/disable`                                             | `200 { sessionsRevoked: number \| null }` (`null` si la estrategia es `jwt`)                                                                                                                          |
| `POST /internal/users/:id/unlock`                                              | Limpia intentos fallidos y bloqueo. `204`                                                                                                                                                             |
| `POST /internal/users/:id/force-reset`                                         | Body `{ revokeSessions?: boolean (true), provider? }`. Emite token de un solo uso y lo envía por el `Notifier`. `200 { expiresAt, sessionsRevoked }`. `422` sin email, `409` deshabilitado            |
| `POST /internal/users/:id/sessions/revoke`                                     | `200 { revoked: number }`. Con `SESSION_STRATEGY=jwt`: `409` (no hay revocación del lado servidor, ADR 0004)                                                                                          |
| `DELETE /internal/users/:id/identities/:identityId`                            | Desvincula la identidad. `204`                                                                                                                                                                        |
| `PUT /internal/users/:id/roles/:roleId`                                        | Asigna rol (idempotente). `204`; `DELETE` lo quita                                                                                                                                                    |
| `GET /internal/roles` · `GET /internal/roles/:id`                              | `{ items: Role[] }` / `Role` = `{ id, name, description, createdAt, userCount, permissions: Permission[] }`                                                                                           |
| `POST /internal/roles`                                                         | `{ name, description?, permissionIds?: uuid[] }`. `201 Role`; `409` nombre duplicado; `422` permiso inexistente                                                                                       |
| `PATCH /internal/roles/:id` · `DELETE /internal/roles/:id`                     | `{ name?, description? }` -> `200 Role`; `DELETE` -> `204`                                                                                                                                            |
| `PUT /internal/roles/:id/permissions`                                          | Reemplaza el conjunto en una transacción. Body `{ permissionIds }`. `200 Role`                                                                                                                        |
| `PUT /internal/roles/:id/permissions/:permissionId`                            | Agrega (idempotente) `204`; `DELETE` quita                                                                                                                                                            |
| `GET /internal/permissions`                                                    | `{ items: [{ id, name, description, createdAt }] }`                                                                                                                                                   |
| `POST /internal/permissions`                                                   | `{ name, description? }`; `name` debe ser `modulo:recurso.accion` (`^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$`) o `platform:admin`. `201`, `409`, `400` formato                           |
| `PATCH /internal/permissions/:id` · `DELETE`                                   | `{ name?, description? }` -> `200`; `DELETE` -> `204`                                                                                                                                                 |
| `POST /internal/session/refresh`                                               | Para el BFF proxy en modo `session-token`. Body `{ sid }`. `200 { accessToken, accessTokenExpiresAt }` (refresca si vence pronto); `404` sin sesión, `400` local, `401` sin refresh token o rechazado |
| `GET /internal/login-events?subject=&type=&provider=&from=&to=&limit=&cursor=` | `{ items: [{ id, subject, type, provider, method, ip, userAgent, requestId, createdAt }], nextCursor }`. `limit` 1-200 (50)                                                                           |

`UserSummary`: `{ id, email, username, displayName, status: 'ACTIVE'|'DISABLED', lockedUntil, createdAt, providers: string[], roles: [{ id, name }] }`.
Los permisos de usuarios con proveedor OIDC (`claims`) no aparecen en `permissions[]`: ese campo refleja la base de datos.

## Proveedores

`AUTH_PROVIDERS=keycloak,google,local` habilita varias instancias a la vez. Cada id tiene su bloque
`AUTH_<ID>_*` (id en mayúsculas, `-` pasa a `_`).

| Tipo    | Para qué                                                          | Permisos típicos                         |
| ------- | ----------------------------------------------------------------- | ---------------------------------------- |
| `oidc`  | Cualquier issuer con discovery: Keycloak, Auth0, Google, Entra ID | `claims`, `database`, `endpoint`, mezcla |
| `local` | Usuarios propios en Postgres (argon2id, lockout, reset por token) | `database` (o `endpoint`)                |

Claves comunes: `TYPE`, `DISPLAY_NAME`, `ICON`, `PERMISSIONS_SOURCE` (lista ordenada de `claims|database|endpoint`;
`merged` = `claims,database`), `LINK_BY_EMAIL` (vincula identidades por email verificado).

Claves OIDC: `ISSUER`, `CLIENT_ID`, `CLIENT_SECRET`, `REDIRECT_URI` (por defecto
`PUBLIC_API_URL/api/auth/v1/callback/<id>`), `SCOPES`, `CLAIM_SUBJECT|EMAIL|EMAIL_VERIFIED|NAME|USERNAME|PICTURE`,
`PERMISSIONS_CLAIM_PATH` (valores con formato de permiso), `ROLES_CLAIM_PATH` (roles informativos), `END_SESSION`,
`ALLOW_INSECURE` (sólo dev con http). Las rutas son un JSONPath reducido: `a.b.c`, `a.*.c`, `a[*]`, `a[0]` y claves
con URL entre corchetes `['https://x.test/roles']`.

### Ejemplos de configuración (sin credenciales reales)

**Keycloak** (client roles `modulo:recurso.accion`, el del compose de dev):

```env
AUTH_KEYCLOAK_TYPE=oidc
AUTH_KEYCLOAK_ISSUER=http://localhost:8081/realms/konnectere
AUTH_KEYCLOAK_CLIENT_ID=konnectere-auth-bff
AUTH_KEYCLOAK_CLIENT_SECRET=dev-only-client-secret-change-me
AUTH_KEYCLOAK_ALLOW_INSECURE=true
AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH=resource_access.*.roles
AUTH_KEYCLOAK_ROLES_CLAIM_PATH=realm_access.roles
```

**Auth0** (permisos en un claim con namespace, agregado por una Action; `offline_access` para refresh):

```env
AUTH_AUTH0_TYPE=oidc
AUTH_AUTH0_ISSUER=https://TENANT.auth0.com/
AUTH_AUTH0_CLIENT_ID=...
AUTH_AUTH0_CLIENT_SECRET=...
AUTH_AUTH0_SCOPES=openid profile email offline_access
AUTH_AUTH0_PERMISSIONS_CLAIM_PATH=permissions            # o ['https://konnectere.test/permissions']
AUTH_AUTH0_ROLES_CLAIM_PATH=['https://konnectere.test/roles']
```

**Google** (no trae roles: los permisos salen de la base; vincula por email verificado):

```env
AUTH_GOOGLE_TYPE=oidc
AUTH_GOOGLE_ISSUER=https://accounts.google.com
AUTH_GOOGLE_CLIENT_ID=...apps.googleusercontent.com
AUTH_GOOGLE_CLIENT_SECRET=...
AUTH_GOOGLE_PERMISSIONS_SOURCE=database
AUTH_GOOGLE_LINK_BY_EMAIL=true
```

**Entra ID** (roles de aplicación en el claim `roles`; `preferred_username` ya es el UPN):

```env
AUTH_ENTRA_TYPE=oidc
AUTH_ENTRA_ISSUER=https://login.microsoftonline.com/TENANT_ID/v2.0
AUTH_ENTRA_CLIENT_ID=...
AUTH_ENTRA_CLIENT_SECRET=...
AUTH_ENTRA_PERMISSIONS_CLAIM_PATH=roles
```

**Local** (usuarios propios):

```env
AUTH_LOCAL_TYPE=local
AUTH_LOCAL_PERMISSIONS_SOURCE=database
AUTH_LOCAL_PASSWORD_MIN_LENGTH=12
AUTH_LOCAL_MAX_FAILED_ATTEMPTS=5
AUTH_LOCAL_LOCKOUT_MINUTES=15
AUTH_LOCAL_RESET_TOKEN_TTL_MINUTES=30
```

### Fuentes de permisos

| Fuente     | Cómo funciona                                                                                                                                        |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `claims`   | Extrae de los claims (id token + access token JWT) con `PERMISSIONS_CLAIM_PATH`; sólo valores con formato `modulo:recurso.accion` o `platform:admin` |
| `database` | Tablas `role` / `permission` / `role_permission` / `user_role` por usuario interno (que une identidades por proveedor+subject o email)               |
| `endpoint` | Llama a una URL para traer los permisos (ver abajo); cache con TTL dentro de la sesión                                                               |

Con varias fuentes se hace la unión. El superpermiso `platform:admin` lo respetan `hasPermission` y `PermissionsGuard`.

**Endpoint de permisos** (para no inflar el access token). Claves `AUTH_<ID>_ENDPOINT_*`:

```env
AUTH_AUTH0_PERMISSIONS_SOURCE=claims,endpoint
AUTH_AUTH0_ENDPOINT_URL=https://authz.example.test/users/{subject}/permissions   # {subject} {email} {provider}
AUTH_AUTH0_ENDPOINT_METHOD=GET                      # GET | POST (cuerpo JSON {subject,email,provider})
AUTH_AUTH0_ENDPOINT_AUTH=bearer_user_token          # none | bearer_user_token | client_credentials (M2M del BFF)
AUTH_AUTH0_ENDPOINT_PATH=data.scopes                # ruta a la lista en la respuesta
AUTH_AUTH0_ENDPOINT_MAP={"contacts_read":"crm:contacts.read"}   # nombres externos -> permisos
AUTH_AUTH0_ENDPOINT_TIMEOUT_MS=3000
AUTH_AUTH0_ENDPOINT_RETRIES=1
AUTH_AUTH0_ENDPOINT_TTL_SECONDS=300                 # cache en el SessionStore (Redis o JWE)
AUTH_AUTH0_ENDPOINT_ON_FAILURE=deny                 # deny (sin esos permisos + warn) | fail_login
```

Se consulta en el login, en cada refresh de tokens y cuando vence el cache (al llamar `/session`).
`POST /session/permissions/refresh` fuerza la recarga. `fail_login` sólo aplica al login; en refresh siempre es `deny`.

### Agregar un proveedor nuevo

1. Implementar `AuthProvider` (`src/providers/provider.types.ts`): `config` e `info()` (lo que ve `GET /providers`).
2. Si es de redirección, exponer el flujo como `OidcProvider`; si es por credenciales, como `LocalProvider`.
3. Escribir su `ProviderFactory` (`{ type, create(config) }`), sumar el tipo al esquema de
   `src/config/providers-config.ts` y registrar la fábrica en `src/app.module.ts`.
4. Agregar tests unitarios y un caso e2e (`test/e2e`).

## Variables de entorno

Plantilla completa en [`.env.template`](./.env.template).

| Grupo       | Variables                                                                                                                                                                                                                                                                                           |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Servidor    | `NODE_ENV`, `PORT` (3001), `LOG_LEVEL`, `TRUST_PROXY`, `SWAGGER_ENABLED`                                                                                                                                                                                                                            |
| URLs        | `APP_BASE_URL`, `PUBLIC_API_URL`, `ALLOWED_RETURN_ORIGINS`, `POST_LOGOUT_REDIRECT_URI`                                                                                                                                                                                                              |
| Datos       | `DATABASE_URL` (requerida)                                                                                                                                                                                                                                                                          |
| Sesión      | `SESSION_STRATEGY` (`redis`\|`jwt`), `REDIS_URL` (si `redis`), `SESSION_JWT_KEYS` `kid:base64[,..]`, `SESSION_JWT_ACTIVE_KID`, `SESSION_JWT_MAX_BYTES`, `SESSION_IDLE_TTL_SECONDS`, `SESSION_ABSOLUTE_TTL_SECONDS`, `TOKEN_REFRESH_SKEW_SECONDS`, `LOGIN_STATE_SECRET` (requerida, 32 bytes base64) |
| Cookies     | `COOKIE_PREFIX` (default `knx`; igual en toda la instancia), `COOKIE_SECURE` (obligatorio `true` en producción), `COOKIE_DOMAIN`; origen en mutaciones: `ALLOWED_ORIGINS`, `CSRF_ALLOW_SAME_SITE`                                                                                                   |
| Rate limit  | `RATE_LIMIT_TTL_SECONDS`, `RATE_LIMIT_MAX`, `RATE_LIMIT_AUTH_MAX` (más los topes fijos por ruta de `@RateLimit`)                                                                                                                                                                                    |
| Local       | `ARGON2_MEMORY_KIB`, `ARGON2_TIME_COST`, `PASSWORD_RESET_URL_TEMPLATE`                                                                                                                                                                                                                              |
| API interna | `SERVICE_API_KEYS` (`id:sha256hex[,..]`)                                                                                                                                                                                                                                                            |
| Proveedores | `AUTH_PROVIDERS` y los bloques `AUTH_<ID>_*`                                                                                                                                                                                                                                                        |
| Step-up     | `STEP_UP_ACR` (`urn:guardian:acr:2`), `STEP_UP_ACR_LEVELS`, `STEP_UP_MAX_AGE_SECONDS` (900, `none`), `STEP_UP_CLOCK_SKEW_SECONDS` (30); iguales a las de los BFFs con `@RequireStrongAuth`                                                                                                          |
| Captcha     | `LOGIN_CAPTCHA_PROVIDER` (`none` por defecto \| `guardian`), `LOGIN_CAPTCHA_SITEVERIFY_URL`, `LOGIN_CAPTCHA_SECRET`, `LOGIN_CAPTCHA_ACTION` (`login`), `LOGIN_CAPTCHA_HOSTNAMES`, `LOGIN_CAPTCHA_TIMEOUT_MS` (3000)                                                                                 |

Notas: con `SESSION_STRATEGY=jwt` todos los BFFs del entorno deben compartir `SESSION_JWT_KEYS`; con `redis`, el mismo
Redis y prefijo `knx:sess:`. El rate limit general es en memoria por instancia; los topes por ruta (`@RateLimit`) usan Redis si hay
(cupo compartido) y si no memoria. Captcha del login local: punto de extensión `CaptchaVerifier` (`CAPTCHA_VERIFIER`), apagado por
defecto; la implementación incluida llama al `siteverify` del captcha de guardian (contrato compatible con Turnstile) con una
`idempotency_key` propia por verificación. Las notificaciones (reset, invitación) salen
por `Notifier`: `NOTIFIER=content` las envía por el servicio content (M2M); `log` sólo registra y en producción exige `ALLOW_LOG_NOTIFIER=true`.
`sessions/revoke` usa un índice Redis por usuario (`knx:usess:<userId>`); los permisos `database` se recargan cada `PERMISSIONS_DB_RELOAD_SECONDS`;
`security.*` de admin-bff se aplican con `ADMIN_INTERNAL_URL`/`ADMIN_API_KEY`.

## Observabilidad (OpenTelemetry, opcional)

`TelemetryModule` de bff-kit está conectado en `AppModule` y **apagado por defecto**: sin `OTEL_ENABLED=true` no se carga
ningún paquete de OpenTelemetry. La configuración se lee del `env` de la app (el que recibe `createApp`), así cada BFF
alojado en un mismo proceso decide por su cuenta; el SDK es uno por proceso.

- Encender: `OTEL_ENABLED=true`, `OTEL_EXPORTER_OTLP_ENDPOINT` (OTLP/HTTP, default `http://localhost:4318`) y, para
  instrumentar módulos ESM, `NODE_OPTIONS="--import @konnectere/bff-kit/telemetry/register"`. Variables comentadas en
  [`.env.template`](./.env.template). `OTEL_SERVICE_NAME` por defecto: `auth-bff`.
- Paquetes: `@opentelemetry/*` y `@prisma/instrumentation` son `optionalDependencies` (se instalan con `pnpm install`).
  La imagen Docker no las incluye salvo `--build-arg WITH_OTEL=true`.
- Logs: cada línea de pino lleva `traceId`/`spanId` dentro de un request trazado, y `X-Request-Id` usa el traceId si el
  cliente no mandó uno.

Guía completa (variables, visor local con Jaeger, flujo de punta a punta):
[konnectere-platform/docs/guide/observabilidad.md](https://github.com/konnectere/konnectere-platform/blob/develop/docs/guide/observabilidad.md).

## Correr con el compose del platform

```bash
# 1) Infra y proveedor de ejemplo (desde konnectere-platform/compose)
docker compose --profile infra --profile idp up -d      # Postgres 5432, Redis 6379, Keycloak 8081

# 2) Dependencias privadas: token con read:packages (nunca se escribe en el repo)
env "npm_config_//npm.pkg.github.com/:_authToken=$(gh auth token)" pnpm install   # pnpm 12 no expande variables en el .npmrc del proyecto: ver nota abajo

# 3) Configuración, base y arranque
cp .env.template .env
pnpm db:migrate && pnpm build && pnpm db:seed           # migra y crea admin local de desarrollo
pnpm dev                                                # http://localhost:3001/api/auth/v1/docs
```

> **Token con pnpm 12**: ignora credenciales con `${VAR}` en el `.npmrc` del repo. Opciones: poner
> `//npm.pkg.github.com/:_authToken=<TOKEN>` en `~/.npmrc` (usuario) o pasar la variable
> `npm_config_//npm.pkg.github.com/:_authToken` en el entorno del comando. En CI lo escribe `actions/setup-node`.

Para correr sólo este BFF en contenedor: [`docker-compose.yml`](./docker-compose.yml) (`NPM_TOKEN=$(gh auth token) docker compose up --build`).
La imagen se construye con el token como **build secret** (`--mount=type=secret`), nunca como ARG.

### Probar con los usuarios demo

| Usuario              | Clave                 | Proveedor                   | Permisos                              |
| -------------------- | --------------------- | --------------------------- | ------------------------------------- |
| `demo.admin`         | `DevOnly-Admin-1234`  | keycloak                    | `platform:admin`                      |
| `demo.viewer`        | `DevOnly-Viewer-1234` | keycloak                    | `crm:contacts.read`, `crm:deals.read` |
| `admin@example.test` | `DevOnly-Admin-1234!` | local (tras `pnpm db:seed`) | `platform:admin`                      |

```bash
curl -i 'http://localhost:3001/api/auth/v1/login/keycloak?returnTo=/'      # 302 al authorize de Keycloak
curl -s -X POST http://localhost:3001/api/auth/v1/login/local -H 'content-type: application/json' \
  -d '{"identifier":"admin@example.test","password":"DevOnly-Admin-1234!"}' -c jar.txt
curl -s -b jar.txt http://localhost:3001/api/auth/v1/session
```

Si el primer login del usuario demo de Keycloak pide completar el perfil (acción requerida del realm de desarrollo),
completalo en la pantalla de Keycloak.

## Scripts

| Script                                             | Qué hace                                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `pnpm dev`                                         | `tsc --watch` + `node --watch` con `.env`                                                   |
| `pnpm build` / `pnpm start`                        | `prisma generate` + `tsc` / ejecuta `dist/main.js`                                          |
| `pnpm lint` / `pnpm typecheck`                     | ESLint 10 / `tsc --noEmit`                                                                  |
| `pnpm test`                                        | Vitest: unit + e2e + (integración si hay `TEST_DATABASE_URL`) con cobertura (>= 80% líneas) |
| `pnpm test:unit` / `test:e2e` / `test:integration` | cada proyecto por separado                                                                  |
| `pnpm db:migrate` / `db:migrate:dev` / `db:seed`   | migraciones (deploy / dev) y seed de desarrollo                                             |
| `pnpm verify:forbidden`                            | chequeo de términos prohibidos (RULES.md del platform)                                      |

## Estructura

```
src/
  admin/        endpoints internos /internal (RBAC y usuarios) para admin-bff, revocación de sesiones
  auth/         controller, AuthService, identidades, estado de login sellado
  cli/          seed de desarrollo (pnpm db:seed)
  common/       utilidades compartidas: claim-path, cookies, jwt, return-to, zod
  providers/    oidc (genérico), local, registry, puerto de openid-client
  permissions/  fuentes claims | database | endpoint
  session/      política de vencimiento deslizante
  repository/   puerto AuthRepository + implementación Prisma
  events/       login_event (no bloqueante) y GET /me/login-events
  health/       liveness / readiness
  config/       validación de entorno con zod y parseo de proveedores
prisma/         schema y migración inicial (login_event es append-only)
k8s/            base + overlays (develop, qa, production)
```

Más detalle en [ARCHITECTURE.md](./ARCHITECTURE.md), [SECURITY.md](./SECURITY.md) y [CONTRIBUTING.md](./CONTRIBUTING.md).
Licencia MIT.
