# Endpoints de konnectere-auth-bff

Referencia de **todos** los endpoints HTTP del BFF, extraída de los controllers (`src/auth/auth.controller.ts`,
`src/events/me.controller.ts`, `src/admin/internal-users.controller.ts`, `src/admin/internal-rbac.controller.ts`,
`src/auth/internal-session.controller.ts`,
`src/health/health.controller.ts`). Total: **39 endpoints** (11 de sesión/login, 26 de la API interna M2M, 2 de health).

## Convenciones comunes

| Tema                    | Regla (según el código)                                                                                                                                                                                                                                                                                                                                                             |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prefijo                 | Todo cuelga de `/api/auth/v1` (`GLOBAL_PREFIX` en `src/bootstrap.ts`).                                                                                                                                                                                                                                                                                                              |
| Formato de error        | `application/problem+json` (RFC 9457) vía `ProblemDetailsFilter` de `@konnectere/bff-kit`: `type`, `title`, `status`, `detail`, `instance`, `requestId` y, en errores de validación, `errors` (lista de `campo: mensaje`).                                                                                                                                                          |
| Validación              | Zod (`parseOrBadRequest`). Un body/query inválido responde **400** con `errors`.                                                                                                                                                                                                                                                                                                    |
| Trazabilidad            | `X-Request-Id` se propaga (si viene válido, de 8 a 128 caracteres `[A-Za-z0-9._-]`; si no, se genera).                                                                                                                                                                                                                                                                              |
| Versión                 | Todas las respuestas llevan `X-Service-Version` (versión del `package.json`).                                                                                                                                                                                                                                                                                                       |
| Seguridad HTTP          | `helmet`; `x-powered-by` deshabilitado. CORS **cerrado a propósito**: el shell se sirve del mismo origen vía ingress.                                                                                                                                                                                                                                                               |
| Sesión                  | Cookie `knx_sid` (`<COOKIE_PREFIX>_sid`; httpOnly, `SameSite=Lax`). Sólo el servidor la lee; la sesión vive en Redis (`SESSION_STRATEGY=redis`) o en una cookie JWE (`jwt`).                                                                                                                                                                                                        |
| CSRF                    | Origen + double-submit en `/refresh`, `/session/permissions/refresh` y `/logout` (`CsrfGuard`): `Origin` del propio host o de `ALLOWED_ORIGINS`/`APP_BASE_URL` (o, sin `Origin`, `Sec-Fetch-Site: same-origin`), y la cookie CSRF (`__Host-knx_csrf` con `COOKIE_SECURE=true`; `knx_csrf` en http local) igual al header `X-CSRF-Token`. Rechazo: **403** y evento `CSRF_REJECTED`. |
| M2M                     | Header `X-Api-Key` validado por `ServiceAuthGuard` contra los hashes SHA-256 de `SERVICE_API_KEYS`. Sin key: **401** `API key requerida`; key inválida: **401** `API key inválida`. La API interna no lleva CSRF ni rate limit (`@SkipThrottle`).                                                                                                                                   |
| Rate limit              | Por IP (`RATE_LIMIT_MAX` por `RATE_LIMIT_TTL_SECONDS`, por defecto 300/60 s). Las rutas `login`, `callback` y `password` usan además `RATE_LIMIT_AUTH_MAX` (20/60 s). Exceso: **429**.                                                                                                                                                                                              |
| Versionado de escritura | **Este BFF no usa `If-Match` ni `version`** (sólo los BFF de CRM). Las precondiciones son por estado (p. ej. token de reset de un solo uso).                                                                                                                                                                                                                                        |
| Permisos                | Los endpoints de sesión no piden permiso de negocio: sólo sesión válida. Los `internal/*` son M2M (`X-Api-Key`), sin permiso por rol.                                                                                                                                                                                                                                               |

> Las respuestas de ejemplo usan IDs y correos ficticios (`example.test`). Los valores de `<SID>`, `<CSRF>` y
> `<API_KEY>` son placeholders: no usar secretos reales en documentación.

Variables usadas en los ejemplos:

```bash
export AUTH=http://localhost:3001/api/auth/v1
export API_KEY='<API_KEY>'          # clave del consumidor M2M (su SHA-256 va en SERVICE_API_KEYS)
export SID='<SID>'                  # valor de la cookie knx_sid
export CSRF='<CSRF>'                # valor de la cookie knx_csrf (igual al header X-CSRF-Token)
export ORIGIN=http://localhost:5173 # APP_BASE_URL: las mutaciones con sesión mandan Origin como un navegador
```

## Índice

**Sesión y login (público o con cookie)**

1. [GET /providers](#1-get-apiauthv1providers)
2. [GET /login/:providerId](#2-get-apiauthv1loginproviderid)
3. [GET /callback/:providerId](#3-get-apiauthv1callbackproviderid)
   3bis. [GET /step-up](#3bis-get-apiauthv1step-up)
4. [POST /login/local](#4-post-apiauthv1loginlocal)
5. [POST /password/forgot](#5-post-apiauthv1passwordforgot)
6. [POST /password/reset](#6-post-apiauthv1passwordreset)
7. [GET /session](#7-get-apiauthv1session)
8. [POST /refresh](#8-post-apiauthv1refresh)
9. [POST /session/permissions/refresh](#9-post-apiauthv1sessionpermissionsrefresh)
10. [POST /logout](#10-post-apiauthv1logout)
11. [GET /me/login-events](#11-get-apiauthv1melogin-events)

**Health** 12. [GET /health](#12-get-apiauthv1health) 13. [GET /health/ready](#13-get-apiauthv1healthready)

**API interna M2M (`X-Api-Key`)** 14. [GET /internal/users](#14-get-apiauthv1internalusers) 15. [GET /internal/users/:id](#15-get-apiauthv1internalusersid) 16. [POST /internal/users](#16-post-apiauthv1internalusers) 17. [PATCH /internal/users/:id](#17-patch-apiauthv1internalusersid) 18. [POST /internal/users/:id/enable](#18-post-apiauthv1internalusersidenable) 19. [POST /internal/users/:id/disable](#19-post-apiauthv1internalusersiddisable) 20. [POST /internal/users/:id/unlock](#20-post-apiauthv1internalusersidunlock) 21. [POST /internal/users/:id/force-reset](#21-post-apiauthv1internalusersidforce-reset) 22. [POST /internal/users/:id/sessions/revoke](#22-post-apiauthv1internalusersidsessionsrevoke) 23. [DELETE /internal/users/:id/identities/:identityId](#23-delete-apiauthv1internalusersididentitiesidentityid) 24. [PUT /internal/users/:id/roles/:roleId](#24-put-apiauthv1internalusersidrolesroleid) 25. [DELETE /internal/users/:id/roles/:roleId](#25-delete-apiauthv1internalusersidrolesroleid) 26. [GET /internal/login-events](#26-get-apiauthv1internallogin-events) 27. [GET /internal/roles](#27-get-apiauthv1internalroles) 28. [GET /internal/roles/:id](#28-get-apiauthv1internalrolesid) 29. [POST /internal/roles](#29-post-apiauthv1internalroles) 30. [PATCH /internal/roles/:id](#30-patch-apiauthv1internalrolesid) 31. [DELETE /internal/roles/:id](#31-delete-apiauthv1internalrolesid) 32. [PUT /internal/roles/:id/permissions](#32-put-apiauthv1internalrolesidpermissions) 33. [PUT /internal/roles/:id/permissions/:permissionId](#33-put-apiauthv1internalrolesidpermissionspermissionid) 34. [DELETE /internal/roles/:id/permissions/:permissionId](#34-delete-apiauthv1internalrolesidpermissionspermissionid) 35. [GET /internal/permissions](#35-get-apiauthv1internalpermissions) 36. [POST /internal/permissions](#36-post-apiauthv1internalpermissions) 37. [PATCH /internal/permissions/:id](#37-patch-apiauthv1internalpermissionsid) 38. [DELETE /internal/permissions/:id](#38-delete-apiauthv1internalpermissionsid) 39. [POST /internal/session/refresh](#39-post-apiauthv1internalsessionrefresh)

---

## Sesión y login

### 1. GET /api/auth/v1/providers

- **Auth:** pública.
- **Permiso:** ninguno.
- **Query / body:** ninguno.
- **Respuestas:** `200` con la lista de instancias habilitadas en `AUTH_PROVIDERS`. `flow` vale `redirect` (OIDC) o `credentials` (local). Nunca expone secretos ni issuers.

```bash
curl -s "$AUTH/providers"
```

```json
{
  "providers": [
    {
      "id": "keycloak",
      "type": "oidc",
      "displayName": "Keycloak (dev)",
      "icon": "keycloak",
      "flow": "redirect"
    },
    {
      "id": "local",
      "type": "local",
      "displayName": "Email y contraseña",
      "icon": "key",
      "flow": "credentials"
    }
  ]
}
```

### 2. GET /api/auth/v1/login/:providerId

- **Auth:** pública (inicia el flujo).
- **Permiso:** ninguno.
- **Path:** `providerId` (`[a-z][a-z0-9-]{0,31}`), debe ser un proveedor **OIDC** habilitado.

| Query      | Tipo   | Req. | Validación                                                                                                                                                                                              |
| ---------- | ------ | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `returnTo` | string | no   | ≤ 2048 caracteres, sin caracteres de control ni `\`. Ruta relativa (`/crm/contacts`, nunca `//host`) o URL absoluta http(s) cuyo origen esté en `ALLOWED_RETURN_ORIGINS`. Si no viene: `APP_BASE_URL/`. |

- **Respuestas:**
  - `302` a la URL de autorización del IdP (Authorization Code + PKCE, `state`, `nonce`) y cookie `knx_login` (httpOnly, `Path=/api/auth/v1`, 10 minutos).
  - `400` `returnTo no permitido`.
  - `404` `Proveedor no encontrado` (id inexistente o no OIDC).

```bash
curl -i "$AUTH/login/keycloak?returnTo=/crm/contacts"
```

```http
HTTP/1.1 302 Found
Location: https://idp.example.test/realms/konnectere/protocol/openid-connect/auth?client_id=konnectere-auth-bff&...&code_challenge_method=S256
Set-Cookie: knx_login=<sealed-state>; Max-Age=600; Path=/api/auth/v1; HttpOnly; SameSite=Lax
X-Service-Version: 1.2.0
```

### 3. GET /api/auth/v1/callback/:providerId

- **Auth:** cookie `knx_login` (la fija `/login`). No requiere CSRF (es un redirect del IdP).
- **Path:** `providerId`.
- **Query:** `code`, `state` y, si aplica, `error` que envía el IdP (no se validan con Zod: se leen de la URL).
- **Efectos:** canjea el código, valida `state` y `nonce` (y, en un step-up, el usuario, el `acr` y el `auth_time`; ver 3bis), guarda en la sesión el `acr` y el `auth_time` del id_token, resuelve el usuario interno (vincula por email verificado sólo si `LINK_BY_EMAIL=true`), resuelve permisos, **rota** el `sid` (anti fixation), setea `knx_sid` y `knx_csrf`, registra `LOGIN` y redirige.
- **Respuestas:**
  - `302` a `returnTo` con `Set-Cookie: knx_sid=...; HttpOnly`, `Set-Cookie: knx_csrf=...` (legible).
  - `401` `Estado de login inválido o expirado` (sin cookie, `state` no coincide o proveedor distinto).
  - `401` `El proveedor rechazó el login (<error>)`.
  - `401` `No se pudo completar el login` (fallo del intercambio o validación del id_token).
  - `401` `No se pudieron resolver los permisos`.
  - `403` `Usuario deshabilitado` cuando la identidad resuelve a una cuenta deshabilitada (`IdentityService.assertActive`).
  - Si el email del IdP ya existe en otra cuenta y `LINK_BY_EMAIL=false`, se crea un usuario nuevo **sin email** (`email: null`); no se sobrescribe la cuenta existente.

```bash
curl -i -b 'knx_login=<sealed-state>' \
  "$AUTH/callback/keycloak?code=<CODE_DEL_IDP>&state=<STATE>"
```

### 3bis. GET /api/auth/v1/step-up

Reautenticación reforzada (RFC 9470). La usa el front cuando un BFF responde `401 step_up_required` (decorador
`@RequireStrongAuth` de bff-kit; guía completa en `docs/guide/step-up.md` de konnectere-platform).

- **Auth:** cookie de sesión de un proveedor **OIDC**. Sin CSRF (es una navegación `GET` que solo redirige). Tope 10/min
  por sesión e IP.
- **Query (estricta):** `acr` (opcional, por defecto `STEP_UP_ACR`; tiene que estar en `STEP_UP_ACR_LEVELS` o ser
  `STEP_UP_ACR`), `maxAge` (segundos `0..86400`, opcional, por defecto `STEP_UP_MAX_AGE_SECONDS`), `returnTo` (misma
  allowlist que `/login`: rutas relativas u orígenes de `ALLOWED_RETURN_ORIGINS`).
- **Efectos:** `302` al authorize del IdP de la sesión con PKCE, `acr_values=<acr>` y `max_age=<maxAge>`; lo pedido y el
  sujeto actual quedan sellados en la cookie `knx_login`. El IdP vuelve por `GET /callback/:providerId`, que además de
  lo habitual exige: mismo `sub` que la sesión, `acr` del id_token igual o mayor que el pedido y, con `maxAge`,
  `auth_time` presente y dentro de la ventana (tolerancia `STEP_UP_CLOCK_SKEW_SECONDS`). Si cumple, rota la sesión con
  el `acr` y `authTime` nuevos y redirige a `returnTo`.
- **Respuestas:**
  - `302` al IdP (y `Set-Cookie: knx_login=...`).
  - `400` `returnTo no permitido`, `acr no permitido`, query inválida, o sesión del proveedor local.
  - `401` sin sesión.
  - En el callback: `401` `El proveedor no cumplió la autenticación reforzada pedida` (otro usuario, `acr` menor o
    `auth_time` viejo/ausente). La sesión anterior queda intacta y se registra `LOGIN_FAILED`.

```bash
curl -i -b 'knx_sid=<SID>' \
  "$AUTH/step-up?acr=urn:guardian:acr:2&maxAge=300&returnTo=/admin/roles/7"
# HTTP/1.1 302 Found
# Location: https://idp.example.com/authorize?...&acr_values=urn%3Aguardian%3Aacr%3A2&max_age=300
```

### 4. POST /api/auth/v1/login/local

> Efectos laterales (también en el callback OIDC): si no existe, setea la cookie `knx_did` (id de dispositivo) y, con `NOTIFIER=content`, informa el login a content (`device-seen`, best-effort). Ver implementacion.md §2.7.

- **Auth:** pública (no hay sesión previa; sí se rota el `sid` anterior si llega cookie).
- **Permiso:** ninguno.
- **CSRF:** no aplica (no hay sesión). Protección: cookie `SameSite=Lax` y rate limit de login.
- **Rate limit:** ruta de login (20/min por IP por defecto).

| Campo (body JSON) | Tipo   | Req. | Validación                                                      |
| ----------------- | ------ | ---- | --------------------------------------------------------------- |
| `identifier`      | string | sí   | 1–254 caracteres (email o username).                            |
| `password`        | string | sí   | 1–256 caracteres.                                               |
| `provider`        | string | no   | ≤ 32. Si falta, se usa el primer proveedor `local` configurado. |
| `returnTo`        | string | no   | Mismas reglas que en `/login`.                                  |

- **Respuestas:**
  - `200` `{ session, returnTo }` + `Set-Cookie` de `knx_sid` y `knx_csrf`.
  - `400` validación o `returnTo no permitido`.
  - `401` `Credenciales inválidas` (genérico: no revela si el usuario existe ni si está bloqueado).
  - `403` `Usuario deshabilitado` (sólo si la contraseña es correcta) o `No se pudieron resolver los permisos`.
  - `404` `Proveedor local no encontrado`.
  - `429` por rate limit.

```bash
curl -i -X POST "$AUTH/login/local" \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"ana.perez@example.test","password":"<PASSWORD>","returnTo":"/crm/contacts"}'
```

```json
{
  "session": {
    "userId": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
    "provider": "local",
    "authMethod": "local",
    "username": "ana.perez",
    "email": "ana.perez@example.test",
    "displayName": "Ana Pérez",
    "roles": ["crm-vendedor"],
    "permissions": ["crm:contacts.read", "crm:contacts.write"],
    "expiresAt": 1797043677829
  },
  "returnTo": "http://localhost:5173/crm/contacts"
}
```

### 5. POST /api/auth/v1/password/forgot

- **Auth:** pública. **Rate limit:** ruta `password` (20/min por IP).
- **Body:** `{ identifier: string(1–254), provider?: string(≤32) }`.
- **Respuestas:** siempre `202 { "accepted": true }`, exista o no el usuario, esté o no habilitado (no revela existencia). Sólo genera token si el usuario tiene email, está `ACTIVE` y tiene contraseña local.
- **Nota:** el envío lo hace el `Notifier` configurado (`NOTIFIER=content`: correo por el servicio content). Con `NOTIFIER=log` no sale ningún correo (en producción exige `ALLOW_LOG_NOTIFIER=true`). Si content falla, el endpoint igual responde `202` (no revela existencia) y el error queda en el log.
- `400` validación; `404` `Proveedor local no encontrado`.

```bash
curl -i -X POST "$AUTH/password/forgot" \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"ana.perez@example.test"}'
```

```json
{ "accepted": true }
```

### 6. POST /api/auth/v1/password/reset

> Con `NOTIFIER=content`, tras el cambio dispara el evento `security.password-changed` hacia content (best-effort).

- **Auth:** pública (el token de un solo uso es la credencial). **Rate limit:** ruta `password`.
- **Body:**

| Campo      | Tipo   | Req. | Validación                                                                 |
| ---------- | ------ | ---- | -------------------------------------------------------------------------- |
| `token`    | string | sí   | 16–256 caracteres. Se guarda sólo su SHA-256.                              |
| `password` | string | sí   | 1–256 en DTO; la **política** del proveedor se valida después (ver `422`). |
| `provider` | string | no   | ≤ 32.                                                                      |

- **Política de contraseña** (`PASSWORD_MIN_LENGTH`, por defecto 12): mínimo N caracteres, máximo 128, mayúsculas y minúsculas, al menos un dígito y un símbolo.
- **Respuestas:**
  - `204` contraseña cambiada (el token queda usado).
  - `400` validación de DTO.
  - `401` `Token inválido o expirado` (no existe, ya usado o vencido).
  - `422` `Contraseña inválida: <motivos>` (se valida **antes** de consumir el token).
  - `404` `Proveedor local no encontrado`.

```bash
curl -i -X POST "$AUTH/password/reset" \
  -H 'Content-Type: application/json' \
  -d '{"token":"<TOKEN_DEL_CORREO>","password":"Nueva-Clave-2026!"}'
```

### 7. GET /api/auth/v1/session

- **Auth:** cookie `knx_sid`. **CSRF:** no (método seguro).
- **Permiso:** ninguno (sólo sesión).
- **Efectos:** si el access token de un OIDC está por vencer (`TOKEN_REFRESH_SKEW_SECONDS`) refresca los tokens del IdP; si hay permisos de base o de endpoint vencidos los recarga; desliza el vencimiento (`min(ahora + SESSION_IDLE_TTL_SECONDS, creación + SESSION_ABSOLUTE_TTL_SECONDS)`) y renueva cookies.
- **Respuestas:** `200` `Session` (sin tokens). `401` `Sesión requerida` o `Sesión inválida o expirada`. `401` si el refresh falla (la sesión se destruye).

```bash
curl -s "$AUTH/session" -b "knx_sid=$SID"
```

```json
{
  "userId": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
  "provider": "keycloak",
  "authMethod": "oidc",
  "username": "demo.viewer",
  "email": "demo.viewer@example.test",
  "displayName": "Demo Viewer",
  "roles": ["crm-viewer"],
  "permissions": ["crm:contacts.read", "crm:deals.read"],
  "expiresAt": 1797043677829
}
```

### 8. POST /api/auth/v1/refresh

- **Auth:** cookie `knx_sid`. **CSRF:** sí (`X-CSRF-Token` = cookie `knx_csrf`).
- **Permiso:** ninguno. Sólo aplica a sesiones OIDC con refresh token.
- **Respuestas:**
  - `200` `Session` actualizada.
  - `400` `La sesión no tiene refresh token (sólo aplica a OIDC)` (sesiones `local` o OIDC sin refresh).
  - `401` `No se pudo refrescar la sesión` (el IdP rechazó el refresh): **destruye la sesión** y registra `REFRESH_FAILED`.
  - `401` `El token refrescado pertenece a otro sujeto`.
  - `401` `Sesión requerida`; `403` `Token CSRF inválido`.

```bash
curl -s -X POST "$AUTH/refresh" \
  -b "knx_sid=$SID; knx_csrf=$CSRF" -H "X-CSRF-Token: $CSRF" -H "Origin: $ORIGIN"
```

```json
{
  "userId": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
  "provider": "keycloak",
  "authMethod": "oidc",
  "username": "demo.viewer",
  "roles": ["crm-viewer"],
  "permissions": ["crm:contacts.read"],
  "expiresAt": 1797044277829
}
```

### 9. POST /api/auth/v1/session/permissions/refresh

- **Auth:** cookie `knx_sid`. **CSRF:** sí.
- **Efectos:** recarga permisos desde las fuentes configuradas (`database` y `endpoint`); `claims` no se recargan aquí (vienen del token).
- **Respuestas:** `200` `Session`. `401` sin sesión. `403` CSRF.

```bash
curl -s -X POST "$AUTH/session/permissions/refresh" \
  -b "knx_sid=$SID; knx_csrf=$CSRF" -H "X-CSRF-Token: $CSRF" -H "Origin: $ORIGIN"
```

```json
{
  "userId": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
  "provider": "local",
  "authMethod": "local",
  "username": "ana.perez",
  "roles": ["crm-vendedor"],
  "permissions": ["crm:contacts.read", "crm:contacts.write", "crm:deals.read"],
  "expiresAt": 1797044277829
}
```

### 10. POST /api/auth/v1/logout

- **Auth:** cookie `knx_sid`. **CSRF:** sí.
- **Efectos:** destruye la sesión en el store, limpia `knx_sid` y `knx_csrf`, registra `LOGOUT`. Si el proveedor es OIDC con `END_SESSION=true` y el IdP expone `end_session_endpoint`, devuelve la URL de logout del IdP (RP-initiated), con `post_logout_redirect_uri = POST_LOGOUT_REDIRECT_URI`.
- **Respuestas:** `200 { endSessionUrl: string | null }`. `401` sin sesión. `403` CSRF.

```bash
curl -s -X POST "$AUTH/logout" \
  -b "knx_sid=$SID; knx_csrf=$CSRF" -H "X-CSRF-Token: $CSRF" -H "Origin: $ORIGIN"
```

```json
{
  "endSessionUrl": "https://idp.example.test/realms/konnectere/protocol/openid-connect/logout?id_token_hint=...&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A5173%2F"
}
```

### 11. GET /api/auth/v1/me/login-events

- **Auth:** cookie `knx_sid` (sólo los eventos del propio usuario).
- **Query:**

| Query    | Tipo   | Req.    | Validación                                                        |
| -------- | ------ | ------- | ----------------------------------------------------------------- |
| `limit`  | number | no (20) | entero 1–100.                                                     |
| `cursor` | UUID   | no      | id del último elemento de la página anterior (UUIDv7, ordenable). |

- **Respuestas:** `200 { items: [...], nextCursor }`. Cada item: `id`, `type` (`LOGIN`, `LOGOUT`, `REFRESH_FAILED`, `LOGIN_FAILED`, `PASSWORD_RESET`), `provider`, `method`, `ip`, `userAgent`, `createdAt`. `400` query inválida. `401` sin sesión.

```bash
curl -s "$AUTH/me/login-events?limit=2" -b "knx_sid=$SID"
```

```json
{
  "items": [
    {
      "id": "0195f4a0-1111-7aaa-8bbb-000000000002",
      "type": "LOGIN",
      "provider": "local",
      "method": "local",
      "ip": "203.0.113.10",
      "userAgent": "Mozilla/5.0",
      "createdAt": "2026-12-12T14:03:11.512Z"
    },
    {
      "id": "0195f49f-2222-7aaa-8bbb-000000000001",
      "type": "LOGOUT",
      "provider": "local",
      "method": "local",
      "ip": "203.0.113.10",
      "userAgent": "Mozilla/5.0",
      "createdAt": "2026-12-11T20:41:02.004Z"
    }
  ],
  "nextCursor": "0195f49f-2222-7aaa-8bbb-000000000001"
}
```

---

## Health

### 12. GET /api/auth/v1/health

- **Auth:** pública. **Liveness:** el proceso responde (no toca dependencias).
- **Respuestas:** `200` formato Terminus.

```bash
curl -s "$AUTH/health"
```

```json
{ "status": "ok", "info": {}, "error": {}, "details": {} }
```

### 13. GET /api/auth/v1/health/ready

- **Auth:** pública. **Readiness:** Postgres (`SELECT` vía `AuthRepository.ping`), Redis (si el cliente está inyectado, es decir, sesiones `redis`), y discovery de cada proveedor OIDC (`oidc:<id>`). Cada probe tiene un timeout de 3 s.
- **Respuestas:** `200` si todo responde; `503` si alguno falla (ver `details`/`error`).

```bash
curl -s -o /dev/null -w '%{http_code}\n' "$AUTH/health/ready"
```

```json
{
  "status": "ok",
  "info": {
    "postgres": { "status": "up" },
    "redis": { "status": "up" },
    "oidc:keycloak": { "status": "up" }
  },
  "error": {},
  "details": {
    "postgres": { "status": "up" },
    "redis": { "status": "up" },
    "oidc:keycloak": { "status": "up" }
  }
}
```

---

## API interna M2M (`/internal/*`)

Todos estos endpoints usan `@UseGuards(ServiceAuthGuard)`, `@SkipThrottle()` y **header `X-Api-Key` obligatorio**. No llevan CSRF ni cookie. Consumidores actuales: `konnectere-admin-bff` (`AUTH_SERVICE_API_KEY`). La identidad del llamador queda en `request.service.id`, pero **no hay permisos por recurso dentro de la API interna**: quien tenga la clave puede todo lo que exponen estos endpoints. Tratar la clave como secreto de alto privilegio.

Errores comunes de todos los endpoints `internal/*`: `401` (`API key requerida` / `API key inválida`; también si `SERVICE_API_KEYS` está vacío), `400` (uuid o body inválido), `404` (recurso inexistente), `409` (duplicado), `422` (referencia inexistente o política de contraseña).

### 14. GET /api/auth/v1/internal/users

- **Query:**

| Query    | Tipo   | Req.    | Validación                                  |
| -------- | ------ | ------- | ------------------------------------------- |
| `q`      | string | no      | 1–100 (búsqueda por email/username/nombre). |
| `status` | enum   | no      | `ACTIVE` \| `DISABLED`.                     |
| `limit`  | number | no (20) | 1–100.                                      |
| `cursor` | UUID   | no      | id de la última fila de la página anterior. |

- **Respuestas:** `200 { items: UserSummary[], nextCursor }`. `UserSummary`: `id`, `email`, `username`, `displayName`, `status`, `lockedUntil`, `createdAt`, `providers` (ids de proveedor), `roles` (`{id,name}`).

```bash
curl -s "$AUTH/internal/users?status=ACTIVE&limit=2" -H "X-Api-Key: $API_KEY"
```

```json
{
  "items": [
    {
      "id": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
      "email": "ana.perez@example.test",
      "username": "ana.perez",
      "displayName": "Ana Pérez",
      "status": "ACTIVE",
      "lockedUntil": null,
      "createdAt": "2026-11-02T13:10:44.120Z",
      "providers": ["local"],
      "roles": [{ "id": "0195e100-0000-7000-8000-000000000010", "name": "crm-vendedor" }]
    }
  ],
  "nextCursor": null
}
```

### 15. GET /api/auth/v1/internal/users/:id

- **Path:** `id` UUID.
- **Respuestas:** `200 UserDetail`: resumen + `avatarUrl`, `failedAttempts`, `hasPassword` (booleano; el hash **no** se devuelve), `updatedAt`, `identities` (`id`, `provider`, `subject`, `email`, `createdAt`), `roles` (`{id,name}`) y `permissions` (efectivos, ordenados, deducidos de los roles). `400` uuid inválido. `404` `Usuario no encontrado`.

```bash
curl -s "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d" -H "X-Api-Key: $API_KEY"
```

```json
{
  "id": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
  "email": "ana.perez@example.test",
  "username": "ana.perez",
  "displayName": "Ana Pérez",
  "status": "ACTIVE",
  "lockedUntil": null,
  "createdAt": "2026-11-02T13:10:44.120Z",
  "providers": ["local"],
  "roles": [{ "id": "0195e100-0000-7000-8000-000000000010", "name": "crm-vendedor" }],
  "avatarUrl": null,
  "failedAttempts": 0,
  "hasPassword": true,
  "updatedAt": "2026-12-01T09:00:00.000Z",
  "identities": [],
  "permissions": ["crm:contacts.read", "crm:contacts.write"]
}
```

### 16. POST /api/auth/v1/internal/users

- **Body (JSON):**

| Campo         | Tipo    | Req.        | Validación                                                                         |
| ------------- | ------- | ----------- | ---------------------------------------------------------------------------------- |
| `email`       | string  | condicional | email válido ≤ 254. Requerido si `invite: true`.                                   |
| `username`    | string  | condicional | 3–64, `[A-Za-z0-9._-]`. Requerido si no hay `email`.                               |
| `displayName` | string  | no          | 1–128, se recorta.                                                                 |
| `password`    | string  | condicional | 1–256 en DTO; debe cumplir la política. **No** junto con `invite`.                 |
| `invite`      | boolean | no (false)  | Si `true`, genera contraseña aleatoria inutilizable y envía enlace de un solo uso. |
| `roleIds`     | UUID[]  | no          | ≤ 50 elementos.                                                                    |
| `provider`    | string  | no          | ≤ 32 (proveedor local destino).                                                    |

- **Reglas (`refine`):** se requiere `email` o `username`; `password` **xor** `invite: true`; la invitación requiere `email`.
- **Respuestas:** `201 { user: UserSummary, invitation: { sent: boolean, expiresAt: string } | null }`.
  - `409` `Ya existe un usuario con ese email` / `... ese username`.
  - `422` `Contraseña inválida: <motivos>` (la política también rechaza si la clave contiene el usuario o la parte local del email).
  - `422` referencia de rol inexistente.
  - `404` `Proveedor local no encontrado`.

```bash
curl -s -X POST "$AUTH/internal/users" \
  -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' \
  -d '{"email":"nuevo.usuario@example.test","displayName":"Nuevo Usuario","invite":true,"roleIds":["0195e100-0000-7000-8000-000000000010"]}'
```

```json
{
  "user": {
    "id": "0195f600-0000-7000-8000-00000000000a",
    "email": "nuevo.usuario@example.test",
    "username": null,
    "displayName": "Nuevo Usuario",
    "status": "ACTIVE",
    "lockedUntil": null,
    "createdAt": "2026-12-12T15:00:00.000Z",
    "providers": [],
    "roles": [{ "id": "0195e100-0000-7000-8000-000000000010", "name": "crm-vendedor" }]
  },
  "invitation": { "sent": true, "expiresAt": "2026-12-12T15:30:00.000Z" }
}
```

> `invitation.sent` vale `true` sólo si content aceptó el correo (ACCEPTED y no simulado). Con `LogNotifier`, o si content falla, vale `false` (el token igual se creó; reenviar con `force-reset`).

### 17. PATCH /api/auth/v1/internal/users/:id

- **Body:** al menos un campo. `email` (email ≤254 o `null`), `username` (3–64 o `null`), `displayName` (1–128 o `null`). Un body vacío responde `400 sin cambios`.
- **Respuestas:** `200 UserDetail` actualizado. `409` duplicado de email/username. `404` usuario.

```bash
curl -s -X PATCH "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d" \
  -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' \
  -d '{"displayName":"Ana P. Rodríguez"}'
```

```json
{
  "id": "0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d",
  "email": "ana.perez@example.test",
  "username": "ana.perez",
  "displayName": "Ana P. Rodríguez",
  "status": "ACTIVE",
  "providers": ["local"],
  "roles": [],
  "permissions": [],
  "identities": [],
  "hasPassword": true,
  "failedAttempts": 0,
  "lockedUntil": null,
  "createdAt": "2026-11-02T13:10:44.120Z",
  "updatedAt": "2026-12-12T15:05:00.000Z",
  "avatarUrl": null
}
```

### 18. POST /api/auth/v1/internal/users/:id/enable

- **Efecto:** `status = ACTIVE`. **Respuesta:** `204`. `404` si no existe.

```bash
curl -i -X POST "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/enable" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 19. POST /api/auth/v1/internal/users/:id/disable

- **Efecto:** `status = DISABLED` y revoca sus sesiones si la estrategia lo permite.
- **Respuesta:** `200 { "sessionsRevoked": number | null }`. `null` si `SESSION_STRATEGY=jwt` (no hay revocación server-side; el cliente conserva la cookie hasta vencer).

```bash
curl -s -X POST "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/disable" -H "X-Api-Key: $API_KEY"
```

```json
{ "sessionsRevoked": 2 }
```

### 20. POST /api/auth/v1/internal/users/:id/unlock

- **Efecto:** pone `failedAttempts = 0` y `lockedUntil = null`. **Respuesta:** `204`.

```bash
curl -i -X POST "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/unlock" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 21. POST /api/auth/v1/internal/users/:id/force-reset

- **Body (opcional):**

| Campo            | Tipo    | Req.      | Validación                            |
| ---------------- | ------- | --------- | ------------------------------------- |
| `revokeSessions` | boolean | no (true) | Revoca sesiones tras emitir el token. |
| `provider`       | string  | no        | ≤ 32.                                 |

- **Efecto:** emite token de reset de un solo uso (TTL `RESET_TOKEN_TTL_MINUTES`, guardado como SHA-256) y lo entrega por el `Notifier`.
- **Respuestas:** `200 { expiresAt, sessionsRevoked }` (`sessionsRevoked` es `null` con `jwt`).
  - `404` `Usuario no encontrado`; `422` `El usuario no tiene email`; `409` `El usuario está deshabilitado`; `404` `Proveedor local no encontrado`.

```bash
curl -s -X POST "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/force-reset" \
  -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' -d '{"revokeSessions":true}'
```

```json
{ "expiresAt": "2026-12-12T15:40:00.000Z", "sessionsRevoked": 1 }
```

### 22. POST /api/auth/v1/internal/users/:id/sessions/revoke

- **Efecto:** borra del store Redis las sesiones del usuario usando el índice `knx:usess:<userId>` (set de sids con TTL = `SESSION_ABSOLUTE_TTL_SECONDS`), O(sesiones del usuario). Durante `SESSION_ABSOLUTE_TTL_SECONDS` tras el primer arranque con el índice (marca `knx:usess-since`) complementa con `SCAN knx:sess:*` para las sesiones creadas antes; después deja de escanear.
- **Respuesta:** `200 { "revoked": number }`. `409` `La estrategia de sesión jwt no permite revocar sesiones del lado servidor; usar SESSION_STRATEGY=redis`. `404` usuario.

```bash
curl -s -X POST "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/sessions/revoke" -H "X-Api-Key: $API_KEY"
```

```json
{ "revoked": 2 }
```

### 23. DELETE /api/auth/v1/internal/users/:id/identities/:identityId

- **Path:** `id` y `identityId` UUID.
- **Efecto:** desvincula una identidad externa (`user_identity`). El usuario sigue existiendo.
- **Respuesta:** `204`. `404` `Identidad no encontrada`.

```bash
curl -i -X DELETE "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/identities/0195f700-0000-7000-8000-0000000000b1" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 24. PUT /api/auth/v1/internal/users/:id/roles/:roleId

- **Efecto:** asigna el rol (idempotente: repetir la llamada no falla).
- **Respuesta:** `204`. `404` usuario; `422` rol inexistente.

```bash
curl -i -X PUT "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/roles/0195e100-0000-7000-8000-000000000010" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 25. DELETE /api/auth/v1/internal/users/:id/roles/:roleId

- **Efecto:** quita el rol (idempotente).
- **Respuesta:** `204`.

```bash
curl -i -X DELETE "$AUTH/internal/users/0195f3c2-8a1e-7d4b-9c2a-5e6f7a8b9c0d/roles/0195e100-0000-7000-8000-000000000010" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 26. GET /api/auth/v1/internal/login-events

- **Query:**

| Query      | Tipo   | Req.    | Validación                                                             |
| ---------- | ------ | ------- | ---------------------------------------------------------------------- |
| `subject`  | string | no      | ≤ 128. Id interno del usuario o identificador externo.                 |
| `type`     | enum   | no      | `LOGIN`, `LOGOUT`, `REFRESH_FAILED`, `LOGIN_FAILED`, `PASSWORD_RESET`. |
| `provider` | string | no      | ≤ 32.                                                                  |
| `from`     | fecha  | no      | ISO 8601 (`z.coerce.date`).                                            |
| `to`       | fecha  | no      | ISO 8601.                                                              |
| `limit`    | number | no (50) | 1–200.                                                                 |
| `cursor`   | UUID   | no      | Cursor de página.                                                      |

- **Respuesta:** `200 { items, nextCursor }`. Cada item: `id`, `subject`, `type`, `provider`, `method`, `ip`, `userAgent`, `requestId`, `createdAt`.

```bash
curl -s "$AUTH/internal/login-events?type=LOGIN_FAILED&limit=5&from=2026-12-01T00:00:00Z" -H "X-Api-Key: $API_KEY"
```

```json
{
  "items": [
    {
      "id": "0195f800-0000-7000-8000-0000000000c1",
      "subject": "anonymous",
      "type": "LOGIN_FAILED",
      "provider": "local",
      "method": "local",
      "ip": "203.0.113.44",
      "userAgent": "curl/8.5.0",
      "requestId": "req-9f2c1a7e",
      "createdAt": "2026-12-10T08:12:00.100Z"
    }
  ],
  "nextCursor": null
}
```

### 27. GET /api/auth/v1/internal/roles

- **Respuesta:** `200 { items: Role[] }`. `Role`: `id`, `name`, `description`, `createdAt`, `userCount`, `permissions` (`{id,name,description,createdAt}`).

```bash
curl -s "$AUTH/internal/roles" -H "X-Api-Key: $API_KEY"
```

```json
{
  "items": [
    {
      "id": "0195e100-0000-7000-8000-000000000010",
      "name": "crm-vendedor",
      "description": "Vendedor CRM",
      "createdAt": "2026-10-01T10:00:00.000Z",
      "userCount": 4,
      "permissions": [
        {
          "id": "0195e200-0000-7000-8000-000000000020",
          "name": "crm:contacts.read",
          "description": null,
          "createdAt": "2026-10-01T10:00:00.000Z"
        }
      ]
    }
  ]
}
```

### 28. GET /api/auth/v1/internal/roles/:id

- **Respuesta:** `200 Role`. `404` `Rol no encontrado`.

```bash
curl -s "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000010" -H "X-Api-Key: $API_KEY"
```

```json
{
  "id": "0195e100-0000-7000-8000-000000000010",
  "name": "crm-vendedor",
  "description": "Vendedor CRM",
  "createdAt": "2026-10-01T10:00:00.000Z",
  "userCount": 4,
  "permissions": []
}
```

### 29. POST /api/auth/v1/internal/roles

- **Body:**

| Campo           | Tipo   | Req.      | Validación                                   |
| --------------- | ------ | --------- | -------------------------------------------- |
| `name`          | string | sí        | 2–64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`. Único. |
| `description`   | string | no        | 1–256.                                       |
| `permissionIds` | UUID[] | no (`[]`) | ≤ 500.                                       |

- **Respuestas:** `201 Role`. `409` `name: valor duplicado`. `422` permiso inexistente.

```bash
curl -s -X POST "$AUTH/internal/roles" -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"crm-supervisor","description":"Supervisa pipelines","permissionIds":["0195e200-0000-7000-8000-000000000020"]}'
```

```json
{
  "id": "0195e100-0000-7000-8000-000000000011",
  "name": "crm-supervisor",
  "description": "Supervisa pipelines",
  "createdAt": "2026-12-12T15:10:00.000Z",
  "userCount": 0,
  "permissions": [
    {
      "id": "0195e200-0000-7000-8000-000000000020",
      "name": "crm:contacts.read",
      "description": null,
      "createdAt": "2026-10-01T10:00:00.000Z"
    }
  ]
}
```

### 30. PATCH /api/auth/v1/internal/roles/:id

- **Body:** al menos uno: `name` (mismas reglas), `description` (1–256 o `null`). `400 sin cambios` si está vacío.
- **Respuestas:** `200 Role`. `409` nombre duplicado. `404`.

```bash
curl -s -X PATCH "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000011" -H "X-Api-Key: $API_KEY" \
  -H 'Content-Type: application/json' -d '{"description":null}'
```

```json
{
  "id": "0195e100-0000-7000-8000-000000000011",
  "name": "crm-supervisor",
  "description": null,
  "createdAt": "2026-12-12T15:10:00.000Z",
  "userCount": 0,
  "permissions": []
}
```

### 31. DELETE /api/auth/v1/internal/roles/:id

- **Efecto:** elimina el rol (las asignaciones `user_role` y `role_permission` caen en cascada).
- **Respuesta:** `204`. `404` `Rol no encontrado`.

```bash
curl -i -X DELETE "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000011" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 32. PUT /api/auth/v1/internal/roles/:id/permissions

- **Body:** `{ "permissionIds": UUID[] }` (≤ 500; puede ser vacío).
- **Efecto:** **reemplaza** el conjunto de permisos del rol dentro de una transacción.
- **Respuestas:** `200 Role` actualizado. `404` rol. `422` permiso inexistente.

```bash
curl -s -X PUT "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000010/permissions" \
  -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' \
  -d '{"permissionIds":["0195e200-0000-7000-8000-000000000020","0195e200-0000-7000-8000-000000000021"]}'
```

```json
{
  "id": "0195e100-0000-7000-8000-000000000010",
  "name": "crm-vendedor",
  "description": "Vendedor CRM",
  "createdAt": "2026-10-01T10:00:00.000Z",
  "userCount": 4,
  "permissions": [
    {
      "id": "0195e200-0000-7000-8000-000000000020",
      "name": "crm:contacts.read",
      "description": null,
      "createdAt": "2026-10-01T10:00:00.000Z"
    },
    {
      "id": "0195e200-0000-7000-8000-000000000021",
      "name": "crm:contacts.write",
      "description": null,
      "createdAt": "2026-10-01T10:00:00.000Z"
    }
  ]
}
```

### 33. PUT /api/auth/v1/internal/roles/:id/permissions/:permissionId

- **Efecto:** agrega un permiso al rol (idempotente). **Respuesta:** `204`. `404` rol o permiso; `422` referencia.

```bash
curl -i -X PUT "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000010/permissions/0195e200-0000-7000-8000-000000000021" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 34. DELETE /api/auth/v1/internal/roles/:id/permissions/:permissionId

- **Efecto:** quita un permiso del rol (idempotente). **Respuesta:** `204`.

```bash
curl -i -X DELETE "$AUTH/internal/roles/0195e100-0000-7000-8000-000000000010/permissions/0195e200-0000-7000-8000-000000000021" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 35. GET /api/auth/v1/internal/permissions

- **Respuesta:** `200 { items: Permission[] }`. `Permission`: `id`, `name`, `description`, `createdAt`.

```bash
curl -s "$AUTH/internal/permissions" -H "X-Api-Key: $API_KEY"
```

```json
{
  "items": [
    {
      "id": "0195e200-0000-7000-8000-000000000020",
      "name": "crm:contacts.read",
      "description": null,
      "createdAt": "2026-10-01T10:00:00.000Z"
    }
  ]
}
```

### 36. POST /api/auth/v1/internal/permissions

- **Body:** `name` (≤128, formato `modulo:recurso.accion` o `platform:admin`; único), `description` (1–256, opcional).
- **Respuestas:** `201 Permission`. `400` formato inválido (`formato inválido: debe ser modulo:recurso.accion o platform:admin`). `409` duplicado.

```bash
curl -s -X POST "$AUTH/internal/permissions" -H "X-Api-Key: $API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"crm:pipelines.write","description":"Editar pipelines"}'
```

```json
{
  "id": "0195e200-0000-7000-8000-000000000030",
  "name": "crm:pipelines.write",
  "description": "Editar pipelines",
  "createdAt": "2026-12-12T15:15:00.000Z"
}
```

### 37. PATCH /api/auth/v1/internal/permissions/:id

- **Body:** al menos uno de `name` (mismo formato) o `description` (1–256 o `null`).
- **Respuestas:** `200 Permission`. `400` formato o `sin cambios`. `409` duplicado. `404`.

```bash
curl -s -X PATCH "$AUTH/internal/permissions/0195e200-0000-7000-8000-000000000030" -H "X-Api-Key: $API_KEY" \
  -H 'Content-Type: application/json' -d '{"description":"Editar pipelines y etapas"}'
```

```json
{
  "id": "0195e200-0000-7000-8000-000000000030",
  "name": "crm:pipelines.write",
  "description": "Editar pipelines y etapas",
  "createdAt": "2026-12-12T15:15:00.000Z"
}
```

### 38. DELETE /api/auth/v1/internal/permissions/:id

- **Efecto:** elimina el permiso y sus vínculos con roles (cascada).
- **Respuesta:** `204`. `404`.

```bash
curl -i -X DELETE "$AUTH/internal/permissions/0195e200-0000-7000-8000-000000000030" -H "X-Api-Key: $API_KEY"
```

```http
HTTP/1.1 204 No Content
```

### 39. POST /api/auth/v1/internal/session/refresh

- **Para qué:** el BFF proxy en modo `session-token` obtiene el access token del IdP de la sesión del usuario para reenviarlo al
  core (contrato de `bff-proxy.md` §4 de konnectere-platform). Guard: `@ServiceToService()` (`X-Api-Key`, sin CSRF ni cookie).
- **Body:** `{ "sid": string }` (16 a 8192 caracteres; el valor de la cookie `knx_sid`, opaco con `redis` o JWE con `jwt`). Sin
  propiedades extra.
- **Efecto:** si al token le quedan más de `TOKEN_REFRESH_SKEW_SECONDS`, lo devuelve; si no, lo refresca con el refresh token del
  IdP y persiste la sesión (sin deslizar su vencimiento; con `jwt` no se puede persistir y el proxy cachea). Audita
  `SESSION_TOKEN_REFRESHED`.
- **Respuesta:** `200 { accessToken, accessTokenExpiresAt }` (epoch ms) con `Cache-Control: no-store`. `400` body inválido o sesión
  de proveedor `local`; `401` clave M2M ausente/inválida, sesión sin refresh token o refresh rechazado por el IdP (mensaje genérico;
  la sesión se destruye); `404` sesión inexistente o expirada. Sin rate limit por IP (como todo `/internal/*`).

```bash
curl -s -X POST "$AUTH/internal/session/refresh" -H "X-Api-Key: $API_KEY" \
  -H "Content-Type: application/json" -d '{"sid":"<KNX_SID>"}'
```

```json
{ "accessToken": "eyJhbGciOi...", "accessTokenExpiresAt": 1797000000000 }
```

---

## Auditoría de datos (montada por `@konnectere/bff-kit`)

Se montan solo con `DATA_AUDIT_ENABLED=true`. Son M2M (`@Public()` + `ServiceAuthGuard`, header `X-Api-Key`; sin CSRF ni sesión) y los consume admin-bff, que los usa para verificar la integridad de esta fuente. No están en el conteo de 39. Errores: `401` (clave ausente o inválida), `400` (parámetro inválido).

| Método y ruta                                                     | Descripción                                                                                                                                                                                                                         |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/auth/v1/internal/data-audit`                            | Cambios de `data_audit_log`, más recientes primero. Query: `table`, `recordId`, `actor`, `traceId`, `from`, `to`, `before` (seq, para paginar hacia atrás), `limit` (máx. 500). Responde `{ items: DataChange[], nextBefore? }`.    |
| `GET /api/auth/v1/internal/data-audit/records/:table/:id/history` | Historial de un registro con el diff campo a campo de cada versión (`{ source, table, recordId, versions }`).                                                                                                                       |
| `POST /api/auth/v1/internal/data-audit/verify`                    | Body opcional `{ table, recordId, fromSeq }` (`table` y `recordId` van juntos). Sin ellos verifica la cadena global, las cadenas por registro y las filas vivas. Responde `{ source, scope, ok, checked, failure?, brokenAtSeq? }`. |

Los valores de `password_hash` nunca aparecen (redactados). Ejemplo:

```bash
curl -s -H "X-Api-Key: $KEY" "http://localhost:3001/api/auth/v1/internal/data-audit?table=user&limit=2"
```

---

## Documentación interactiva

`GET /api/auth/v1/docs` (Swagger UI) existe sólo si `SWAGGER_ENABLED=true`. Por defecto está **habilitado fuera de producción** y **deshabilitado en producción**. No es un endpoint de negocio, por eso no está en el conteo de 39.
