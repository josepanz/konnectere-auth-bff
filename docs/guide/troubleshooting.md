# Troubleshooting de konnectere-auth-bff

Errores reales, con la causa tomada del código. Los mensajes van exactamente como salen del proceso o de la API.

## A. El proceso no arranca

| Mensaje | Causa | Solución |
|---|---|---|
| `Configuración inválida: LOGIN_STATE_SECRET: mínimo 32 caracteres (32 bytes en base64)` | Secreto del flujo OIDC demasiado corto. | Generar 32 bytes aleatorios en base64 y cargarlos en `LOGIN_STATE_SECRET`. |
| `SESSION_STRATEGY=redis requiere REDIS_URL` | Sesiones en Redis sin URL. | Definir `REDIS_URL`, o usar `SESSION_STRATEGY=jwt`. |
| `SESSION_STRATEGY=jwt requiere SESSION_JWT_KEYS` | Modo JWT sin claves. | `SESSION_JWT_KEYS=kid:secreto32bytesBase64`. |
| `SESSION_JWT_KEYS debe tener el formato kid:secret[,kid:secret]` | Falta el `kid` o los dos puntos. | Formato `k1:<secreto>`. |
| `COOKIE_SECURE no puede ser false en producción` | `NODE_ENV=production` con cookies no seguras. | Quitar `COOKIE_SECURE=false`. Si se prueba en http, usar `NODE_ENV=development`. |
| `Falta AUTH_KEYCLOAK_CLIENT_ID` (o `AUTH_<ID>_...`) | Falta una clave obligatoria del proveedor OIDC. | Completar el bloque `AUTH_<ID>_*` (ver `configuracion.md`, sección 6). |
| `AUTH_X_ISSUER debe ser https en producción` | Issuer `http://` o `ALLOW_INSECURE=true` en producción. | Usar el issuer `https`. `ALLOW_INSECURE` sólo en desarrollo. |
| `Falta AUTH_X_PERMISSIONS_CLAIM_PATH (la fuente claims lo requiere)` | `PERMISSIONS_SOURCE` incluye `claims` sin ruta. | Definir la ruta del claim o usar `PERMISSIONS_SOURCE=database`. |
| `PERMISSIONS_SOURCE: la fuente claims no aplica al proveedor local` | Proveedor `local` con `claims`. | Usar `database` o `endpoint` en proveedores locales. |
| `PERMISSIONS_SOURCE incluye endpoint pero falta ENDPOINT_URL` | Fuente `endpoint` sin URL. | Definir `AUTH_<ID>_ENDPOINT_URL`. |
| `ENDPOINT_AUTH distinto de none sólo aplica a proveedores oidc` | `ENDPOINT_AUTH` en proveedor local. | Dejar `none` en proveedores locales. |
| `Proveedor duplicado: keycloak` | El mismo id aparece dos veces en `AUTH_PROVIDERS`. | Quitar el duplicado. |
| `SERVICE_API_KEYS debe tener el formato id:sha256hex[,id:sha256hex]` | El valor no es un SHA-256 hex de 64 caracteres. | Guardar el **hash**, no la clave en claro (ver `implementacion.md`, sección 5). |
| `Error: Cannot find module .../dist/main.js` | Se ejecutó `pnpm start` sin compilar. | `pnpm build` antes de `pnpm start`, o usar `pnpm dev`. |

## B. Errores de login y sesión

| Síntoma / respuesta | Causa probable | Qué revisar |
|---|---|---|
| `GET /login/keycloak` → `400 returnTo no permitido` | El `returnTo` apunta a un origen fuera de `ALLOWED_RETURN_ORIGINS`, o contiene `//`, `\` o caracteres de control. | Agregar el origen del shell a `ALLOWED_RETURN_ORIGINS` o usar una ruta relativa (`/crm/contacts`). |
| `GET /login/x` → `404 Proveedor no encontrado` | El id no está en `AUTH_PROVIDERS`, o es de tipo `local` (sólo OIDC inicia por redirect). | Revisar `AUTH_PROVIDERS` y `AUTH_<ID>_TYPE`. Consultar `GET /providers`. |
| `GET /callback/x` → `401 Estado de login inválido o expirado` | La cookie `knx_login` no llega: venció (10 min), el usuario abrió dos logins, o el navegador descartó la cookie (`Secure` sobre http, `Path` distinto). | Repetir el login. En local, usar `COOKIE_SECURE=false` **sólo** con `NODE_ENV=development`. Verificar que el dominio de `PUBLIC_API_URL` coincida con el del redirect. |
| `callback` → `401 El proveedor rechazó el login (access_denied)` | El IdP devolvió `error`. | Revisar la configuración del cliente en el IdP y los scopes. |
| `callback` → `401 No se pudo completar el login` | Falló el intercambio del `code`: `redirect_uri` distinto del registrado en el IdP, `client_secret` incorrecto, reloj desincronizado (id_token), o discovery no accesible. | El detalle queda en el log como `Callback <id> falló: <motivo>` (nivel warn). `REDIRECT_URI` debe coincidir exactamente con el del IdP. |
| `callback` → `401 No se pudieron resolver los permisos` | La fuente de permisos falló (claims ausentes, endpoint caído con `ENDPOINT_ON_FAILURE=fail_login`). | Decodificar el id_token y comprobar `PERMISSIONS_CLAIM_PATH`. Revisar el endpoint de permisos. |
| `callback` / `login/local` → `403 Usuario deshabilitado` | La cuenta está `DISABLED`. | Habilitarla con `POST /internal/users/:id/enable`. |
| `POST /login/local` → `401 Credenciales inválidas` | Contraseña incorrecta, usuario inexistente, **o cuenta bloqueada**. El mensaje es genérico a propósito. | Mirar `LOGIN_FAILED` en `GET /internal/login-events`. Si está bloqueada (`MAX_FAILED_ATTEMPTS` alcanzado), `POST /internal/users/:id/unlock`. |
| `POST /login/local` → `404 Proveedor local no encontrado` | No hay proveedor `local` habilitado en `AUTH_PROVIDERS`. | Agregar `local` a `AUTH_PROVIDERS` y definir `AUTH_LOCAL_TYPE=local`. |
| `GET /session` → `401 Sesión requerida` | No llega la cookie `knx_sid`. Causas: sin login, cookie de otro dominio, o frontend y API en orígenes distintos sin proxy. | Usar proxy del mismo origen (ingress o Vite) y `credentials: 'include'` si hay CORS. |
| `GET /session` → `401 Sesión inválida o expirada` | Venció la inactividad (`SESSION_IDLE_TTL_SECONDS`) o la absoluta (`SESSION_ABSOLUTE_TTL_SECONDS`), o la sesión fue revocada. | Volver a iniciar sesión. |
| `GET /session` vuelve `401` tras un refresh | El IdP rechazó el refresh token: la sesión se destruye y queda `REFRESH_FAILED` en `login_event`. | Revisar el tiempo de vida del refresh token en el IdP y que el scope incluya `offline_access`. |
| `POST /refresh` → `400 La sesión no tiene refresh token (sólo aplica a OIDC)` | Sesión local, o OIDC sin refresh token. | Es el comportamiento esperado. Para OIDC, pedir `offline_access`. |
| `POST /logout` o `/refresh` → `403 Token CSRF inválido` | Falta el header `X-CSRF-Token`, o no coincide con la cookie `knx_csrf`. | Enviar `X-CSRF-Token` con el valor de la cookie `knx_csrf` (legible por JS). |
| Cambié roles o permisos pero el usuario no los ve | Los permisos viven en la sesión. La fuente `database` **no** se recarga en cada `/session`. | Forzar `POST /session/permissions/refresh` o volver a iniciar sesión. Con `endpoint`, se recargan al vencer `ENDPOINT_TTL_SECONDS`. |
| `POST /session/permissions/refresh` no cambia nada | Los permisos vienen sólo de `claims`, que sólo cambian con un nuevo token. | Revisar `PERMISSIONS_SOURCE`. Para cambios inmediatos usar `database` o `endpoint`. |
| `429 Too Many Requests` en login | Se superó `RATE_LIMIT_AUTH_MAX` (20/min por IP por defecto). Con proxy y sin `TRUST_PROXY=true`, todos los clientes comparten la IP del proxy. | Activar `TRUST_PROXY=true` detrás de ingress. Ajustar `RATE_LIMIT_AUTH_MAX` si hace falta. |
| Cookie demasiado grande en modo `jwt` | La sesión JWE supera `SESSION_JWT_MAX_BYTES`. | Reducir permisos o usar `redis`. Subir `SESSION_JWT_MAX_BYTES` si el navegador lo permite (límite típico de 4 KB por cookie). |

## C. Reset de contraseña e invitaciones

| Síntoma | Causa | Solución |
|---|---|---|
| El usuario no recibe el correo de reset | **No hay proveedor de correo.** La única implementación de `Notifier` es `LogNotifier`, que no envía nada. | Implementar un `Notifier` real y registrarlo en `src/app.module.ts`. Mientras tanto, en desarrollo el enlace aparece en el log como `[DEV] reset de contraseña para ...`. |
| En producción aparece `Reset solicitado para el usuario ... pero no hay Notifier configurado: no se envió nada` | Igual que el punto anterior. | Igual que el punto anterior. |
| `invitation.sent: true` pero el invitado no recibe nada | `sent` sólo indica que el usuario tiene email; **no confirma el envío** (ver "Inconsistencias"). | Verificar el log de `Notifier` y el proveedor de correo. |
| `POST /password/reset` → `401 Token inválido o expirado` | Token ya usado, vencido (`RESET_TOKEN_TTL_MINUTES`) o copiado mal. Los tokens se guardan sólo como SHA-256. | Pedir un nuevo token con `/password/forgot` o `force-reset`. Cuidado con URL-encoding del `token` en la plantilla. |
| `POST /password/reset` → `422 Contraseña inválida: ...` | No cumple la política (`PASSWORD_MIN_LENGTH`, mayúsculas/minúsculas, dígito, símbolo, máximo 128). | Ajustar la clave. El token **no** se consume si la política falla. |
| `POST /internal/users/:id/force-reset` → `422 El usuario no tiene email` | Sin email no hay destino para el enlace. | Asignar email con `PATCH /internal/users/:id`. |

## D. API interna M2M

| Respuesta | Causa | Solución |
|---|---|---|
| `401 API key requerida` | Falta `X-Api-Key`. | Enviar el header. |
| `401 API key inválida` | La clave no coincide con ningún hash de `SERVICE_API_KEYS`. Causa típica: el hash se calculó con `echo` (agrega `\n`). | Calcular con `printf '%s' "$KEY" \| sha256sum`. Verificar el id y que el hash tenga 64 caracteres. |
| `401` en todos los `/internal/*` | `SERVICE_API_KEYS` vacío. | Definir al menos un `id:hash`. |
| `409 La estrategia de sesión jwt no permite revocar sesiones del lado servidor` | `POST .../sessions/revoke` o `disable` con `SESSION_STRATEGY=jwt`. | Usar `redis` si se necesita revocación inmediata. Con `jwt`, `sessionsRevoked` vale `null` y la sesión vive hasta vencer. |
| `409 Ya existe un usuario con ese email` | Email duplicado. | Buscar primero con `GET /internal/users?q=`. |
| `422 referencia inexistente` al asignar roles o permisos | El id de rol o permiso no existe. | Consultar `GET /internal/roles` y `GET /internal/permissions`. |
| `400 sin cambios` en PATCH | Body vacío. | Enviar al menos un campo. |
| `400 formato inválido: debe ser modulo:recurso.accion o platform:admin` | Nombre de permiso fuera de formato. | Usar `crm:contacts.read` o `platform:admin`. |
| Escaneo lento en `sessions/revoke` | Revocar recorre todo `knx:sess:*` con `SCAN`. | Esperado con muchas sesiones; programar el uso fuera de horas pico. |

## E. Base de datos y migraciones

| Síntoma | Causa | Solución |
|---|---|---|
| `Environment variable not found` o `P1001 Can't reach database server` al migrar | `DATABASE_URL` mal formada o Postgres inaccesible. | Verificar host, puerto y credenciales. En Docker, `host.docker.internal`. |
| `prisma migrate deploy` falla con checksum o drift | La migración cambió después de aplicarse. | No editar migraciones ya aplicadas. Corregir el registro en `_prisma_migrations` en lugar de resetear. No usar `reset` en bases compartidas. |
| La migración se cuelga o falla con un pooler | Un pooler en modo transacción (PgBouncer, pooler del proveedor) no soporta DDL/advisory locks de Prisma. | Migrar con la conexión **directa** (puerto 5432 sin pooler) y dejar el pooler sólo para la app. |
| `login_event` no permite `UPDATE` ni `DELETE` | Es el trigger `login_event_no_update_delete`, por diseño (auditoría append-only). | No es un error de la app. Para retención, hacer purga controlada por migración o job de DBA. |
| `uuidv7()` no existe | Postgres anterior a 18. | Usar Postgres 18 (el schema lo declara). |
| `pnpm db:seed` → `El seed no corre en producción` | `NODE_ENV=production`. | Es intencional. Sembrar sólo en desarrollo. |

## F. Despliegue y contenedores

| Síntoma | Causa | Solución |
|---|---|---|
| `pnpm install` → 401/403 sobre `@josepanz/*` | Falta token de GitHub Packages con `read:packages`. | `env "npm_config_//npm.pkg.github.com/:_authToken=$(gh auth token)" pnpm install`. |
| `docker compose up` → `host.docker.internal` no resuelve (Linux) | Docker en Linux no define el alias. | Agregar `extra_hosts: ["host.docker.internal:host-gateway"]`. |
| Job de migración en `Error` | La migración falló: el Deployment **no** se actualiza (por diseño, ADR 0013). | Ver logs del pod del Job (`kubectl logs job/konnectere-auth-bff-migrate`). Corregir y redeployar. |
| `Readiness` en `503` con `oidc:keycloak` | El discovery del issuer no responde. | Revisar `ISSUER` y la conectividad de egreso (NetworkPolicy). |
| `Readiness` en `503` con `redis` | Redis no responde o `REDIS_URL` apunta mal. | Verificar la URL y la NetworkPolicy de egreso. |
| `/health/ready` en `503` con `postgres` | Base no accesible o pool agotado. | Revisar `DATABASE_URL`, el Secret y la NetworkPolicy de egreso al 5432. |
| El Dockerfile healthcheck falla | `MODULE_ID` distinto de `auth`. | Mantener `MODULE_ID=auth` o ajustar el healthcheck. |

## Inconsistencias y bugs detectados (no corregidos)

1. **Notifier sin proveedor real (crítico para operación).** El único `Notifier` es `LogNotifier`. El reset de contraseña, la invitación y el `force-reset` no llegan a ningún usuario fuera de desarrollo, y los endpoints responden igual (202/200), sin error visible.
2. **`invitation.sent` y el flag equivalente son engañosos.** `sendResetLink` devuelve `sent: Boolean(email)`: informa `true` aunque el envío no haya ocurrido. Debería reflejar el resultado real del `Notifier`.
3. **Permisos de base no se recargan automáticamente.** Un cambio de rol no aplica a sesiones vivas hasta `POST /session/permissions/refresh` o nuevo login. Es un comportamiento de diseño; conviene recordarlo en los runbooks de administración de roles.
4. **Revocación por escaneo.** `SessionRevoker.revokeUser` recorre todas las claves `knx:sess:*` con `SCAN` y hace `GET` de cada una. Costo O(N) sobre el total de sesiones, sin índice por usuario.
5. **Sin validación de notifier en producción.** Igual que el bug 1, el arranque no falla aunque falte un `Notifier` real: la configuración no lo exige.
