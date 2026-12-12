# Arquitectura de konnectere-auth-bff

## Responsabilidad

Autenticar usuarios contra uno o varios proveedores, resolver sus permisos y **escribir** la sesión que el resto de los
BFFs lee con `@konnectere/bff-kit`. No contiene lógica de negocio de ningún módulo.

## Componentes

```mermaid
flowchart LR
  subgraph HTTP
    C[AuthController] --> S[AuthService]
    M[MeController] --> R[(AuthRepository)]
    H[HealthController]
  end
  S --> PR[ProviderRegistry]
  PR --> O[OidcProvider<br/>openid-client]
  PR --> L[LocalProvider<br/>argon2id]
  S --> ID[IdentityService]
  S --> PS[PermissionsService]
  PS -->|claims| O
  PS -->|database| R
  PS -->|endpoint| X[(HTTP externo)]
  S --> SS[SessionStore<br/>bff-kit]
  SS --> RS[(Redis)]
  SS --> JW[JWE en cookie]
  S --> EV[LoginEventsService]
  ID --> R
  L --> R
  EV --> R
  R --> PG[(Postgres)]
```

- **Controllers**: validan entrada (zod), manejan cookies y redirecciones. Sin lógica de negocio.
- **AuthService**: orquesta login OIDC/local, refresh, deslizado del vencimiento, logout y auditoría.
- **Providers**: patrón provider/registry. `OidcProvider` es genérico (claims configurables); `LocalProvider` implementa
  usuarios propios (política, lockout, reset). El acceso a openid-client queda detrás de `OidcPort` para poder
  mockearlo.
- **PermissionsService**: resuelve por proveedor una lista ordenada de fuentes (`claims`, `database`, `endpoint`) y las
  une. El resultado por fuente se guarda en la sesión (`permissionParts`) para poder recargar sólo lo vencido.
- **IdentityService**: `user` + `user_identity (provider, subject)`; vincula por email verificado si el proveedor lo permite.
- **SessionStore** (bff-kit): `redis` o `jwt`, misma interfaz (`get/create/touch/destroy/rotate`).
- **AuthRepository**: puerto de persistencia; `PrismaAuthRepository` en runtime, memoria en tests.

## Decisiones

| Decisión                                                                                  | Motivo                                                                                                                |
| ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Estado del flujo OIDC en una cookie sellada (`knx_login`, JWE) y no en el store de sesión | Funciona igual con `redis` y `jwt`, no requiere Redis para el login y liga el callback al navegador (anti login-CSRF) |
| `Session.userId` es el id interno del usuario, no el `sub` del IdP                        | Un mismo usuario puede entrar por varios proveedores                                                                  |
| Tokens del IdP dentro de `StoredSession.tokens`                                           | Contrato de bff-kit; en login local van vacíos                                                                        |
| `/session` refresca y desliza                                                             | El front hace polling a `/session`; los BFFs de dominio sólo leen y no deslizan                                       |
| Refresh de tokens deduplicado por sid dentro del proceso                                  | Evita doble canje con refresh tokens rotatorios; con varias réplicas y `jwt` puede haber carreras puntuales           |
| `login_event` con uuidv7 y trigger append-only                                            | Orden temporal sin índice extra para el cursor; auditoría inmutable                                                   |
| Escritura de eventos no bloqueante                                                        | Una caída de la base de auditoría no debe impedir el login                                                            |
| Rate limit en memoria                                                                     | Simple y sin dependencias; para límites globales usar el ingress                                                      |

## Sesión

`expiresAt = min(ahora + SESSION_IDLE_TTL, createdAt + SESSION_ABSOLUTE_TTL)`. Con `redis` el TTL de la clave sigue a
`expiresAt`; con `jwt` cada escritura emite un JWE nuevo que el controller vuelve a setear como `knx_sid`.

## Datos

Postgres (`konnectere_auth`): `user`, `user_identity`, `role`, `permission`, `role_permission`, `user_role`,
`password_reset_token`, `login_event`. Migración inicial única en `prisma/migrations`. Redis (sólo estrategia `redis`):
claves `knx:sess:<sid>` compartidas con los demás BFFs.

## Despliegue

Imagen multi-stage (`Dockerfile`), non-root, healthcheck en `/api/auth/v1/health`. En k8s un initContainer ejecuta
`prisma migrate deploy`; readiness usa `/health/ready`. Secretos (DB, Redis/claves JWT, secretos de clientes OIDC) por
`Secret`; el resto por `ConfigMap`.
