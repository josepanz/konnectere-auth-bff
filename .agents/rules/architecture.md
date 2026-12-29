<!-- konnectere:keep -->

# Arquitectura (konnectere-auth-bff)

- Polyrepo: este repo consume `@konnectere/bff-kit` y `@konnectere/contracts` (alias de `@konnectere/konnectere-*`).
- Este BFF es el **único que escribe** la sesión; los BFFs de dominio sólo la leen con `SessionGuard`.
- Rutas bajo `/api/auth/v1`. Errores `application/problem+json`. Correlación con `X-Request-Id`.
- Agnóstico de proveedor (ADR 0009 del platform): proveedores como estrategias (`src/providers`), registrados por
  config (`AUTH_PROVIDERS`). Tipos: `oidc` genérico y `local`. Un proveedor nuevo implementa `AuthProvider` y su
  `ProviderFactory`.
- Permisos por proveedor (`src/permissions`): fuentes `claims`, `database`, `endpoint` (lista ordenada).
  Formato `<modulo>:<recurso>.<accion>`; `platform:admin` es superpermiso.
- Sesión por estrategia de bff-kit (`SESSION_STRATEGY=redis|jwt`); `AuthService` sólo usa la interfaz `SessionStore`.
- Persistencia detrás del puerto `AuthRepository` (Prisma en runtime, memoria en tests).
- Capas: controllers -> `AuthService` -> (providers, permissions, identities, session store, events). Los controllers
  no contienen lógica de negocio.
- Toda respuesta lleva `X-Service-Version` (versión del `package.json`): se agrega con `serviceVersionMiddleware`
  de `@konnectere/bff-kit` en `configureApp`. No reimplementar a mano.
