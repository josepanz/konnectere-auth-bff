# Guía técnica de konnectere-auth-bff

BFF de autenticación del ecosistema Konnectere: login OIDC (Authorization Code + PKCE) y local, sesión por cookie
httpOnly (Redis o JWE), permisos por claims, base de datos o endpoint, y API interna M2M para administrar usuarios,
roles y permisos.

Base de la API: `/api/auth/v1`. Puerto local: `3001`.

## Índice

| Documento                                  | Contenido                                                                                                                                                                                                                     |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [endpoints.md](./endpoints.md)             | Los 39 endpoints (más los 3 de auditoría de datos): método y ruta, autenticación, permisos, headers, body/query, respuestas, errores y ejemplos curl.                                                                         |
| [configuracion.md](./configuracion.md)     | Cada variable de entorno (tipo, default, requerida, descripción y ejemplo), proveedores OIDC y local, fuentes de permisos, puntos de extensión, **auditoría** (variables, eventos y tablas) y **guardian como IdP opcional**. |
| [implementacion.md](./implementacion.md)   | Levantar en local (Docker y pnpm), migraciones (ADR 0013), despliegue con kustomize, integración M2M y cómo agregar un endpoint.                                                                                              |
| [diagramas.md](./diagramas.md)             | Secuencia de login OIDC y sesión, llamada M2M y modelo de datos (ER desde Prisma).                                                                                                                                            |
| [un-solo-proceso.md](./un-solo-proceso.md) | `createApp` / `AppModule` / `loadConfig` exportados (`./app`) para alojar este BFF junto a otros en un mismo proceso (free-tier), y riesgos de convivencia.                                                                   |
| [troubleshooting.md](./troubleshooting.md) | Errores reales de arranque, login, sesión, reset, M2M, base y despliegue, más las inconsistencias detectadas.                                                                                                                 |

## Lectura rápida

- Integrar una app web: `GET /providers`, luego `GET /login/:providerId?returnTo=` (OIDC) o `POST /login/local`, y `GET /session`.
- Escrituras de sesión: enviar `X-CSRF-Token` con el valor de la cookie `knx_csrf`.
- Otro BFF: `X-Api-Key` contra `/internal/*` (ver [implementacion.md](./implementacion.md#5-integrarse-con-otro-bff-por-m2m)).

## Fuentes

- Código: `src/auth`, `src/admin`, `src/config`, `src/providers`, `src/permissions`, `prisma/schema.prisma`.
- Decisiones: `konnectere-platform/docs/adr` (0004 sesión, 0005 permisos, 0009 auth agnóstico de proveedor, 0013 migraciones).
- Contrato resumido ya existente: [`../../README.md`](../../README.md).
