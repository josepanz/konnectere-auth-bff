<!-- konnectere:keep -->

# Reglas específicas del auth-bff

- Contrato público: `GET /providers`, `GET /login/:providerId`, `GET /callback/:providerId`, `POST /login/local`,
  `POST /password/forgot`, `POST /password/reset`, `GET /session`, `POST /refresh`,
  `POST /session/permissions/refresh`, `POST /logout`, `GET /me/login-events`, `GET /health`, `GET /health/ready`.
  Cambiar su forma es un cambio mayor: coordinar con `konnectere-auth-web` y el shell.
- `Session` y `StoredSession` vienen de contracts/bff-kit; los campos propios van en `AuthSession`.
- Todo cambio de proveedor/permisos necesita tests unitarios y un caso e2e en ambas estrategias de sesión.
- Antes de commitear: `pnpm lint && pnpm typecheck && pnpm test && pnpm build` y `node scripts/check-forbidden.mjs`.
