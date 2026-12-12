<!-- konnectere:keep -->

# Seguridad

- Nunca commitear secretos ni hosts reales. `.env.template` sólo con valores de desarrollo falsos.
- Tokens del IdP sólo en el store de sesión (Redis o dentro del JWE); jamás en respuestas, logs ni cookies legibles.
- pino redacta cookies, `authorization`, `x-csrf-token` y campos `password|token|*Token`. No loguear cuerpos.
- `returnTo` siempre por `resolveReturnTo` (allowlist). Redirecciones sólo a URLs ya validadas.
- Login/callback/password con throttling estricto; respuestas de login local genéricas (sin enumeración).
- El token de reset se guarda hasheado (SHA-256) y es de un solo uso; el enlace sólo se imprime en dev (`LogNotifier`).
- `login_event` es append-only (trigger); no agregar UPDATE/DELETE.
- Validar toda entrada con zod en el borde. Sin SQL crudo.
- Docker: secretos de build sólo con `--mount=type=secret`, nunca ARG/ENV.
