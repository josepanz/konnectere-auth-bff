<!-- konnectere:keep -->

# Stack

TypeScript 7 (tsc nativo; ESLint usa TS 6 side-by-side, ver ADR 0008 del platform), ESLint 10, Vitest 5 con SWC
(metadatos de decoradores), Zod 4, NestJS 12 (Express), Prisma 7 + `@prisma/adapter-pg` sobre PostgreSQL 18,
ioredis (vía bff-kit), `openid-client` 6, `jose` (JWE), `argon2`, pino, helmet, throttler, terminus, swagger.
Gestor: pnpm 12. Runtime: Node 24. Docker multi-stage; k8s con kustomize.
