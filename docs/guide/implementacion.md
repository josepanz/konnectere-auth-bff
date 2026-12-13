# Implementación de konnectere-auth-bff

Guía paso a paso: levantar en local, migrar, desplegar en Kubernetes, integrar otro BFF por M2M y agregar un endpoint.

Referencias: [ADR 0013 (migraciones como Job e imagen mínima)](https://github.com/josepanz/konnectere-platform/blob/develop/docs/adr/0013-migraciones-como-job-e-imagen-minima.md),
[ADR 0004 (sesión Redis, cookie, CSRF)](https://github.com/josepanz/konnectere-platform/blob/develop/docs/adr/0004-sesion-redis-cookie-csrf.md),
[ADR 0009 (auth agnóstico de proveedor)](https://github.com/josepanz/konnectere-platform/blob/develop/docs/adr/0009-auth-agnostico-de-proveedor.md).

---

## 1. Requisitos

| Herramienta       | Versión                            | Para qué                                                                     |
| ----------------- | ---------------------------------- | ---------------------------------------------------------------------------- |
| Node.js           | `>= 24` (`.nvmrc` = 24)            | Runtime.                                                                     |
| pnpm              | `12.29.0` (campo `packageManager`) | **Único gestor de paquetes** del proyecto.                                   |
| Docker Desktop    | reciente                           | Stack local y build de imagen (opcional para `pnpm dev`).                    |
| GitHub CLI (`gh`) | autenticado                        | Token con `read:packages` para los paquetes `@josepanz/*` (GitHub Packages). |

El token nunca se escribe en el repo ni en la imagen. Se pasa por variable de entorno en el comando.

---

## 2. Levantar en local

### 2.1 Stack de infraestructura (Postgres, Redis, Keycloak de dev)

Desde el repo hermano de plataforma:

```bash
cd ../konnectere-platform/compose
docker compose --profile infra --profile idp up -d
```

Esto levanta Postgres (servicio local), Redis y el IdP de desarrollo que usa el `.env.template`.

### 2.2 Dependencias y configuración

```bash
cd konnectere-auth-bff
env "npm_config_//npm.pkg.github.com/:_authToken=$(gh auth token)" pnpm install
cp .env.template .env        # valores de desarrollo; .env está en .gitignore
```

Editar `.env`:

- `DATABASE_URL` apuntando a una base `konnectere_auth` del Postgres local.
- `LOGIN_STATE_SECRET` con 32 bytes en base64 (el de la plantilla es sólo para dev).
- `SERVICE_API_KEYS` con el hash del consumidor de desarrollo (ver sección 5).

> Si `pnpm install` pide credenciales, es el token de GitHub Packages: revisar `gh auth status`. Alternativa: `~/.npmrc` del usuario con `//npm.pkg.github.com/:_authToken=<TOKEN>`.

### 2.3 Migrar y sembrar

```bash
pnpm db:migrate        # prisma migrate deploy (idempotente)
pnpm db:seed           # opcional: usuario admin de desarrollo (SEED_ADMIN_EMAIL / SEED_ADMIN_PASSWORD)
```

`db:seed` se niega con `NODE_ENV=production`.

### 2.4 Ejecutar

Con recarga (recomendado para desarrollar):

```bash
pnpm dev               # tsc --watch + node --watch dist/main.js
```

O en modo compilado:

```bash
pnpm build && pnpm start
```

Verificación:

```bash
curl -s http://localhost:3001/api/auth/v1/health
curl -s http://localhost:3001/api/auth/v1/health/ready
curl -s http://localhost:3001/api/auth/v1/providers
```

Swagger (con `SWAGGER_ENABLED=true`): `http://localhost:3001/api/auth/v1/docs`.

### 2.5 Todo en contenedor (sólo este BFF)

```bash
NPM_TOKEN=$(gh auth token) docker compose up --build
```

El `docker-compose.yml` construye el target `migrate`, corre la migración y luego levanta `auth-bff` (puerto del host `3001`, contenedor `3000`). Requiere `host.docker.internal` (en Linux, agregar `extra_hosts`).

### 2.6 Pruebas

```bash
pnpm lint
pnpm typecheck
pnpm test              # unit + integration + e2e + cobertura
pnpm exec vitest run --project e2e test/e2e/internal.e2e.test.ts   # un archivo e2e
```

`pretest` ejecuta `prisma generate`. Los tests e2e usan fakes en memoria (`test/support/fakes.ts`); los de integración necesitan Postgres.

---

### 2.7 Eventos de seguridad hacia content

Con `NOTIFIER=content` (y `CONTENT_SECURITY_EVENTS` sin apagar), auth-bff usa el mismo cliente M2M del notifier para: (1) **dispositivo nuevo**: tras un login exitoso (local u OIDC) llama a `POST /internal/security/device-seen` sin esperar la respuesta; la huella es `sha256(id de dispositivo | navegador | SO)`, donde el id viene de la cookie `knx_did` (httpOnly, 400 días, se crea en el primer login) y la IP viaja enmascarada (`a.b.c.0`); (2) **cambio de contraseña**: en `POST /password/reset` dispara `security.password-changed` por `POST /internal/notify-user/event` (con clave de idempotencia única por cambio); (3) **jerarquía** (opcional): con `<PROVIDER>_TENANT_CLAIM_PATH`/`GROUP`/`UNIT` informa `PUT /internal/users/attributes` en cada login OIDC. Una falla de content se registra y nunca afecta al login. Los permisos `content:broadcasts|announcements|events.read|write` se siembran en el rol `content-manager` (seed de desarrollo) y en el realm de Keycloak del compose.

## 3. Migraciones (ADR 0013)

Reglas del ADR que aplican aquí:

1. **La app no migra al arrancar.** El target `runtime` no contiene la CLI de Prisma.
2. Las migraciones salen del target **`migrate`** de la misma imagen Dockerfile: Node + tini + la CLI de Prisma, `prisma/` y `prisma.config.ts`. Su `CMD` es `prisma migrate deploy`. Se publica como `ghcr.io/josepanz/konnectere-auth-bff-migrate` con los mismos tags que la app.
3. En Kubernetes la migración es un **Job** (`k8s/components/migrate/job-migrate.yaml`), incluido por cada overlay. No es un `initContainer`.
4. El pipeline de despliegue **borra el Job anterior** (su `spec.template` es inmutable), aplica sólo el Job, **espera a que termine** y recién después aplica el resto. Si el Job falla, falla el despliegue y el Deployment no se toca.
5. **Expandir/contraer**: durante el rollout conviven pods viejos con el esquema nuevo. Una migración debe ser compatible con la versión anterior de la app. Eliminar columnas o tablas en un paso posterior.
6. Crear migraciones nuevas sólo en local con `pnpm db:migrate:dev` (`prisma migrate dev`). No resetear bases compartidas: ante drift de checksum, corregir el registro en `_prisma_migrations` en lugar de resetear.

Compose también lo respeta: el servicio `auth-bff-migrate` corre antes de `auth-bff` (`service_completed_successfully`).

---

## 4. Desplegar en Kubernetes con kustomize

### 4.1 Estructura

```
k8s/
  base/                  Deployment, Service, HPA, PDB, NetworkPolicy, ConfigMap, ServiceAccount, secret.example.yaml
  components/migrate/    Job de migración + NetworkPolicy del Job (sólo DNS y 5432)
  overlays/develop|qa|production/   resources: ../../base ; components: ../../components/migrate
```

### 4.2 Secret (fuera del repo)

El Job y el Deployment leen `konnectere-auth-bff-secrets`. Crear el Secret a partir de las claves de `k8s/base/secret.example.yaml`: `DATABASE_URL`, `REDIS_URL`, `LOGIN_STATE_SECRET`, `SERVICE_API_KEYS`, y las variables `AUTH_<ID>_*` de cada proveedor (incluido `CLIENT_SECRET`). **No commitear valores.** Los secrets los carga el responsable del entorno.

### 4.3 Render y revisión

```bash
kubectl kustomize k8s/overlays/develop > "$(mktemp)"   # render a un archivo temporal, no versionado
```

En Git Bash, para revisar rutas `rama:archivo` usar `MSYS_NO_PATHCONV=1`.

### 4.4 Orden de despliegue (manual, equivalente al pipeline)

1. Borrar el Job anterior: `kubectl delete job konnectere-auth-bff-migrate --ignore-not-found`.
2. Aplicar **sólo** el documento `Job` del render y esperar: `kubectl wait --for=condition=complete job/konnectere-auth-bff-migrate --timeout=300s`. Si falla, detenerse.
3. Aplicar el overlay completo: `kubectl apply -k k8s/overlays/develop`.
4. Esperar el rollout: `kubectl rollout status deployment/konnectere-auth-bff`.

`kubectl apply -k` aplica el Job y el Deployment a la vez, por eso el orden lo garantiza el pipeline (`deploy.yml`), no el comando suelto.

La imagen se fija por el nombre completo `ghcr.io/josepanz/konnectere-auth-bff` (corrección del ADR 0013).

### 4.5 Recursos y seguridad

Los Deployments declaran límites de recursos, `securityContext` restrictivo y HPA (ver `k8s/base/hpa.yaml`). La NetworkPolicy del base restringe el tráfico entrante; cualquier consumidor M2M debe estar permitido ahí.

---

## 5. Integrarse con otro BFF por M2M

El tráfico BFF → BFF usa **`X-Api-Key`** (`ServiceAuthGuard`). `client_credentials` sólo aparece en llamadas salientes a un IdP o a un endpoint de permisos, no entre BFF.

Ejemplo: `konnectere-admin-bff` consume `/internal/*` de auth.

1. **Elegir un id** de servicio, por ejemplo `admin-bff`.
2. **Generar la clave** y su hash sin dejarla en el historial:
   ```bash
   read -rs KEY && printf '%s' "$KEY" | sha256sum | cut -d' ' -f1 && unset KEY
   ```
3. **Agregar** `admin-bff:<hash>` a `SERVICE_API_KEYS` de auth (separado por coma si hay varios). Hash de 64 caracteres hex obligatorio; si la variable está vacía, la API interna responde 401.
4. **Configurar el consumidor** con la clave en claro (en admin-bff: `AUTH_SERVICE_API_KEY`, mínimo 8 caracteres) y `AUTH_INTERNAL_URL=<origen>/api/auth/v1/internal`.
5. **Probar**:
   ```bash
   curl -s "$AUTH/internal/roles" -H "X-Api-Key: $API_KEY"        # 200
   curl -s -o /dev/null -w '%{http_code}\n' "$AUTH/internal/roles" # 401 sin clave
   ```
6. **Idempotencia** en escrituras que pueden reintentarse: los endpoints de auth son idempotentes por diseño en roles (`PUT`/`DELETE`), pero `POST /internal/users` no. Ante reintentos, consultar antes por email/username.
7. **Red**: verificar que la NetworkPolicy del entorno permita el tráfico desde el namespace/pods del consumidor. No modificar la política desde la guía del servicio.

Cliente de ejemplo (TypeScript, Node 24, sin dependencias):

```ts
export async function listActiveUsers(baseUrl: string, apiKey: string): Promise<unknown> {
  const response = await fetch(`${baseUrl}/internal/users?status=ACTIVE&limit=50`, {
    headers: { 'X-Api-Key': apiKey, Accept: 'application/json' },
    signal: AbortSignal.timeout(3000),
  });
  if (!response.ok) {
    throw new Error(`auth-bff respondió ${response.status}`);
  }
  return response.json();
}
```

---

## 6. Agregar un endpoint nuevo (patrón del repo)

Patrón: **controller** (decoradores y guard) → **DTO** (Zod + `parseOrBadRequest`) → **service** (reglas) → **repository** (abstracto + implementación Prisma + fake de test) → **test e2e** con el harness de `test/e2e/internal.e2e.test.ts`.

El ejemplo que sigue es **ilustrativo**: no existe en el repo. Agrega `POST /api/auth/v1/internal/users/:id/lock`, que bloquea una cuenta durante N minutos. Reglas del repo que aplica: TypeScript estricto sin `any`, identificadores en inglés, textos de API en español, Conventional Commits y lint/typecheck/test en verde.

### 6.1 DTO (`src/admin/admin.dto.ts`)

```ts
export const lockBody = z
  .object({
    minutes: z.coerce.number().int().min(1).max(1440),
    reason: z.string().trim().min(1).max(200).optional(),
  })
  .strict();

export type LockBody = z.infer<typeof lockBody>;
```

### 6.2 Repository abstracto (`src/repository/auth.repository.ts`)

```ts
export abstract class AuthRepository {
  // ...métodos existentes...
  abstract lockUser(userId: string, until: Date): Promise<void>;
}
```

### 6.3 Implementación Prisma (`src/repository/prisma-auth.repository.ts`)

```ts
async lockUser(userId: string, until: Date): Promise<void> {
  await this.prisma.user.update({
    where: { id: userId },
    data: { lockedUntil: until },
  });
}
```

### 6.4 Fake de test (`test/support/fakes.ts`, clase `InMemoryAuthRepository`)

Ajustar al nombre real de la colección interna del fake:

```ts
async lockUser(userId: string, until: Date): Promise<void> {
  const user = this.users.get(userId);
  if (user) user.lockedUntil = until;
}
```

### 6.5 Service (`src/admin/admin.service.ts`)

```ts
async lock(userId: string, minutes: number): Promise<{ lockedUntil: string }> {
  const user = await this.repo.findUserById(userId);
  if (!user) throw new NotFoundException('Usuario no encontrado');
  const until = new Date(Date.now() + minutes * 60_000);
  await this.repo.lockUser(userId, until);
  return { lockedUntil: until.toISOString() };
}
```

### 6.6 Controller (`src/admin/internal-users.controller.ts`)

Agregar a `InternalUsersController`, que ya tiene `ServiceAuthGuard`, `@SkipThrottle()` y `@ApiSecurity('api-key')`:

```ts
@Post('users/:id/lock')
@HttpCode(200)
@ApiOperation({ summary: 'Bloquea la cuenta durante N minutos (no revoca sesiones)' })
lock(@Param('id') id: string, @Body() body: unknown) {
  return this.service.lock(
    parseOrBadRequest(idParam, id),
    parseOrBadRequest(lockBody, body).minutes,
  );
}
```

Importar `lockBody` desde `./admin.dto.js`. Respuesta esperada: `200 { "lockedUntil": "2026-12-12T16:00:00.000Z" }`; `404` si no existe; `400` si `minutes` está fuera de rango; `401` sin `X-Api-Key`.

### 6.7 Test e2e (`test/e2e/internal.e2e.test.ts`)

Dentro del `describe` existente, usando `boot`, `http`, `KEY` y el usuario creado en los tests previos:

```ts
it('lock: bloquea la cuenta durante N minutos y valida el rango', async () => {
  const user = await createUser(http); // helper existente del archivo
  const res = await http
    .post(`${B}/users/${user.id}/lock`)
    .set('X-Api-Key', KEY)
    .send({ minutes: 15 })
    .expect(200);
  expect(new Date(res.body.lockedUntil).getTime()).toBeGreaterThan(Date.now());

  await http
    .post(`${B}/users/${user.id}/lock`)
    .set('X-Api-Key', KEY)
    .send({ minutes: 0 })
    .expect(400);
  await http.post(`${B}/users/${user.id}/lock`).send({ minutes: 15 }).expect(401);
});
```

> `createUser` es un helper ilustrativo. En el archivo real, crear el usuario con el mismo `POST /internal/users` que usan los tests existentes de usuarios.

Ejecutar:

```bash
pnpm exec vitest run --project e2e test/e2e/internal.e2e.test.ts
pnpm lint && pnpm typecheck
```

Antes del PR: actualizar `docs/guide/endpoints.md` (agregar el endpoint al índice y a la sección M2M, con conteo actualizado) y, si cambia el contrato, `CHANGELOG` vía Conventional Commits (`feat:`).
