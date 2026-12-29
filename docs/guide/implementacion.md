# Implementación de konnectere-auth-bff

Guía paso a paso: levantar en local, migrar, desplegar en Kubernetes, integrar otro BFF por M2M y agregar un endpoint.

Referencias: [ADR 0013 (migraciones como Job e imagen mínima)](https://github.com/konnectere/konnectere-platform/blob/develop/docs/adr/0013-migraciones-como-job-e-imagen-minima.md),
[ADR 0004 (sesión Redis, cookie, CSRF)](https://github.com/konnectere/konnectere-platform/blob/develop/docs/adr/0004-sesion-redis-cookie-csrf.md),
[ADR 0009 (auth agnóstico de proveedor)](https://github.com/konnectere/konnectere-platform/blob/develop/docs/adr/0009-auth-agnostico-de-proveedor.md).

---

## 1. Requisitos

| Herramienta       | Versión                            | Para qué                                                                       |
| ----------------- | ---------------------------------- | ------------------------------------------------------------------------------ |
| Node.js           | `>= 24` (`.nvmrc` = 24)            | Runtime.                                                                       |
| pnpm              | `12.29.0` (campo `packageManager`) | **Único gestor de paquetes** del proyecto.                                     |
| Docker Desktop    | reciente                           | Stack local y build de imagen (opcional para `pnpm dev`).                      |
| GitHub CLI (`gh`) | autenticado                        | Token con `read:packages` para los paquetes `@konnectere/*` (GitHub Packages). |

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
pnpm test              # unit + e2e + cobertura
pnpm test:integration  # Postgres real (TEST_DATABASE_URL); en CI corre el workflow Integration
pnpm exec vitest run --project e2e test/e2e/internal.e2e.test.ts   # un archivo e2e
```

`pretest` ejecuta `prisma generate`. Los tests e2e usan fakes en memoria (`test/support/fakes.ts`). `pnpm test` corre solo `unit` y `e2e`; los de integración (`pnpm test:integration`, incluida la auditoría de datos) necesitan Postgres con las migraciones aplicadas y `TEST_DATABASE_URL`, y corren en el workflow `.github/workflows/integration.yml` con un service container de Postgres 18 (sin skips: sin `TEST_DATABASE_URL` y con `CI=true` el test de auditoría falla en vez de saltearse).

---

### 2.7 Eventos de seguridad hacia content

Con `NOTIFIER=content` (y `CONTENT_SECURITY_EVENTS` sin apagar), auth-bff usa el mismo cliente M2M del notifier para: (1) **dispositivo nuevo**: tras un login exitoso (local u OIDC) llama a `POST /internal/security/device-seen` sin esperar la respuesta; la huella es `sha256(id de dispositivo | navegador | SO)`, donde el id viene de la cookie `knx_did` (httpOnly, 400 días, se crea en el primer login) y la IP viaja enmascarada (`a.b.c.0`); (2) **cambio de contraseña**: en `POST /password/reset` dispara `security.password-changed` por `POST /internal/notify-user/event` (con clave de idempotencia única por cambio); (3) **jerarquía** (opcional): con `<PROVIDER>_TENANT_CLAIM_PATH`/`GROUP`/`UNIT` informa `PUT /internal/users/attributes` en cada login OIDC. Una falla de content se registra y nunca afecta al login. Los permisos `content:broadcasts|announcements|events.read|write` se siembran en el rol `content-manager` (seed de desarrollo) y en el realm de Keycloak del compose.

## 3. Migraciones (ADR 0013)

Reglas del ADR que aplican aquí:

1. **La app no migra al arrancar.** El target `runtime` no contiene la CLI de Prisma.
2. Las migraciones salen del target **`migrate`** de la misma imagen Dockerfile: Node + tini + la CLI de Prisma, `prisma/` y `prisma.config.ts`. Su `CMD` es `prisma migrate deploy`. Se publica como `ghcr.io/konnectere/konnectere-auth-bff-migrate` con los mismos tags que la app.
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

La imagen se fija por el nombre completo `ghcr.io/konnectere/konnectere-auth-bff` (corrección del ADR 0013).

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

---

## 7. Auditoría: activar, probar y operar

Referencia de variables, códigos de evento y tablas: [configuracion.md sección 10](./configuracion.md#10-auditoría-eventos-datos-y-logs). Aquí, el paso a paso.

### 7.1 Cómo está cableado

```mermaid
flowchart LR
  REQ[Request mutante] --> INT[DataAuditInterceptor: actor, motivo, traza, IP, UA]
  INT --> SVC[Servicios y repositorios]
  SVC --> PRISMA["auditPrisma(PrismaClient): set_config knx.* en la transacción"]
  PRISMA --> TRG[Trigger fn_knx_data_audit]
  TRG --> LOG[(data_audit_log)]
  SVC --> SA[SecurityAudit]
  SA --> OBX[(audit_event_outbox)]
  LOG --> RLY[DataAuditRelay]
  OBX --> DSP[AuditEventDispatcher]
  RLY --> ADM[admin-bff /internal/data-changes]
  DSP --> ADM2[admin-bff /internal/audit-events]
```

- `createPrismaClient` (`src/repository/prisma-auth.repository.ts`) devuelve el cliente ya extendido con `auditPrisma`: lo usan el repositorio de auth y el de admin, así que **todas** las escrituras de modelo y `$transaction` (interactivo y por lote) toman el contexto de la request.
- `auditWiring` (`src/audit/audit-wiring.ts`) crea **un solo cliente** y monta `DataAuditModule.forRoot`, `SecurityAudit` y `AuditAnchorJob`. Con `DATA_AUDIT_ENABLED=false` no hay interceptor, endpoints ni relay; con `AUDIT_EVENTS_ENABLED=false` el sink es nulo y `SecurityAudit.emit` no hace nada.
- Los jobs o scripts que escriban fuera de una request deben usar `withAuditContext(prisma, { actor: 'job:<nombre>', source: 'job' }, (tx) => ...)`; el seed y los scripts sin contexto quedan como `system:<application_name>`.
- **Las operaciones de modelo de Prisma son perezosas** (se ejecutan al hacer `await`, no al invocarlas). Dentro de un handler o servicio de Nest el `await` ocurre bajo el interceptor y el contexto se aplica; si se arma una `PrismaPromise` bajo `runWithAuditContext` y se la devuelve sin esperar, se ejecuta fuera del contexto y el trigger registra `system:<app>`. En código propio: `runWithAuditContext(ctx, async () => await prisma.x.update(...))`. El test de integración lo cubre.
- El motivo del cambio llega por el header `X-Change-Reason` o el campo `reason` del cuerpo (en la API interna lo envía admin-bff).

### 7.2 Activar en un ambiente

1. Aplicar la migración `*_data_audit` (`pnpm db:migrate`; en Kubernetes la corre el Job de migración). Es aditiva: la versión anterior de la app sigue funcionando contra el esquema nuevo.
2. Definir `DATA_AUDIT_ENABLED=true` y `AUDIT_SOURCE_ID=auth-bff` (ya están en el ConfigMap base).
3. Para centralizar en admin-bff: crear una clave, guardar su hash en `SERVICE_API_KEYS` de admin-bff con id `auth-bff` y la clave en claro en el Secret de auth-bff (`DATA_AUDIT_RELAY_API_KEY`, `AUDIT_EVENTS_API_KEY`); definir `DATA_AUDIT_RELAY_ENABLED`, `DATA_AUDIT_RELAY_URL`, `AUDIT_EVENTS_ENABLED` y `AUDIT_EVENTS_INGEST_URL` (`http://konnectere-admin-bff/api/admin/v1/internal/{data-changes,audit-events}`). Sin clave admin-bff responde 401 y el relay y el outbox reintentan con backoff (los eventos pasan a `dead` tras `AUDIT_EVENTS_MAX_ATTEMPTS`).
4. La NetworkPolicy ya permite el egress a admin-bff (puerto 3000).
5. Comprobar: con una clave de `SERVICE_API_KEYS`, `curl -H "X-Api-Key: $KEY" "$BASE/api/auth/v1/internal/data-audit?table=user&limit=5"` lista cambios y `curl -X POST -H "X-Api-Key: $KEY" -H 'content-type: application/json' -d '{}' "$BASE/api/auth/v1/internal/data-audit/verify"` devuelve `{"ok": true, ...}`.

### 7.3 Auditar una tabla nueva del esquema

1. `pnpm exec knx-audit fields` imprime los campos de control; copiarlos al `model` (en este repo las tablas ya tenían `createdAt`).
2. Generar la migración solo con la tabla nueva: `pnpm exec knx-audit migration --tables <tabla> [--pk t=c1+c2] [--volatile t=col] [--redact t.col]`. En Windows el binario `knx-audit` no imprime ni escribe nada (compara mal la URL del módulo); el mismo resultado sale con `node -e "import('./node_modules/@konnectere/bff-kit/dist/cli.js').then(m => process.stdout.write(m.runCli(['migration','--tables','<tabla>'])))"`.
3. `pnpm exec prisma format`, `pnpm typecheck` y `pnpm db:migrate`.
4. Agregar el caso a `test/integration/data-audit.int.test.ts`.

### 7.4 Pruebas

- Unitarias y e2e (sin base): `SecurityAudit`, `AuditAnchorJob`, mapeo de eventos y endpoints internos con un sink en memoria (`test/e2e/audit.e2e.test.ts`).
- Integración con **Prisma 7 y Postgres reales** (`test/integration/data-audit.int.test.ts`, workflow `Integration`): create/update/delete y `$transaction` (interactivo, por lote y con rollback) dejan `actor`, `reason`, `trace_id`, IP y user-agent en `data_audit_log`; redacción de `password_hash`; columnas volátiles y no-op sin versión; borrado en cascada; `verify`, `anchor` y el outbox con su despachador.
