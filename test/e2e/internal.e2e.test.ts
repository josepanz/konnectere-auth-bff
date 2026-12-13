import { createHash } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AdminRepository } from '../../src/admin/admin.repository.js';
import { AppModule } from '../../src/app.module.js';
import { configureApp } from '../../src/bootstrap.js';
import { Notifier } from '../../src/providers/local.provider.js';
import { OidcPortFactory } from '../../src/providers/oidc.port.js';
import { AuthRepository } from '../../src/repository/auth.repository.js';
import { JWT_KEY, testEnv } from '../support/env.js';
import {
  FakeOidcPortFactory,
  FakeRedis,
  InMemoryAdminRepository,
  InMemoryAuthRepository,
} from '../support/fakes.js';

const B = '/api/auth/v1/internal';
const KEY = 'test-service-key';
const hash = createHash('sha256').update(KEY).digest('hex');
const GOOD = 'Correcta-123456!';

interface Harness {
  app: NestExpressApplication;
  auth: InMemoryAuthRepository;
  admin: InMemoryAdminRepository;
  redis: FakeRedis;
  resets: { to: string; link: string }[];
  notify: { delivered: boolean };
}

async function boot(strategy: 'redis' | 'jwt'): Promise<Harness> {
  const env = testEnv({
    SERVICE_API_KEYS: `admin-bff:${hash}`,
    ...(strategy === 'jwt'
      ? { SESSION_STRATEGY: 'jwt', SESSION_JWT_KEYS: `k1:${JWT_KEY}`, REDIS_URL: '' }
      : {}),
  });
  const auth = new InMemoryAuthRepository();
  const admin = new InMemoryAdminRepository(auth);
  const redis = new FakeRedis();
  const resets: { to: string; link: string }[] = [];
  const notify = { delivered: true };
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.forRoot({ env, ...(strategy === 'redis' ? { redis } : {}) })],
  })
    .overrideProvider(AuthRepository)
    .useValue(auth)
    .overrideProvider(AdminRepository)
    .useValue(admin)
    .overrideProvider(OidcPortFactory)
    .useValue(
      new FakeOidcPortFactory(() => ({ accessToken: 'x', expiresIn: 60, idClaims: { sub: 's' } })),
    )
    .overrideProvider(Notifier)
    .useValue({
      async sendPasswordReset(p: { to: string; link: string }) {
        resets.push({ to: p.to, link: p.link });
        return { delivered: notify.delivered };
      },
    })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  return { app, auth, admin, redis, resets, notify };
}

describe.each(['redis', 'jwt'] as const)('API interna de admin (sesión %s)', (strategy) => {
  let h: Harness;
  let http: ReturnType<typeof request>;
  const get = (path: string) => http.get(`${B}${path}`).set('X-Api-Key', KEY);
  const post = (path: string, body?: object) =>
    http
      .post(`${B}${path}`)
      .set('X-Api-Key', KEY)
      .send(body ?? {});
  const put = (path: string, body?: object) =>
    http
      .put(`${B}${path}`)
      .set('X-Api-Key', KEY)
      .send(body ?? {});
  const patch = (path: string, body: object) =>
    http.patch(`${B}${path}`).set('X-Api-Key', KEY).send(body);
  const del = (path: string) => http.delete(`${B}${path}`).set('X-Api-Key', KEY);

  beforeEach(async () => {
    h = await boot(strategy);
    http = request(h.app.getHttpServer());
  });
  afterEach(async () => {
    await h.app.close();
  });

  it('exige X-Api-Key válida (problem+json 401)', async () => {
    const none = await http.get(`${B}/users`).expect(401);
    expect(none.headers['content-type']).toContain('application/problem+json');
    await http.get(`${B}/users`).set('X-Api-Key', 'otra').expect(401);
    await http.get(`${B}/roles`).expect(401);
    await get('/users').expect(200);
  });

  it('permisos: valida el formato modulo:recurso.accion', async () => {
    const bad = await post('/permissions', { name: 'Admin.Users' }).expect(400);
    expect(bad.headers['content-type']).toContain('application/problem+json');
    await post('/permissions', { name: 'crm:contacts.read', description: 'Leer' }).expect(201);
    await post('/permissions', { name: 'platform:admin' }).expect(201);
    await post('/permissions', { name: 'crm:contacts.read' }).expect(409);
    const list = await get('/permissions').expect(200);
    expect(list.body.items.map((p: { name: string }) => p.name)).toEqual([
      'crm:contacts.read',
      'platform:admin',
    ]);
    const id = list.body.items[0].id as string;
    const upd = await patch(`/permissions/${id}`, { description: null }).expect(200);
    expect(upd.body.description).toBeNull();
    await patch(`/permissions/${id}`, {}).expect(400);
    await del(`/permissions/${id}`).expect(204);
    await del(`/permissions/${id}`).expect(404);
  });

  it('roles: CRUD y asignación de permisos', async () => {
    const p1 = (await post('/permissions', { name: 'crm:contacts.read' })).body.id as string;
    const p2 = (await post('/permissions', { name: 'crm:contacts.write' })).body.id as string;
    const role = await post('/roles', { name: 'vendedor', permissionIds: [p1] }).expect(201);
    expect(role.body.permissions).toHaveLength(1);
    await post('/roles', { name: 'vendedor' }).expect(409);
    const id = role.body.id as string;
    await put(`/roles/${id}/permissions/${p2}`).expect(204);
    expect((await get(`/roles/${id}`)).body.permissions).toHaveLength(2);
    await del(`/roles/${id}/permissions/${p1}`).expect(204);
    const replaced = await put(`/roles/${id}/permissions`, { permissionIds: [p1, p2] }).expect(200);
    expect(replaced.body.permissions).toHaveLength(2);
    expect((await patch(`/roles/${id}`, { description: 'Ventas' })).body.description).toBe(
      'Ventas',
    );
    expect((await get('/roles')).body.items).toHaveLength(1);
    await get('/roles/no-es-uuid').expect(400);
    await del(`/roles/${id}`).expect(204);
    await get(`/roles/${id}`).expect(404);
  });

  it('usuarios: alta con password, listado con cursor y búsqueda, detalle', async () => {
    const weak = await post('/users', { email: 'ana@example.test', password: 'corta' }).expect(422);
    expect(weak.body.detail).toContain('Contraseña inválida');
    await post('/users', { password: GOOD }).expect(400);
    await post('/users', { email: 'ana@example.test' }).expect(400);
    const role = (await post('/roles', { name: 'admin' })).body.id as string;
    const created = await post('/users', {
      email: 'Ana@Example.test',
      username: 'ana',
      displayName: 'Ana',
      password: GOOD,
      roleIds: [role],
    }).expect(201);
    expect(created.body.invitation).toBeNull();
    expect(created.body.user.email).toBe('ana@example.test');
    expect(created.body.user.roles).toEqual([{ id: role, name: 'admin' }]);
    expect(created.body.user.hasPassword).toBe(true);
    expect(created.body.user).not.toHaveProperty('passwordHash');
    await post('/users', { email: 'ana@example.test', password: GOOD }).expect(409);
    await post('/users', { username: 'ANA', password: GOOD }).expect(409);
    for (const n of ['b', 'c']) {
      await post('/users', { email: `${n}@example.test`, password: GOOD }).expect(201);
    }
    const page1 = await get('/users?limit=2').expect(200);
    expect(page1.body.items).toHaveLength(2);
    expect(page1.body.nextCursor).toBeTruthy();
    const page2 = await get(`/users?limit=2&cursor=${page1.body.nextCursor}`).expect(200);
    expect(page2.body.items).toHaveLength(1);
    expect(page2.body.nextCursor).toBeNull();
    const found = await get('/users?q=ANA').expect(200);
    expect(found.body.items).toHaveLength(1);
    const detail = await get(`/users/${created.body.user.id}`).expect(200);
    expect(detail.body.displayName).toBe('Ana');
    await get('/users/00000000-0000-4000-8000-000000000099').expect(404);
    const upd = await patch(`/users/${created.body.user.id}`, { displayName: 'Ana M.' }).expect(
      200,
    );
    expect(upd.body.displayName).toBe('Ana M.');
    await patch(`/users/${created.body.user.id}`, {}).expect(400);
  });

  it('usuarios: invitación por reset-token', async () => {
    await post('/users', { username: 'solo', invite: true }).expect(400);
    const res = await post('/users', { email: 'nuevo@example.test', invite: true }).expect(201);
    expect(res.body.invitation.sent).toBe(true);
    expect(h.resets).toHaveLength(1);
    expect(h.resets[0]?.link).toContain('token=');
    expect(h.resets[0]?.to).toBe('nuevo@example.test');
  });

  it('usuarios: deshabilitar, habilitar, desbloquear, reset y roles', async () => {
    const created = await post('/users', { email: 'x@example.test', password: GOOD });
    const id = created.body.user.id as string;
    const role = (await post('/roles', { name: 'r1' })).body.id as string;
    await put(`/users/${id}/roles/${role}`).expect(204);
    expect((await get(`/users/${id}`)).body.roles).toHaveLength(1);
    await del(`/users/${id}/roles/${role}`).expect(204);
    expect((await get(`/users/${id}`)).body.roles).toHaveLength(0);

    h.auth.users.get(id)!.failedAttempts = 5;
    await post(`/users/${id}/unlock`).expect(204);
    expect((await get(`/users/${id}`)).body.failedAttempts).toBe(0);

    const off = await post(`/users/${id}/disable`).expect(200);
    expect(off.body.sessionsRevoked).toBe(strategy === 'redis' ? 0 : null);
    expect((await get(`/users/${id}`)).body.status).toBe('DISABLED');
    await post(`/users/${id}/force-reset`).expect(409);
    await post(`/users/${id}/enable`).expect(204);
    const reset = await post(`/users/${id}/force-reset`, { revokeSessions: false }).expect(200);
    expect(reset.body.sessionsRevoked).toBeNull();
    expect(h.resets).toHaveLength(1);
    await post('/users/00000000-0000-4000-8000-000000000099/force-reset').expect(404);
  });

  it('usuarios: identidades y eventos de login', async () => {
    const user = await h.auth.createUser(
      { email: 'oidc@example.test' },
      { provider: 'keycloak', subject: 'sub-1' },
    );
    const detail = await get(`/users/${user.id}`).expect(200);
    expect(detail.body.identities).toHaveLength(1);
    expect(detail.body.providers).toEqual(['keycloak']);
    await del(`/users/${user.id}/identities/${detail.body.identities[0].id}`).expect(204);
    await del(`/users/${user.id}/identities/${detail.body.identities[0].id}`).expect(404);

    for (const type of ['LOGIN', 'LOGOUT', 'LOGIN_FAILED'] as const) {
      await h.auth.recordLoginEvent({ subject: user.id, type, provider: 'keycloak' });
    }
    const page = await get(`/login-events?subject=${user.id}&limit=2`).expect(200);
    expect(page.body.items.map((e: { type: string }) => e.type)).toEqual([
      'LOGIN_FAILED',
      'LOGOUT',
    ]);
    const next = await get(
      `/login-events?subject=${user.id}&limit=2&cursor=${page.body.nextCursor}`,
    );
    expect(next.body.items).toHaveLength(1);
    const failed = await get('/login-events?type=LOGIN_FAILED').expect(200);
    expect(failed.body.items).toHaveLength(1);
    await get('/login-events?type=NOPE').expect(400);
  });

  it('invitation.sent refleja el envío real: false si el notifier no entregó', async () => {
    h.notify.delivered = false;
    const res = await post('/users', { email: 'nodeliver@example.test', invite: true }).expect(201);
    expect(res.body.invitation.sent).toBe(false);
    h.notify.delivered = true;
  });

  it('revocar sesiones: borra las del usuario (redis) o responde 409 (jwt)', async () => {
    const created = await post('/users', { email: 'rev@example.test', password: GOOD });
    const id = created.body.user.id as string;
    if (strategy === 'jwt') {
      const res = await post(`/users/${id}/sessions/revoke`).expect(409);
      expect(res.headers['content-type']).toContain('application/problem+json');
      return;
    }
    const session = (userId: string) => JSON.stringify({ userId, expiresAt: Date.now() + 1000 });
    h.redis.data.set('knx:sess:a', session(id));
    h.redis.data.set('knx:sess:b', session(id));
    h.redis.data.set('knx:sess:c', session('otro'));
    h.redis.data.set('knx:sess:d', 'no-json');
    const res = await post(`/users/${id}/sessions/revoke`).expect(200);
    expect(res.body).toEqual({ revoked: 2 });
    expect(h.redis.sessionKeys().sort()).toEqual(['knx:sess:c', 'knx:sess:d']);
    await post('/users/00000000-0000-4000-8000-000000000099/sessions/revoke').expect(404);
  });
});
