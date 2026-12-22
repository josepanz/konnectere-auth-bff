import { createHash } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AUDIT_EVENT_SINK,
  DataAuditService,
  type AuditEventDraft,
  type AuditEventSink,
} from '@konnectere/bff-kit';
import { AdminRepository } from '../../src/admin/admin.repository.js';
import { AppModule } from '../../src/app.module.js';
import { configureApp } from '../../src/bootstrap.js';
import { Notifier, PasswordService } from '../../src/providers/local.provider.js';
import { OidcPortFactory } from '../../src/providers/oidc.port.js';
import { AuthRepository } from '../../src/repository/auth.repository.js';
import { testEnv } from '../support/env.js';
import {
  FakeOidcPortFactory,
  FakeRedis,
  InMemoryAdminRepository,
  InMemoryAuthRepository,
} from '../support/fakes.js';

const B = '/api/auth/v1';
const KEY = 'test-service-key';
const GOOD = 'Correcta-123456!';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36';

class RecordingSink implements AuditEventSink {
  readonly events: AuditEventDraft[] = [];
  emit(event: AuditEventDraft): void {
    this.events.push(event);
  }
  codes(): string[] {
    return this.events.map((event) => event.code);
  }
}

interface Harness {
  app: NestExpressApplication;
  auth: InMemoryAuthRepository;
  sink: RecordingSink;
  resets: string[];
}

async function boot(extraEnv: Record<string, string> = {}): Promise<Harness> {
  const env = testEnv({
    RATE_LIMIT_AUTH_MAX: '1000',
    SERVICE_API_KEYS: `admin-bff:${createHash('sha256').update(KEY).digest('hex')}`,
    ...extraEnv,
  });
  const auth = new InMemoryAuthRepository();
  const admin = new InMemoryAdminRepository(auth);
  const sink = new RecordingSink();
  const resets: string[] = [];
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.forRoot({ env, redis: new FakeRedis() })],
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
      async sendPasswordReset(p: { link: string }) {
        resets.push(p.link);
        return { delivered: true };
      },
    })
    .overrideProvider(AUDIT_EVENT_SINK)
    .useValue(sink)
    .overrideProvider(DataAuditService)
    .useValue({ list: async () => ({ items: [] }), source: 'auth-bff' })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  return { app, auth, sink, resets };
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve));

describe('auditoría de seguridad (eventos por sink)', () => {
  let h: Harness;
  let http: ReturnType<typeof request>;
  let userId: string;

  beforeEach(async () => {
    h = await boot();
    http = request(h.app.getHttpServer());
    const user = await h.auth.createUser({ email: 'ana@example.test', username: 'ana' });
    userId = user.id;
    await h.auth.setPassword(user.id, await h.app.get(PasswordService).hash(GOOD));
  });
  afterEach(async () => {
    await h.app.close();
  });

  it('login y logout emiten LOGIN_SUCCEEDED, NEW_DEVICE y LOGOUT con IP enmascarada y UA resumido', async () => {
    const res = await http
      .post(`${B}/login/local`)
      .set('User-Agent', UA)
      .set('X-Request-Id', 'trace-login-0001')
      .set('X-Forwarded-For', '203.0.113.77')
      .send({ identifier: 'ana', password: GOOD })
      .expect(200);
    const cookies = (res.headers['set-cookie'] as unknown as string[]).map((c) => c.split(';')[0]);
    const csrf = cookies.find((c) => c?.startsWith('knx_csrf='))?.split('=')[1] as string;
    await http
      .post(`${B}/logout`)
      .set('Cookie', cookies.join('; '))
      .set('Origin', 'http://localhost:5173')
      .set('X-CSRF-Token', csrf)
      .expect(200);
    await tick();
    expect(h.sink.codes()).toEqual(['LOGIN_SUCCEEDED', 'NEW_DEVICE', 'LOGOUT']);
    const [login] = h.sink.events;
    expect(login).toMatchObject({
      outcome: 'success',
      actor: `user:${userId}`,
      module: 'auth',
      traceId: 'trace-login-0001',
      userAgent: 'Chrome / Windows',
      detail: { provider: 'local', method: 'local' },
    });
    expect(login?.ip).toMatch(/\.x$|::$/);
    expect(JSON.stringify(h.sink.events)).not.toContain('203.0.113.77');
    expect(JSON.stringify(h.sink.events)).not.toContain(GOOD);
  });

  it('login fallido y bloqueo: LOGIN_FAILED x3, LOGIN_LOCKED y un intento con la cuenta bloqueada', async () => {
    for (let i = 0; i < 3; i += 1) {
      await http.post(`${B}/login/local`).send({ identifier: 'ana', password: 'mala' }).expect(401);
    }
    await http.post(`${B}/login/local`).send({ identifier: 'ana', password: GOOD }).expect(401);
    await http.post(`${B}/login/local`).send({ identifier: 'nadie', password: 'x' }).expect(401);
    await tick();
    const codes = h.sink.codes();
    expect(codes.filter((c) => c === 'LOGIN_FAILED')).toHaveLength(5);
    const locked = h.sink.events.filter((e) => e.code === 'LOGIN_LOCKED');
    expect(locked.map((e) => e.detail?.phase)).toEqual(['just-locked', 'while-locked']);
    expect(locked.every((e) => e.outcome === 'denied' && e.actor === `user:${userId}`)).toBe(true);
    const anonymous = h.sink.events.filter((e) => e.actor === 'system:anonymous');
    expect(anonymous).toHaveLength(1);
  });

  it('reset de contraseña: REQUESTED solo si el usuario existe, luego COMPLETED y CHANGED', async () => {
    await http.post(`${B}/password/forgot`).send({ identifier: 'nadie' }).expect(202);
    expect(h.sink.events).toHaveLength(0);
    await http.post(`${B}/password/forgot`).send({ identifier: 'ana@example.test' }).expect(202);
    const token = decodeURIComponent(h.resets[0]?.split('token=')[1] as string);
    await http
      .post(`${B}/password/reset`)
      .send({ token, password: 'Nueva-Clave-9876!' })
      .expect(204);
    await tick();
    expect(h.sink.codes()).toEqual([
      'PASSWORD_RESET_REQUESTED',
      'PASSWORD_CHANGED',
      'PASSWORD_RESET_COMPLETED',
    ]);
    expect(JSON.stringify(h.sink.events)).not.toContain(token);
    expect(JSON.stringify(h.sink.events)).not.toContain('Nueva-Clave');
  });

  it('API interna: roles, identidades y sesiones salen con actor service:admin-bff y traza', async () => {
    const admin = h.app.get(AdminRepository) as InMemoryAdminRepository;
    const role = await admin.createRole({ name: 'auditor', permissionIds: [] });
    await h.auth.linkIdentity(userId, { provider: 'keycloak', subject: 'k-1' });
    const detail = await admin.getUser(userId);
    const call = (method: 'put' | 'delete' | 'post', path: string) =>
      http[method](`${B}/internal${path}`)
        .set('X-Api-Key', KEY)
        .set('X-Request-Id', 'trace-admin-0001')
        .send({});
    await call('put', `/users/${userId}/roles/${role.id}`).expect(204);
    await call('delete', `/users/${userId}/roles/${role.id}`).expect(204);
    await call('delete', `/users/${userId}/identities/${detail.identities[0]?.id}`).expect(204);
    await call('post', `/users/${userId}/sessions/revoke`).expect(200);
    await tick();
    expect(h.sink.codes()).toEqual([
      'ROLE_ASSIGNED',
      'ROLE_REVOKED',
      'IDENTITY_UNLINKED',
      'SESSION_REVOKED',
    ]);
    expect(h.sink.events.every((e) => e.actor === 'service:admin-bff')).toBe(true);
    expect(h.sink.events.every((e) => e.traceId === 'trace-admin-0001')).toBe(true);
    expect(h.sink.events[0]).toMatchObject({
      resource: `user:${userId}`,
      detail: { role: 'auditor' },
    });
    expect(h.sink.events[2]?.detail).toEqual({ provider: 'keycloak' });
  });

  it('endpoints internos de data-audit: M2M con clave de admin-bff', async () => {
    await http.get(`${B}/internal/data-audit`).expect(401);
    await http.get(`${B}/internal/data-audit`).set('X-Api-Key', 'otra').expect(401);
    const ok = await http.get(`${B}/internal/data-audit`).set('X-Api-Key', KEY).expect(200);
    expect(ok.body).toEqual({ items: [] });
  });
});

describe('auditoría desactivada por configuración', () => {
  it('con DATA_AUDIT_ENABLED=false no monta /internal/data-audit y el resto funciona', async () => {
    const h = await boot({ DATA_AUDIT_ENABLED: 'false' });
    try {
      const http = request(h.app.getHttpServer());
      await http.get(`${B}/internal/data-audit`).set('X-Api-Key', KEY).expect(404);
      await http.get(`${B}/providers`).expect(200);
    } finally {
      await h.app.close();
    }
  });

  it('sin sink (eventos apagados) el login no emite ni falla', async () => {
    const env = testEnv({ RATE_LIMIT_AUTH_MAX: '1000' });
    const auth = new InMemoryAuthRepository();
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule.forRoot({ env, redis: new FakeRedis() })],
    })
      .overrideProvider(AuthRepository)
      .useValue(auth)
      .compile();
    const app = moduleRef.createNestApplication<NestExpressApplication>();
    configureApp(app, 'test');
    await app.init();
    try {
      await request(app.getHttpServer())
        .post(`${B}/login/local`)
        .send({ identifier: 'x', password: 'y' })
        .expect(401);
    } finally {
      await app.close();
    }
  });
});
