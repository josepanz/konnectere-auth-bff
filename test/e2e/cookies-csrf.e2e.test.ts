import { createHash } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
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
const KEY = 'proxy-service-key';
const GOOD = 'Correcta-123456!';
/** APP_BASE_URL de test: el origen del shell. */
const ORIGIN = 'http://localhost:5173';

class RecordingSink implements AuditEventSink {
  readonly events: AuditEventDraft[] = [];
  emit(event: AuditEventDraft): void {
    this.events.push(event);
  }
  rejections(): unknown[] {
    return this.events.filter((e) => e.code === 'CSRF_REJECTED').map((e) => e.detail);
  }
}

interface Harness {
  app: NestExpressApplication;
  sink: RecordingSink;
  http: ReturnType<typeof request>;
}

let current: Harness | undefined;

async function boot(extraEnv: Record<string, string> = {}): Promise<Harness> {
  const env = testEnv({
    RATE_LIMIT_AUTH_MAX: '1000',
    SERVICE_API_KEYS: `proxy-bff:${createHash('sha256').update(KEY).digest('hex')}`,
    ...extraEnv,
  });
  const auth = new InMemoryAuthRepository();
  const sink = new RecordingSink();
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.forRoot({ env, redis: new FakeRedis() })],
  })
    .overrideProvider(AuthRepository)
    .useValue(auth)
    .overrideProvider(AdminRepository)
    .useValue(new InMemoryAdminRepository(auth))
    .overrideProvider(OidcPortFactory)
    .useValue(
      new FakeOidcPortFactory(() => ({ accessToken: 'x', expiresIn: 60, idClaims: { sub: 's' } })),
    )
    .overrideProvider(Notifier)
    .useValue({ sendPasswordReset: async () => ({ delivered: true }) })
    .overrideProvider(AUDIT_EVENT_SINK)
    .useValue(sink)
    .overrideProvider(DataAuditService)
    .useValue({ list: async () => ({ items: [] }), source: 'auth-bff' })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  const user = await auth.createUser({ email: 'ana@example.test', username: 'ana' });
  await auth.setPassword(user.id, await app.get(PasswordService).hash(GOOD));
  current = { app, sink, http: request(app.getHttpServer()) };
  return current;
}

afterEach(async () => {
  await current?.app.close();
  current = undefined;
});

interface Login {
  /** `Set-Cookie` crudos de la respuesta. */
  raw: string[];
  /** nombre -> valor. */
  jar: Record<string, string>;
  header: string;
}

async function login(h: Harness): Promise<Login> {
  const res = await h.http
    .post(`${B}/login/local`)
    .send({ identifier: 'ana', password: GOOD })
    .expect(200);
  const raw = res.headers['set-cookie'] as unknown as string[];
  const jar = Object.fromEntries(
    raw.map((c) => {
      const pair = c.split(';')[0] as string;
      const i = pair.indexOf('=');
      return [pair.slice(0, i), pair.slice(i + 1)];
    }),
  );
  const header = Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
  return { raw, jar, header };
}

describe('validación de origen en mutaciones con sesión', () => {
  const mutate = (h: Harness, session: Login, csrf: string) =>
    h.http
      .post(`${B}/session/permissions/refresh`)
      .set('Cookie', session.header)
      .set('X-CSRF-Token', csrf);

  it('Origin del shell o same-origin pasan; Origin ajeno, cross-site y sin cabeceras => 403 con CSRF_REJECTED', async () => {
    const h = await boot();
    const session = await login(h);
    const csrf = session.jar.knx_csrf as string;

    await mutate(h, session, csrf).set('Origin', ORIGIN).expect(200);
    await mutate(h, session, csrf).set('Sec-Fetch-Site', 'same-origin').expect(200);

    const foreign = await mutate(h, session, csrf).set('Origin', 'https://evil.acme.test');
    expect(foreign.status).toBe(403);
    expect(foreign.headers['content-type']).toContain('application/problem+json');
    await mutate(h, session, csrf).set('Sec-Fetch-Site', 'cross-site').expect(403);
    await mutate(h, session, csrf).set('Sec-Fetch-Site', 'same-site').expect(403);
    await mutate(h, session, csrf).expect(403);

    expect(h.sink.rejections()).toEqual([
      expect.objectContaining({ reason: 'origin-not-allowed', origin: 'https://evil.acme.test' }),
      expect.objectContaining({ reason: 'cross-site' }),
      expect.objectContaining({ reason: 'same-site-not-allowed' }),
      expect.objectContaining({ reason: 'no-origin-with-session' }),
    ]);
  });

  it('ALLOWED_ORIGINS reemplaza al origen de APP_BASE_URL y CSRF_ALLOW_SAME_SITE acepta same-site', async () => {
    const h = await boot({
      ALLOWED_ORIGINS: 'https://app.acme.test',
      CSRF_ALLOW_SAME_SITE: 'true',
    });
    const session = await login(h);
    const csrf = session.jar.knx_csrf as string;
    await mutate(h, session, csrf).set('Origin', 'https://app.acme.test').expect(200);
    await mutate(h, session, csrf).set('Origin', ORIGIN).expect(403);
    await mutate(h, session, csrf).set('Sec-Fetch-Site', 'same-site').expect(200);
  });

  it('el origen correcto no alcanza sin el token CSRF', async () => {
    const h = await boot();
    const session = await login(h);
    await mutate(h, session, 'otro').set('Origin', ORIGIN).expect(403);
    expect(h.sink.rejections()).toEqual([expect.objectContaining({ reason: 'token' })]);
  });

  it('M2M @ServiceToService sin Origin ni cookie no pasa por la validación de origen', async () => {
    const h = await boot();
    const session = await login(h);
    // Sesión local: la API interna responde 400 (no hay token del IdP), no 403.
    await h.http
      .post(`${B}/internal/session/refresh`)
      .set('X-Api-Key', KEY)
      .send({ sid: session.jar.knx_sid })
      .expect(400);
    expect(h.sink.rejections()).toEqual([]);
  });

  it('ALLOWED_ORIGINS mal formado frena el arranque', async () => {
    await expect(boot({ ALLOWED_ORIGINS: 'no es una url' })).rejects.toThrow(/ALLOWED_ORIGINS/);
  });
});

describe('prefijo de cookies (COOKIE_PREFIX)', () => {
  it('COOKIE_PREFIX=acme emite y lee acme_sid/acme_csrf/acme_did y acme_login', async () => {
    const h = await boot({ COOKIE_PREFIX: 'acme' });
    const session = await login(h);
    expect(Object.keys(session.jar).sort()).toEqual(['acme_csrf', 'acme_did', 'acme_sid']);

    await h.http.get(`${B}/session`).set('Cookie', session.header).expect(200);
    await h.http.get(`${B}/session`).set('Cookie', `knx_sid=${session.jar.acme_sid}`).expect(401);

    const start = await h.http.get(`${B}/login/keycloak`).expect(302);
    expect((start.headers['set-cookie'] as unknown as string[])[0]).toMatch(/^acme_login=/);

    const out = await h.http
      .post(`${B}/logout`)
      .set('Cookie', session.header)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', session.jar.acme_csrf as string)
      .expect(200);
    const cleared = (out.headers['set-cookie'] as unknown as string[]).join('\n');
    expect(cleared).toMatch(/acme_sid=;/);
    expect(cleared).toMatch(/acme_csrf=;/);
  });

  it('con COOKIE_SECURE=true y sin dominio sesión y CSRF llevan __Host- (Secure, Path=/, sin Domain)', async () => {
    const h = await boot({ COOKIE_PREFIX: 'acme', COOKIE_SECURE: 'true' });
    const session = await login(h);
    expect(Object.keys(session.jar).sort()).toEqual([
      '__Host-acme_csrf',
      '__Host-acme_sid',
      'acme_did',
    ]);
    const csrfCookie = session.raw.find((c) => c.startsWith('__Host-acme_csrf=')) as string;
    expect(csrfCookie).toMatch(/; Path=\/;/);
    expect(csrfCookie).toMatch(/; Secure/);
    expect(csrfCookie).not.toMatch(/Domain=/i);
    expect(csrfCookie).not.toMatch(/HttpOnly/);
    const sessionCookie = session.raw.find((c) => c.startsWith('__Host-acme_sid=')) as string;
    expect(sessionCookie).toMatch(/HttpOnly; Secure/);
    expect(sessionCookie).toMatch(/; Path=\/;/);
    expect(sessionCookie).not.toMatch(/Domain=/i);
    // La sesión sin prefijo (la que podría plantar un subdominio) no autentica.
    await h.http
      .get(`${B}/session`)
      .set('Cookie', `acme_sid=${session.jar['__Host-acme_sid']}`)
      .expect(401);

    // Solo se acepta el nombre configurado: `acme_csrf` sin prefijo no sirve para el double-submit.
    const csrf = session.jar['__Host-acme_csrf'] as string;
    await h.http
      .post(`${B}/logout`)
      .set('Cookie', `__Host-acme_sid=${session.jar['__Host-acme_sid']}; acme_csrf=${csrf}`)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .expect(403);
    const out = await h.http
      .post(`${B}/logout`)
      .set('Cookie', session.header)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .expect(200);
    expect((out.headers['set-cookie'] as unknown as string[]).join('\n')).toMatch(
      /__Host-acme_csrf=;/,
    );
  });

  it('con COOKIE_DOMAIN la CSRF no lleva __Host- y ambas cookies llevan Domain', async () => {
    const h = await boot({
      COOKIE_PREFIX: 'acme',
      COOKIE_SECURE: 'true',
      COOKIE_DOMAIN: 'acme.test',
    });
    const session = await login(h);
    expect(Object.keys(session.jar).sort()).toEqual(['acme_csrf', 'acme_did', 'acme_sid']);
    for (const name of ['acme_sid', 'acme_csrf']) {
      expect(session.raw.find((c) => c.startsWith(`${name}=`))).toMatch(/Domain=acme\.test/);
    }
  });

  it('COOKIE_PREFIX inválido frena el arranque', async () => {
    await expect(boot({ COOKIE_PREFIX: 'ACME!' })).rejects.toThrow(/COOKIE_PREFIX/);
  });
});
