import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppModule } from '../../src/app.module.js';
import { configureApp } from '../../src/bootstrap.js';
import { HTTP_FETCH } from '../../src/permissions/permissions.service.js';
import { Notifier } from '../../src/providers/local.provider.js';
import { OidcPortFactory } from '../../src/providers/oidc.port.js';
import { AuthRepository } from '../../src/repository/auth.repository.js';
import { JWT_KEY, testEnv } from '../support/env.js';
import {
  FakeOidcPortFactory,
  FakeRedis,
  InMemoryAuthRepository,
  fakeJwt,
} from '../support/fakes.js';

const B = '/api/auth/v1';
/** Origen del shell (APP_BASE_URL de test): las mutaciones con sesión lo mandan como un navegador. */
const ORIGIN = 'http://localhost:5173';
const GOOD = 'Correcta-123456!';

interface Harness {
  app: NestExpressApplication;
  repo: InMemoryAuthRepository;
  redis: FakeRedis;
  ports: FakeOidcPortFactory;
  fetchMock: ReturnType<typeof vi.fn>;
  resets: string[];
}

async function boot(
  extraEnv: Record<string, string> = {},
  strategy: 'redis' | 'jwt' = 'redis',
  /** jwt con Redis: habilita la denylist de sesiones revocadas. */
  jwtDenylist = false,
): Promise<Harness> {
  const env = testEnv({
    RATE_LIMIT_AUTH_MAX: '1000',
    ...(strategy === 'jwt'
      ? { SESSION_STRATEGY: 'jwt', SESSION_JWT_KEYS: `k1:${JWT_KEY}`, REDIS_URL: '' }
      : {}),
    ...extraEnv,
  });
  const repo = new InMemoryAuthRepository();
  const redis = new FakeRedis();
  const resets: string[] = [];
  const ports = new FakeOidcPortFactory((cfg) => ({
    accessToken: fakeJwt({
      realm_access: { roles: ['crm-viewer'] },
      resource_access: { crm: { roles: ['crm:contacts.read'] } },
      'https://konnectere.test/permissions': ['crm:deals.read'],
    }),
    refreshToken: 'refresh-1',
    idToken: 'id-token-1',
    expiresIn: 300,
    idClaims: {
      sub: `${cfg.id}-sub-1`,
      email: 'ana@example.test',
      email_verified: true,
      name: 'Ana',
      preferred_username: 'ana',
      tenant_id: 't1',
      org: { group: 'g1', unit: 'u9' },
    },
  }));
  const fetchMock = vi.fn(
    async () => new Response(JSON.stringify({ data: { scopes: ['contacts_read'] } })),
  );
  const moduleRef = await Test.createTestingModule({
    imports: [
      AppModule.forRoot({ env, ...(strategy === 'redis' || jwtDenylist ? { redis } : {}) }),
    ],
  })
    .overrideProvider(AuthRepository)
    .useValue(repo)
    .overrideProvider(OidcPortFactory)
    .useValue(ports)
    .overrideProvider(HTTP_FETCH)
    .useValue(fetchMock)
    .overrideProvider(Notifier)
    .useValue({
      async sendPasswordReset(p: { link: string }) {
        resets.push(p.link);
        return { delivered: true };
      },
    })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  return { app, repo, redis, ports, fetchMock, resets };
}

type Jar = Record<string, string>;
const collect = (res: request.Response, jar: Jar): void => {
  for (const raw of (res.headers['set-cookie'] as unknown as string[] | undefined) ?? []) {
    const [pair] = raw.split(';');
    const i = (pair as string).indexOf('=');
    const name = (pair as string).slice(0, i);
    const value = (pair as string).slice(i + 1);
    if (value === '' || /expires=Thu, 01 Jan 1970/i.test(raw)) Reflect.deleteProperty(jar, name);
    else jar[name] = value;
  }
};
const cookie = (jar: Jar) =>
  Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');

describe.each(['redis', 'jwt'] as const)('auth-bff e2e (estrategia %s)', (strategy) => {
  let h: Harness;
  let http: ReturnType<typeof request>;

  beforeEach(async () => {
    h = await boot({}, strategy);
    http = request(h.app.getHttpServer());
  });
  afterEach(async () => {
    await h.app.close();
  });

  async function loginOidc(
    providerId = 'keycloak',
    returnTo = '/crm',
    jar: Jar = {},
  ): Promise<{ jar: Jar; res: request.Response }> {
    const start = await http
      .get(`${B}/login/${providerId}`)
      .query({ returnTo })
      .set('Cookie', cookie(jar));
    expect(start.status).toBe(302);
    const loginJar: Jar = { ...jar };
    collect(start, loginJar);
    const state = new URL(start.headers.location as string).searchParams.get('state');
    const res = await http
      .get(`${B}/callback/${providerId}`)
      .query({ code: 'abc', state: state as string })
      .set('Cookie', cookie(loginJar));
    collect(res, loginJar);
    return { jar: loginJar, res };
  }

  it('GET /providers es público y lista tipo/flow', async () => {
    const res = await http.get(`${B}/providers`).expect(200);
    expect(res.body.providers).toEqual([
      { id: 'keycloak', type: 'oidc', displayName: 'keycloak', icon: 'keycloak', flow: 'redirect' },
      { id: 'auth0', type: 'oidc', displayName: 'auth0', icon: 'auth0', flow: 'redirect' },
      { id: 'google', type: 'oidc', displayName: 'google', icon: 'google', flow: 'redirect' },
      { id: 'local', type: 'local', displayName: 'local', icon: 'key', flow: 'credentials' },
    ]);
    expect(res.headers['x-request-id']).toBeDefined();
  });

  it('login OIDC: 302 al IdP con cookie de estado; returnTo malicioso => 400 problem+json', async () => {
    const ok = await http.get(`${B}/login/keycloak`).query({ returnTo: '/x' });
    expect(ok.status).toBe(302);
    expect(ok.headers.location).toContain('kc.test');
    expect(ok.headers['set-cookie']?.[0]).toMatch(/knx_login=.*HttpOnly.*SameSite=Lax/i);
    const bad = await http.get(`${B}/login/keycloak`).query({ returnTo: 'https://evil.test' });
    expect(bad.status).toBe(400);
    expect(bad.headers['content-type']).toContain('application/problem+json');
    await http.get(`${B}/login/local`).expect(404); // local no es redirect: no hay GET
    await http.get(`${B}/login/nope`).expect(404);
  });

  it('flujo completo: callback -> session -> logout con CSRF', async () => {
    const { jar, res } = await loginOidc();
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('http://localhost:5173/crm');
    expect(Object.keys(jar).sort()).toEqual(['knx_csrf', 'knx_did', 'knx_sid']);
    const setCookies = (res.headers['set-cookie'] as unknown as string[]).join('\n');
    expect(setCookies).toMatch(
      /knx_sid=[^;]+; Max-Age=\d+; Path=\/; Expires=[^;]+; HttpOnly; SameSite=Lax/,
    );
    expect(setCookies).toMatch(/knx_csrf=[^;]+; Max-Age=\d+; Path=\/; Expires=[^;]+; SameSite=Lax/);
    expect(setCookies).not.toMatch(/knx_csrf=[^\n]*HttpOnly/);

    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar));
    expect(session.status).toBe(200);
    expect(session.body).toMatchObject({
      provider: 'keycloak',
      authMethod: 'oidc',
      username: 'ana',
      email: 'ana@example.test',
      roles: ['crm-viewer'],
      permissions: ['crm:contacts.read'],
    });
    expect(JSON.stringify(session.body)).not.toMatch(/token|refresh/i);
    if (strategy === 'redis') expect(h.redis.sessionKeys()[0]).toMatch(/^knx:sess:/);
    else expect(h.redis.sessionKeys()).toHaveLength(0);

    // CSRF
    await http.post(`${B}/logout`).set('Cookie', cookie(jar)).set('Origin', ORIGIN).expect(403);
    await http
      .post(`${B}/logout`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'otro')
      .expect(403);
    const out = await http
      .post(`${B}/logout`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string);
    expect(out.status).toBe(200);
    expect(out.body.endSessionUrl).toContain('id_token_hint=id-token-1');
    expect(out.body.endSessionUrl).toContain(
      'post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A5173%2F',
    );
    const cleared = (out.headers['set-cookie'] as unknown as string[]).join('\n');
    expect(cleared).toMatch(/knx_sid=;/);
    if (strategy === 'redis') {
      await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(401);
      expect(h.redis.sessionKeys()).toHaveLength(0);
    }
    expect(h.repo.events.map((e) => e.type)).toEqual(['LOGIN', 'LOGOUT']);
    // RFC 7009: el refresh token queda revocado en el IdP.
    expect(h.ports.ports.get('keycloak')!.state.revoked).toEqual([
      { token: 'refresh-1', hint: 'refresh_token' },
    ]);
  });

  it('logout: si el IdP no publica revocation_endpoint o falla, el logout local igual se completa', async () => {
    const keycloak = h.ports.ports.get('keycloak')!;
    for (const setup of [
      () => (keycloak.state.revocation = false),
      () => (keycloak.state.revokeError = new TypeError('fetch failed')),
    ]) {
      const { jar } = await loginOidc();
      setup();
      await http
        .post(`${B}/logout`)
        .set('Cookie', cookie(jar))
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', jar.knx_csrf as string)
        .expect(200);
      if (strategy === 'redis')
        await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(401);
    }
    expect(keycloak.state.revoked).toEqual([]);
  });

  it('logout sin endSession soportado devuelve endSessionUrl null', async () => {
    const { jar } = await loginOidc();
    h.ports.ports.get('keycloak')!.state.endSession = false;
    const out = await http
      .post(`${B}/logout`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string)
      .expect(200);
    expect(out.body).toEqual({ endSessionUrl: null });
  });

  it('401 problem+json sin sesión o con cookie basura', async () => {
    const res = await http.get(`${B}/session`).expect(401);
    expect(res.headers['content-type']).toContain('application/problem+json');
    expect(res.body).toMatchObject({ status: 401, title: 'No autenticado' });
    await http.get(`${B}/session`).set('Cookie', 'knx_sid=basura').expect(401);
  });

  it('anti-fixation: un login nuevo rota el sid', async () => {
    const first = await loginOidc();
    const second = await loginOidc('keycloak', '/crm', { knx_sid: first.jar.knx_sid as string });
    expect(second.jar.knx_sid).not.toBe(first.jar.knx_sid);
    if (strategy === 'redis') {
      await http.get(`${B}/session`).set('Cookie', cookie(first.jar)).expect(401);
      await http.get(`${B}/session`).set('Cookie', cookie(second.jar)).expect(200);
    }
  });

  it('callback: estado inválido, sin cookie, error del IdP, intercambio fallido y estado de otro proveedor', async () => {
    const start = await http.get(`${B}/login/keycloak`);
    const jar: Jar = {};
    collect(start, jar);
    const state = new URL(start.headers.location as string).searchParams.get('state') as string;
    await http.get(`${B}/callback/keycloak`).query({ code: 'x', state }).expect(401); // sin cookie
    await http
      .get(`${B}/callback/keycloak`)
      .query({ code: 'x', state: 'otro' })
      .set('Cookie', cookie(jar))
      .expect(401);
    await http
      .get(`${B}/callback/keycloak`)
      .query({ error: 'access_denied', state })
      .set('Cookie', cookie(jar))
      .expect(401);
    await http
      .get(`${B}/callback/auth0`)
      .query({ code: 'x', state })
      .set('Cookie', cookie(jar))
      .expect(401);
    h.ports.ports.get('keycloak')!.state.exchangeError = new Error('invalid_grant');
    const res = await http
      .get(`${B}/callback/keycloak`)
      .query({ code: 'x', state })
      .set('Cookie', cookie(jar));
    expect(res.status).toBe(401);
    expect(JSON.stringify(res.body)).not.toContain('invalid_grant');
    await new Promise((r) => setTimeout(r));
    expect(h.repo.events.every((e) => e.type === 'LOGIN_FAILED')).toBe(true);
  });

  it('refresh transparente en /session cuando el access token está por vencer', async () => {
    const keycloak = h.ports.ports.get('keycloak')!;
    keycloak.state.tokens = { ...keycloak.state.tokens, expiresIn: 5 };
    keycloak.state.refreshTokens = {
      accessToken: fakeJwt({
        resource_access: { crm: { roles: ['crm:contacts.read', 'crm:contacts.write'] } },
      }),
      refreshToken: 'refresh-2',
      expiresIn: 300,
      idClaims: { sub: 'keycloak-sub-1' },
    };
    const { jar } = await loginOidc();
    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar));
    expect(session.status).toBe(200);
    expect(keycloak.state.refreshCalls).toBe(1);
    expect(session.body.permissions).toEqual(['crm:contacts.read', 'crm:contacts.write']);
    collect(session, jar);
    await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(keycloak.state.refreshCalls).toBe(1); // ya no hace falta
  });

  it('POST /refresh: fuerza el refresh con CSRF; si falla destruye la sesión', async () => {
    const { jar } = await loginOidc();
    await http.post(`${B}/refresh`).set('Cookie', cookie(jar)).set('Origin', ORIGIN).expect(403);
    const ok = await http
      .post(`${B}/refresh`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string)
      .expect(200);
    expect(ok.body.userId).toBeDefined();
    collect(ok, jar);
    h.ports.ports.get('keycloak')!.state.refreshError = new Error('invalid_grant');
    await http
      .post(`${B}/refresh`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string)
      .expect(401);
    await new Promise((r) => setTimeout(r));
    expect(h.repo.events.map((e) => e.type)).toContain('REFRESH_FAILED');
    if (strategy === 'redis') await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(401);
  });

  it('POST /refresh: IdP caído (red o 5xx) -> 503 y la sesión se conserva', async () => {
    const { jar } = await loginOidc();
    const keycloak = h.ports.ports.get('keycloak')!;
    const refresh = () =>
      http
        .post(`${B}/refresh`)
        .set('Cookie', cookie(jar))
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', jar.knx_csrf as string);
    for (const error of [
      new TypeError('fetch failed'),
      Object.assign(new Error('server_error'), { status: 503 }),
      Object.assign(new Error('connect'), { cause: { code: 'ECONNREFUSED' } }),
    ]) {
      keycloak.state.refreshError = error;
      const res = await refresh().expect(503);
      expect(JSON.stringify(res.body)).not.toMatch(/fetch failed|server_error|ECONNREFUSED/);
    }
    await new Promise((r) => setTimeout(r));
    expect(h.repo.events.map((e) => e.type)).not.toContain('REFRESH_FAILED');
    // La sesión sigue viva: al volver el IdP, el refresh funciona.
    keycloak.state.refreshError = undefined;
    await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    await refresh().expect(200);
  });

  it('POST /refresh: 4xx del IdP (invalid_grant) destruye la sesión', async () => {
    const { jar } = await loginOidc();
    h.ports.ports.get('keycloak')!.state.refreshError = Object.assign(new Error('invalid_grant'), {
      status: 400,
      error: 'invalid_grant',
    });
    await http
      .post(`${B}/refresh`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string)
      .expect(401);
    await new Promise((r) => setTimeout(r));
    expect(h.repo.events.map((e) => e.type)).toContain('REFRESH_FAILED');
    if (strategy === 'redis') await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(401);
  });

  it('proveedor con endpoint de permisos: cache y POST /session/permissions/refresh', async () => {
    const { jar } = await loginOidc('auth0');
    expect(h.fetchMock).toHaveBeenCalledTimes(1);
    const s = await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(s.body.permissions.sort()).toEqual(['crm:contacts.read', 'crm:deals.read']);
    expect(h.fetchMock).toHaveBeenCalledTimes(1); // cache hit
    await http
      .post(`${B}/session/permissions/refresh`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .expect(403);
    const r = await http
      .post(`${B}/session/permissions/refresh`)
      .set('Cookie', cookie(jar))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', jar.knx_csrf as string)
      .expect(200);
    expect(r.body.permissions).toContain('crm:contacts.read');
    expect(h.fetchMock).toHaveBeenCalledTimes(2);
  });

  it('Google (sin roles) toma permisos de la base de datos y vincula por email verificado', async () => {
    const first = await loginOidc('keycloak');
    const userId = (await http.get(`${B}/session`).set('Cookie', cookie(first.jar))).body
      .userId as string;
    h.repo.grant(userId, 'editor', ['crm:contacts.write']);
    const g = await loginOidc('google');
    const s = await http.get(`${B}/session`).set('Cookie', cookie(g.jar)).expect(200);
    expect(s.body).toMatchObject({
      userId,
      provider: 'google',
      permissions: ['crm:contacts.write'],
      roles: ['editor'],
    });
  });

  describe('proveedor local', () => {
    beforeEach(async () => {
      const hash = await h.app
        .get(AuthRepositoryToken())
        .createUser({ email: 'ana@example.test', username: 'ana' });
      const { PasswordService } = await import('../../src/providers/local.provider.js');
      await h.repo.setPassword(hash.id, await h.app.get(PasswordService).hash(GOOD));
      h.repo.grant(hash.id, 'admin', ['platform:admin']);
    });

    it('login, sesión, refresh no aplica (400) y logout sin endSessionUrl', async () => {
      const res = await http
        .post(`${B}/login/local`)
        .send({ identifier: 'ana', password: GOOD, returnTo: '/home' });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({
        returnTo: 'http://localhost:5173/home',
        session: {
          provider: 'local',
          authMethod: 'local',
          permissions: ['platform:admin'],
          roles: ['admin'],
        },
      });
      const jar: Jar = {};
      collect(res, jar);
      await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
      await http
        .post(`${B}/refresh`)
        .set('Cookie', cookie(jar))
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', jar.knx_csrf as string)
        .expect(400);
      const out = await http
        .post(`${B}/logout`)
        .set('Cookie', cookie(jar))
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', jar.knx_csrf as string)
        .expect(200);
      expect(out.body).toEqual({ endSessionUrl: null });
    });

    it('credenciales malas => 401 genérico, lockout y validación de entrada', async () => {
      for (let i = 0; i < 3; i += 1) {
        const bad = await http
          .post(`${B}/login/local`)
          .send({ identifier: 'ana', password: 'mala' });
        expect(bad.status).toBe(401);
        expect(bad.body.detail).toBe('Credenciales inválidas');
      }
      await http.post(`${B}/login/local`).send({ identifier: 'ana', password: GOOD }).expect(401); // bloqueada
      await http.post(`${B}/login/local`).send({ identifier: 'x' }).expect(400);
      await http
        .post(`${B}/login/local`)
        .send({ identifier: 'ana', password: GOOD, returnTo: 'https://evil.test' })
        .expect(400);
      await new Promise((r) => setTimeout(r));
      expect(h.repo.events.filter((e) => e.type === 'LOGIN_FAILED').length).toBe(4);
    });

    it('forgot/reset: 202 siempre, token de un solo uso y login con la nueva clave', async () => {
      await http.post(`${B}/password/forgot`).send({ identifier: 'nadie' }).expect(202);
      expect(h.resets).toHaveLength(0);
      const forgot = await http
        .post(`${B}/password/forgot`)
        .send({ identifier: 'ana@example.test' });
      expect(forgot.status).toBe(202);
      const token = decodeURIComponent(h.resets[0]!.split('token=')[1]!);
      await http.post(`${B}/password/reset`).send({ token, password: 'corta' }).expect(422);
      await http
        .post(`${B}/password/reset`)
        .send({ token, password: 'Nueva-Clave-9876!' })
        .expect(204);
      await http
        .post(`${B}/password/reset`)
        .send({ token, password: 'Nueva-Clave-9876!' })
        .expect(401);
      await http.post(`${B}/login/local`).send({ identifier: 'ana', password: GOOD }).expect(401);
      await http
        .post(`${B}/login/local`)
        .send({ identifier: 'ana', password: 'Nueva-Clave-9876!' })
        .expect(200);
      await new Promise((r) => setTimeout(r));
      expect(h.repo.events.map((e) => e.type)).toContain('PASSWORD_RESET');
    });
  });

  it('GET /me/login-events pagina por cursor y exige sesión', async () => {
    await http.get(`${B}/me/login-events`).expect(401);
    const { jar } = await loginOidc();
    const session = (await http.get(`${B}/session`).set('Cookie', cookie(jar))).body;
    for (let i = 0; i < 3; i += 1)
      h.repo.events.push({
        ...h.repo.events[0]!,
        id: `0000000${i + 5}-0000-7000-8000-000000000000`,
        seq: 10 + i,
      });
    h.repo.events.forEach((e) => (e.subject = session.userId));
    await new Promise((r) => setTimeout(r));
    const p1 = await http
      .get(`${B}/me/login-events`)
      .query({ limit: 2 })
      .set('Cookie', cookie(jar))
      .expect(200);
    expect(p1.body.items).toHaveLength(2);
    expect(p1.body.nextCursor).toBeTruthy();
    const p2 = await http
      .get(`${B}/me/login-events`)
      .query({ limit: 2, cursor: p1.body.nextCursor })
      .set('Cookie', cookie(jar))
      .expect(200);
    expect(p2.body.items.length).toBeGreaterThan(0);
    await http
      .get(`${B}/me/login-events`)
      .query({ limit: 0 })
      .set('Cookie', cookie(jar))
      .expect(400);
  });

  it('health y docs', async () => {
    const health = await http.get(`${B}/health`).expect(200);
    expect(health.headers['x-service-version']).toBe('test');
    const ready = await http.get(`${B}/health/ready`);
    expect(ready.status).toBe(200);
    await http.get(`${B}/docs`).expect(200);
    const down = vi.spyOn(h.repo, 'ping').mockRejectedValue(new Error('db'));
    await http.get(`${B}/health/ready`).expect(503);
    down.mockRestore();
  });
});

function AuthRepositoryToken() {
  return AuthRepository;
}

describe('auth-bff e2e: rate limit, cabeceras y X-Request-Id', () => {
  it('429 problem+json tras superar el límite de login', async () => {
    const h = await boot({ RATE_LIMIT_AUTH_MAX: '3' });
    const http = request(h.app.getHttpServer());
    const codes: number[] = [];
    for (let i = 0; i < 5; i += 1) codes.push((await http.get(`${B}/login/keycloak`)).status);
    expect(codes).toEqual([302, 302, 302, 429, 429]);
    const limited = await http.get(`${B}/login/keycloak`);
    expect(limited.headers['content-type']).toContain('application/problem+json');
    // los endpoints que no son de login no usan el límite estricto
    for (let i = 0; i < 5; i += 1) await http.get(`${B}/providers`).expect(200);
    await h.app.close();
  });

  it('propaga X-Request-Id válido, genera uno si es inválido y aplica helmet', async () => {
    const h = await boot();
    const http = request(h.app.getHttpServer());
    const ok = await http.get(`${B}/providers`).set('X-Request-Id', 'req-12345678');
    expect(ok.headers['x-request-id']).toBe('req-12345678');
    const gen = await http.get(`${B}/providers`).set('X-Request-Id', '!!');
    expect(gen.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
    expect(ok.headers['x-content-type-options']).toBe('nosniff');
    expect(ok.headers['x-powered-by']).toBeUndefined();
    expect(ok.headers['access-control-allow-origin']).toBeUndefined();
    await h.app.close();
  });

  it('swagger deshabilitable', async () => {
    const h = await boot({ SWAGGER_ENABLED: 'false' });
    await request(h.app.getHttpServer()).get(`${B}/docs`).expect(404);
    await h.app.close();
  });

  it('fail_login: si el endpoint de permisos falla, el login falla y no crea sesión', async () => {
    const h = await boot({ AUTH_AUTH0_ENDPOINT_ON_FAILURE: 'fail_login' });
    h.fetchMock.mockRejectedValue(new Error('caído'));
    const http = request(h.app.getHttpServer());
    const start = await http.get(`${B}/login/auth0`);
    const jar: Jar = {};
    collect(start, jar);
    const state = new URL(start.headers.location as string).searchParams.get('state') as string;
    const res = await http
      .get(`${B}/callback/auth0`)
      .query({ code: 'x', state })
      .set('Cookie', cookie(jar));
    expect(res.status).toBe(401);
    expect(h.redis.sessionKeys()).toHaveLength(0);
    await h.app.close();
  });
});

describe('eventos de seguridad hacia content (best-effort)', () => {
  const CONTENT = 'http://content.test/api/content/v1/internal';
  const content = {
    NOTIFIER: 'content',
    CONTENT_INTERNAL_URL: CONTENT,
    CONTENT_API_KEY: 'k-content',
    AUTH_KEYCLOAK_TENANT_CLAIM_PATH: 'tenant_id',
    AUTH_KEYCLOAK_GROUP_CLAIM_PATH: 'org.group',
    AUTH_KEYCLOAK_UNIT_CLAIM_PATH: 'org.unit',
  };
  const callsTo = (h: Harness, path: string) =>
    h.fetchMock.mock.calls.filter(([url]) => String(url) === `${CONTENT}${path}`) as unknown as [
      string,
      RequestInit,
    ][];
  const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36';

  async function oidcLogin(h: Harness, jar: Jar = {}, ua = UA) {
    const http = request(h.app.getHttpServer());
    const start = await http.get(`${B}/login/keycloak`).set('Cookie', cookie(jar));
    const loginJar: Jar = { ...jar };
    collect(start, loginJar);
    const state = new URL(start.headers.location as string).searchParams.get('state') as string;
    const res = await http
      .get(`${B}/callback/keycloak`)
      .query({ code: 'abc', state })
      .set('User-Agent', ua)
      .set('X-Forwarded-For', '203.0.113.77')
      .set('Cookie', cookie(loginJar));
    collect(res, loginJar);
    return { res, jar: loginJar };
  }

  it('login: device-seen con huella derivada (sin UA crudo), cookie de dispositivo e IP enmascarada, y atributos', async () => {
    const h = await boot(content);
    h.fetchMock.mockImplementation(async () => new Response('{}', { status: 200 }));
    const { res, jar } = await oidcLogin(h);
    expect(res.status).toBe(302);
    expect(jar.knx_did).toMatch(/^[0-9a-f-]{36}$/);
    expect(res.headers['set-cookie']).toEqual(
      expect.arrayContaining([expect.stringMatching(/knx_did=.*HttpOnly/)]),
    );
    await vi.waitFor(() => expect(callsTo(h, '/security/device-seen')).toHaveLength(1));
    const [, init] = callsTo(h, '/security/device-seen')[0]!;
    const body = JSON.parse(init.body as string);
    expect(body).toMatchObject({
      label: 'Chrome en Windows',
      contact: { email: 'ana@example.test' },
    });
    expect(body.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(body)).not.toContain('Mozilla');
    expect(body.ip).toMatch(/\.0$/);
    expect((init.headers as Record<string, string>)['x-api-key']).toBe('k-content');
    await vi.waitFor(() => expect(callsTo(h, '/users/attributes')).toHaveLength(1));
    const [, attrInit] = callsTo(h, '/users/attributes')[0]!;
    expect(attrInit.method).toBe('PUT');
    expect(JSON.parse(attrInit.body as string).users[0]).toMatchObject({
      tenantId: 't1',
      groupId: 'g1',
      unitId: 'u9',
    });

    // Mismo dispositivo (cookie) y mismo navegador: misma huella aunque cambie la versión.
    const again = await oidcLogin(h, { knx_did: jar.knx_did as string }, UA.replace('120', '121'));
    expect(again.jar.knx_did).toBe(jar.knx_did);
    await vi.waitFor(() => expect(callsTo(h, '/security/device-seen')).toHaveLength(2));
    const second = JSON.parse(callsTo(h, '/security/device-seen')[1]![1].body as string);
    expect(second.fingerprint).toBe(body.fingerprint);
    await h.app.close();
  });

  it('un fallo o demora de content no bloquea ni rompe el login', async () => {
    const h = await boot(content);
    h.fetchMock.mockImplementation(() => new Promise(() => undefined));
    const started = Date.now();
    const { res } = await oidcLogin(h);
    expect(res.status).toBe(302);
    expect(Date.now() - started).toBeLessThan(3000);
    h.fetchMock.mockRejectedValue(new Error('content caído'));
    expect((await oidcLogin(h)).res.status).toBe(302);
    await h.app.close();
  });

  it('sin NOTIFIER=content o con CONTENT_SECURITY_EVENTS=false no llama a content', async () => {
    for (const env of [{}, { ...content, CONTENT_SECURITY_EVENTS: 'false' }]) {
      const h = await boot(env);
      await oidcLogin(h);
      await new Promise((r) => setTimeout(r, 20));
      expect(
        h.fetchMock.mock.calls.filter(([u]) => String(u).includes('content.test')),
      ).toHaveLength(0);
      await h.app.close();
    }
  });

  it('sin rutas de jerarquía no se informan atributos', async () => {
    const h = await boot({
      NOTIFIER: 'content',
      CONTENT_INTERNAL_URL: CONTENT,
      CONTENT_API_KEY: 'k',
    });
    h.fetchMock.mockImplementation(async () => new Response('{}'));
    await oidcLogin(h);
    await vi.waitFor(() => expect(callsTo(h, '/security/device-seen')).toHaveLength(1));
    expect(callsTo(h, '/users/attributes')).toHaveLength(0);
    await h.app.close();
  });

  it('cambio de contraseña: dispara security.password-changed con clave idempotente', async () => {
    const h = await boot(content);
    h.fetchMock.mockImplementation(async () => new Response('{}', { status: 200 }));
    const http = request(h.app.getHttpServer());
    const user = await h.repo.createUser({ email: 'ana@example.test', username: 'ana' });
    const { PasswordService } = await import('../../src/providers/local.provider.js');
    await h.repo.setPassword(user.id, await h.app.get(PasswordService).hash(GOOD));
    await http.post(`${B}/password/forgot`).send({ identifier: 'ana@example.test' }).expect(202);
    const token = decodeURIComponent(h.resets[0]!.split('token=')[1]!);
    await http
      .post(`${B}/password/reset`)
      .send({ token, password: 'Nueva-Clave-9876!' })
      .expect(204);
    await vi.waitFor(() => expect(callsTo(h, '/notify-user/event')).toHaveLength(1));
    const [, init] = callsTo(h, '/notify-user/event')[0]!;
    expect(JSON.parse(init.body as string)).toMatchObject({
      eventKey: 'security.password-changed',
      userId: user.id,
      contact: { email: 'ana@example.test' },
    });
    expect((init.headers as Record<string, string>)['idempotency-key']).toMatch(
      /^pwchanged-[0-9a-f-]{36}$/,
    );
    await h.app.close();
  });
});

describe('auth-bff e2e (jwt con Redis: denylist en logout)', () => {
  it('después del logout la cookie jwt robada ya no abre sesión', async () => {
    const h = await boot({}, 'jwt', true);
    try {
      const http = request(h.app.getHttpServer());
      const start = await http.get(`${B}/login/keycloak`).query({ returnTo: '/crm' });
      const jar: Jar = {};
      collect(start, jar);
      const state = new URL(start.headers.location as string).searchParams.get('state') as string;
      const res = await http
        .get(`${B}/callback/keycloak`)
        .query({ code: 'abc', state })
        .set('Cookie', cookie(jar));
      collect(res, jar);
      const stolen = { ...jar };
      await http.get(`${B}/session`).set('Cookie', cookie(stolen)).expect(200);
      await http
        .post(`${B}/logout`)
        .set('Cookie', cookie(jar))
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', jar.knx_csrf as string)
        .expect(200);
      expect([...h.redis.data.keys()].some((k) => k.startsWith('knx:sess:deny:'))).toBe(true);
      await http.get(`${B}/session`).set('Cookie', cookie(stolen)).expect(401);
    } finally {
      await h.app.close();
    }
  });
});

describe('auth-bff e2e (captcha del login local con guardian)', () => {
  it('sin token o con token inválido -> 403 sin tocar la contraseña; válido -> 200; caído -> 503', async () => {
    const h = await boot({
      LOGIN_CAPTCHA_PROVIDER: 'guardian',
      LOGIN_CAPTCHA_SITEVERIFY_URL: 'https://captcha.acme.test/captcha/v1/siteverify',
      LOGIN_CAPTCHA_SECRET: 'site-secret-example',
    });
    try {
      const http = request(h.app.getHttpServer());
      let captchaUp = true;
      h.fetchMock.mockImplementation((async (url: string, init?: RequestInit) => {
        if (!String(url).includes('/siteverify'))
          return new Response(JSON.stringify({ data: { scopes: [] } }));
        if (!captchaUp) throw new TypeError('fetch failed');
        const form = new URLSearchParams(init?.body as string);
        return new Response(
          JSON.stringify({ success: form.get('response') === 'good-token', action: 'login' }),
        );
      }) as never);
      const user = await h.repo.createUser({ email: 'lu@example.test', username: 'lu' });
      const { PasswordService } = await import('../../src/providers/local.provider.js');
      await h.repo.setPassword(user.id, await h.app.get(PasswordService).hash(GOOD));
      const login = (extra: Record<string, string>) =>
        http.post(`${B}/login/local`).send({ identifier: 'lu', password: GOOD, ...extra });
      await login({}).expect(403);
      await login({ captchaToken: 'bad-token' }).expect(403);
      await login({ captchaToken: 'good-token' }).expect(200);
      captchaUp = false;
      await login({ captchaToken: 'good-token' }).expect(503);
      expect(h.repo.events.filter((e) => e.type === 'LOGIN_FAILED')).toHaveLength(3);
    } finally {
      await h.app.close();
    }
  });
});
