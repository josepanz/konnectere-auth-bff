import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppModule } from '../../src/app.module.js';
import { configureApp } from '../../src/bootstrap.js';
import { HTTP_FETCH } from '../../src/permissions/permissions.service.js';
import { PasswordService } from '../../src/providers/local.provider.js';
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
const ACR1 = 'urn:guardian:acr:1';
const ACR2 = 'urn:guardian:acr:2';
const ACR3 = 'urn:guardian:acr:3';
const GOOD = 'Correcta-123456!';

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
const now = () => Math.floor(Date.now() / 1000);

describe.each(['redis', 'jwt'] as const)('step-up e2e (estrategia %s)', (strategy) => {
  let app: NestExpressApplication;
  let http: ReturnType<typeof request>;
  let ports: FakeOidcPortFactory;
  let repo: InMemoryAuthRepository;

  /** Lo que devuelve el IdP falso en el próximo canje: sujeto, acr y auth_time del id_token. */
  function idpReturns(claims: { sub?: string; acr?: string; auth_time?: number }): void {
    const port = ports.ports.get('keycloak')!;
    port.state.tokens = {
      ...port.state.tokens,
      idClaims: {
        sub: 'keycloak-sub-1',
        email: 'ana@example.test',
        email_verified: true,
        preferred_username: 'ana',
        ...claims,
      },
    };
  }

  beforeEach(async () => {
    const env = testEnv({
      RATE_LIMIT_AUTH_MAX: '1000',
      ...(strategy === 'jwt'
        ? { SESSION_STRATEGY: 'jwt', SESSION_JWT_KEYS: `k1:${JWT_KEY}`, REDIS_URL: '' }
        : {}),
    });
    repo = new InMemoryAuthRepository();
    const redis = new FakeRedis();
    ports = new FakeOidcPortFactory(() => ({
      accessToken: fakeJwt({ resource_access: { crm: { roles: ['crm:contacts.read'] } } }),
      refreshToken: 'refresh-1',
      idToken: 'id-token-1',
      expiresIn: 300,
      idClaims: {},
    }));
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule.forRoot({ env, ...(strategy === 'redis' ? { redis } : {}) })],
    })
      .overrideProvider(AuthRepository)
      .useValue(repo)
      .overrideProvider(OidcPortFactory)
      .useValue(ports)
      .overrideProvider(HTTP_FETCH)
      .useValue(vi.fn(async () => new Response('{}')))
      .compile();
    app = moduleRef.createNestApplication<NestExpressApplication>();
    configureApp(app, 'test');
    await app.init();
    http = request(app.getHttpServer());
  });
  afterEach(async () => {
    await app.close();
  });

  /** Sigue la redirección al IdP falso y vuelve por el callback. */
  async function callback(start: request.Response, jar: Jar): Promise<request.Response> {
    collect(start, jar);
    const state = new URL(start.headers.location as string).searchParams.get('state');
    const res = await http
      .get(`${B}/callback/keycloak`)
      .query({ code: 'abc', state: state as string })
      .set('Cookie', cookie(jar));
    collect(res, jar);
    return res;
  }

  async function login(acr = ACR1, authTime = now() - 3600): Promise<Jar> {
    idpReturns({ acr, auth_time: authTime });
    const jar: Jar = {};
    const res = await callback(await http.get(`${B}/login/keycloak`).query({ returnTo: '/' }), jar);
    expect(res.status).toBe(302);
    return jar;
  }

  it('el login guarda acr y auth_time del id_token en la sesión', async () => {
    const authTime = now() - 3600;
    const jar = await login(ACR1, authTime);
    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(session.body).toMatchObject({ acr: ACR1, authTime });
  });

  it('valida sesión, acr, maxAge y returnTo antes de ir al IdP (sin open redirect)', async () => {
    await http.get(`${B}/step-up`).expect(401);
    const jar = await login();
    const bad = [
      { returnTo: 'https://evil.test/x' },
      { returnTo: '//evil.test' },
      { acr: 'urn:otro:acr' },
      { acr: 'con espacio' },
      { maxAge: 'abc' },
      { maxAge: '-1' },
      { maxAge: '86401' },
      { extra: '1' },
    ];
    for (const query of bad) {
      const res = await http.get(`${B}/step-up`).query(query).set('Cookie', cookie(jar));
      expect(res.status, JSON.stringify(query)).toBe(400);
      expect(res.headers['content-type']).toContain('application/problem+json');
    }
  });

  it('redirige al IdP con acr_values y max_age; un IdP que devuelve acr menor no eleva la sesión', async () => {
    const jar = await login();
    const sid = jar.knx_sid;
    const start = await http
      .get(`${B}/step-up`)
      .query({ maxAge: '300', returnTo: '/admin/roles' })
      .set('Cookie', cookie(jar));
    expect(start.status).toBe(302);
    const location = new URL(start.headers.location as string);
    expect(location.origin).toBe('http://kc.test');
    expect(location.searchParams.get('acr_values')).toBe(ACR2);
    expect(location.searchParams.get('max_age')).toBe('300');

    idpReturns({ acr: ACR1, auth_time: now() });
    const res = await callback(start, jar);
    expect(res.status).toBe(401);
    expect(ports.ports.get('keycloak')!.state.lastCheck?.maxAge).toBe(300);
    // La sesión anterior sigue igual y sin elevar.
    expect(jar.knx_sid).toBe(sid);
    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(session.body.acr).toBe(ACR1);
    expect(repo.events.at(-1)?.type).toBe('LOGIN_FAILED');
  });

  it('auth_time viejo o ausente con maxAge: 401', async () => {
    for (const claims of [{ acr: ACR2, auth_time: now() - 3600 }, { acr: ACR2 }]) {
      const jar = await login();
      const start = await http
        .get(`${B}/step-up`)
        .query({ maxAge: '60' })
        .set('Cookie', cookie(jar));
      idpReturns(claims);
      expect((await callback(start, jar)).status).toBe(401);
    }
  });

  it('otro usuario en el IdP: 401 sin tocar la sesión', async () => {
    const jar = await login();
    const start = await http.get(`${B}/step-up`).set('Cookie', cookie(jar));
    idpReturns({ sub: 'keycloak-sub-otro', acr: ACR3, auth_time: now() });
    expect((await callback(start, jar)).status).toBe(401);
    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(session.body.acr).toBe(ACR1);
  });

  it('step-up exitoso: sesión rotada con el acr y auth_time nuevos y vuelta a returnTo', async () => {
    const jar = await login();
    const oldJar = { ...jar };
    const start = await http
      .get(`${B}/step-up`)
      .query({ acr: ACR2, returnTo: '/admin/roles/7' })
      .set('Cookie', cookie(jar));
    // Sin maxAge en el pedido rige STEP_UP_MAX_AGE_SECONDS (900 por defecto).
    expect(new URL(start.headers.location as string).searchParams.get('max_age')).toBe('900');
    const authTime = now();
    idpReturns({ acr: ACR3, auth_time: authTime });
    const res = await callback(start, jar);
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('http://localhost:5173/admin/roles/7');
    expect(jar.knx_sid).not.toBe(oldJar.knx_sid);
    const session = await http.get(`${B}/session`).set('Cookie', cookie(jar)).expect(200);
    expect(session.body).toMatchObject({ acr: ACR3, authTime, username: 'ana' });
    if (strategy === 'redis') {
      await http.get(`${B}/session`).set('Cookie', cookie(oldJar)).expect(401);
    }
  });

  it('una sesión local no puede hacer step-up (400)', async () => {
    const user = await repo.createUser({ email: 'lu@example.test', username: 'lu' });
    await repo.setPassword(user.id, await app.get(PasswordService).hash(GOOD));
    repo.grant(user.id, 'admin', ['platform:admin']);
    const res = await http.post(`${B}/login/local`).send({ identifier: 'lu', password: GOOD });
    expect(res.status).toBe(200);
    const jar: Jar = {};
    collect(res, jar);
    await http.get(`${B}/step-up`).set('Cookie', cookie(jar)).expect(400);
  });
});
