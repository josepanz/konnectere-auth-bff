import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppModule } from '../../src/app.module.js';
import { configureApp } from '../../src/bootstrap.js';
import { HTTP_FETCH } from '../../src/permissions/permissions.service.js';
import { Notifier } from '../../src/providers/local.provider.js';
import { OidcPortFactory } from '../../src/providers/oidc.port.js';
import { AuthRepository } from '../../src/repository/auth.repository.js';
import { testEnv } from '../support/env.js';
import {
  FakeOidcPortFactory,
  FakeRedis,
  InMemoryAuthRepository,
  signedAccessToken,
} from '../support/fakes.js';

const B = '/api/auth/v1';
const ISSUER = 'https://id.acme.test';
const API = 'https://api.acme.test';

const GUARDIAN_ENV = {
  AUTH_PROVIDERS: 'guardian,local',
  AUTH_GUARDIAN_PRESET: 'guardian',
  AUTH_GUARDIAN_ISSUER: ISSUER,
  AUTH_GUARDIAN_CLIENT_ID: 'cl_acme',
  AUTH_GUARDIAN_CLIENT_SECRET: 'secret',
  AUTH_GUARDIAN_RESOURCE: API,
  PERMISSIONS_MAP: JSON.stringify({ format: 'colon', module: 'acme' }),
  RATE_LIMIT_AUTH_MAX: '1000',
};

/** IdP falso con forma de guardian: access token JWT firmado con `aud` = recurso y el claim `permissions`. */
async function boot(accessToken: () => Promise<string>) {
  const fetchSpy = vi.fn(async () => new Response('{}'));
  const ports = new FakeOidcPortFactory(() => ({
    accessToken: '',
    refreshToken: 'grt1_r',
    expiresIn: 900,
    idClaims: { sub: 'usr_1', email: 'ana@acme.test', email_verified: true, name: 'Ana' },
  }));
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.forRoot({ env: testEnv(GUARDIAN_ENV), redis: new FakeRedis() })],
  })
    .overrideProvider(AuthRepository)
    .useValue(new InMemoryAuthRepository())
    .overrideProvider(OidcPortFactory)
    .useValue(ports)
    .overrideProvider(HTTP_FETCH)
    .useValue(fetchSpy)
    .overrideProvider(Notifier)
    .useValue({ sendPasswordReset: async () => ({ delivered: true }) })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  const port = ports.ports.get('guardian');
  if (!port) throw new Error('sin puerto guardian');
  port.state.tokens = { ...port.state.tokens, accessToken: await accessToken() };
  return { app, fetchSpy, port };
}

async function login(app: NestExpressApplication) {
  const http = request(app.getHttpServer());
  const start = await http.get(`${B}/login/guardian`).expect(302);
  const location = new URL(start.headers.location as string);
  const loginCookie = (start.headers['set-cookie'] as unknown as string[])
    .map((c) => c.split(';')[0] as string)
    .join('; ');
  const callback = await http
    .get(`${B}/callback/guardian`)
    .query({ code: 'x', state: location.searchParams.get('state') as string })
    .set('Cookie', loginCookie);
  return { http, location, callback };
}

describe('preset guardian de punta a punta (IdP falso)', () => {
  let app: NestExpressApplication | undefined;
  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  it('pide resource, valida el access token y traduce permissions con PERMISSIONS_MAP', async () => {
    const booted = await boot(() =>
      signedAccessToken(
        { sub: 'usr_1', permissions: ['orders:read', 'orders:write'] },
        { issuer: ISSUER, audience: [API, ISSUER] },
      ),
    );
    app = booted.app;
    const { http, location, callback } = await login(app);
    expect(location.searchParams.getAll('resource')).toEqual([API]);
    expect(callback.status).toBe(302);
    const cookies = (callback.headers['set-cookie'] as unknown as string[])
      .map((c) => c.split(';')[0] as string)
      .join('; ');
    const session = await http.get(`${B}/session`).set('Cookie', cookies).expect(200);
    expect((session.body.permissions as string[]).sort()).toEqual([
      'acme:orders.read',
      'acme:orders.write',
    ]);
    expect(booted.port.state.verifyCalls).toBe(1);
    // Ya no consulta /v1/me.
    expect(booted.fetchSpy).not.toHaveBeenCalled();
  });

  it('un access token con otra audiencia rechaza el login (sin sesión)', async () => {
    const booted = await boot(() =>
      signedAccessToken(
        { sub: 'usr_1', permissions: ['orders:read'] },
        { issuer: ISSUER, audience: `${ISSUER}/v1/me` },
      ),
    );
    app = booted.app;
    const { callback } = await login(app);
    expect(callback.status).toBe(401);
    const setCookie = (callback.headers['set-cookie'] as unknown as string[] | undefined) ?? [];
    expect(setCookie.some((c) => c.startsWith('knx_sid=') && !c.startsWith('knx_sid=;'))).toBe(
      false,
    );
  });

  it('sin AUTH_GUARDIAN_RESOURCE el arranque falla con un error claro', async () => {
    const { AUTH_GUARDIAN_RESOURCE: _r, ...env } = GUARDIAN_ENV;
    expect(() => AppModule.forRoot({ env: testEnv(env), redis: new FakeRedis() })).toThrow(
      'Falta AUTH_GUARDIAN_RESOURCE',
    );
  });
});
