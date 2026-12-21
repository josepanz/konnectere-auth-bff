import { createHash, randomBytes } from 'node:crypto';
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
import { AppModule } from '../../src/app.module.js';
import { SESSION_TOKEN_REFRESHED } from '../../src/auth/session-token.service.js';
import { configureApp } from '../../src/bootstrap.js';
import { Notifier, PasswordService } from '../../src/providers/local.provider.js';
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
const REFRESH = `${B}/internal/session/refresh`;
const KEY = 'proxy-service-key';
const GOOD = 'Correcta-123456!';

class RecordingSink implements AuditEventSink {
  readonly events: AuditEventDraft[] = [];
  emit(event: AuditEventDraft): void {
    this.events.push(event);
  }
}

interface Harness {
  app: NestExpressApplication;
  repo: InMemoryAuthRepository;
  ports: FakeOidcPortFactory;
  sink: RecordingSink;
}

async function boot(strategy: 'redis' | 'jwt'): Promise<Harness> {
  const env = testEnv({
    RATE_LIMIT_AUTH_MAX: '1000',
    SERVICE_API_KEYS: `proxy-bff:${createHash('sha256').update(KEY).digest('hex')}`,
    ...(strategy === 'jwt'
      ? { SESSION_STRATEGY: 'jwt', SESSION_JWT_KEYS: `k1:${JWT_KEY}`, REDIS_URL: '' }
      : {}),
  });
  const repo = new InMemoryAuthRepository();
  const sink = new RecordingSink();
  const ports = new FakeOidcPortFactory((cfg) => ({
    accessToken: fakeJwt({ resource_access: { crm: { roles: ['crm:contacts.read'] } } }),
    refreshToken: 'refresh-1',
    idToken: 'id-token-1',
    expiresIn: 300,
    idClaims: { sub: `${cfg.id}-sub-1`, email: 'ana@example.test', email_verified: true },
  }));
  const moduleRef = await Test.createTestingModule({
    imports: [
      AppModule.forRoot({ env, ...(strategy === 'redis' ? { redis: new FakeRedis() } : {}) }),
    ],
  })
    .overrideProvider(AuthRepository)
    .useValue(repo)
    .overrideProvider(OidcPortFactory)
    .useValue(ports)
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
  return { app, repo, ports, sink };
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve));

function cookieValue(res: request.Response, name: string): string {
  const raw = (res.headers['set-cookie'] as unknown as string[] | undefined) ?? [];
  const found = raw.map((c) => c.split(';')[0] as string).find((c) => c.startsWith(`${name}=`));
  if (!found) throw new Error(`sin cookie ${name}`);
  return found.slice(name.length + 1);
}

describe.each(['redis', 'jwt'] as const)(
  'POST /internal/session/refresh (sesión %s)',
  (strategy) => {
    let h: Harness;
    let http: ReturnType<typeof request>;
    const call = (body: unknown, key: string | null = KEY) => {
      const req = http.post(REFRESH);
      return (key ? req.set('X-Api-Key', key) : req).send(body as object);
    };

    beforeEach(async () => {
      h = await boot(strategy);
      http = request(h.app.getHttpServer());
    });
    afterEach(async () => {
      await h.app.close();
    });

    async function loginOidc(): Promise<string> {
      const start = await http.get(`${B}/login/keycloak`).expect(302);
      const state = new URL(start.headers.location as string).searchParams.get('state') as string;
      const stateCookie = cookieValue(start, 'knx_login');
      const res = await http
        .get(`${B}/callback/keycloak`)
        .query({ code: 'abc', state })
        .set('Cookie', `knx_login=${stateCookie}`);
      expect(res.status).toBe(302);
      return cookieValue(res, 'knx_sid');
    }

    const keycloak = () => h.ports.ports.get('keycloak')!;
    const expiring = () => {
      keycloak().state.tokens = { ...keycloak().state.tokens, expiresIn: 5 };
      keycloak().state.refreshTokens = {
        accessToken: 'access-2',
        refreshToken: 'refresh-2',
        expiresIn: 300,
        idClaims: { sub: 'keycloak-sub-1' },
      };
    };

    it('exige X-Api-Key válida (sin cookie ni CSRF) y valida el cuerpo', async () => {
      const sid = await loginOidc();
      await call({ sid }, null).expect(401);
      await call({ sid }, 'otra-clave').expect(401);
      await call({}).expect(400);
      await call({ sid, extra: 1 }).expect(400);
      await call({ sid: 'corto' }).expect(400);
    });

    it('token vigente: lo devuelve sin refrescar, no-store y sin otros tokens', async () => {
      const sid = await loginOidc();
      const before = Date.now();
      const res = await call({ sid }).expect(200);
      expect(res.headers['cache-control']).toBe('no-store');
      expect(Object.keys(res.body).sort()).toEqual(['accessToken', 'accessTokenExpiresAt']);
      expect(res.body.accessToken).toBe(keycloak().state.tokens.accessToken);
      expect(res.body.accessTokenExpiresAt).toBeGreaterThan(before + 200_000);
      expect(keycloak().state.refreshCalls).toBe(0);
      await tick();
      const event = h.sink.events.find((e) => e.code === SESSION_TOKEN_REFRESHED);
      expect(event).toMatchObject({
        outcome: 'success',
        actor: 'service:proxy-bff',
        detail: { channel: 'm2m', provider: 'keycloak', refreshed: false },
      });
      expect(JSON.stringify(h.sink.events)).not.toContain(res.body.accessToken as string);
    });

    it('token por vencer: refresca con el refresh token del IdP y lo persiste (redis)', async () => {
      expiring();
      const sid = await loginOidc();
      const res = await call({ sid }).expect(200);
      expect(res.body.accessToken).toBe('access-2');
      expect(keycloak().state.refreshCalls).toBe(1);
      await call({ sid }).expect(200);
      // redis persiste el token nuevo; con jwt la cookie es el estado y no se puede reescribir.
      expect(keycloak().state.refreshCalls).toBe(strategy === 'redis' ? 1 : 2);
      await tick();
      expect(
        h.sink.events.some(
          (e) =>
            e.code === SESSION_TOKEN_REFRESHED &&
            e.outcome === 'success' &&
            e.detail?.refreshed === true,
        ),
      ).toBe(true);
    });

    it('404 sesión inexistente', async () => {
      await call({ sid: randomBytes(24).toString('base64url') }).expect(404);
    });

    it('400 sesión de proveedor local', async () => {
      const user = await h.repo.createUser({ email: 'lu@example.test', username: 'lu' });
      await h.repo.setPassword(user.id, await h.app.get(PasswordService).hash(GOOD));
      const login = await http
        .post(`${B}/login/local`)
        .send({ identifier: 'lu', password: GOOD })
        .expect(200);
      const res = await call({ sid: cookieValue(login, 'knx_sid') }).expect(400);
      expect(res.body.detail ?? res.body.title).toMatch(/local/);
    });

    it('401 sin refresh token cuando el access token venció', async () => {
      keycloak().state.tokens = {
        accessToken: 'solo-access',
        expiresIn: 5,
        idClaims: { sub: 'keycloak-sub-1', email: 'ana@example.test', email_verified: true },
      };
      const sid = await loginOidc();
      await call({ sid }).expect(401);
      expect(keycloak().state.refreshCalls).toBe(0);
    });

    it('401 sin filtrar detalles si el IdP rechaza el refresh; la sesión se destruye', async () => {
      expiring();
      const sid = await loginOidc();
      keycloak().state.refreshError = new Error('invalid_grant: token revocado');
      const res = await call({ sid }).expect(401);
      expect(JSON.stringify(res.body)).not.toContain('invalid_grant');
      await tick();
      expect(h.repo.events.map((e) => e.type)).toContain('REFRESH_FAILED');
      expect(
        h.sink.events.some((e) => e.code === SESSION_TOKEN_REFRESHED && e.outcome === 'failure'),
      ).toBe(true);
      if (strategy === 'redis') await call({ sid }).expect(404);
    });
  },
);
