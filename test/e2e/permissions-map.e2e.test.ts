import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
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
  fakeJwt,
} from '../support/fakes.js';

const B = '/api/auth/v1';

/** IdP que entrega permisos `<recurso>:<acción>` (formato `colon`) y roles propios. */
async function boot(env: Record<string, string>): Promise<NestExpressApplication> {
  const ports = new FakeOidcPortFactory((cfg) => ({
    accessToken: fakeJwt({
      realm_access: { roles: ['auditor'] },
      resource_access: { acme: { roles: ['orders:read', 'orders:write', 'no valido'] } },
    }),
    refreshToken: 'r',
    expiresIn: 300,
    idClaims: { sub: `${cfg.id}-sub`, email: 'ana@example.test', email_verified: true },
  }));
  const moduleRef = await Test.createTestingModule({
    imports: [
      AppModule.forRoot({
        env: testEnv({ RATE_LIMIT_AUTH_MAX: '1000', ...env }),
        redis: new FakeRedis(),
      }),
    ],
  })
    .overrideProvider(AuthRepository)
    .useValue(new InMemoryAuthRepository())
    .overrideProvider(OidcPortFactory)
    .useValue(ports)
    .overrideProvider(HTTP_FETCH)
    .useValue(async () => new Response('{}'))
    .overrideProvider(Notifier)
    .useValue({ sendPasswordReset: async () => ({ delivered: true }) })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app, 'test');
  await app.init();
  return app;
}

async function loginPermissions(app: NestExpressApplication): Promise<string[]> {
  const http = request(app.getHttpServer());
  const start = await http.get(`${B}/login/keycloak`).expect(302);
  const state = new URL(start.headers.location as string).searchParams.get('state') as string;
  const loginCookie = (start.headers['set-cookie'] as unknown as string[])
    .map((c) => c.split(';')[0] as string)
    .join('; ');
  const callback = await http
    .get(`${B}/callback/keycloak`)
    .query({ code: 'x', state })
    .set('Cookie', loginCookie)
    .expect(302);
  const cookies = (callback.headers['set-cookie'] as unknown as string[])
    .map((c) => c.split(';')[0] as string)
    .join('; ');
  const session = await http.get(`${B}/session`).set('Cookie', cookies).expect(200);
  return (session.body.permissions as string[]).sort();
}

describe('PERMISSIONS_MAP en el login OIDC', () => {
  let app: NestExpressApplication | undefined;
  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  it('traduce claims en formato colon y suma los permisos de los roles', async () => {
    app = await boot({
      PERMISSIONS_MAP: JSON.stringify({
        format: 'colon',
        module: 'acme',
        roles: { auditor: ['admin:audit.read'] },
      }),
    });
    expect(await loginPermissions(app)).toEqual([
      'acme:orders.read',
      'acme:orders.write',
      'admin:audit.read',
    ]);
  });

  it('sin PERMISSIONS_MAP los permisos no nativos se descartan (comportamiento previo)', async () => {
    app = await boot({});
    expect(await loginPermissions(app)).toEqual([]);
  });
});
