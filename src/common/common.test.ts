import { describe, expect, it } from 'vitest';
import { extractBoolean, extractFirst, extractStrings } from './claim-path.js';
import { authCookieNames } from './cookies.js';
import { decodeJwtPayload } from './jwt.js';
import { resolveReturnTo } from './return-to.js';
import { stripTrailingSlashes } from './strip-slashes.js';
import { loadConfig, ConfigError } from '../config/app-config.js';
import { ProviderConfigError } from '../config/providers-config.js';
import { testEnv } from '../../test/support/env.js';
import { fakeJwt } from '../../test/support/fakes.js';

describe('claim-path', () => {
  const keycloak = {
    realm_access: { roles: ['crm-viewer', 'offline_access'] },
    resource_access: {
      crm: { roles: ['crm:contacts.read'] },
      auth: { roles: ['auth:sessions.read'] },
    },
  };
  it('comodines sobre objetos (Keycloak)', () => {
    expect(extractStrings(keycloak, 'resource_access.*.roles')).toEqual([
      'crm:contacts.read',
      'auth:sessions.read',
    ]);
    expect(extractStrings(keycloak, '$.realm_access.roles')).toEqual([
      'crm-viewer',
      'offline_access',
    ]);
  });
  it('claims con URL entre corchetes y arrays (Auth0/Entra)', () => {
    const auth0 = {
      'https://x.test/permissions': ['a:b.c'],
      roles: ['r1', 'r2'],
      list: [{ n: 'x' }, { n: 'y' }],
    };
    expect(extractStrings(auth0, "['https://x.test/permissions']")).toEqual(['a:b.c']);
    expect(extractStrings(auth0, 'roles')).toEqual(['r1', 'r2']);
    expect(extractStrings(auth0, 'roles[0]')).toEqual(['r1']);
    expect(extractStrings(auth0, 'list[*].n')).toEqual(['x', 'y']);
    expect(extractStrings(auth0, 'list.*.n')).toEqual(['x', 'y']);
  });
  it('rutas inexistentes o tipos inesperados devuelven vacío', () => {
    expect(extractStrings(keycloak, 'nope.x')).toEqual([]);
    expect(extractStrings('texto', 'a')).toEqual([]);
    expect(extractStrings({ a: 5 }, 'a')).toEqual([]);
    expect(extractStrings({ a: ['x'] }, 'a[3]')).toEqual([]);
    expect(extractStrings({ a: 'x' }, 'a[0]')).toEqual([]);
    expect(extractFirst({ a: 'x' }, 'a')).toBe('x');
  });
  it('extractBoolean', () => {
    expect(extractBoolean({ v: true }, 'v')).toBe(true);
    expect(extractBoolean({ v: 'false' }, 'v')).toBe(false);
    expect(extractBoolean({ v: 'true' }, 'v')).toBe(true);
    expect(extractBoolean({}, 'v')).toBeUndefined();
    expect(extractBoolean({ a: 1 }, 'a.b')).toBeUndefined();
    expect(extractBoolean({ a: { b: 'x' } }, 'a.*')).toBeUndefined();
  });
  it('decodeJwtPayload tolera basura', () => {
    expect(decodeJwtPayload(fakeJwt({ a: 1 }))).toEqual({ a: 1 });
    expect(decodeJwtPayload('opaco')).toEqual({});
    expect(decodeJwtPayload(undefined)).toEqual({});
    expect(decodeJwtPayload('a.!!!.c')).toEqual({});
  });
});

describe('resolveReturnTo (anti open-redirect)', () => {
  const policy = {
    appBaseUrl: 'http://localhost:5173',
    allowedOrigins: ['http://localhost:5173', 'https://app.example.test'],
  };
  it('acepta rutas relativas y orígenes permitidos', () => {
    expect(resolveReturnTo(undefined, policy)).toBe('http://localhost:5173/');
    expect(resolveReturnTo('', policy)).toBe('http://localhost:5173/');
    expect(resolveReturnTo('/crm/contacts?x=1', policy)).toBe(
      'http://localhost:5173/crm/contacts?x=1',
    );
    expect(resolveReturnTo('https://app.example.test/x', policy)).toBe(
      'https://app.example.test/x',
    );
  });
  it.each([
    '//evil.test',
    'https://evil.test/',
    'javascript:alert(1)',
    '/\\evil.test',
    'https://user:pw@app.example.test/',
    'https://app.example.test.evil.test/',
    'crm/relativo',
    '/ok\nX: y',
    'http://[bad',
    'x'.repeat(3000),
  ])('rechaza %s', (value) => {
    expect(() => resolveReturnTo(value, policy)).toThrow('returnTo no permitido');
  });
});

describe('loadConfig', () => {
  it('parsea proveedores de ejemplo (Keycloak, Auth0 con endpoint, Google, local)', () => {
    const cfg = loadConfig(testEnv());
    expect(cfg.providers.map((p) => p.id)).toEqual(['keycloak', 'auth0', 'google', 'local']);
    const auth0 = cfg.providers[1];
    expect(auth0?.type === 'oidc' && auth0.redirectUri).toBe(
      'http://localhost:3001/api/auth/v1/callback/auth0',
    );
    expect(auth0?.endpoint).toMatchObject({
      auth: 'bearer_user_token',
      method: 'GET',
      retries: 1,
      onFailure: 'deny',
    });
    expect(cfg.providers[2]?.linkByEmail).toBe(true);
    expect(cfg.swaggerEnabled).toBe(true);
    expect(cfg.allowedReturnOrigins).toEqual(['http://localhost:5173']);
  });
  it('Entra ID: roles en el claim `roles` y issuer v2.0', () => {
    const cfg = loadConfig(
      testEnv({
        AUTH_PROVIDERS: 'entra',
        AUTH_ENTRA_TYPE: 'oidc',
        AUTH_ENTRA_ISSUER: 'https://login.microsoftonline.test/tenant/v2.0',
        AUTH_ENTRA_CLIENT_ID: 'e',
        AUTH_ENTRA_CLIENT_SECRET: 's',
        AUTH_ENTRA_PERMISSIONS_CLAIM_PATH: 'roles',
        AUTH_ENTRA_CLAIM_USERNAME: 'preferred_username',
        AUTH_ENTRA_END_SESSION: 'true',
      }),
    );
    expect(cfg.providers[0]).toMatchObject({ id: 'entra', permissionsClaimPath: 'roles' });
  });
  it('rechaza configuración inválida con todos los problemas', () => {
    expect(() => loadConfig({})).toThrow(ConfigError);
    expect(() => loadConfig(testEnv({ SESSION_STRATEGY: 'redis', REDIS_URL: '' }))).toThrow(
      'REDIS_URL',
    );
    expect(() => loadConfig(testEnv({ SESSION_STRATEGY: 'jwt' }))).toThrow('SESSION_JWT_KEYS');
    expect(() =>
      loadConfig(testEnv({ SESSION_STRATEGY: 'jwt', SESSION_JWT_KEYS: 'sinformato' })),
    ).toThrow('formato');
    expect(() => loadConfig(testEnv({ NODE_ENV: 'production', COOKIE_SECURE: 'false' }))).toThrow(
      'COOKIE_SECURE',
    );
    expect(() => loadConfig(testEnv({ AUTH_PROVIDERS: ' ' }))).toThrow('AUTH_PROVIDERS');
    expect(() => loadConfig(testEnv({ AUTH_PROVIDERS: 'keycloak,keycloak' }))).toThrow(
      ProviderConfigError,
    );
    expect(() => loadConfig(testEnv({ AUTH_PROVIDERS: 'Bad_ID' }))).toThrow();
    expect(() => loadConfig(testEnv({ AUTH_GOOGLE_ISSUER: '' }))).toThrow('AUTH_GOOGLE_ISSUER');
    expect(() => loadConfig(testEnv({ AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH: '' }))).toThrow(
      'PERMISSIONS_CLAIM_PATH',
    );
    expect(() => loadConfig(testEnv({ AUTH_LOCAL_PERMISSIONS_SOURCE: 'claims' }))).toThrow(
      'no aplica',
    );
    expect(() => loadConfig(testEnv({ AUTH_GOOGLE_PERMISSIONS_SOURCE: 'magia' }))).toThrow(
      'desconocida',
    );
    expect(() => loadConfig(testEnv({ AUTH_AUTH0_ENDPOINT_URL: '' }))).toThrow('ENDPOINT_URL');
    expect(() =>
      loadConfig(
        testEnv({
          AUTH_LOCAL_PERMISSIONS_SOURCE: 'database,endpoint',
          AUTH_LOCAL_ENDPOINT_URL: 'https://x.test',
          AUTH_LOCAL_ENDPOINT_AUTH: 'bearer_user_token',
        }),
      ),
    ).toThrow('sólo aplica a proveedores oidc');
  });
  it('cookies y orígenes: prefijo por defecto knx, COOKIE_PREFIX validado y allowlist desde APP_BASE_URL', () => {
    const cfg = loadConfig(testEnv());
    expect(cfg.cookies).toEqual({ prefix: 'knx', secure: false });
    expect(cfg.origins).toEqual({
      allowedOrigins: ['http://localhost:5173'],
      allowSameSite: false,
    });
    expect(authCookieNames(cfg.cookies)).toEqual({
      session: 'knx_sid',
      csrf: 'knx_csrf',
      login: 'knx_login',
      device: 'knx_did',
    });
    const acme = loadConfig(
      testEnv({
        COOKIE_PREFIX: 'acme',
        COOKIE_SECURE: 'true',
        ALLOWED_ORIGINS: 'https://app.acme.test, https://admin.acme.test/',
        CSRF_ALLOW_SAME_SITE: 'true',
      }),
    );
    expect(authCookieNames(acme.cookies)).toEqual({
      session: '__Host-acme_sid',
      csrf: '__Host-acme_csrf',
      login: 'acme_login',
      device: 'acme_did',
    });
    expect(acme.origins).toEqual({
      allowedOrigins: ['https://app.acme.test', 'https://admin.acme.test'],
      allowSameSite: true,
    });
    const shared = loadConfig(
      testEnv({ COOKIE_PREFIX: 'acme', COOKIE_SECURE: 'true', COOKIE_DOMAIN: 'acme.test' }),
    );
    expect(authCookieNames(shared.cookies).csrf).toBe('acme_csrf');
    expect(() => loadConfig(testEnv({ COOKIE_PREFIX: 'Acme' }))).toThrow(ConfigError);
    expect(() => loadConfig(testEnv({ COOKIE_PREFIX: 'a' }))).toThrow('COOKIE_PREFIX');
    expect(() => loadConfig(testEnv({ CSRF_ALLOW_SAME_SITE: 'quizas' }))).toThrow(ConfigError);
  });
  it('en producción exige https para el issuer', () => {
    expect(() => loadConfig(testEnv({ NODE_ENV: 'production', COOKIE_SECURE: 'true' }))).toThrow(
      'https',
    );
  });
  it('merged = claims + database', () => {
    const cfg = loadConfig(
      testEnv({
        AUTH_GOOGLE_PERMISSIONS_SOURCE: 'merged',
        AUTH_GOOGLE_PERMISSIONS_CLAIM_PATH: 'groups',
      }),
    );
    expect(cfg.providers[2]?.permissionsSource).toEqual(['claims', 'database']);
  });
});

describe('stripTrailingSlashes', () => {
  it('quita todas las barras finales y conserva el resto', () => {
    expect(stripTrailingSlashes('https://app.test///')).toBe('https://app.test');
    expect(stripTrailingSlashes('https://app.test/a/b')).toBe('https://app.test/a/b');
    expect(stripTrailingSlashes('///')).toBe('');
    expect(stripTrailingSlashes('')).toBe('');
  });

  it('es lineal con entradas patológicas', () => {
    const started = Date.now();
    expect(stripTrailingSlashes(`${'/'.repeat(200_000)}x`)).toBe(`${'/'.repeat(200_000)}x`);
    expect(Date.now() - started).toBeLessThan(500);
  });
});
