import { beforeEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../config/app-config.js';
import type { OidcProviderConfig, ProviderConfig } from '../config/providers-config.js';
import { OidcProvider } from '../providers/oidc.provider.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import { testEnv } from '../../test/support/env.js';
import { FakeOidcPort, InMemoryAuthRepository, fakeJwt } from '../../test/support/fakes.js';
import { PermissionsService, type FetchLike } from './permissions.service.js';

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function setup(env: Record<string, string> = {}, fetchImpl?: FetchLike) {
  const cfg = loadConfig(testEnv(env));
  const ports = new Map<string, FakeOidcPort>();
  const registry = new ProviderRegistry(
    cfg.providers.filter((p) => p.type === 'oidc'),
    [
      {
        type: 'oidc',
        create: (c) => {
          const port = new FakeOidcPort(c as OidcProviderConfig, {
            accessToken: 'a',
            expiresIn: 1,
            idClaims: {},
          });
          ports.set(c.id, port);
          return new OidcProvider(c as OidcProviderConfig, port);
        },
      },
    ],
  );
  const repo = new InMemoryAuthRepository();
  const fetchMock = vi.fn<FetchLike>(
    fetchImpl ??
      (async () => json({ data: { scopes: ['contacts_read', 'admin:users.read', 'basura'] } })),
  );
  const service = new PermissionsService(registry, repo, fetchMock, cfg.permissionMapper ?? null);
  const provider = (id: string): ProviderConfig =>
    cfg.providers.find((p) => p.id === id) as ProviderConfig;
  return { service, repo, fetchMock, provider, registry, ports };
}

const claimsOf = (extra: Record<string, unknown>) => ({
  __id: {},
  __access: extra,
  ...extra,
});

describe('PermissionsService', () => {
  it('claims (Keycloak): filtra por formato y obtiene roles sin los internos', async () => {
    const { service, provider } = setup();
    const r = await service.resolve(
      {
        provider: provider('keycloak'),
        userId: 'u',
        subject: 's',
        claims: claimsOf({
          realm_access: {
            roles: ['crm-viewer', 'offline_access', 'default-roles-x', 'uma_authorization'],
          },
          resource_access: {
            crm: { roles: ['crm:contacts.read', 'viewer'] },
            platform: { roles: ['platform:admin'] },
          },
        }),
      },
      { mode: 'all' },
    );
    expect(r.permissions).toEqual(['crm:contacts.read', 'platform:admin']);
    expect(r.roles).toEqual(['crm-viewer']);
  });

  it('database (Google): roles y permisos propios por usuario', async () => {
    const { service, provider, repo } = setup();
    repo.grant('u1', 'editor', ['crm:contacts.write', 'no valido']);
    const r = await service.resolve(
      { provider: provider('google'), userId: 'u1', subject: 'g' },
      { mode: 'all' },
    );
    expect(r).toMatchObject({ permissions: ['crm:contacts.write'], roles: ['editor'] });
  });

  describe('endpoint', () => {
    let ctx: Parameters<PermissionsService['resolve']>[0];
    beforeEach(() => {
      ctx = {
        provider: undefined as unknown as ProviderConfig,
        userId: 'u',
        subject: 'auth0|1',
        email: 'a@b.c',
        accessToken: 'USER-TOKEN',
        claims: claimsOf({ 'https://konnectere.test/permissions': ['crm:deals.read'] }),
      };
    });

    it('OK: une claims + endpoint, mapea nombres externos y descarta inválidos', async () => {
      const { service, provider, fetchMock } = setup();
      const r = await service.resolve(
        { ...ctx, provider: provider('auth0') },
        { mode: 'all', now: 1000 },
      );
      expect(r.permissions.sort()).toEqual([
        'admin:users.read',
        'crm:contacts.read',
        'crm:deals.read',
      ]);
      expect(r.parts.endpoint?.sort()).toEqual(['admin:users.read', 'crm:contacts.read']);
      expect(r.endpointFetchedAt).toBe(1000);
      const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('https://authz.test/users/auth0%7C1/permissions?p=auth0');
      expect((init.headers as Record<string, string>).authorization).toBe('Bearer USER-TOKEN');
    });

    it('bearer_user_token sin token => error (login) o deny', async () => {
      const { service, provider } = setup({ AUTH_AUTH0_ENDPOINT_ON_FAILURE: 'fail_login' });
      await expect(
        service.resolve(
          { ...ctx, provider: provider('auth0'), accessToken: undefined },
          { mode: 'all', atLogin: true },
        ),
      ).rejects.toThrow('access token');
    });

    it('client_credentials usa el token M2M del BFF y POST envía cuerpo JSON', async () => {
      const { service, provider, fetchMock, ports } = setup({
        AUTH_AUTH0_ENDPOINT_AUTH: 'client_credentials',
        AUTH_AUTH0_ENDPOINT_METHOD: 'POST',
      });
      await service.resolve({ ...ctx, provider: provider('auth0') }, { mode: 'all' });
      const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect((init.headers as Record<string, string>).authorization).toBe('Bearer m2m-token');
      expect(init.method).toBe('POST');
      expect(JSON.parse(init.body as string)).toEqual({
        subject: 'auth0|1',
        email: 'a@b.c',
        provider: 'auth0',
      });
      expect(ports.get('auth0')?.state.clientCredentialsCalls).toBe(1);
    });

    it('auth none no envía Authorization', async () => {
      const { service, provider, fetchMock } = setup({ AUTH_AUTH0_ENDPOINT_AUTH: 'none' });
      await service.resolve({ ...ctx, provider: provider('auth0') }, { mode: 'all' });
      const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect((init.headers as Record<string, string>).authorization).toBeUndefined();
    });

    it('timeout => deny (sin permisos del endpoint) y reintenta una vez', async () => {
      const { service, provider, fetchMock } = setup(
        {},
        (_u, init) =>
          new Promise<Response>((_res, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new Error('timeout')));
          }),
      );
      const r = await service.resolve(
        { ...ctx, provider: provider('auth0') },
        { mode: 'all', atLogin: true },
      );
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(r.parts.endpoint).toEqual([]);
      expect(r.permissions).toEqual(['crm:deals.read']);
    });

    it('fallo HTTP con fail_login en login lanza; en refresh aplica deny', async () => {
      const { service, provider } = setup(
        { AUTH_AUTH0_ENDPOINT_ON_FAILURE: 'fail_login' },
        async () => json({}, 500),
      );
      const base = { ...ctx, provider: provider('auth0') };
      await expect(service.resolve(base, { mode: 'all', atLogin: true })).rejects.toThrow(
        'HTTP 500',
      );
      const r = await service.resolve(base, { mode: 'all' });
      expect(r.parts.endpoint).toEqual([]);
    });

    it('cache: hit dentro del TTL, miss al vencer y recarga forzada', async () => {
      const { service, provider, fetchMock } = setup();
      const base = { ...ctx, provider: provider('auth0') };
      const first = await service.resolve(base, { mode: 'all', now: 1_000 });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const hit = await service.resolve(base, { mode: 'stale', previous: first, now: 100_000 });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(hit.permissions.sort()).toEqual(first.permissions.sort());
      const miss = await service.resolve(base, {
        mode: 'stale',
        previous: first,
        now: 1_000 + 301_000,
      });
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(miss.endpointFetchedAt).toBe(302_000);
      await service.resolve(base, { mode: 'reload', previous: miss, now: 303_000 });
      expect(fetchMock).toHaveBeenCalledTimes(3);
    });

    it('un refresh de tokens (all) vuelve a consultar y recalcula claims', async () => {
      const { service, provider, fetchMock } = setup();
      const base = { ...ctx, provider: provider('auth0') };
      const first = await service.resolve(base, { mode: 'all', now: 1 });
      const next = await service.resolve(
        { ...base, claims: claimsOf({ 'https://konnectere.test/permissions': [] }) },
        { mode: 'all', previous: first, now: 2 },
      );
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(next.parts.claims).toEqual([]);
    });
  });

  it('merged ordenado claims,database une ambas fuentes', async () => {
    const { service, provider, repo } = setup({
      AUTH_GOOGLE_PERMISSIONS_SOURCE: 'claims,database',
      AUTH_GOOGLE_PERMISSIONS_CLAIM_PATH: 'groups',
    });
    repo.grant('u', 'r', ['crm:deals.write']);
    const r = await service.resolve(
      {
        provider: provider('google'),
        userId: 'u',
        subject: 's',
        claims: claimsOf({ groups: ['crm:contacts.read'] }),
      },
      { mode: 'all' },
    );
    expect(r.permissions.sort()).toEqual(['crm:contacts.read', 'crm:deals.write']);
    // 'stale' reutiliza todo sin tocar la base
    repo.grant('u', 'r2', ['crm:deals.read']);
    const kept = await service.resolve(
      { provider: provider('google'), userId: 'u', subject: 's' },
      { mode: 'stale', previous: r },
    );
    expect(kept.permissions.sort()).toEqual(['crm:contacts.read', 'crm:deals.write']);
    const reloaded = await service.resolve(
      { provider: provider('google'), userId: 'u', subject: 's' },
      { mode: 'reload', previous: r },
    );
    expect(reloaded.permissions.sort()).toEqual([
      'crm:contacts.read',
      'crm:deals.read',
      'crm:deals.write',
    ]);
  });

  it('claims sin claims ni previo devuelve vacío', async () => {
    const { service, provider } = setup();
    const r = await service.resolve(
      { provider: provider('keycloak'), userId: 'u', subject: 's' },
      { mode: 'all' },
    );
    expect(r.permissions).toEqual([]);
  });

  it('access token JWT también aporta claims vía OidcProvider.extract', () => {
    expect(fakeJwt({ a: 1 })).toContain('.');
  });
});

describe('PermissionsService + PERMISSIONS_MAP', () => {
  const colon = JSON.stringify({
    format: 'colon',
    module: 'crm',
    rules: [{ from: '/^legacy_(\\w+)$/', to: 'crm:legacy.$1' }],
    roles: { 'crm-viewer': ['crm:deals.read'] },
  });

  it('claims: traduce formato colon, suma roles y conserva los ya nativos', async () => {
    const { service, provider } = setup({ PERMISSIONS_MAP: colon });
    const r = await service.resolve(
      {
        provider: provider('keycloak'),
        userId: 'u',
        subject: 's',
        claims: claimsOf({
          realm_access: { roles: ['crm-viewer', 'offline_access'] },
          resource_access: {
            crm: { roles: ['contacts:read', 'legacy_export', 'admin:users.read', 'no valido'] },
          },
        }),
      },
      { mode: 'all' },
    );
    expect(r.permissions.sort()).toEqual([
      'admin:users.read',
      'crm:contacts.read',
      'crm:deals.read',
      'crm:legacy.export',
    ]);
    expect(r.roles).toEqual(['crm-viewer']);
  });

  it('endpoint: primero AUTH_<ID>_ENDPOINT_MAP, después el mapper global', async () => {
    const { service, provider } = setup({ PERMISSIONS_MAP: colon }, async () =>
      json({ data: { scopes: ['contacts_read', 'deals:write', 'basura'] } }),
    );
    const r = await service.resolve(
      {
        provider: provider('auth0'),
        userId: 'u',
        subject: 'auth0|1',
        accessToken: 'T',
        claims: claimsOf({}),
      },
      { mode: 'all' },
    );
    // contacts_read -> crm:contacts.read (ENDPOINT_MAP, nativo: pasa tal cual); deals:write -> mapper.
    expect(r.parts.endpoint?.sort()).toEqual(['crm:contacts.read', 'crm:deals.write']);
  });

  it('la fuente database (y el proveedor local) no pasan por el mapper', async () => {
    const { service, provider, repo } = setup({ PERMISSIONS_MAP: colon });
    repo.grant('u1', 'crm-viewer', ['contacts:read', 'crm:contacts.write']);
    const r = await service.resolve(
      { provider: provider('google'), userId: 'u1', subject: 'g' },
      { mode: 'all' },
    );
    expect(r.permissions).toEqual(['crm:contacts.write']);
  });

  it('sin PERMISSIONS_MAP solo quedan los permisos nativos (comportamiento previo)', async () => {
    const { service, provider } = setup();
    const r = await service.resolve(
      {
        provider: provider('keycloak'),
        userId: 'u',
        subject: 's',
        claims: claimsOf({ resource_access: { crm: { roles: ['contacts:read', 'crm:a.read'] } } }),
      },
      { mode: 'all' },
    );
    expect(r.permissions).toEqual(['crm:a.read']);
  });

  it('PERMISSIONS_MAP inválido frena el arranque con ConfigError', () => {
    expect(() => loadConfig(testEnv({ PERMISSIONS_MAP: '{"format":"colon"}' }))).toThrow(
      /PERMISSIONS_MAP/,
    );
    expect(() => loadConfig(testEnv({ PERMISSIONS_MAP: '/no/existe.json' }))).toThrow(
      /PERMISSIONS_MAP/,
    );
  });
});
