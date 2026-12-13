import { describe, expect, it, vi } from 'vitest';
import { ConfigError, loadConfig, type AppConfig } from '../config/app-config.js';
import { testEnv } from '../../test/support/env.js';
import { FakeRedis } from '../../test/support/fakes.js';
import { SessionRevoker, USER_INDEX_PREFIX } from '../admin/session-revoker.js';
import { SecuritySettings, parseSecurity } from '../config/security-settings.js';
import { PasswordService } from '../providers/local.provider.js';
import type { LocalProviderConfig } from '../config/providers-config.js';
import { ContentNotifier } from '../providers/content.notifier.js';
import { SessionPermissions } from './session-permissions.js';
import type { AuthSession } from './auth-session.js';

const prod = (extra: Record<string, string> = {}) =>
  testEnv({ NODE_ENV: 'production', COOKIE_SECURE: 'true', AUTH_PROVIDERS: 'local', ...extra });

describe('config del notifier', () => {
  it('en producción con notifier log (implícito) falla al arrancar', () => {
    expect(() => loadConfig(prod())).toThrow(ConfigError);
    expect(() => loadConfig(prod())).toThrow(/NOTIFIER=log/);
  });
  it('ALLOW_LOG_NOTIFIER=true lo permite explícitamente', () => {
    const cfg = loadConfig(prod({ ALLOW_LOG_NOTIFIER: 'true' }));
    expect(cfg.notifier).toEqual({ kind: 'log', printLinks: false });
  });
  it('content exige URL con el prefijo interno y API key', () => {
    expect(() => loadConfig(prod({ NOTIFIER: 'content' }))).toThrow(/CONTENT_INTERNAL_URL/);
    expect(() =>
      loadConfig(prod({ CONTENT_INTERNAL_URL: 'http://c:3004/api', CONTENT_API_KEY: 'k' })),
    ).toThrow(/api\/content\/v1\/internal/);
    const cfg = loadConfig(
      prod({
        CONTENT_INTERNAL_URL: 'http://c:3004/api/content/v1/internal/',
        CONTENT_API_KEY: 'k',
      }),
    );
    expect(cfg.notifier.kind).toBe('content');
  });
  it('en desarrollo el default sigue siendo log', () => {
    expect(loadConfig(testEnv()).notifier.kind).toBe('log');
  });
});

describe('ContentNotifier', () => {
  const opts = {
    baseUrl: 'http://c/api/content/v1/internal',
    apiKey: 'k',
    resetTemplate: 'password-reset',
    locale: 'es',
    timeoutMs: 1000,
  };
  const notice = {
    to: 'a@b.c',
    link: 'http://x/r?token=t',
    expiresAt: new Date(Date.now() + 1_800_000),
    userId: 'u1',
  };
  const reply = (status: number, body: unknown) =>
    vi.fn().mockImplementation(async () => new Response(JSON.stringify(body), { status }));

  it('envía plantilla por M2M con Idempotency-Key estable y reporta delivered', async () => {
    const fetchMock = reply(201, { status: 'ACCEPTED', simulated: false });
    const n = new ContentNotifier(opts, fetchMock);
    await expect(n.sendPasswordReset(notice)).resolves.toEqual({ delivered: true });
    await n.sendPasswordReset(notice);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('http://c/api/content/v1/internal/messages');
    const headers = init.headers as Record<string, string>;
    expect(headers['x-api-key']).toBe('k');
    expect(headers['idempotency-key']).toMatch(/^pwreset-[0-9a-f]{40}$/);
    expect((fetchMock.mock.calls[1] as [string, RequestInit])[1].headers).toMatchObject({
      'idempotency-key': headers['idempotency-key'],
    });
    expect(JSON.parse(init.body as string)).toMatchObject({
      channel: 'email',
      to: 'a@b.c',
      template: 'password-reset',
      templateData: { url: notice.link, expiresInMinutes: 30 },
    });
  });
  it.each([
    ['HTTP 503', () => reply(503, {})],
    ['REJECTED', () => reply(201, { status: 'REJECTED' })],
    ['UNAVAILABLE', () => reply(201, { status: 'UNAVAILABLE' })],
    ['simulado (proveedor log)', () => reply(201, { status: 'ACCEPTED', simulated: true })],
    ['red caída', () => vi.fn().mockRejectedValue(new Error('ECONNREFUSED'))],
  ])('%s -> delivered false sin lanzar', async (_name, make) => {
    await expect(new ContentNotifier(opts, make()).sendPasswordReset(notice)).resolves.toEqual({
      delivered: false,
    });
  });
});

function revoker(redis: FakeRedis, absolute = 28800): SessionRevoker {
  const config = { session: { strategy: 'redis', absoluteTtlSeconds: absolute } } as AppConfig;
  return new SessionRevoker(config, redis);
}
const stored = (userId: string) => JSON.stringify({ userId, expiresAt: Date.now() + 1000 });

describe('índice de sesiones por usuario', () => {
  it('track indexa con TTL = vida absoluta y revoke borra sólo por índice, sin SCAN, tras la ventana', async () => {
    const redis = new FakeRedis();
    // La marca de inicio quedó hace más que la vida absoluta: ya no hay sesiones sin indexar.
    redis.data.set('knx:usess-since', String(Date.now() - 100_000_000));
    const r = revoker(redis);
    await r.onModuleInit();
    redis.data.set('knx:sess:a', stored('u1'));
    redis.data.set('knx:sess:b', stored('u1'));
    redis.data.set('knx:sess:c', stored('u2'));
    await r.track('u1', 'a');
    await r.track('u1', 'b');
    await r.track('u2', 'c');
    expect(redis.ttls.get(`${USER_INDEX_PREFIX}u1`)).toBe(28800);
    await expect(r.revokeUser('u1')).resolves.toBe(2);
    expect(redis.scanCalls).toBe(0);
    expect(redis.sessionKeys()).toEqual(['knx:sess:c']);
    expect(redis.sets.has(`${USER_INDEX_PREFIX}u1`)).toBe(false);
  });
  it('durante la ventana de transición también revoca sesiones previas sin índice (SCAN)', async () => {
    const redis = new FakeRedis();
    const r = revoker(redis);
    await r.onModuleInit();
    redis.data.set('knx:sess:old', stored('u1'));
    redis.data.set('knx:sess:new', stored('u1'));
    await r.track('u1', 'new');
    await expect(r.revokeUser('u1')).resolves.toBe(2);
    expect(redis.scanCalls).toBe(1);
  });
});

describe('recarga periódica de permisos de la fuente database', () => {
  const session = (loadedAt: number): AuthSession =>
    ({
      userId: 'u',
      provider: 'google',
      createdAt: Date.now() - 10_000_000,
      databaseLoadedAt: loadedAt,
      tokens: { accessToken: '', accessTokenExpiresAt: 0 },
      permissionParts: { database: ['x'] },
    }) as unknown as AuthSession;
  const make = (ttl: number) => {
    const applied: boolean[] = [];
    const registry = {
      get: () => ({ config: { permissionsSource: ['database'], endpoint: undefined } }),
    };
    const sp = new SessionPermissions(
      registry as never,
      {} as never,
      {
        permissionsDbReloadSeconds: ttl,
      } as AppConfig,
    );
    sp.apply = (async (s: AuthSession, _m: string, _t: unknown, refresh: boolean) => {
      applied.push(refresh);
      return s;
    }) as never;
    return { sp, applied };
  };
  it('relee la base cuando venció el TTL y no antes; 0 lo desactiva', async () => {
    const stale = make(300);
    await stale.sp.reloadStale(session(Date.now() - 301_000));
    expect(stale.applied).toEqual([true]);
    const fresh = make(300);
    await fresh.sp.reloadStale(session(Date.now() - 10_000));
    expect(fresh.applied).toEqual([]);
    const off = make(0);
    await off.sp.reloadStale(session(Date.now() - 999_000));
    expect(off.applied).toEqual([]);
  });
});

describe('settings de seguridad desde admin-bff', () => {
  const opts = {
    baseUrl: 'http://a/api/admin/v1/internal',
    apiKey: 'k',
    cacheSeconds: 60,
    timeoutMs: 1000,
  };
  const ok = (settings: Record<string, unknown>) =>
    vi
      .fn()
      .mockImplementation(async () => new Response(JSON.stringify({ settings }), { status: 200 }));

  it('parsea minutos a segundos e ignora valores inválidos', () => {
    expect(
      parseSecurity({ 'security.sessionIdleMinutes': 10, 'security.passwordMinLength': 16 }),
    ).toEqual({
      idleTtlSeconds: 600,
      passwordMinLength: 16,
    });
    expect(
      parseSecurity({ 'security.sessionIdleMinutes': 'x', 'security.passwordMinLength': -1 }),
    ).toEqual({});
  });
  it('cachea: una sola llamada dentro del TTL y envía X-Api-Key', async () => {
    const fetchMock = ok({ 'security.sessionIdleMinutes': 5 });
    const s = new SecuritySettings(opts, fetchMock);
    expect(await s.idleTtlSeconds()).toBe(300);
    expect(await s.idleTtlSeconds()).toBe(300);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('http://a/api/admin/v1/internal/settings');
    expect((init.headers as Record<string, string>)['x-api-key']).toBe('k');
  });
  it('si admin falla conserva el último valor; sin historial devuelve vacío', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ settings: { 'security.passwordMinLength': 20 } })),
      )
      .mockRejectedValue(new Error('down'));
    const s = new SecuritySettings({ ...opts, cacheSeconds: 0 }, fetchMock);
    expect(await s.passwordMinLength()).toBe(20);
    expect(await s.passwordMinLength()).toBe(20);
    const cold = new SecuritySettings(opts, vi.fn().mockRejectedValue(new Error('down')));
    expect(await cold.values()).toEqual({});
  });
  it('sin configuración no hace nada', async () => {
    const fetchMock = ok({});
    expect(await new SecuritySettings(undefined, fetchMock).values()).toEqual({});
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('PasswordService.check aplica el mayor entre el piso global y el del proveedor', async () => {
    const local = { passwordMinLength: 12 } as LocalProviderConfig;
    const pw = new PasswordService({ memoryKiB: 1024, timeCost: 1 }, async () => 20);
    expect(await pw.check('Abcdefghij1!', local)).toContain('mínimo 20 caracteres');
    expect(
      await new PasswordService({ memoryKiB: 1024, timeCost: 1 }).check('Abcdefghij1!x', local),
    ).toEqual([]);
  });
  it('config: ADMIN_INTERNAL_URL exige API key y prefijo', () => {
    expect(() =>
      loadConfig(testEnv({ ADMIN_INTERNAL_URL: 'http://a/api/admin/v1/internal' })),
    ).toThrow(/juntas/);
    expect(() =>
      loadConfig(testEnv({ ADMIN_INTERNAL_URL: 'http://a/x', ADMIN_API_KEY: 'k' })),
    ).toThrow(/api\/admin\/v1\/internal/);
    expect(
      loadConfig(
        testEnv({ ADMIN_INTERNAL_URL: 'http://a/api/admin/v1/internal/', ADMIN_API_KEY: 'k' }),
      ).adminSettings?.baseUrl,
    ).toBe('http://a/api/admin/v1/internal');
  });
});
