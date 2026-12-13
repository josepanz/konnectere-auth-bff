import { describe, expect, it, vi } from 'vitest';
import { ForbiddenException } from '@nestjs/common';
import { loadConfig } from '../config/app-config.js';
import { LoginEventsService } from '../events/login-events.service.js';
import { slidingExpiry, secondsUntil } from '../session/session-policy.js';
import { testEnv, LOGIN_SECRET } from '../../test/support/env.js';
import { InMemoryAuthRepository } from '../../test/support/fakes.js';
import { toPublicSession, type AuthSession } from './auth-session.js';
import { IdentityService } from './identity.service.js';
import { LoginStateService } from './login-state.service.js';

const cfg = loadConfig(testEnv());
const keycloak = cfg.providers[0]!;
const google = cfg.providers[2]!;

describe('IdentityService', () => {
  it('crea usuario + identidad y luego reutiliza (actualiza perfil)', async () => {
    const repo = new InMemoryAuthRepository();
    const svc = new IdentityService(repo);
    const first = await svc.resolveUser(keycloak, {
      subject: 's1',
      email: 'a@example.test',
      emailVerified: true,
      name: 'Ana',
    });
    const again = await svc.resolveUser(keycloak, {
      subject: 's1',
      emailVerified: true,
      name: 'Ana B',
      picture: 'http://p',
    });
    expect(again.id).toBe(first.id);
    expect(again.displayName).toBe('Ana B');
    expect(repo.users.size).toBe(1);
    expect(repo.users.get(first.id)?.avatarUrl).toBe('http://p');
  });

  it('vincula por email verificado sólo si linkByEmail está activo', async () => {
    const repo = new InMemoryAuthRepository();
    const svc = new IdentityService(repo);
    const base = await svc.resolveUser(keycloak, {
      subject: 'k1',
      email: 'x@example.test',
      emailVerified: true,
    });
    // keycloak (linkByEmail=false): otra identidad con el mismo email crea OTRO usuario sin email
    const other = await svc.resolveUser(
      { ...keycloak, id: 'otro' },
      { subject: 'o1', email: 'x@example.test', emailVerified: true },
    );
    expect(other.id).not.toBe(base.id);
    expect(other.email).toBeNull();
    // google (linkByEmail=true): se vincula al usuario existente
    const linked = await svc.resolveUser(google, {
      subject: 'g1',
      email: 'x@example.test',
      emailVerified: true,
    });
    expect(linked.id).toBe(base.id);
    expect(
      repo.identities
        .filter((i) => i.userId === base.id)
        .map((i) => i.provider)
        .sort(),
    ).toEqual(['google', 'keycloak']);
    // email no verificado: no vincula
    const unverified = await svc.resolveUser(google, {
      subject: 'g2',
      email: 'x@example.test',
      emailVerified: false,
    });
    expect(unverified.id).not.toBe(base.id);
  });

  it('rechaza usuarios deshabilitados', async () => {
    const repo = new InMemoryAuthRepository();
    const svc = new IdentityService(repo);
    const user = await svc.resolveUser(keycloak, {
      subject: 'd',
      email: 'd@example.test',
      emailVerified: true,
    });
    (repo.users.get(user.id) as { status: string }).status = 'DISABLED';
    await expect(
      svc.resolveUser(keycloak, { subject: 'd', emailVerified: true }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    await expect(
      svc.resolveUser(google, { subject: 'g', email: 'd@example.test', emailVerified: true }),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('carrera de creación: reintenta la lectura', async () => {
    const repo = new InMemoryAuthRepository();
    const existing = await repo.createUser(
      { email: 'r@example.test' },
      { provider: 'keycloak', subject: 'race' },
    );
    const spy = vi.spyOn(repo, 'findUserByIdentity').mockResolvedValueOnce(null);
    vi.spyOn(repo, 'createUser').mockRejectedValueOnce(new Error('unique'));
    const user = await new IdentityService(repo).resolveUser(keycloak, {
      subject: 'race',
      emailVerified: false,
    });
    expect(user.id).toBe(existing.id);
    expect(spy).toHaveBeenCalledTimes(2);
    vi.spyOn(repo, 'findUserByIdentity').mockResolvedValue(null);
    vi.spyOn(repo, 'createUser').mockRejectedValue(new Error('boom'));
    await expect(
      new IdentityService(repo).resolveUser(keycloak, { subject: 'z', emailVerified: false }),
    ).rejects.toThrow('boom');
  });
});

describe('LoginStateService', () => {
  const state = {
    providerId: 'keycloak',
    state: 's',
    nonce: 'n',
    codeVerifier: 'v',
    returnTo: 'http://localhost:5173/x',
  };
  it('sella y abre; rechaza manipulado, vacío o con otra clave', async () => {
    const svc = new LoginStateService(LOGIN_SECRET);
    const sealed = await svc.seal(state);
    expect(await svc.open(sealed)).toEqual(state);
    // Valores largos del estado en claro: una palabra corta podría aparecer por azar en el base64 aleatorio.
    expect(sealed).not.toContain(state.returnTo);
    expect(sealed).not.toContain(JSON.stringify(state));
    expect(await svc.open(`${sealed.slice(0, -3)}AAA`)).toBeNull();
    expect(await svc.open(undefined)).toBeNull();
    expect(
      await new LoginStateService(Buffer.alloc(32, 1).toString('base64')).open(sealed),
    ).toBeNull();
  });
  it('exige clave de 32 bytes', () => {
    expect(() => new LoginStateService('corta')).toThrow('32 bytes');
  });
});

describe('LoginEventsService', () => {
  it('registra sin bloquear y no propaga fallos de la base', async () => {
    const repo = new InMemoryAuthRepository();
    const svc = new LoginEventsService(repo);
    svc.record({ subject: 'u', type: 'LOGIN', provider: 'local', userAgent: 'x'.repeat(900) });
    await new Promise((r) => setTimeout(r));
    expect(repo.events).toHaveLength(1);
    expect(repo.events[0]?.userAgent).toHaveLength(512);
    repo.failEvents = true;
    expect(() => svc.record({ subject: 'u', type: 'LOGOUT' })).not.toThrow();
    vi.spyOn(repo, 'recordLoginEvent').mockImplementation(() => {
      throw new Error('sync');
    });
    expect(() => svc.record({ subject: 'u', type: 'LOGOUT' })).not.toThrow();
    await new Promise((r) => setTimeout(r));
  });
});

describe('sesión', () => {
  it('slidingExpiry respeta idle y absoluto', () => {
    const ttl = { idleTtlSeconds: 100, absoluteTtlSeconds: 300 };
    expect(slidingExpiry(0, ttl, 0)).toBe(100_000);
    expect(slidingExpiry(0, ttl, 250_000)).toBe(300_000);
    expect(secondsUntil(10_500, 0)).toBe(11);
    expect(secondsUntil(0, 5)).toBe(1);
  });
  it('toPublicSession no filtra tokens ni datos internos', () => {
    const stored = {
      sid: 'x',
      userId: 'u',
      provider: 'p',
      authMethod: 'oidc',
      username: 'n',
      roles: [],
      permissions: [],
      expiresAt: 1,
      createdAt: 0,
      tokens: { accessToken: 'SECRETO', refreshToken: 'SECRETO2', accessTokenExpiresAt: 0 },
      subject: 's',
      permissionParts: { claims: [] },
      email: 'e@x.y',
      displayName: 'N',
      avatarUrl: 'http://a',
    } as AuthSession;
    const json = JSON.stringify(toPublicSession(stored));
    expect(json).not.toContain('SECRETO');
    expect(json).not.toContain('permissionParts');
    expect(JSON.parse(json)).toMatchObject({
      email: 'e@x.y',
      avatarUrl: 'http://a',
      provider: 'p',
      authMethod: 'oidc',
    });
  });
});
