import { beforeEach, describe, expect, it } from 'vitest';
import {
  UnauthorizedException,
  UnprocessableEntityException,
  ForbiddenException,
} from '@nestjs/common';
import { loadConfig } from '../config/app-config.js';
import type { LocalProviderConfig, OidcProviderConfig } from '../config/providers-config.js';
import { testEnv } from '../../test/support/env.js';
import { FakeOidcPort, InMemoryAuthRepository, fakeJwt } from '../../test/support/fakes.js';
import {
  InvalidCredentialsError,
  LocalProvider,
  LogNotifier,
  Notifier,
  PasswordService,
} from './local.provider.js';
import { OidcProvider } from './oidc.provider.js';
import { ProviderRegistry } from './provider.registry.js';

const cfg = loadConfig(testEnv());
const oidc = (id: string) => cfg.providers.find((p) => p.id === id) as OidcProviderConfig;

describe('OidcProvider con dos mapeos de claims distintos', () => {
  it('Keycloak: sub/preferred_username y permisos en resource_access.*.roles', async () => {
    const tokens = {
      accessToken: fakeJwt({
        realm_access: { roles: ['crm-viewer', 'default-roles-konnectere', 'offline_access'] },
        resource_access: { crm: { roles: ['crm:contacts.read'] } },
      }),
      idToken: 'id',
      expiresIn: 300,
      idClaims: {
        sub: 'kc-1',
        email: 'a@example.test',
        email_verified: true,
        name: 'Ana',
        preferred_username: 'ana',
        picture: 'http://p',
      },
    };
    const provider = new OidcProvider(oidc('keycloak'), new FakeOidcPort(oidc('keycloak'), tokens));
    const result = await provider.complete('?code=1&state=s', {
      codeVerifier: 'v',
      state: 's',
      nonce: 'n',
    });
    expect(result.identity).toEqual({
      subject: 'kc-1',
      email: 'a@example.test',
      emailVerified: true,
      name: 'Ana',
      username: 'ana',
      picture: 'http://p',
    });
    expect(provider.extract(result.claims, 'resource_access.*.roles')).toEqual([
      'crm:contacts.read',
    ]);
    expect(provider.extract(result.claims, 'realm_access.roles')).toContain('crm-viewer');
  });

  it('Auth0: claim namespaced y email_verified ausente', async () => {
    const tokens = {
      accessToken: 'opaco-no-jwt',
      expiresIn: 60,
      idClaims: {
        sub: 'auth0|9',
        nickname: 'x',
        'https://konnectere.test/permissions': ['crm:deals.read'],
        email: 'b@example.test',
      },
    };
    const config = oidc('auth0');
    const provider = new OidcProvider(config, new FakeOidcPort(config, tokens));
    const result = await provider.complete('?code=1', {
      codeVerifier: 'v',
      state: 's',
      nonce: 'n',
    });
    expect(result.identity.subject).toBe('auth0|9');
    expect(result.identity.emailVerified).toBe(false);
    expect(provider.extract(result.claims, config.permissionsClaimPath as string)).toEqual([
      'crm:deals.read',
    ]);
  });

  it('falla si falta el claim de sujeto', async () => {
    const config = oidc('keycloak');
    const provider = new OidcProvider(
      config,
      new FakeOidcPort(config, { accessToken: 'x', expiresIn: 1, idClaims: {} }),
    );
    await expect(
      provider.complete('', { codeVerifier: 'v', state: 's', nonce: 'n' }),
    ).rejects.toThrow('sujeto');
  });

  it('cachea el token M2M y begin/refresh delegan en el puerto', async () => {
    const config = oidc('keycloak');
    const port = new FakeOidcPort(config, {
      accessToken: 'x',
      expiresIn: 1,
      idClaims: { sub: 's' },
    });
    const provider = new OidcProvider(config, port);
    expect(await provider.machineToken(1000)).toBe('m2m-token');
    expect(await provider.machineToken(2000)).toBe('m2m-token');
    expect(port.state.clientCredentialsCalls).toBe(1);
    await provider.machineToken(1000 + 400_000);
    expect(port.state.clientCredentialsCalls).toBe(2);
    expect((await provider.begin()).url.toString()).toContain('authorize');
    await provider.refresh('r');
    expect(port.state.refreshCalls).toBe(1);
    expect(provider.info()).toMatchObject({ id: 'keycloak', flow: 'redirect' });
  });
});

describe('PasswordService', () => {
  const passwords = new PasswordService({ memoryKiB: 1024, timeCost: 1 });
  const local = cfg.providers.find((p) => p.id === 'local') as LocalProviderConfig;
  it('hash argon2id y verificación', async () => {
    const hash = await passwords.hash('Correcta-123456!');
    expect(hash).toMatch(/^\$argon2id\$/);
    expect(await passwords.verify(hash, 'Correcta-123456!')).toBe(true);
    expect(await passwords.verify(hash, 'otra')).toBe(false);
    expect(await passwords.verify('no-es-hash', 'x')).toBe(false);
    await passwords.verifyDummy('x');
  });
  it('política de contraseña', () => {
    expect(passwords.violations('Abcdefghij1!', local)).toEqual([]);
    expect(passwords.violations('corta', local).length).toBeGreaterThan(2);
    expect(passwords.violations('abcdefghijk1!', local)).toContain(
      'debe mezclar mayúsculas y minúsculas',
    );
    expect(passwords.violations('Abcdefghijk!!', local)).toContain('debe incluir un dígito');
    expect(passwords.violations('Abcdefghijk11', local)).toContain('debe incluir un símbolo');
    expect(passwords.violations('Pedro-Pass-1234!', local, ['pedro'])).toContain(
      'no debe contener su usuario o email',
    );
    expect(passwords.violations('A1!' + 'a'.repeat(130), local)).toContain('máximo 128 caracteres');
  });
});

describe('LocalProvider', () => {
  const localCfg = cfg.providers.find((p) => p.id === 'local') as LocalProviderConfig;
  const passwords = new PasswordService({ memoryKiB: 1024, timeCost: 1 });
  let repo: InMemoryAuthRepository;
  let sent: { to: string; link: string }[];
  let provider: LocalProvider;
  const GOOD = 'Correcta-123456!';

  beforeEach(async () => {
    repo = new InMemoryAuthRepository();
    sent = [];
    const notifier: Notifier = {
      async sendPasswordReset(p) {
        sent.push({ to: p.to, link: p.link });
        return { delivered: true };
      },
    };
    provider = new LocalProvider(
      localCfg,
      repo,
      passwords,
      notifier,
      'http://app.test/reset?token={token}',
    );
    await provider.createUserWithPassword({
      email: 'Ana@Example.test',
      username: 'ana',
      password: GOOD,
    });
  });

  it('autentica por email o username', async () => {
    expect((await provider.authenticate('ana@example.test', GOOD)).username).toBe('ana');
    expect((await provider.authenticate('ANA', GOOD)).email).toBe('ana@example.test');
    expect(provider.info()).toMatchObject({ type: 'local', flow: 'credentials' });
  });

  it('401 genérico para usuario inexistente y contraseña errónea (mismo mensaje)', async () => {
    const a = await provider.authenticate('nadie', GOOD).catch((e: unknown) => e);
    const b = await provider.authenticate('ana', 'mala').catch((e: unknown) => e);
    expect(a).toBeInstanceOf(InvalidCredentialsError);
    expect(b).toBeInstanceOf(InvalidCredentialsError);
    expect((a as UnauthorizedException).message).toBe((b as UnauthorizedException).message);
    expect((a as InvalidCredentialsError).userId).toBeUndefined();
    expect((b as InvalidCredentialsError).userId).toBeDefined();
  });

  it('lockout tras N fallos; con la contraseña correcta sigue bloqueado hasta vencer', async () => {
    for (let i = 0; i < 3; i += 1)
      await provider.authenticate('ana', 'mala').catch(() => undefined);
    const user = await repo.findUserByIdentifier('ana');
    expect(user?.lockedUntil).toBeInstanceOf(Date);
    await expect(provider.authenticate('ana', GOOD)).rejects.toBeInstanceOf(
      InvalidCredentialsError,
    );
    const later = new Date(Date.now() + 16 * 60_000);
    expect((await provider.authenticate('ana', GOOD, later)).username).toBe('ana');
    expect((await repo.findUserByIdentifier('ana'))?.failedAttempts).toBe(0);
  });

  it('un éxito reinicia el contador de intentos', async () => {
    await provider.authenticate('ana', 'mala').catch(() => undefined);
    await provider.authenticate('ana', GOOD);
    expect((await repo.findUserByIdentifier('ana'))?.failedAttempts).toBe(0);
  });

  it('usuario deshabilitado => 403', async () => {
    ((await repo.findUserByIdentifier('ana')) as { status: string }).status = 'DISABLED';
    await expect(provider.authenticate('ana', GOOD)).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('alta valida la política', async () => {
    await expect(
      provider.createUserWithPassword({ username: 'zz', password: 'corta' }),
    ).rejects.toBeInstanceOf(UnprocessableEntityException);
  });

  it('reset: token de un solo uso, expira, política y no revela existencia', async () => {
    await provider.requestPasswordReset('nadie');
    expect(sent).toHaveLength(0);
    await provider.requestPasswordReset('ana');
    expect(sent).toHaveLength(1);
    const token = decodeURIComponent(sent[0]?.link.split('token=')[1] as string);
    await expect(provider.resetPassword(token, 'corta')).rejects.toBeInstanceOf(
      UnprocessableEntityException,
    );
    const userId = await provider.resetPassword(token, 'Nueva-Clave-9876!');
    expect(userId).toBeDefined();
    await expect(provider.resetPassword(token, 'Otra-Clave-9876!')).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect((await provider.authenticate('ana', 'Nueva-Clave-9876!')).username).toBe('ana');
    await expect(provider.authenticate('ana', GOOD)).rejects.toBeInstanceOf(
      InvalidCredentialsError,
    );
    // un segundo pedido invalida el anterior
    await provider.requestPasswordReset('ana');
    await provider.requestPasswordReset('ana');
    const [first, second] = sent
      .slice(1)
      .map((s) => decodeURIComponent(s.link.split('token=')[1] as string));
    await expect(
      provider.resetPassword(first as string, 'Nueva-Clave-9876!'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    await expect(
      provider.resetPassword(second as string, 'Nueva-Clave-9876!'),
    ).resolves.toBeDefined();
  });

  it('token expirado', async () => {
    await provider.requestPasswordReset('ana');
    const token = decodeURIComponent(sent[0]?.link.split('token=')[1] as string);
    await expect(
      provider.resetPassword(token, 'Nueva-Clave-9876!', new Date(Date.now() + 31 * 60_000)),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it('LogNotifier no imprime enlaces en producción', async () => {
    await new LogNotifier(false).sendPasswordReset({
      to: 'a@b.c',
      link: 'http://secreto',
      expiresAt: new Date(),
      userId: 'u',
    });
    await new LogNotifier(true).sendPasswordReset({
      to: 'a@b.c',
      link: 'http://dev',
      expiresAt: new Date(),
      userId: 'u',
    });
  });
});

describe('ProviderRegistry', () => {
  it('lista, busca por tipo y falla ante tipo/ids desconocidos', () => {
    const repo = new InMemoryAuthRepository();
    const passwords = new PasswordService({ memoryKiB: 1024, timeCost: 1 });
    const registry = new ProviderRegistry(cfg.providers, [
      {
        type: 'oidc',
        create: (c) =>
          new OidcProvider(
            c as OidcProviderConfig,
            new FakeOidcPort(c as OidcProviderConfig, {
              accessToken: '',
              expiresIn: 1,
              idClaims: {},
            }),
          ),
      },
      {
        type: 'local',
        create: (c) =>
          new LocalProvider(
            c as LocalProviderConfig,
            repo,
            passwords,
            new LogNotifier(true),
            'x{token}',
          ),
      },
    ]);
    expect(registry.list().map((p) => p.id)).toEqual(['keycloak', 'auth0', 'google', 'local']);
    expect(registry.oidc('google')).toBeInstanceOf(OidcProvider);
    expect(registry.local()).toBeInstanceOf(LocalProvider);
    expect(registry.local('local')).toBeInstanceOf(LocalProvider);
    expect(() => registry.get('nope')).toThrow('no encontrado');
    expect(() => registry.oidc('local')).toThrow('no encontrado');
    expect(() => registry.local('google')).toThrow('no encontrado');
    expect(() => new ProviderRegistry(cfg.providers, [])).toThrow('No hay fábrica');
  });
});
