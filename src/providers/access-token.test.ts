import { describe, expect, it } from 'vitest';
import { createLocalJWKSet, generateKeyPair } from 'jose';
import { loadConfig } from '../config/app-config.js';
import type { OidcProviderConfig } from '../config/providers-config.js';
import { testEnv } from '../../test/support/env.js';
import {
  FakeOidcPort,
  fakeJwt,
  signedAccessToken,
  testSigningKeys,
} from '../../test/support/fakes.js';
import { AccessTokenError, isCompactJws, verifyAccessToken } from './access-token.js';
import { OidcProvider } from './oidc.provider.js';

const ISSUER = 'https://id.acme.test';
const API = 'https://api.acme.test';

async function keys() {
  return createLocalJWKSet((await testSigningKeys()).jwks);
}

describe('verifyAccessToken', () => {
  const expected = { issuer: ISSUER, audience: [API] };

  it('devuelve los claims de un token con firma, iss, aud y exp válidos', async () => {
    const token = await signedAccessToken(
      { sub: 'usr_1', permissions: ['orders:read'] },
      { issuer: ISSUER, audience: [API, ISSUER] },
    );
    const claims = await verifyAccessToken(token, await keys(), expected);
    expect(claims).toMatchObject({
      sub: 'usr_1',
      permissions: ['orders:read'],
      aud: [API, ISSUER],
    });
  });

  it('rechaza una audiencia distinta del recurso pedido', async () => {
    const token = await signedAccessToken({ sub: 'u' }, { issuer: ISSUER, audience: ISSUER });
    await expect(verifyAccessToken(token, await keys(), expected)).rejects.toThrow(
      /ERR_JWT_CLAIM_VALIDATION_FAILED claim aud/,
    );
  });

  it('rechaza otro issuer', async () => {
    const token = await signedAccessToken(
      { sub: 'u' },
      { issuer: 'https://evil.test', audience: API },
    );
    await expect(verifyAccessToken(token, await keys(), expected)).rejects.toThrow(/claim iss/);
  });

  it('rechaza un token vencido (más allá de la tolerancia)', async () => {
    const token = await signedAccessToken(
      { sub: 'u' },
      { issuer: ISSUER, audience: API, expiresAt: Math.floor(Date.now() / 1000) - 120 },
    );
    await expect(verifyAccessToken(token, await keys(), expected)).rejects.toThrow(
      /ERR_JWT_EXPIRED/,
    );
  });

  it('rechaza una firma de otra clave y un JWT sin firmar', async () => {
    const other = (await generateKeyPair('ES256')).privateKey;
    const forged = await signedAccessToken(
      { sub: 'u' },
      { issuer: ISSUER, audience: API, key: other },
    );
    await expect(verifyAccessToken(forged, await keys(), expected)).rejects.toBeInstanceOf(
      AccessTokenError,
    );
    const unsigned = fakeJwt({ iss: ISSUER, aud: API, exp: 9_999_999_999, permissions: ['x:y'] });
    await expect(verifyAccessToken(unsigned, await keys(), expected)).rejects.toBeInstanceOf(
      AccessTokenError,
    );
  });

  it('un token opaco da un error claro que sugiere endpoint', async () => {
    expect(isCompactJws('grt1_opaco')).toBe(false);
    expect(isCompactJws('a.b.c.d.e')).toBe(false);
    await expect(verifyAccessToken('opaco', await keys(), expected)).rejects.toThrow(
      /token opaco.*PERMISSIONS_SOURCE=endpoint/,
    );
  });

  it('exige exp y una audiencia esperada', async () => {
    const token = await signedAccessToken({ sub: 'u' }, { issuer: ISSUER, audience: API });
    await expect(
      verifyAccessToken(token, await keys(), { issuer: ISSUER, audience: [] }),
    ).rejects.toThrow('No hay audiencia esperada');
  });

  it('el mensaje de error nunca incluye el token', async () => {
    const token = await signedAccessToken({ sub: 'u' }, { issuer: ISSUER, audience: 'otra' });
    const error = await verifyAccessToken(token, await keys(), expected).catch((e: Error) => e);
    expect((error as Error).message).not.toContain(token.split('.')[1] as string);
  });
});

describe('OidcProvider con CLAIMS_TOKEN', () => {
  const guardianEnv = {
    AUTH_PROVIDERS: 'guardian',
    AUTH_GUARDIAN_PRESET: 'guardian',
    AUTH_GUARDIAN_ISSUER: ISSUER,
    AUTH_GUARDIAN_CLIENT_ID: 'cl_acme',
    AUTH_GUARDIAN_CLIENT_SECRET: 'secret',
    AUTH_GUARDIAN_RESOURCE: API,
  };
  const guardian = (extra: Record<string, string> = {}) =>
    loadConfig(testEnv({ ...guardianEnv, ...extra })).providers.find(
      (p) => p.id === 'guardian',
    ) as OidcProviderConfig;
  const checks = { codeVerifier: 'v', state: 's', nonce: 'n' };
  const idClaims = { sub: 'usr_1', email: 'ana@acme.test', email_verified: true, name: 'Ana' };

  it('begin pide la autorización con resource', async () => {
    const cfg = guardian();
    const provider = new OidcProvider(
      cfg,
      new FakeOidcPort(cfg, { accessToken: '', expiresIn: 1, idClaims }),
    );
    const auth = await provider.begin();
    expect(auth.url.searchParams.getAll('resource')).toEqual([API]);
  });

  it('access: lee permisos solo del access token verificado (no del id token)', async () => {
    const cfg = guardian();
    const accessToken = await signedAccessToken(
      { sub: 'usr_1', permissions: ['orders:read', 'orders:write'] },
      { issuer: ISSUER, audience: [API, ISSUER] },
    );
    const port = new FakeOidcPort(cfg, {
      accessToken,
      expiresIn: 900,
      idClaims: { ...idClaims, permissions: ['admin:todo'] },
    });
    const provider = new OidcProvider(cfg, port);
    const result = await provider.complete('?code=1&state=s', checks);
    expect(port.state.verifyCalls).toBe(1);
    expect(result.identity).toMatchObject({ subject: 'usr_1', username: 'ana@acme.test' });
    expect(provider.extract(result.claims, 'permissions')).toEqual(['orders:read', 'orders:write']);
  });

  it('access: un access token inválido rechaza el login y el refresh', async () => {
    const cfg = guardian();
    const wrongAud = await signedAccessToken(
      { sub: 'usr_1', permissions: ['orders:read'] },
      { issuer: ISSUER, audience: ISSUER },
    );
    const port = new FakeOidcPort(cfg, { accessToken: wrongAud, expiresIn: 900, idClaims });
    const provider = new OidcProvider(cfg, port);
    await expect(provider.complete('?code=1&state=s', checks)).rejects.toBeInstanceOf(
      AccessTokenError,
    );
    await expect(provider.refresh('r')).rejects.toThrow(/claim aud/);
    port.state.tokens = { accessToken: 'opaco', expiresIn: 900, idClaims };
    await expect(provider.complete('?code=1&state=s', checks)).rejects.toThrow(/token opaco/);
  });

  it('id: ignora los claims del access token para permisos', async () => {
    const cfg = guardian({ AUTH_GUARDIAN_CLAIMS_TOKEN: 'id' });
    const port = new FakeOidcPort(cfg, {
      accessToken: fakeJwt({ permissions: ['orders:read'] }),
      expiresIn: 900,
      idClaims: { ...idClaims, permissions: ['orders:list'] },
    });
    const provider = new OidcProvider(cfg, port);
    const result = await provider.complete('?code=1&state=s', checks);
    expect(port.state.verifyCalls).toBe(0);
    expect(provider.extract(result.claims, 'permissions')).toEqual(['orders:list']);
  });
});
