import { describe, expect, it } from 'vitest';
import { PROVIDER_PRESETS, fillPreset, resolvePreset } from './provider-presets.js';
import {
  ProviderConfigError,
  parseProviders,
  type OidcProviderConfig,
} from './providers-config.js';

const ctx = { publicApiUrl: 'https://app.acme.test', isProduction: false };
const minimal = {
  AUTH_ACME_PRESET: 'guardian',
  AUTH_ACME_ISSUER: 'https://id.acme.test',
  AUTH_ACME_CLIENT_ID: 'cl_acme',
  AUTH_ACME_CLIENT_SECRET: 'secret',
  AUTH_ACME_RESOURCE: 'https://api.acme.test',
};
const acme = (env: Record<string, string>): OidcProviderConfig =>
  parseProviders(['acme'], env, ctx)[0] as OidcProviderConfig;

describe('preset guardian', () => {
  it('completa los defaults con issuer, client id, client secret y resource', () => {
    const cfg = acme(minimal);
    expect(cfg).toMatchObject({
      id: 'acme',
      type: 'oidc',
      displayName: 'guardian',
      icon: 'guardian',
      issuer: 'https://id.acme.test',
      clientId: 'cl_acme',
      clientSecret: 'secret',
      scopes: 'openid profile email',
      endSession: true,
      allowInsecure: false,
      redirectUri: 'https://app.acme.test/api/auth/v1/callback/acme',
      permissionsSource: ['claims'],
      claimsToken: 'access',
      permissionsClaimPath: 'permissions',
      resource: ['https://api.acme.test'],
      accessTokenAudience: ['https://api.acme.test'],
    });
    expect(cfg.claims.username).toBe('email');
    // Ya no usa /v1/me (exige otra audiencia en guardian).
    expect(cfg.endpoint).toBeUndefined();
  });

  it('exige RESOURCE con un error que explica qué registrar en guardian', () => {
    const { AUTH_ACME_RESOURCE: _resource, ...sinResource } = minimal;
    expect(() => acme(sinResource)).toThrow(ProviderConfigError);
    expect(() => acme(sinResource)).toThrow('Falta AUTH_ACME_RESOURCE');
    expect(() => acme(sinResource)).toThrow('audiences del cliente');
    expect(() => acme({ ...minimal, AUTH_ACME_RESOURCE: '' })).toThrow('AUTH_ACME_RESOURCE');
  });

  it('valida RESOURCE como URI absoluto sin fragmento', () => {
    expect(() => acme({ ...minimal, AUTH_ACME_RESOURCE: 'api.acme.test' })).toThrow(
      'no es un URI absoluto',
    );
    expect(() => acme({ ...minimal, AUTH_ACME_RESOURCE: 'https://api.acme.test/#x' })).toThrow(
      'sin fragmento',
    );
    expect(acme({ ...minimal, AUTH_ACME_RESOURCE: 'urn:acme:orders' }).resource).toEqual([
      'urn:acme:orders',
    ]);
  });

  it('las variables explícitas pisan al preset', () => {
    const cfg = acme({
      ...minimal,
      AUTH_ACME_SCOPES: 'openid email',
      AUTH_ACME_END_SESSION: 'false',
      AUTH_ACME_DISPLAY_NAME: 'Acme ID',
      AUTH_ACME_PERMISSIONS_SOURCE: 'claims,endpoint',
      AUTH_ACME_PERMISSIONS_CLAIM_PATH: 'perms',
      AUTH_ACME_CLAIMS_TOKEN: 'id',
      AUTH_ACME_ACCESS_TOKEN_AUDIENCE: 'https://api.acme.test,https://id.acme.test',
      AUTH_ACME_ENDPOINT_URL: 'https://authz.acme.test/users/{subject}',
      AUTH_ACME_ENDPOINT_AUTH: 'bearer_user_token',
      AUTH_ACME_ENDPOINT_MAP: '{"orders:read":"acme:orders.read"}',
    });
    expect(cfg.scopes).toBe('openid email');
    expect(cfg.endSession).toBe(false);
    expect(cfg.displayName).toBe('Acme ID');
    expect(cfg.permissionsSource).toEqual(['claims', 'endpoint']);
    expect(cfg.permissionsClaimPath).toBe('perms');
    expect(cfg.claimsToken).toBe('id');
    expect(cfg.accessTokenAudience).toEqual(['https://api.acme.test', 'https://id.acme.test']);
    expect(cfg.endpoint?.url).toBe('https://authz.acme.test/users/{subject}');
    expect(cfg.endpoint?.map).toEqual({ 'orders:read': 'acme:orders.read' });
    expect(cfg.endpoint?.auth).toBe('bearer_user_token');
  });

  it('un valor vacío cuenta como no definido y usa el preset', () => {
    expect(acme({ ...minimal, AUTH_ACME_SCOPES: '' }).scopes).toBe('openid profile email');
  });

  it('sigue exigiendo issuer, client id y https en producción', () => {
    const { AUTH_ACME_ISSUER: _issuer, ...sinIssuer } = minimal;
    expect(() => acme(sinIssuer)).toThrow('AUTH_ACME_ISSUER');
    const { AUTH_ACME_CLIENT_ID: _id, ...sinId } = minimal;
    expect(() => acme(sinId)).toThrow('AUTH_ACME_CLIENT_ID');
    expect(() =>
      parseProviders(
        ['acme'],
        { ...minimal, AUTH_ACME_ISSUER: 'http://id.acme.test' },
        {
          ...ctx,
          isProduction: true,
        },
      ),
    ).toThrow('https');
  });

  it('rechaza un preset desconocido y combinarlo con un proveedor local', () => {
    expect(() => acme({ ...minimal, AUTH_ACME_PRESET: 'nope' })).toThrow(ProviderConfigError);
    expect(() => acme({ ...minimal, AUTH_ACME_PRESET: 'nope' })).toThrow('disponibles: guardian');
    expect(() => acme({ ...minimal, AUTH_ACME_TYPE: 'local' })).toThrow('sólo aplica');
  });

  it('sin preset el comportamiento no cambia', () => {
    expect(() =>
      parseProviders(['acme'], { ...minimal, AUTH_ACME_PRESET: '', AUTH_ACME_TYPE: 'oidc' }, ctx),
    ).toThrow('PERMISSIONS_CLAIM_PATH');
  });
});

describe('RESOURCE y CLAIMS_TOKEN sin preset', () => {
  const base = {
    AUTH_ACME_TYPE: 'oidc',
    AUTH_ACME_ISSUER: 'https://id.acme.test',
    AUTH_ACME_CLIENT_ID: 'cl_acme',
    AUTH_ACME_PERMISSIONS_CLAIM_PATH: 'permissions',
  };

  it('por defecto: CLAIMS_TOKEN=both y sin resource (comportamiento previo)', () => {
    const cfg = acme(base);
    expect(cfg.claimsToken).toBe('both');
    expect(cfg.resource).toBeUndefined();
    expect(cfg.accessTokenAudience).toBeUndefined();
  });

  it('RESOURCE admite una lista separada por coma (sin repetidos)', () => {
    const cfg = acme({
      ...base,
      AUTH_ACME_RESOURCE: ' https://api.acme.test , urn:acme:billing,https://api.acme.test',
    });
    expect(cfg.resource).toEqual(['https://api.acme.test', 'urn:acme:billing']);
    expect(cfg.accessTokenAudience).toEqual(cfg.resource);
  });

  it('CLAIMS_TOKEN=access sin RESOURCE ni ACCESS_TOKEN_AUDIENCE falla el arranque', () => {
    expect(() => acme({ ...base, AUTH_ACME_CLAIMS_TOKEN: 'access' })).toThrow(
      'Falta AUTH_ACME_RESOURCE',
    );
    const cfg = acme({
      ...base,
      AUTH_ACME_CLAIMS_TOKEN: 'ACCESS',
      AUTH_ACME_ACCESS_TOKEN_AUDIENCE: 'https://api.acme.test',
    });
    expect(cfg.claimsToken).toBe('access');
    expect(cfg.resource).toBeUndefined();
  });

  it('rechaza un CLAIMS_TOKEN desconocido', () => {
    expect(() => acme({ ...base, AUTH_ACME_CLAIMS_TOKEN: 'userinfo' })).toThrow(
      'AUTH_ACME_CLAIMS_TOKEN debe ser both, access o id',
    );
  });
});

describe('provider-presets', () => {
  it('resuelve sin distinguir mayúsculas y devuelve undefined si no hay preset', () => {
    expect(resolvePreset('GUARDIAN')).toBe(PROVIDER_PRESETS.guardian);
    expect(resolvePreset(undefined)).toBeUndefined();
  });
  it('fillPreset reemplaza {issuer}', () => {
    expect(fillPreset('{issuer}/v1/me', 'https://x.test//')).toBe('https://x.test/v1/me');
  });
});
