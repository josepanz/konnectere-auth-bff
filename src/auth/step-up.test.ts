import { describe, expect, it } from 'vitest';
import {
  acrSatisfies,
  authContextOf,
  DEFAULT_ACR_LEVELS,
  isAllowedStepUpAcr,
  stepUpConfigFromEnv,
  stepUpShortfall,
} from './step-up.js';
import { LoginStateService } from './login-state.service.js';
import { authorizationParameters } from '../providers/oidc.port.js';

const ACR1 = 'urn:guardian:acr:1';
const ACR2 = 'urn:guardian:acr:2';
const ACR3 = 'urn:guardian:acr:3';
const NOW = 1_800_000_000;
const config = { acrLevels: DEFAULT_ACR_LEVELS, clockSkewSeconds: 30 };

describe('stepUpConfigFromEnv', () => {
  it('defaults alineados con bff-kit', () => {
    expect(stepUpConfigFromEnv({})).toEqual({
      defaultAcr: ACR2,
      acrLevels: DEFAULT_ACR_LEVELS,
      defaultMaxAgeSeconds: 900,
      clockSkewSeconds: 30,
    });
  });
  it('lee STEP_UP_* y none', () => {
    const cfg = stepUpConfigFromEnv({
      STEP_UP_ACR: 'mfa',
      STEP_UP_ACR_LEVELS: 'pwd,mfa',
      STEP_UP_MAX_AGE_SECONDS: 'none',
      STEP_UP_CLOCK_SKEW_SECONDS: '10',
    });
    expect(cfg).toEqual({
      defaultAcr: 'mfa',
      acrLevels: ['pwd', 'mfa'],
      defaultMaxAgeSeconds: null,
      clockSkewSeconds: 10,
    });
    expect(isAllowedStepUpAcr('pwd', cfg)).toBe(true);
    expect(isAllowedStepUpAcr('hwk', cfg)).toBe(false);
  });
  it('valores inválidos lanzan', () => {
    for (const env of [
      { STEP_UP_ACR: 'a b' },
      { STEP_UP_ACR_LEVELS: 'x,"y"' },
      { STEP_UP_MAX_AGE_SECONDS: '-1' },
      { STEP_UP_MAX_AGE_SECONDS: '100000' },
      { STEP_UP_CLOCK_SKEW_SECONDS: 'x' },
    ]) {
      expect(() => stepUpConfigFromEnv(env)).toThrow();
    }
  });
});

describe('acrSatisfies / stepUpShortfall', () => {
  it('orden de niveles; desconocido solo por igualdad', () => {
    expect(acrSatisfies(ACR3, ACR2, DEFAULT_ACR_LEVELS)).toBe(true);
    expect(acrSatisfies(ACR1, ACR2, DEFAULT_ACR_LEVELS)).toBe(false);
    expect(acrSatisfies('x', ACR2, DEFAULT_ACR_LEVELS)).toBe(false);
    expect(acrSatisfies('x', 'x', DEFAULT_ACR_LEVELS)).toBe(true);
    expect(acrSatisfies(undefined, ACR2, DEFAULT_ACR_LEVELS)).toBe(false);
  });
  it('IdP que devuelve un acr menor o sin acr: no cumple', () => {
    expect(stepUpShortfall({ acr: ACR2 }, { acr: ACR1, authTime: NOW }, config, NOW)).toMatch(
      /acr insuficiente/,
    );
    expect(stepUpShortfall({ acr: ACR2 }, {}, config, NOW)).toMatch(/ausente/);
  });
  it('maxAge: exige auth_time presente, no futuro y reciente (con tolerancia)', () => {
    const req = { acr: ACR2, maxAge: 300 };
    expect(stepUpShortfall(req, { acr: ACR2, authTime: NOW - 10 }, config, NOW)).toBeNull();
    expect(stepUpShortfall(req, { acr: ACR2, authTime: NOW - 320 }, config, NOW)).toBeNull();
    expect(stepUpShortfall(req, { acr: ACR2 }, config, NOW)).toBe('auth_time ausente');
    expect(stepUpShortfall(req, { acr: ACR2, authTime: NOW + 60 }, config, NOW)).toMatch(/futuro/);
    expect(stepUpShortfall(req, { acr: ACR2, authTime: NOW - 400 }, config, NOW)).toMatch(/vieja/);
    // Sin maxAge no importa auth_time.
    expect(stepUpShortfall({ acr: ACR2 }, { acr: ACR3 }, config, NOW)).toBeNull();
  });
});

describe('authContextOf', () => {
  it('toma acr y auth_time solo con el tipo correcto', () => {
    expect(authContextOf({ acr: ACR2, auth_time: NOW + 0.7 })).toEqual({
      acr: ACR2,
      authTime: NOW,
    });
    expect(authContextOf({ acr: '', auth_time: '1' })).toEqual({});
    expect(authContextOf({ acr: 2, auth_time: Number.NaN })).toEqual({});
  });
});

describe('authorizationParameters', () => {
  it('agrega acr_values y max_age solo si se piden', () => {
    const base = {
      redirectUri: 'http://x/cb',
      scope: 'openid',
      codeChallenge: 'c',
      state: 's',
      nonce: 'n',
    };
    const plain = authorizationParameters(base);
    expect(plain.has('acr_values')).toBe(false);
    expect(plain.has('max_age')).toBe(false);
    const stepped = authorizationParameters({ ...base, acrValues: ACR2, maxAge: 0 });
    expect(stepped.get('acr_values')).toBe(ACR2);
    expect(stepped.get('max_age')).toBe('0');
  });
});

describe('LoginStateService + stepUp', () => {
  const service = new LoginStateService(Buffer.alloc(32, 3).toString('base64'));
  const base = {
    providerId: 'kc',
    state: 's',
    nonce: 'n',
    codeVerifier: 'v',
    returnTo: 'http://x/',
  };
  it('sella y abre el step-up pedido', async () => {
    const sealed = await service.seal({
      ...base,
      stepUp: { acr: ACR2, maxAge: 60, subject: 'sub-1' },
    });
    expect(await service.open(sealed)).toEqual({
      ...base,
      stepUp: { acr: ACR2, maxAge: 60, subject: 'sub-1' },
    });
    expect(await service.open(await service.seal(base))).toEqual(base);
  });
  it('un stepUp mal formado invalida el estado', async () => {
    const broken = await service.seal({ ...base, stepUp: { acr: ACR2 } as never });
    expect(await service.open(broken)).toBeNull();
    const badAge = await service.seal({
      ...base,
      stepUp: { acr: ACR2, subject: 's', maxAge: 1.5 },
    });
    expect(await service.open(badAge)).toBeNull();
  });
});
