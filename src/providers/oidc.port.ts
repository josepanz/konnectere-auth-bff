import { createRemoteJWKSet, type JWTVerifyGetKey } from 'jose';
import * as client from 'openid-client';
import type { OidcProviderConfig } from '../config/providers-config.js';
import { AccessTokenError, verifyAccessToken } from './access-token.js';

export interface OidcTokenSet {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  /** Segundos de vigencia del access token. */
  expiresIn: number;
  /** Claims del id token ya validado. */
  idClaims: Record<string, unknown>;
}

export interface OidcExchangeChecks {
  codeVerifier: string;
  state: string;
  nonce: string;
  /** Si se pidió `max_age`: el id_token tiene que traer `auth_time` dentro de la ventana. */
  maxAge?: number;
}

export interface OidcAuthorization {
  url: URL;
  state: string;
  nonce: string;
  codeVerifier: string;
}

/** Puerto sobre openid-client (se reemplaza por un mock en tests). */
export interface OidcPort {
  createAuthorization(params: {
    redirectUri: string;
    scope: string;
    /** Indicadores de recurso (RFC 8707); se envían como `resource` repetido. */
    resource?: readonly string[];
    /** Step-up: `acr_values` y `max_age` (OIDC Core §3.1.2.1). */
    acrValues?: string;
    maxAge?: number;
  }): Promise<OidcAuthorization>;
  exchange(callbackUrl: URL, checks: OidcExchangeChecks): Promise<OidcTokenSet>;
  refresh(refreshToken: string): Promise<OidcTokenSet>;
  /**
   * Verifica el access token (firma con el JWKS del issuer, `iss`, `aud` = `accessTokenAudience`, `exp`) y devuelve
   * sus claims. Lanza `AccessTokenError` si es opaco o inválido.
   */
  verifyAccessToken(accessToken: string): Promise<Record<string, unknown>>;
  clientCredentials(): Promise<{ accessToken: string; expiresIn: number }>;
  /**
   * Revoca un token en el IdP (RFC 7009) vía `revocation_endpoint` del discovery. `false` si el IdP no lo publica.
   * Lanza si el IdP responde error o no está disponible (quien llama decide; el logout no se bloquea por esto).
   */
  revoke(token: string, hint: 'refresh_token' | 'access_token'): Promise<boolean>;
  /** `null` si el IdP no expone `end_session_endpoint`. */
  endSessionUrl(params: {
    idTokenHint?: string;
    postLogoutRedirectUri: string;
  }): Promise<URL | null>;
  /** Verifica que el discovery responde (readiness). */
  ready(): Promise<void>;
}

const NETWORK_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_HEADERS_TIMEOUT',
]);

function statusOf(error: { status?: unknown; cause?: unknown }): number | undefined {
  if (typeof error.status === 'number') return error.status;
  const cause = error.cause as { status?: unknown } | undefined;
  return cause && typeof cause === 'object' && typeof cause.status === 'number'
    ? cause.status
    : undefined;
}

function codeOf(error: { code?: unknown; cause?: unknown }): string | undefined {
  if (typeof error.code === 'string') return error.code;
  const cause = error.cause as { code?: unknown } | undefined;
  return cause && typeof cause === 'object' && typeof cause.code === 'string'
    ? cause.code
    : undefined;
}

/**
 * `true` si el fallo de una llamada al IdP es transitorio (red caída, timeout o 5xx): la sesión del usuario se conserva
 * y se responde 503. Cualquier otra cosa (`invalid_grant`, otro 4xx, tokens que no validan) es un rechazo definitivo.
 */
export function isIdpUnavailable(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const e = error as { name?: unknown; status?: unknown; code?: unknown; cause?: unknown };
  const status = statusOf(e);
  if (status !== undefined) return status >= 500;
  if (e.name === 'AbortError' || e.name === 'TimeoutError') return true;
  const code = codeOf(e);
  if (code !== undefined && NETWORK_CODES.has(code)) return true;
  // undici: `TypeError: fetch failed` cuando no hay conexión con el IdP.
  return error instanceof TypeError && /fetch failed/i.test(error.message);
}

/** `resource` repetido por cada indicador (RFC 8707 §2), para la autorización y el endpoint de tokens. */
export function resourceParameters(resource: readonly string[] | undefined): URLSearchParams {
  const params = new URLSearchParams();
  for (const value of resource ?? []) params.append('resource', value);
  return params;
}

/** Parámetros de la solicitud de autorización (PKCE S256 siempre). */
export function authorizationParameters(input: {
  redirectUri: string;
  scope: string;
  codeChallenge: string;
  state: string;
  nonce: string;
  resource?: readonly string[] | undefined;
  acrValues?: string | undefined;
  maxAge?: number | undefined;
}): URLSearchParams {
  const params = new URLSearchParams({
    redirect_uri: input.redirectUri,
    scope: input.scope,
    code_challenge: input.codeChallenge,
    code_challenge_method: 'S256',
    state: input.state,
    nonce: input.nonce,
  });
  for (const [key, value] of resourceParameters(input.resource)) params.append(key, value);
  if (input.acrValues) params.set('acr_values', input.acrValues);
  if (input.maxAge !== undefined) params.set('max_age', String(input.maxAge));
  return params;
}

export abstract class OidcPortFactory {
  abstract create(config: OidcProviderConfig): OidcPort;
}

class OpenIdClientPort implements OidcPort {
  private configuration?: Promise<client.Configuration>;
  private jwks?: JWTVerifyGetKey;

  constructor(private readonly cfg: OidcProviderConfig) {}

  private discover(): Promise<client.Configuration> {
    this.configuration ??= client
      .discovery(
        new URL(this.cfg.issuer),
        this.cfg.clientId,
        this.cfg.clientSecret,
        undefined,
        this.cfg.allowInsecure ? { execute: [client.allowInsecureRequests] } : undefined,
      )
      .catch((error: unknown) => {
        this.configuration = undefined; // reintentar en el próximo uso
        throw error;
      });
    return this.configuration;
  }

  async ready(): Promise<void> {
    await this.discover();
  }

  async createAuthorization(params: {
    redirectUri: string;
    scope: string;
    resource?: readonly string[];
    acrValues?: string;
    maxAge?: number;
  }): Promise<OidcAuthorization> {
    const config = await this.discover();
    const codeVerifier = client.randomPKCECodeVerifier();
    const state = client.randomState();
    const nonce = client.randomNonce();
    const url = client.buildAuthorizationUrl(
      config,
      authorizationParameters({
        redirectUri: params.redirectUri,
        scope: params.scope,
        codeChallenge: await client.calculatePKCECodeChallenge(codeVerifier),
        state,
        nonce,
        resource: params.resource,
        acrValues: params.acrValues,
        maxAge: params.maxAge,
      }),
    );
    return { url, state, nonce, codeVerifier };
  }

  async exchange(callbackUrl: URL, checks: OidcExchangeChecks): Promise<OidcTokenSet> {
    const config = await this.discover();
    const tokens = await client.authorizationCodeGrant(
      config,
      callbackUrl,
      {
        pkceCodeVerifier: checks.codeVerifier,
        expectedState: checks.state,
        expectedNonce: checks.nonce,
        idTokenExpected: this.cfg.scopes.split(/\s+/).includes('openid'),
        ...(checks.maxAge !== undefined ? { maxAge: checks.maxAge } : {}),
      },
      resourceParameters(this.cfg.resource),
    );
    return toTokenSet(tokens);
  }

  async refresh(refreshToken: string): Promise<OidcTokenSet> {
    const config = await this.discover();
    return toTokenSet(
      await client.refreshTokenGrant(config, refreshToken, resourceParameters(this.cfg.resource)),
    );
  }

  async verifyAccessToken(accessToken: string): Promise<Record<string, unknown>> {
    const config = await this.discover();
    const metadata = config.serverMetadata();
    if (!metadata.jwks_uri) {
      throw new AccessTokenError('El discovery del issuer no publica jwks_uri');
    }
    this.jwks ??= createRemoteJWKSet(new URL(metadata.jwks_uri));
    return verifyAccessToken(accessToken, this.jwks, {
      issuer: metadata.issuer,
      audience: this.cfg.accessTokenAudience ?? [],
    });
  }

  async clientCredentials(): Promise<{ accessToken: string; expiresIn: number }> {
    const config = await this.discover();
    const tokens = await client.clientCredentialsGrant(config);
    return { accessToken: tokens.access_token, expiresIn: tokens.expires_in ?? 300 };
  }

  async revoke(token: string, hint: 'refresh_token' | 'access_token'): Promise<boolean> {
    const config = await this.discover();
    if (!config.serverMetadata().revocation_endpoint) return false;
    await client.tokenRevocation(config, token, { token_type_hint: hint });
    return true;
  }

  async endSessionUrl(params: {
    idTokenHint?: string;
    postLogoutRedirectUri: string;
  }): Promise<URL | null> {
    const config = await this.discover();
    if (!config.serverMetadata().end_session_endpoint) return null;
    return client.buildEndSessionUrl(config, {
      post_logout_redirect_uri: params.postLogoutRedirectUri,
      ...(params.idTokenHint ? { id_token_hint: params.idTokenHint } : {}),
      client_id: this.cfg.clientId,
    });
  }
}

function toTokenSet(
  tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers,
): OidcTokenSet {
  return {
    accessToken: tokens.access_token,
    ...(tokens.refresh_token ? { refreshToken: tokens.refresh_token } : {}),
    ...(tokens.id_token ? { idToken: tokens.id_token } : {}),
    expiresIn: tokens.expires_in ?? 300,
    idClaims: { ...(tokens.claims() ?? {}) },
  };
}

export class OpenIdClientPortFactory extends OidcPortFactory {
  create(config: OidcProviderConfig): OidcPort {
    return new OpenIdClientPort(config);
  }
}
