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
  }): Promise<OidcAuthorization>;
  exchange(
    callbackUrl: URL,
    checks: { codeVerifier: string; state: string; nonce: string },
  ): Promise<OidcTokenSet>;
  refresh(refreshToken: string): Promise<OidcTokenSet>;
  /**
   * Verifica el access token (firma con el JWKS del issuer, `iss`, `aud` = `accessTokenAudience`, `exp`) y devuelve
   * sus claims. Lanza `AccessTokenError` si es opaco o inválido.
   */
  verifyAccessToken(accessToken: string): Promise<Record<string, unknown>>;
  clientCredentials(): Promise<{ accessToken: string; expiresIn: number }>;
  /** `null` si el IdP no expone `end_session_endpoint`. */
  endSessionUrl(params: {
    idTokenHint?: string;
    postLogoutRedirectUri: string;
  }): Promise<URL | null>;
  /** Verifica que el discovery responde (readiness). */
  ready(): Promise<void>;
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
      }),
    );
    return { url, state, nonce, codeVerifier };
  }

  async exchange(
    callbackUrl: URL,
    checks: { codeVerifier: string; state: string; nonce: string },
  ): Promise<OidcTokenSet> {
    const config = await this.discover();
    const tokens = await client.authorizationCodeGrant(
      config,
      callbackUrl,
      {
        pkceCodeVerifier: checks.codeVerifier,
        expectedState: checks.state,
        expectedNonce: checks.nonce,
        idTokenExpected: this.cfg.scopes.split(/\s+/).includes('openid'),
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
