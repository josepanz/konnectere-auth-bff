import { extractBoolean, extractFirst, extractStrings } from '../common/claim-path.js';
import { decodeJwtPayload } from '../common/jwt.js';
import type { OidcProviderConfig } from '../config/providers-config.js';
import type { OidcAuthorization, OidcExchangeChecks, OidcPort, OidcTokenSet } from './oidc.port.js';
import type { AuthProvider, ExternalIdentity, PublicProvider } from './provider.types.js';

export interface OidcLoginResult {
  tokens: OidcTokenSet;
  identity: ExternalIdentity;
  /**
   * id token + access token (si es JWT), para extraer permisos/roles por ruta. Con `claimsToken=access` el access
   * token ya está verificado; en los otros modos se decodifica sin verificar (como antes).
   */
  claims: Record<string, unknown>;
}

/** Proveedor OIDC genérico: cualquier issuer con discovery, claims y rutas de roles configurables. */
export class OidcProvider implements AuthProvider<OidcProviderConfig> {
  private m2m?: { token: string; expiresAt: number };

  constructor(
    readonly config: OidcProviderConfig,
    readonly port: OidcPort,
  ) {}

  info(): PublicProvider {
    return {
      id: this.config.id,
      type: 'oidc',
      displayName: this.config.displayName,
      icon: this.config.icon,
      flow: 'redirect',
    };
  }

  /** Arma la autorización; con `stepUp` agrega `acr_values` y, si hay, `max_age`. */
  begin(stepUp?: { acr: string; maxAge?: number }): Promise<OidcAuthorization> {
    return this.port.createAuthorization({
      redirectUri: this.config.redirectUri,
      scope: this.config.scopes,
      ...(this.config.resource ? { resource: this.config.resource } : {}),
      ...(stepUp ? { acrValues: stepUp.acr } : {}),
      ...(stepUp?.maxAge !== undefined ? { maxAge: stepUp.maxAge } : {}),
    });
  }

  async complete(search: string, checks: OidcExchangeChecks): Promise<OidcLoginResult> {
    const callbackUrl = new URL(this.config.redirectUri);
    callbackUrl.search = search;
    return await this.normalize(await this.port.exchange(callbackUrl, checks));
  }

  async refresh(refreshToken: string): Promise<OidcLoginResult> {
    return await this.normalize(await this.port.refresh(refreshToken));
  }

  /** Token M2M del propio BFF (client_credentials) con cache en memoria. */
  async machineToken(now: number = Date.now()): Promise<string> {
    if (this.m2m && this.m2m.expiresAt - 10_000 > now) return this.m2m.token;
    const result = await this.port.clientCredentials();
    this.m2m = { token: result.accessToken, expiresAt: now + result.expiresIn * 1000 };
    return result.accessToken;
  }

  private async normalize(tokens: OidcTokenSet): Promise<OidcLoginResult> {
    // Con `claimsToken=access` un access token inválido rechaza el login/refresh: nunca se confía en uno sin verificar.
    const accessClaims =
      this.config.claimsToken === 'access'
        ? await this.port.verifyAccessToken(tokens.accessToken)
        : decodeJwtPayload(tokens.accessToken);
    // id token manda sobre access token para los datos de identidad.
    const claims = { ...accessClaims, ...tokens.idClaims };
    const map = this.config.claims;
    const subject = extractFirst(claims, map.subject);
    if (!subject) throw new Error(`El token no contiene el claim de sujeto (${map.subject})`);
    const email = extractFirst(claims, map.email);
    const name = extractFirst(claims, map.name);
    const username = extractFirst(claims, map.username);
    const picture = extractFirst(claims, map.picture);
    return {
      tokens,
      // Para rutas de permisos se mantienen ambos tokens por separado dentro de `claims`.
      claims: { ...claims, __access: accessClaims, __id: tokens.idClaims },
      identity: {
        subject,
        emailVerified: extractBoolean(claims, map.emailVerified) ?? false,
        ...(email ? { email } : {}),
        ...(name ? { name } : {}),
        ...(username ? { username } : {}),
        ...(picture ? { picture } : {}),
      },
    };
  }

  /** Valores de las rutas configuradas, buscando en el token que indique `claimsToken`. */
  extract(claims: Record<string, unknown>, path: string): string[] {
    const sources = {
      access: [claims['__access']],
      id: [claims['__id']],
      both: [claims['__id'], claims['__access'], claims],
    }[this.config.claimsToken];
    return [...new Set(sources.flatMap((source) => extractStrings(source, path)))];
  }
}
