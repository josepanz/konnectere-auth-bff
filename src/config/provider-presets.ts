import { stripTrailingSlashes } from '../common/strip-slashes.js';

/**
 * Presets de proveedor: `AUTH_<ID>_PRESET=<nombre>` completa los valores por defecto de un IdP conocido para que solo
 * hagan falta `ISSUER`, `CLIENT_ID` y `CLIENT_SECRET`. Cualquier variable `AUTH_<ID>_*` explícita pisa al preset.
 *
 * Los valores se expresan como las mismas variables (sin el prefijo `AUTH_<ID>_`) y `{issuer}` se reemplaza por el
 * issuer configurado sin la barra final.
 */
export type ProviderPreset = Readonly<Record<string, string>>;

/**
 * guardian (https://github.com/josepanz/guardian): OIDC con Authorization Code + PKCE S256 (auth-bff siempre usa PKCE).
 * Sus tokens no traen los permisos como claim: se leen de `GET /v1/me` (campo `permissions`) con el access token del
 * usuario. El id_token trae `sub`, `email`, `email_verified` y `name` (no `preferred_username`: el usuario es el email).
 * El logout RP-initiated usa el `end_session_endpoint` (`/oauth2/logout`) que guardian publica en el discovery.
 */
const GUARDIAN: ProviderPreset = {
  TYPE: 'oidc',
  DISPLAY_NAME: 'guardian',
  ICON: 'guardian',
  SCOPES: 'openid profile email',
  CLAIM_USERNAME: 'email',
  PERMISSIONS_SOURCE: 'endpoint',
  ENDPOINT_URL: '{issuer}/v1/me',
  ENDPOINT_METHOD: 'GET',
  ENDPOINT_AUTH: 'bearer_user_token',
  ENDPOINT_PATH: 'permissions',
  END_SESSION: 'true',
};

export const PROVIDER_PRESETS: Readonly<Record<string, ProviderPreset>> = { guardian: GUARDIAN };

export function presetNames(): string[] {
  return Object.keys(PROVIDER_PRESETS);
}

/** Devuelve el preset (o `undefined` si no se pidió ninguno). Lanza `Error` si el nombre no existe. */
export function resolvePreset(name: string | undefined): ProviderPreset | undefined {
  if (!name) return undefined;
  const preset = PROVIDER_PRESETS[name.trim().toLowerCase()];
  if (!preset) {
    throw new Error(`PRESET desconocido: ${name} (disponibles: ${presetNames().join(', ')})`);
  }
  return preset;
}

/** Aplica `{issuer}` al valor del preset. */
export function fillPreset(value: string, issuer: string | undefined): string {
  return value.replaceAll('{issuer}', stripTrailingSlashes(issuer ?? ''));
}
