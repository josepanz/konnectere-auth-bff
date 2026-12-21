import { stripTrailingSlashes } from '../common/strip-slashes.js';

/**
 * Presets de proveedor: `AUTH_<ID>_PRESET=<nombre>` completa los valores por defecto de un IdP conocido para que solo
 * hagan falta `ISSUER`, `CLIENT_ID`, `CLIENT_SECRET` y lo que el preset marque como `required`. Cualquier variable
 * `AUTH_<ID>_*` explícita pisa al preset.
 *
 * Los valores se expresan como las mismas variables (sin el prefijo `AUTH_<ID>_`) y `{issuer}` se reemplaza por el
 * issuer configurado sin la barra final.
 */
export interface ProviderPreset {
  /** Valores por defecto (variables sin el prefijo `AUTH_<ID>_`). */
  readonly values: Readonly<Record<string, string>>;
  /** Variables que el preset no puede adivinar y que deben definirse sí o sí (con la explicación del error). */
  readonly required: readonly { readonly key: string; readonly hint: string }[];
}

/**
 * guardian (https://github.com/josepanz/guardian): OIDC con Authorization Code + PKCE S256 (auth-bff siempre usa PKCE).
 * Los permisos viajan en el claim `permissions` del ACCESS TOKEN cuando se pide para un recurso registrado
 * (RFC 8707 `resource`): por eso el preset exige `RESOURCE`, valida el access token (firma con el JWKS del issuer,
 * `iss`, `aud` = el recurso, `exp`) y lee los permisos de ahí (`CLAIMS_TOKEN=access`). No usa `/v1/me`: ese endpoint
 * exige un token con otra audiencia (`SELF_API_AUDIENCE`). El id_token trae `sub`, `email`, `email_verified` y `name`
 * (no `preferred_username`: el usuario es el email). El logout RP-initiated usa el `end_session_endpoint`
 * (`/oauth2/logout`) que guardian publica en el discovery.
 */
const GUARDIAN: ProviderPreset = {
  values: {
    TYPE: 'oidc',
    DISPLAY_NAME: 'guardian',
    ICON: 'guardian',
    SCOPES: 'openid profile email',
    CLAIM_USERNAME: 'email',
    PERMISSIONS_SOURCE: 'claims',
    CLAIMS_TOKEN: 'access',
    PERMISSIONS_CLAIM_PATH: 'permissions',
    END_SESSION: 'true',
  },
  required: [
    {
      key: 'RESOURCE',
      hint:
        'identifier del recurso registrado en guardian (POST /v1/admin/tenants/$T/resources) y presente en las ' +
        'audiences del cliente; sin él guardian no emite el claim permissions',
    },
  ],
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
