import { z } from 'zod';
import { fillPreset, resolvePreset } from './provider-presets.js';

/** Fuentes de permisos admitidas. `merged` = `claims,database`. */
export const PERMISSION_SOURCES = ['claims', 'database', 'endpoint'] as const;
export type PermissionSourceName = (typeof PERMISSION_SOURCES)[number];

/**
 * De qué token salen los claims de permisos/roles (`AUTH_<ID>_CLAIMS_TOKEN`):
 * - `both` (default, comportamiento previo): id token y access token (este último decodificado sin verificar).
 * - `access`: solo el access token, **verificado** (firma con el JWKS del issuer, `iss`, `aud`, `exp`).
 * - `id`: solo el id token (ya validado por openid-client).
 */
export const CLAIMS_TOKENS = ['both', 'access', 'id'] as const;
export type ClaimsTokenName = (typeof CLAIMS_TOKENS)[number];

export interface EndpointSourceConfig {
  /** URL con placeholders `{subject}`, `{email}`, `{provider}` (se codifican con encodeURIComponent). */
  url: string;
  method: 'GET' | 'POST';
  auth: 'none' | 'bearer_user_token' | 'client_credentials';
  /** Ruta simple (JSONPath reducido) a la lista de permisos en la respuesta. */
  path: string;
  /** Mapeo de nombres externos a `modulo:recurso.accion`. */
  map: Record<string, string>;
  timeoutMs: number;
  retries: number;
  ttlSeconds: number;
  onFailure: 'deny' | 'fail_login';
}

interface BaseProviderConfig {
  id: string;
  displayName: string;
  /** Ícono sugerido para la UI (nombre simple: `keycloak`, `google`, `microsoft`, `key`...). */
  icon: string;
  permissionsSource: PermissionSourceName[];
  /** Vincula la identidad a un usuario existente con el mismo email verificado. */
  linkByEmail: boolean;
  endpoint?: EndpointSourceConfig;
}

export interface OidcProviderConfig extends BaseProviderConfig {
  type: 'oidc';
  issuer: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  scopes: string;
  claims: {
    subject: string;
    email: string;
    emailVerified: string;
    name: string;
    username: string;
    picture: string;
  };
  /** Ruta de los valores con formato de permiso dentro de los claims (según `claimsToken`). */
  permissionsClaimPath?: string;
  /** Token del que se leen permisos y roles (ver `CLAIMS_TOKENS`). */
  claimsToken: ClaimsTokenName;
  /**
   * Indicadores de recurso (RFC 8707) que se envían como `resource` en la autorización, el canje del código y el
   * refresh. URIs absolutas sin fragmento.
   */
  resource?: string[];
  /** `aud` aceptadas al verificar el access token (`claimsToken=access`). Default: `resource`. */
  accessTokenAudience?: string[];
  /** Ruta de los roles informativos (`Session.roles`). */
  rolesClaimPath?: string;
  /**
   * Rutas de los claims con tenant, grupo y unidad del usuario (opcionales). Si hay alguna, auth-bff las informa a
   * content (`PUT /internal/users/attributes`) en cada login para la segmentación de broadcasts y anuncios.
   */
  hierarchyClaimPaths?: { tenant?: string; group?: string; unit?: string };
  endSession: boolean;
  allowInsecure: boolean;
}

export interface LocalProviderConfig extends BaseProviderConfig {
  type: 'local';
  passwordMinLength: number;
  maxFailedAttempts: number;
  lockoutMinutes: number;
  resetTokenTtlMinutes: number;
}

export type ProviderConfig = OidcProviderConfig | LocalProviderConfig;

export class ProviderConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProviderConfigError';
  }
}

const idSchema = z
  .string()
  .regex(/^[a-z][a-z0-9-]{0,31}$/, 'id inválido (a-z, 0-9, guion; máx. 32)');
const bool = z.stringbool();
const int = z.coerce.number().int();

export function envPrefix(id: string): string {
  return `AUTH_${id.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_`;
}

function parseSources(
  raw: string | undefined,
  fallback: PermissionSourceName[],
): PermissionSourceName[] {
  if (!raw) return fallback;
  const names = raw
    .split(',')
    .map((n) => n.trim().toLowerCase())
    .filter(Boolean)
    .flatMap((n) => (n === 'merged' ? ['claims', 'database'] : [n]));
  const unique = [...new Set(names)];
  for (const name of unique) {
    if (!(PERMISSION_SOURCES as readonly string[]).includes(name)) {
      throw new ProviderConfigError(`PERMISSIONS_SOURCE desconocida: ${name}`);
    }
  }
  return unique as PermissionSourceName[];
}

function parseMap(raw: string | undefined): Record<string, string> {
  if (!raw) return {};
  const parsed: unknown = JSON.parse(raw);
  const schema = z.record(z.string(), z.string());
  return schema.parse(parsed);
}

type Get = (key: string) => string | undefined;

/** Lista separada por coma de URIs absolutas sin fragmento (RFC 8707 §2). `undefined` si no hay valor. */
function parseResourceList(raw: string | undefined, key: string): string[] | undefined {
  if (!raw) return undefined;
  const list = [
    ...new Set(
      raw
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean),
    ),
  ];
  for (const value of list) {
    if (!URL.canParse(value) || value.includes('#')) {
      throw new ProviderConfigError(`${key}: "${value}" no es un URI absoluto sin fragmento`);
    }
  }
  return list.length > 0 ? list : undefined;
}

function endpointConfig(get: Get, type: 'oidc' | 'local'): EndpointSourceConfig {
  const url = get('ENDPOINT_URL');
  if (!url)
    throw new ProviderConfigError('PERMISSIONS_SOURCE incluye endpoint pero falta ENDPOINT_URL');
  const auth = z
    .enum(['none', 'bearer_user_token', 'client_credentials'])
    .parse(get('ENDPOINT_AUTH') ?? 'none');
  if (type === 'local' && auth !== 'none') {
    throw new ProviderConfigError('ENDPOINT_AUTH distinto de none sólo aplica a proveedores oidc');
  }
  return {
    url,
    method: z.enum(['GET', 'POST']).parse((get('ENDPOINT_METHOD') ?? 'GET').toUpperCase()),
    auth,
    path: get('ENDPOINT_PATH') ?? 'permissions',
    map: parseMap(get('ENDPOINT_MAP')),
    timeoutMs: int.min(100).parse(get('ENDPOINT_TIMEOUT_MS') ?? '3000'),
    retries: int
      .min(0)
      .max(3)
      .parse(get('ENDPOINT_RETRIES') ?? '1'),
    ttlSeconds: int.min(0).parse(get('ENDPOINT_TTL_SECONDS') ?? '300'),
    onFailure: z.enum(['deny', 'fail_login']).parse(get('ENDPOINT_ON_FAILURE') ?? 'deny'),
  };
}

type Ctx = { publicApiUrl: string; isProduction: boolean };
type ProviderBase = BaseProviderConfig;

function boolOr(get: Get, key: string, fallback: boolean): boolean {
  return get(key) ? bool.parse(get(key)) : fallback;
}

function localProvider(base: ProviderBase, get: Get, prefix: string): LocalProviderConfig {
  if (base.permissionsSource.includes('claims')) {
    throw new ProviderConfigError(
      `${prefix}PERMISSIONS_SOURCE: la fuente claims no aplica al proveedor local`,
    );
  }
  return {
    ...base,
    type: 'local',
    passwordMinLength: int.min(8).parse(get('PASSWORD_MIN_LENGTH') ?? '12'),
    maxFailedAttempts: int.min(1).parse(get('MAX_FAILED_ATTEMPTS') ?? '5'),
    lockoutMinutes: int.min(1).parse(get('LOCKOUT_MINUTES') ?? '15'),
    resetTokenTtlMinutes: int.min(1).parse(get('RESET_TOKEN_TTL_MINUTES') ?? '30'),
  } satisfies LocalProviderConfig;
}

const optionalPath = (key: 'tenant' | 'group' | 'unit', value: string | undefined) =>
  value ? { [key]: value } : {};

function oidcClaims(get: Get): OidcProviderConfig['claims'] {
  return {
    subject: get('CLAIM_SUBJECT') ?? 'sub',
    email: get('CLAIM_EMAIL') ?? 'email',
    emailVerified: get('CLAIM_EMAIL_VERIFIED') ?? 'email_verified',
    name: get('CLAIM_NAME') ?? 'name',
    username: get('CLAIM_USERNAME') ?? 'preferred_username',
    picture: get('CLAIM_PICTURE') ?? 'picture',
  };
}

/** `CLAIMS_TOKEN`, `RESOURCE` (RFC 8707) y `ACCESS_TOKEN_AUDIENCE`. */
function oidcTokenOptions(
  get: Get,
  prefix: string,
): Pick<OidcProviderConfig, 'claimsToken' | 'resource' | 'accessTokenAudience'> {
  const claimsToken = z
    .enum(CLAIMS_TOKENS, { message: `${prefix}CLAIMS_TOKEN debe ser both, access o id` })
    .parse((get('CLAIMS_TOKEN') ?? 'both').toLowerCase());
  const resource = parseResourceList(get('RESOURCE'), `${prefix}RESOURCE`);
  const accessTokenAudience =
    parseResourceList(get('ACCESS_TOKEN_AUDIENCE'), `${prefix}ACCESS_TOKEN_AUDIENCE`) ?? resource;
  if (claimsToken === 'access' && !accessTokenAudience) {
    throw new ProviderConfigError(
      `Falta ${prefix}RESOURCE: CLAIMS_TOKEN=access valida el aud del access token contra el recurso pedido ` +
        `(o definí ${prefix}ACCESS_TOKEN_AUDIENCE)`,
    );
  }
  return {
    claimsToken,
    ...(resource ? { resource } : {}),
    ...(accessTokenAudience ? { accessTokenAudience } : {}),
  };
}

function oidcProvider(base: ProviderBase, get: Get, prefix: string, ctx: Ctx): OidcProviderConfig {
  const required = (key: string): string => {
    const value = get(key);
    if (!value) throw new ProviderConfigError(`Falta ${prefix}${key}`);
    return value;
  };
  const issuer = z.url().parse(required('ISSUER'));
  const allowInsecure = boolOr(get, 'ALLOW_INSECURE', false);
  if (ctx.isProduction && (allowInsecure || issuer.startsWith('http://'))) {
    throw new ProviderConfigError(`${prefix}ISSUER debe ser https en producción`);
  }
  const permissionsClaimPath = get('PERMISSIONS_CLAIM_PATH');
  if (base.permissionsSource.includes('claims') && !permissionsClaimPath) {
    throw new ProviderConfigError(
      `Falta ${prefix}PERMISSIONS_CLAIM_PATH (la fuente claims lo requiere)`,
    );
  }
  const rolesClaimPath = get('ROLES_CLAIM_PATH');
  const hierarchy = {
    ...optionalPath('tenant', get('TENANT_CLAIM_PATH')),
    ...optionalPath('group', get('GROUP_CLAIM_PATH')),
    ...optionalPath('unit', get('UNIT_CLAIM_PATH')),
  };
  const clientSecret = get('CLIENT_SECRET');
  return {
    ...base,
    type: 'oidc',
    issuer,
    clientId: required('CLIENT_ID'),
    ...(clientSecret ? { clientSecret } : {}),
    redirectUri: get('REDIRECT_URI') ?? `${ctx.publicApiUrl}/api/auth/v1/callback/${base.id}`,
    scopes: get('SCOPES') ?? 'openid profile email',
    claims: oidcClaims(get),
    ...(permissionsClaimPath ? { permissionsClaimPath } : {}),
    ...oidcTokenOptions(get, prefix),
    ...(rolesClaimPath ? { rolesClaimPath } : {}),
    ...(Object.keys(hierarchy).length > 0 ? { hierarchyClaimPaths: hierarchy } : {}),
    endSession: boolOr(get, 'END_SESSION', true),
    allowInsecure,
  } satisfies OidcProviderConfig;
}

function assertPresetRequirements(
  preset: NonNullable<ReturnType<typeof resolvePreset>>,
  get: Get,
  prefix: string,
  name: string | undefined,
): void {
  for (const requirement of preset.required) {
    if (!get(requirement.key)) {
      throw new ProviderConfigError(
        `Falta ${prefix}${requirement.key} (lo exige el preset ${name}: ${requirement.hint})`,
      );
    }
  }
}

function parseProvider(
  id: string,
  env: Record<string, string | undefined>,
  ctx: Ctx,
): ProviderConfig {
  const prefix = envPrefix(id);
  const explicit = (key: string): string | undefined => {
    const value = env[`${prefix}${key}`];
    return value === undefined || value === '' ? undefined : value;
  };
  let preset: ReturnType<typeof resolvePreset>;
  try {
    preset = resolvePreset(explicit('PRESET'));
  } catch (error) {
    throw new ProviderConfigError(`${prefix}${(error as Error).message}`);
  }
  // Una variable explícita pisa al preset; el preset sólo completa lo que falta.
  const get: Get = (key) => {
    const value = explicit(key);
    if (value !== undefined) return value;
    const fallback = preset?.values[key];
    return fallback === undefined ? undefined : fillPreset(fallback, explicit('ISSUER'));
  };
  const type = z
    .enum(['oidc', 'local'])
    .parse(get('TYPE') ?? (id === 'local' ? 'local' : undefined));
  if (preset && type !== 'oidc') {
    throw new ProviderConfigError(`${prefix}PRESET sólo aplica a proveedores oidc`);
  }
  if (preset) assertPresetRequirements(preset, get, prefix, explicit('PRESET'));
  const sources = parseSources(
    get('PERMISSIONS_SOURCE'),
    type === 'local' ? ['database'] : ['claims'],
  );
  const base: ProviderBase = {
    id,
    displayName: get('DISPLAY_NAME') ?? id,
    icon: get('ICON') ?? (type === 'local' ? 'key' : id),
    permissionsSource: sources,
    linkByEmail: boolOr(get, 'LINK_BY_EMAIL', false),
    ...(sources.includes('endpoint') ? { endpoint: endpointConfig(get, type) } : {}),
  };
  return type === 'local' ? localProvider(base, get, prefix) : oidcProvider(base, get, prefix, ctx);
}

/** Lee el bloque `AUTH_<ID>_*` de cada instancia listada en `AUTH_PROVIDERS`. */
export function parseProviders(
  ids: string[],
  env: Record<string, string | undefined>,
  ctx: Ctx,
): ProviderConfig[] {
  const seen = new Set<string>();
  return ids.map((rawId) => {
    const id = idSchema.parse(rawId);
    if (seen.has(id)) throw new ProviderConfigError(`Proveedor duplicado: ${id}`);
    seen.add(id);
    return parseProvider(id, env, ctx);
  });
}
