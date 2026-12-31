import {
  originPolicyFromEnv,
  parseCookiePrefix,
  parseServiceApiKeys,
  permissionMapperFromEnv,
  type CookieSettings,
  type OriginPolicy,
} from '@konnectere/bff-kit';
import type { PermissionMapper } from '@konnectere/contracts';
import { z } from 'zod';
import { stripTrailingSlashes } from '../common/strip-slashes.js';
import { parseProviders, type ProviderConfig } from './providers-config.js';
import type { CaptchaConfig } from '../security/captcha.js';
import { stepUpConfigFromEnv, type StepUpConfig } from '../auth/step-up.js';

export const APP_CONFIG = Symbol('APP_CONFIG');

const bool = (fallback: boolean) => z.stringbool().default(fallback);
const list = z.string().transform((value) =>
  value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean),
);

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  TRUST_PROXY: bool(false),
  SWAGGER_ENABLED: z.stringbool().optional(),

  // URLs
  APP_BASE_URL: z.url().default('http://localhost:5173'),
  PUBLIC_API_URL: z.url().optional(),
  ALLOWED_RETURN_ORIGINS: list.optional(),
  POST_LOGOUT_REDIRECT_URI: z.url().optional(),

  // Datos
  DATABASE_URL: z.string().min(1),

  // Sesión
  LOGIN_STATE_SECRET: z.string().min(32, 'mínimo 32 caracteres (32 bytes en base64)'),
  SESSION_STRATEGY: z.enum(['redis', 'jwt']).default('redis'),
  REDIS_URL: z.string().optional(),
  SESSION_JWT_KEYS: z.string().optional(),
  SESSION_JWT_ACTIVE_KID: z.string().optional(),
  SESSION_JWT_MAX_BYTES: z.coerce.number().int().positive().optional(),
  SESSION_IDLE_TTL_SECONDS: z.coerce.number().int().positive().default(1800),
  SESSION_ABSOLUTE_TTL_SECONDS: z.coerce.number().int().positive().default(28800),
  TOKEN_REFRESH_SKEW_SECONDS: z.coerce.number().int().min(0).default(60),
  COOKIE_PREFIX: z.string().optional(),
  COOKIE_SECURE: bool(true),
  COOKIE_DOMAIN: z.string().optional(),

  // Rate limit (por IP)
  RATE_LIMIT_TTL_SECONDS: z.coerce.number().int().positive().default(60),
  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(300),
  RATE_LIMIT_AUTH_MAX: z.coerce.number().int().positive().default(20),

  // Local / hashing
  ARGON2_MEMORY_KIB: z.coerce.number().int().min(1024).default(19456),
  ARGON2_TIME_COST: z.coerce.number().int().min(1).default(2),
  PASSWORD_RESET_URL_TEMPLATE: z.string().optional(),

  AUTH_PROVIDERS: z.string().default('local'),

  // Notificaciones (reset de contraseña, invitación): `content` envía por el servicio content vía M2M.
  NOTIFIER: z.enum(['log', 'content']).optional(),
  ALLOW_LOG_NOTIFIER: bool(false),
  CONTENT_INTERNAL_URL: z.url().optional(),
  CONTENT_API_KEY: z.string().min(1).optional(),
  CONTENT_RESET_TEMPLATE: z.string().min(1).default('password-reset'),
  CONTENT_LOCALE: z.string().min(2).default('es'),
  CONTENT_TIMEOUT_MS: z.coerce.number().int().positive().default(5000),
  // Eventos de seguridad hacia content (dispositivo nuevo, contraseña cambiada) y atributos de jerarquía; sólo con NOTIFIER=content.
  CONTENT_SECURITY_EVENTS: bool(true),

  // Settings de seguridad desde admin-bff (GET /internal/settings, M2M). Ambas o ninguna.
  ADMIN_INTERNAL_URL: z.url().optional(),
  ADMIN_API_KEY: z.string().min(1).optional(),
  SETTINGS_CACHE_SECONDS: z.coerce.number().int().min(0).default(60),

  // Permisos de la fuente `database`: recarga periódica en /session (0 = sólo en login/refresh/recarga forzada).
  PERMISSIONS_DB_RELOAD_SECONDS: z.coerce.number().int().min(0).default(300),

  // API interna M2M: id:sha256hex[,id:sha256hex]
  SERVICE_API_KEYS: z.string().optional(),

  // Captcha del login local (apagado por defecto). `guardian`: siteverify compatible con Turnstile.
  LOGIN_CAPTCHA_PROVIDER: z.enum(['none', 'guardian']).default('none'),
  LOGIN_CAPTCHA_SITEVERIFY_URL: z.url().optional(),
  LOGIN_CAPTCHA_SECRET: z.string().min(1).max(512).optional(),
  LOGIN_CAPTCHA_ACTION: z.string().max(32).default('login'),
  LOGIN_CAPTCHA_HOSTNAMES: list.optional(),
  LOGIN_CAPTCHA_TIMEOUT_MS: z.coerce.number().int().positive().max(30000).default(3000),
});

export interface AppConfig {
  nodeEnv: 'development' | 'test' | 'production';
  isProduction: boolean;
  port: number;
  logLevel: string;
  trustProxy: boolean;
  swaggerEnabled: boolean;
  appBaseUrl: string;
  publicApiUrl: string;
  allowedReturnOrigins: string[];
  postLogoutRedirectUri: string;
  databaseUrl: string;
  loginStateSecret: string;
  session: {
    strategy: 'redis' | 'jwt';
    redisUrl?: string;
    jwtKeys: { kid: string; secret: string }[];
    jwtActiveKid?: string;
    jwtMaxBytes?: number;
    idleTtlSeconds: number;
    absoluteTtlSeconds: number;
    tokenRefreshSkewSeconds: number;
  };
  /** Cookies del ecosistema (`COOKIE_PREFIX`, `COOKIE_SECURE`, `COOKIE_DOMAIN`): iguales en todos los BFFs. */
  cookies: CookieSettings;
  /** Orígenes aceptados en mutaciones con sesión (`ALLOWED_ORIGINS` o el de `APP_BASE_URL`, `CSRF_ALLOW_SAME_SITE`). */
  origins: OriginPolicy;
  rateLimit: { ttlMs: number; max: number; authMax: number };
  argon2: { memoryKiB: number; timeCost: number };
  passwordResetUrlTemplate: string;
  providers: ProviderConfig[];
  /** API keys M2M (`id -> sha256 hex`) de la API interna `/internal/*`. */
  serviceKeys: ReadonlyMap<string, string>;
  /** Reautenticación reforzada (`STEP_UP_*`): acr por defecto, niveles y antigüedad máxima. */
  stepUp: StepUpConfig;
  notifier: NotifierConfig;
  /** Dispara eventos de seguridad y sincroniza atributos hacia content (requiere `notifier.kind === 'content'`). */
  contentSecurityEvents: boolean;
  /** Origen de `security.*` (admin-bff); sin él rigen las variables de entorno. */
  adminSettings?: { baseUrl: string; apiKey: string; cacheSeconds: number; timeoutMs: number };
  /** Segundos tras los que /session vuelve a leer los permisos de la fuente `database` (0 = nunca). */
  permissionsDbReloadSeconds: number;
  /**
   * Traductor global de permisos de proveedores externos (`PERMISSIONS_MAP`, JSON o ruta de archivo).
   * Se aplica a las fuentes `claims` y `endpoint` (después de `AUTH_<ID>_ENDPOINT_MAP`), nunca a `database`.
   * Sin la variable: `undefined` (los permisos externos ya vienen en formato nativo).
   */
  permissionMapper?: PermissionMapper;
  /** Captcha del login local; `undefined` = apagado. */
  captcha?: CaptchaConfig;
}

export type NotifierConfig =
  | { kind: 'log'; printLinks: boolean }
  | {
      kind: 'content';
      baseUrl: string;
      apiKey: string;
      resetTemplate: string;
      locale: string;
      timeoutMs: number;
    };

export const CONTENT_INTERNAL_PATH = '/api/content/v1/internal';
export const ADMIN_INTERNAL_PATH = '/api/admin/v1/internal';

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

function parseJwtKeys(raw: string | undefined): { kid: string; secret: string }[] {
  return (raw ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const index = part.indexOf(':');
      if (index <= 0)
        throw new ConfigError('SESSION_JWT_KEYS debe tener el formato kid:secret[,kid:secret]');
      return { kid: part.slice(0, index), secret: part.slice(index + 1) };
    });
}

function parseKeys(raw: string | undefined): ReadonlyMap<string, string> {
  try {
    return parseServiceApiKeys(raw);
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : 'SERVICE_API_KEYS inválida');
  }
}

function optional<K extends string, V>(key: K, value: V | undefined): { [P in K]?: V } {
  return (value === undefined ? {} : { [key]: value }) as { [P in K]?: V };
}

type Env = z.infer<typeof envSchema>;

function parseEnv(env: Record<string, string | undefined>): Env {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.') || '(env)'}: ${i.message}`);
    throw new ConfigError(`Configuración inválida:\n- ${issues.join('\n- ')}`);
  }
  return parsed.data;
}

function buildNotifier(e: Env, isProduction: boolean): NotifierConfig {
  const kind = e.NOTIFIER ?? (e.CONTENT_INTERNAL_URL ? 'content' : 'log');
  if (kind === 'log') {
    if (isProduction && !e.ALLOW_LOG_NOTIFIER) {
      throw new ConfigError(
        'NOTIFIER=log en producción: el reset de contraseña y las invitaciones no se enviarían. ' +
          'Configurar NOTIFIER=content (CONTENT_INTERNAL_URL y CONTENT_API_KEY) o, si es deliberado, ALLOW_LOG_NOTIFIER=true',
      );
    }
    return { kind: 'log', printLinks: !isProduction };
  }
  if (!e.CONTENT_INTERNAL_URL || !e.CONTENT_API_KEY) {
    throw new ConfigError('NOTIFIER=content requiere CONTENT_INTERNAL_URL y CONTENT_API_KEY');
  }
  const baseUrl = stripTrailingSlashes(e.CONTENT_INTERNAL_URL);
  if (!baseUrl.endsWith(CONTENT_INTERNAL_PATH)) {
    throw new ConfigError(
      `CONTENT_INTERNAL_URL debe terminar en ${CONTENT_INTERNAL_PATH} (p. ej. http://content:3004${CONTENT_INTERNAL_PATH})`,
    );
  }
  return {
    kind: 'content',
    baseUrl,
    apiKey: e.CONTENT_API_KEY,
    resetTemplate: e.CONTENT_RESET_TEMPLATE,
    locale: e.CONTENT_LOCALE,
    timeoutMs: e.CONTENT_TIMEOUT_MS,
  };
}

function buildAdminSettings(e: Env): AppConfig['adminSettings'] {
  if (!e.ADMIN_INTERNAL_URL && !e.ADMIN_API_KEY) return undefined;
  if (!e.ADMIN_INTERNAL_URL || !e.ADMIN_API_KEY) {
    throw new ConfigError('ADMIN_INTERNAL_URL y ADMIN_API_KEY se configuran juntas');
  }
  const baseUrl = stripTrailingSlashes(e.ADMIN_INTERNAL_URL);
  if (!baseUrl.endsWith(ADMIN_INTERNAL_PATH)) {
    throw new ConfigError(
      `ADMIN_INTERNAL_URL debe terminar en ${ADMIN_INTERNAL_PATH} (p. ej. http://admin:3002${ADMIN_INTERNAL_PATH})`,
    );
  }
  return {
    baseUrl,
    apiKey: e.ADMIN_API_KEY,
    cacheSeconds: e.SETTINGS_CACHE_SECONDS,
    timeoutMs: e.CONTENT_TIMEOUT_MS,
  };
}

function buildCaptcha(e: Env, isProduction: boolean): CaptchaConfig | undefined {
  if (e.LOGIN_CAPTCHA_PROVIDER === 'none') return undefined;
  const url = e.LOGIN_CAPTCHA_SITEVERIFY_URL;
  const secret = e.LOGIN_CAPTCHA_SECRET;
  if (!url || !secret) {
    throw new ConfigError(
      'LOGIN_CAPTCHA_PROVIDER=guardian requiere LOGIN_CAPTCHA_SITEVERIFY_URL y LOGIN_CAPTCHA_SECRET',
    );
  }
  if (isProduction && new URL(url).protocol !== 'https:') {
    throw new ConfigError('LOGIN_CAPTCHA_SITEVERIFY_URL debe ser https en producción');
  }
  return {
    provider: 'guardian',
    url,
    secret,
    ...(e.LOGIN_CAPTCHA_ACTION ? { action: e.LOGIN_CAPTCHA_ACTION } : {}),
    ...(e.LOGIN_CAPTCHA_HOSTNAMES ? { hostnames: e.LOGIN_CAPTCHA_HOSTNAMES } : {}),
    timeoutMs: e.LOGIN_CAPTCHA_TIMEOUT_MS,
  };
}

function buildSession(e: Env): AppConfig['session'] {
  if (e.SESSION_STRATEGY === 'redis' && !e.REDIS_URL) {
    throw new ConfigError('SESSION_STRATEGY=redis requiere REDIS_URL');
  }
  const jwtKeys = parseJwtKeys(e.SESSION_JWT_KEYS);
  if (e.SESSION_STRATEGY === 'jwt' && jwtKeys.length === 0) {
    throw new ConfigError('SESSION_STRATEGY=jwt requiere SESSION_JWT_KEYS');
  }
  return {
    strategy: e.SESSION_STRATEGY,
    ...(e.REDIS_URL ? { redisUrl: e.REDIS_URL } : {}),
    jwtKeys,
    ...(e.SESSION_JWT_ACTIVE_KID ? { jwtActiveKid: e.SESSION_JWT_ACTIVE_KID } : {}),
    ...(e.SESSION_JWT_MAX_BYTES ? { jwtMaxBytes: e.SESSION_JWT_MAX_BYTES } : {}),
    idleTtlSeconds: e.SESSION_IDLE_TTL_SECONDS,
    absoluteTtlSeconds: Math.max(e.SESSION_ABSOLUTE_TTL_SECONDS, e.SESSION_IDLE_TTL_SECONDS),
    tokenRefreshSkewSeconds: e.TOKEN_REFRESH_SKEW_SECONDS,
  };
}

function buildCookies(e: Env): CookieSettings {
  const domain = e.COOKIE_DOMAIN?.trim();
  try {
    return {
      prefix: parseCookiePrefix(e.COOKIE_PREFIX),
      secure: e.COOKIE_SECURE,
      ...(domain ? { domain } : {}),
    };
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : 'COOKIE_PREFIX inválido');
  }
}

function buildOrigins(env: Record<string, string | undefined>): OriginPolicy {
  try {
    return originPolicyFromEnv(env);
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : 'ALLOWED_ORIGINS inválida');
  }
}

function parseProviderIds(raw: string): string[] {
  const ids = raw
    .split(',')
    .map((id) => id.trim())
    .filter(Boolean);
  if (ids.length === 0) throw new ConfigError('AUTH_PROVIDERS no puede estar vacío');
  return ids;
}

/** Valida el entorno y devuelve la configuración tipada. Lanza `ConfigError` con todos los problemas. */
export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const e = parseEnv(env);
  const isProduction = e.NODE_ENV === 'production';
  const appOrigin = new URL(e.APP_BASE_URL).origin;
  const appBaseUrl = stripTrailingSlashes(e.APP_BASE_URL);
  const publicApiUrl = stripTrailingSlashes(e.PUBLIC_API_URL ?? `http://localhost:${e.PORT}`);
  const session = buildSession(e);
  if (isProduction && !e.COOKIE_SECURE)
    throw new ConfigError('COOKIE_SECURE no puede ser false en producción');
  const providerIds = parseProviderIds(e.AUTH_PROVIDERS);

  return {
    nodeEnv: e.NODE_ENV,
    isProduction,
    port: e.PORT,
    logLevel: e.LOG_LEVEL,
    trustProxy: e.TRUST_PROXY,
    swaggerEnabled: e.SWAGGER_ENABLED ?? !isProduction,
    appBaseUrl,
    publicApiUrl,
    allowedReturnOrigins: e.ALLOWED_RETURN_ORIGINS ?? [appOrigin],
    postLogoutRedirectUri: e.POST_LOGOUT_REDIRECT_URI ?? `${appBaseUrl}/`,
    databaseUrl: e.DATABASE_URL,
    loginStateSecret: e.LOGIN_STATE_SECRET,
    session,
    cookies: buildCookies(e),
    origins: buildOrigins(env),
    rateLimit: {
      ttlMs: e.RATE_LIMIT_TTL_SECONDS * 1000,
      max: e.RATE_LIMIT_MAX,
      authMax: e.RATE_LIMIT_AUTH_MAX,
    },
    argon2: { memoryKiB: e.ARGON2_MEMORY_KIB, timeCost: e.ARGON2_TIME_COST },
    passwordResetUrlTemplate:
      e.PASSWORD_RESET_URL_TEMPLATE ?? `${appBaseUrl}/auth/reset-password?token={token}`,
    serviceKeys: parseKeys(e.SERVICE_API_KEYS),
    stepUp: buildStepUp(env),
    permissionsDbReloadSeconds: e.PERMISSIONS_DB_RELOAD_SECONDS,
    providers: parseProviders(providerIds, env, {
      publicApiUrl,
      isProduction,
    }),
    notifier: buildNotifier(e, isProduction),
    contentSecurityEvents: e.CONTENT_SECURITY_EVENTS,
    ...optional('adminSettings', buildAdminSettings(e)),
    ...optional('permissionMapper', buildPermissionMapper(env)),
    ...optional('captcha', buildCaptcha(e, isProduction)),
  };
}

function buildStepUp(env: Record<string, string | undefined>): StepUpConfig {
  try {
    return stepUpConfigFromEnv(env);
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : 'STEP_UP_* inválido');
  }
}

/** `PERMISSIONS_MAP` inválido o ilegible frena el arranque (nunca se otorgan permisos con una config rota). */
function buildPermissionMapper(
  env: Record<string, string | undefined>,
): PermissionMapper | undefined {
  try {
    return permissionMapperFromEnv(env);
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : 'PERMISSIONS_MAP inválido');
  }
}
