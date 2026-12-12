import { parseServiceApiKeys } from '@konnectere/bff-kit';
import { z } from 'zod';
import { stripTrailingSlashes } from '../common/strip-slashes.js';
import { parseProviders, type ProviderConfig } from './providers-config.js';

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

  // API interna M2M: id:sha256hex[,id:sha256hex]
  SERVICE_API_KEYS: z.string().optional(),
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
  cookies: { secure: boolean; domain?: string };
  rateLimit: { ttlMs: number; max: number; authMax: number };
  argon2: { memoryKiB: number; timeCost: number };
  passwordResetUrlTemplate: string;
  providers: ProviderConfig[];
  /** API keys M2M (`id -> sha256 hex`) de la API interna `/internal/*`. */
  serviceKeys: ReadonlyMap<string, string>;
}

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

type Env = z.infer<typeof envSchema>;

function parseEnv(env: Record<string, string | undefined>): Env {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.') || '(env)'}: ${i.message}`);
    throw new ConfigError(`Configuración inválida:\n- ${issues.join('\n- ')}`);
  }
  return parsed.data;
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
    cookies: { secure: e.COOKIE_SECURE, ...(e.COOKIE_DOMAIN ? { domain: e.COOKIE_DOMAIN } : {}) },
    rateLimit: {
      ttlMs: e.RATE_LIMIT_TTL_SECONDS * 1000,
      max: e.RATE_LIMIT_MAX,
      authMax: e.RATE_LIMIT_AUTH_MAX,
    },
    argon2: { memoryKiB: e.ARGON2_MEMORY_KIB, timeCost: e.ARGON2_TIME_COST },
    passwordResetUrlTemplate:
      e.PASSWORD_RESET_URL_TEMPLATE ?? `${appBaseUrl}/auth/reset-password?token={token}`,
    serviceKeys: parseKeys(e.SERVICE_API_KEYS),
    providers: parseProviders(providerIds, env, {
      publicApiUrl,
      isProduction,
    }),
  };
}
