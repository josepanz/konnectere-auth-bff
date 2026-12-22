import { randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { Provider } from '@nestjs/common';
import type { ThrottlerModuleOptions } from '@nestjs/throttler';
import type { Params } from 'nestjs-pino';
import {
  activeTraceContext,
  traceLogFields,
  type RedisLike,
  type SessionModuleOptions,
} from '@konnectere/bff-kit';
import type { AppConfig } from './config/app-config.js';
import type { LocalProviderConfig, OidcProviderConfig } from './config/providers-config.js';
import { HTTP_FETCH, type FetchLike } from './permissions/permissions.service.js';
import { ContentNotifier } from './providers/content.notifier.js';
import {
  LocalProvider,
  LogNotifier,
  Notifier,
  PasswordService,
} from './providers/local.provider.js';
import { OidcPortFactory } from './providers/oidc.port.js';
import { OidcProvider } from './providers/oidc.provider.js';
import { ProviderRegistry, type ProviderFactory } from './providers/provider.registry.js';
import { AuthRepository } from './repository/auth.repository.js';

const REQUEST_ID = /^[A-Za-z0-9._-]{8,128}$/;

function requestIdOf(req: IncomingMessage): string {
  const incoming = req.headers['x-request-id'];
  const value = Array.isArray(incoming) ? incoming[0] : incoming;
  // Con OpenTelemetry activo el id por defecto es el traceId del span (igual que RequestIdMiddleware).
  const id =
    value && REQUEST_ID.test(value) ? value : (activeTraceContext()?.traceId ?? randomUUID());
  req.headers['x-request-id'] = id;
  return id;
}

/**
 * Opciones de pino: nunca loguea tokens ni cookies; propaga `X-Request-Id` y, con OpenTelemetry activo,
 * agrega `traceId`/`spanId` a cada línea.
 */
export function pinoHttpOptions(config: AppConfig): NonNullable<Params['pinoHttp']> {
  return {
    level: config.logLevel,
    mixin: () => traceLogFields(),
    redact: {
      paths: [
        'req.headers.cookie',
        'req.headers.authorization',
        'req.headers["x-csrf-token"]',
        'res.headers["set-cookie"]',
        '*.password',
        '*.token',
        '*.accessToken',
        '*.refreshToken',
        '*.idToken',
      ],
      censor: '[redacted]',
    },
    genReqId: requestIdOf,
    customProps: (req: IncomingMessage) => ({ requestId: req.headers['x-request-id'] }),
    serializers: {
      req: (req: { id: string; method: string; url: string }) => ({
        id: req.id,
        method: req.method,
        url: req.url.split('?')[0],
      }),
    },
    ...(config.nodeEnv === 'development'
      ? { transport: { target: 'pino-pretty', options: { singleLine: true } } }
      : {}),
  };
}

export function sessionModuleOptions(config: AppConfig, redis?: RedisLike): SessionModuleOptions {
  const session = config.session;
  if (session.strategy === 'jwt') {
    return {
      strategy: 'jwt',
      serviceKeys: config.serviceKeys,
      cookies: config.cookies,
      origins: config.origins,
      jwt: {
        keys: session.jwtKeys,
        ...(session.jwtActiveKid ? { activeKid: session.jwtActiveKid } : {}),
        ...(session.jwtMaxBytes ? { maxBytes: session.jwtMaxBytes } : {}),
      },
    };
  }
  return {
    strategy: 'redis',
    serviceKeys: config.serviceKeys,
    cookies: config.cookies,
    origins: config.origins,
    ...(redis ? { redis } : { redisUrl: session.redisUrl as string }),
  };
}

const AUTH_PATH = /\/(login|callback|password)(\/|$)/;

export function throttlerOptions(config: AppConfig): ThrottlerModuleOptions {
  return [
    { name: 'default', ttl: config.rateLimit.ttlMs, limit: config.rateLimit.max },
    {
      name: 'auth',
      ttl: config.rateLimit.ttlMs,
      limit: config.rateLimit.authMax,
      // Más estricto sólo para login, callback y reset de contraseña.
      skipIf: (context) => {
        const req = context.switchToHttp().getRequest<{ path?: string; url?: string }>();
        return !AUTH_PATH.test(req.path ?? req.url ?? '');
      },
    },
  ];
}

export function providerRegistryFactory(config: AppConfig) {
  return (
    ports: OidcPortFactory,
    repo: AuthRepository,
    passwords: PasswordService,
    notifier: Notifier,
  ): ProviderRegistry => {
    const factories: ProviderFactory[] = [
      {
        type: 'oidc',
        create: (cfg) =>
          new OidcProvider(cfg as OidcProviderConfig, ports.create(cfg as OidcProviderConfig)),
      },
      {
        type: 'local',
        create: (cfg) =>
          new LocalProvider(
            cfg as LocalProviderConfig,
            repo,
            passwords,
            notifier,
            config.passwordResetUrlTemplate,
          ),
      },
    ];
    return new ProviderRegistry(config.providers, factories);
  };
}

/** `Notifier` de reset de contraseña: content si está configurado; si no, solo log. */
export function notifierProvider(config: AppConfig): Provider {
  return {
    provide: Notifier,
    inject: [HTTP_FETCH],
    useFactory: (fetchImpl: FetchLike) =>
      config.notifier.kind === 'content'
        ? new ContentNotifier(config.notifier, fetchImpl)
        : new LogNotifier(config.notifier.printLinks),
  };
}
