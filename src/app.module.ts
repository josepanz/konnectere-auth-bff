import {
  type DynamicModule,
  type MiddlewareConsumer,
  Module,
  type NestModule,
} from '@nestjs/common';
import { APP_FILTER, APP_GUARD } from '@nestjs/core';
import { TerminusModule } from '@nestjs/terminus';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import {
  ProblemDetailsFilter,
  RequestIdMiddleware,
  SessionModule,
  type RedisLike,
} from '@konnectere/bff-kit';
import { randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { LoggerModule } from 'nestjs-pino';
import { AdminRepository } from './admin/admin.repository.js';
import { AdminService } from './admin/admin.service.js';
import { InternalRbacController } from './admin/internal-rbac.controller.js';
import { InternalUsersController } from './admin/internal-users.controller.js';
import { PrismaAdminRepository } from './admin/prisma-admin.repository.js';
import { SessionRevoker } from './admin/session-revoker.js';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { IdentityService } from './auth/identity.service.js';
import { LoginStateService } from './auth/login-state.service.js';
import { APP_CONFIG, type AppConfig, loadConfig } from './config/app-config.js';
import type { OidcProviderConfig, LocalProviderConfig } from './config/providers-config.js';
import { LoginEventsService } from './events/login-events.service.js';
import { MeController } from './events/me.controller.js';
import { HealthController } from './health/health.controller.js';
import { HTTP_FETCH, PermissionsService } from './permissions/permissions.service.js';
import {
  LocalProvider,
  LogNotifier,
  Notifier,
  PasswordService,
} from './providers/local.provider.js';
import { OidcPortFactory, OpenIdClientPortFactory } from './providers/oidc.port.js';
import { OidcProvider } from './providers/oidc.provider.js';
import { ProviderRegistry, type ProviderFactory } from './providers/provider.registry.js';
import { AuthRepository } from './repository/auth.repository.js';
import {
  PRISMA_CLIENT,
  PrismaAuthRepository,
  createPrismaClient,
} from './repository/prisma-auth.repository.js';
import type { PrismaClient } from './generated/prisma/client.js';

export interface AppModuleOptions {
  env?: Record<string, string | undefined>;
  /** Cliente Redis ya creado (tests); si falta se crea desde `REDIS_URL`. */
  redis?: RedisLike;
}

const REQUEST_ID = /^[A-Za-z0-9._-]{8,128}$/;

@Module({})
export class AppModule implements NestModule {
  static forRoot(options: AppModuleOptions = {}): DynamicModule {
    const config: AppConfig = loadConfig(options.env ?? process.env);
    const session = config.session;
    return {
      module: AppModule,
      imports: [
        LoggerModule.forRoot({
          pinoHttp: {
            level: config.logLevel,
            // Nunca loguear tokens ni cookies.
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
            genReqId: (req: IncomingMessage) => {
              const incoming = req.headers['x-request-id'];
              const value = Array.isArray(incoming) ? incoming[0] : incoming;
              const id = value && REQUEST_ID.test(value) ? value : randomUUID();
              req.headers['x-request-id'] = id;
              return id;
            },
            customProps: (req: IncomingMessage) => ({
              requestId: req.headers['x-request-id'],
            }),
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
          },
        }),
        SessionModule.forRoot(
          session.strategy === 'jwt'
            ? {
                strategy: 'jwt',
                serviceKeys: config.serviceKeys,
                jwt: {
                  keys: session.jwtKeys,
                  ...(session.jwtActiveKid ? { activeKid: session.jwtActiveKid } : {}),
                  ...(session.jwtMaxBytes ? { maxBytes: session.jwtMaxBytes } : {}),
                },
              }
            : {
                strategy: 'redis',
                serviceKeys: config.serviceKeys,
                ...(options.redis
                  ? { redis: options.redis }
                  : { redisUrl: session.redisUrl as string }),
              },
        ),
        ThrottlerModule.forRoot([
          { name: 'default', ttl: config.rateLimit.ttlMs, limit: config.rateLimit.max },
          {
            name: 'auth',
            ttl: config.rateLimit.ttlMs,
            limit: config.rateLimit.authMax,
            // Más estricto sólo para login, callback y reset de contraseña.
            skipIf: (context) => {
              const req = context.switchToHttp().getRequest<{ path?: string; url?: string }>();
              const path = req.path ?? req.url ?? '';
              return !/\/(login|callback|password)(\/|$)/.test(path);
            },
          },
        ]),
        TerminusModule.forRoot({ errorLogStyle: 'json' }),
      ],
      controllers: [
        AuthController,
        MeController,
        InternalUsersController,
        InternalRbacController,
        HealthController,
      ],
      providers: [
        { provide: APP_CONFIG, useValue: config },
        { provide: APP_GUARD, useClass: ThrottlerGuard },
        { provide: APP_FILTER, useClass: ProblemDetailsFilter },
        { provide: HTTP_FETCH, useValue: globalThis.fetch.bind(globalThis) },
        { provide: PRISMA_CLIENT, useFactory: () => createPrismaClient(config.databaseUrl) },
        {
          provide: AuthRepository,
          inject: [PRISMA_CLIENT],
          useFactory: (client: PrismaClient) => new PrismaAuthRepository(client),
        },
        {
          provide: AdminRepository,
          inject: [PRISMA_CLIENT],
          useFactory: (client: PrismaClient) => new PrismaAdminRepository(client),
        },
        { provide: OidcPortFactory, useClass: OpenIdClientPortFactory },
        { provide: Notifier, useFactory: () => new LogNotifier(!config.isProduction) },
        { provide: PasswordService, useFactory: () => new PasswordService(config.argon2) },
        {
          provide: LoginStateService,
          useFactory: () => new LoginStateService(config.loginStateSecret),
        },
        {
          provide: ProviderRegistry,
          inject: [OidcPortFactory, AuthRepository, PasswordService, Notifier],
          useFactory: (
            ports: OidcPortFactory,
            repo: AuthRepository,
            passwords: PasswordService,
            notifier: Notifier,
          ) => {
            const factories: ProviderFactory[] = [
              {
                type: 'oidc',
                create: (cfg) =>
                  new OidcProvider(
                    cfg as OidcProviderConfig,
                    ports.create(cfg as OidcProviderConfig),
                  ),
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
          },
        },
        PermissionsService,
        IdentityService,
        LoginEventsService,
        AuthService,
        SessionRevoker,
        AdminService,
      ],
    };
  }

  configure(consumer: MiddlewareConsumer): void {
    consumer.apply(RequestIdMiddleware).forRoutes('*path');
  }
}
