import {
  type DynamicModule,
  type MiddlewareConsumer,
  Module,
  type NestModule,
} from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { TerminusModule } from '@nestjs/terminus';
import { ThrottlerModule } from '@nestjs/throttler';
import {
  ProblemDetailsFilter,
  RequestIdMiddleware,
  SessionModule,
  TelemetryModule,
  type RedisLike,
} from '@konnectere/bff-kit';
import { LoggerModule } from 'nestjs-pino';
import {
  pinoHttpOptions,
  notifierProvider,
  providerRegistryFactory,
  abuseProtectionProviders,
  sessionModuleOptions,
  throttlerOptions,
} from './app.module-options.js';
import { auditWiring } from './audit/audit-wiring.js';
import { AdminRepository } from './admin/admin.repository.js';
import { AdminService } from './admin/admin.service.js';
import { InternalRbacController } from './admin/internal-rbac.controller.js';
import { InternalUsersController } from './admin/internal-users.controller.js';
import { PrismaAdminRepository } from './admin/prisma-admin.repository.js';
import { SessionRevoker } from './admin/session-revoker.js';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { StepUpService } from './auth/step-up.service.js';
import { InternalSessionController } from './auth/internal-session.controller.js';
import { SessionTokenService } from './auth/session-token.service.js';
import { SessionPermissions } from './auth/session-permissions.js';
import { IdentityService } from './auth/identity.service.js';
import { LoginStateService } from './auth/login-state.service.js';
import { APP_CONFIG, type AppConfig, loadConfig } from './config/app-config.js';
import { LoginEventsService } from './events/login-events.service.js';
import { MeController } from './events/me.controller.js';
import { HealthController } from './health/health.controller.js';
import {
  HTTP_FETCH,
  PERMISSION_MAPPER,
  PermissionsService,
  type FetchLike,
} from './permissions/permissions.service.js';
import { SecuritySettings } from './config/security-settings.js';
import { SecurityEvents } from './security/security-events.service.js';
import { ContentSecurityClient } from './security/content-security.client.js';
import { Notifier, PasswordService } from './providers/local.provider.js';
import { OidcPortFactory, OpenIdClientPortFactory } from './providers/oidc.port.js';
import { ProviderRegistry } from './providers/provider.registry.js';
import { AuthRepository } from './repository/auth.repository.js';
import { PRISMA_CLIENT, PrismaAuthRepository } from './repository/prisma-auth.repository.js';
import type { PrismaClient } from './generated/prisma/client.js';

export interface AppModuleOptions {
  env?: Record<string, string | undefined>;
  /** Cliente Redis ya creado (tests); si falta se crea desde `REDIS_URL`. */
  redis?: RedisLike;
}

@Module({})
export class AppModule implements NestModule {
  static forRoot(options: AppModuleOptions = {}): DynamicModule {
    const env = options.env ?? process.env;
    const config: AppConfig = loadConfig(env);
    const audit = auditWiring(env, config.databaseUrl);
    return {
      module: AppModule,
      imports: [
        // OpenTelemetry opcional (OTEL_ENABLED): lee el env de la app, no process.env (modo allinone).
        TelemetryModule.forRoot({ env, serviceName: 'auth-bff' }),
        LoggerModule.forRoot({ pinoHttp: pinoHttpOptions(config) }),
        SessionModule.forRoot(sessionModuleOptions(config, options.redis)),
        ...audit.imports,
        ThrottlerModule.forRoot(throttlerOptions(config)),
        TerminusModule.forRoot({ errorLogStyle: 'json' }),
      ],
      controllers: [
        AuthController,
        MeController,
        InternalUsersController,
        InternalRbacController,
        InternalSessionController,
        HealthController,
      ],
      providers: [
        { provide: APP_CONFIG, useValue: config },
        { provide: APP_FILTER, useClass: ProblemDetailsFilter },
        { provide: HTTP_FETCH, useValue: globalThis.fetch.bind(globalThis) },
        ...abuseProtectionProviders(config),
        { provide: PERMISSION_MAPPER, useValue: config.permissionMapper ?? null },
        ...audit.providers,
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
        notifierProvider(config),
        {
          provide: ContentSecurityClient,
          inject: [HTTP_FETCH],
          useFactory: (fetchImpl: FetchLike) =>
            new ContentSecurityClient(config.notifier, config.contentSecurityEvents, fetchImpl),
        },
        {
          provide: SecuritySettings,
          inject: [HTTP_FETCH],
          useFactory: (fetchImpl: FetchLike) =>
            new SecuritySettings(config.adminSettings, fetchImpl),
        },
        {
          provide: PasswordService,
          inject: [SecuritySettings],
          useFactory: (settings: SecuritySettings) =>
            new PasswordService(config.argon2, () => settings.passwordMinLength()),
        },
        { provide: LoginStateService, useValue: new LoginStateService(config.loginStateSecret) },
        {
          provide: ProviderRegistry,
          inject: [OidcPortFactory, AuthRepository, PasswordService, Notifier],
          useFactory: providerRegistryFactory(config),
        },
        SecurityEvents,
        PermissionsService,
        IdentityService,
        LoginEventsService,
        SessionPermissions,
        AuthService,
        StepUpService,
        SessionTokenService,
        SessionRevoker,
        AdminService,
      ],
    };
  }

  configure(consumer: MiddlewareConsumer): void {
    consumer.apply(RequestIdMiddleware).forRoutes('*path');
  }
}
