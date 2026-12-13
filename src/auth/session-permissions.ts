import { Inject, Injectable } from '@nestjs/common';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import type { Permission } from '@konnectere/contracts';
import {
  PermissionsService,
  type PermissionContext,
  type Resolution,
  type ResolveMode,
} from '../permissions/permissions.service.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import type { AuthSession } from './auth-session.js';

/** Resolución de permisos sobre sesiones existentes (login, refresh y recarga por TTL del endpoint). */
@Injectable()
export class SessionPermissions {
  private readonly dbReloadSeconds: number;

  constructor(
    private readonly registry: ProviderRegistry,
    private readonly permissions: PermissionsService,
    @Inject(APP_CONFIG) config: AppConfig,
  ) {
    this.dbReloadSeconds = config.permissionsDbReloadSeconds;
  }

  resolve(
    ctx: PermissionContext,
    mode: ResolveMode,
    previous: AuthSession | undefined,
    flags: { atLogin?: boolean; refreshDatabase?: boolean } = {},
  ): Promise<Resolution> {
    const { atLogin = false, refreshDatabase = false } = flags;
    return this.permissions.resolve(ctx, {
      mode,
      atLogin,
      refreshDatabase,
      ...(previous?.permissionParts
        ? {
            previous: {
              parts: previous.permissionParts,
              endpointFetchedAt: previous.endpointFetchedAt,
              databaseLoadedAt: previous.databaseLoadedAt,
            },
          }
        : {}),
    });
  }

  async apply(
    session: AuthSession,
    mode: 'reload' | 'stale',
    accessToken: string | undefined = session.tokens.accessToken || undefined,
    refreshDatabase = false,
  ): Promise<AuthSession> {
    const provider = this.registry.get(session.provider);
    const resolution = await this.resolve(
      {
        provider: provider.config,
        userId: session.userId,
        subject: session.subject,
        email: session.email,
        accessToken,
      },
      mode,
      session,
      { refreshDatabase },
    );
    return this.withResolution(session, resolution);
  }

  withResolution(session: AuthSession, resolution: Resolution): AuthSession {
    return {
      ...session,
      roles: resolution.roles.length > 0 ? resolution.roles : session.roles,
      permissions: resolution.permissions as Permission[],
      permissionParts: resolution.parts,
      ...(resolution.endpointFetchedAt ? { endpointFetchedAt: resolution.endpointFetchedAt } : {}),
      ...(resolution.databaseLoadedAt ? { databaseLoadedAt: resolution.databaseLoadedAt } : {}),
    };
  }

  /**
   * Recarga lo vencido: el endpoint de permisos cuando venció su TTL y la fuente `database` cuando pasó
   * `permissionsDbReloadSeconds` desde su última lectura (0 = nunca; sólo login, refresh o recarga forzada).
   * Si el proveedor ya no existe, deja la sesión.
   */
  async reloadStale(session: AuthSession): Promise<AuthSession> {
    let provider;
    try {
      provider = this.registry.get(session.provider);
    } catch {
      return session; // proveedor ya no configurado: se mantiene hasta que expire
    }
    const now = Date.now();
    const sources = provider.config.permissionsSource;
    const endpoint = provider.config.endpoint;
    const endpointStale =
      Boolean(endpoint) &&
      sources.includes('endpoint') &&
      (session.endpointFetchedAt === undefined ||
        now - session.endpointFetchedAt >= (endpoint?.ttlSeconds ?? 0) * 1000);
    const dbTtl = this.dbReloadSeconds * 1000;
    const dbStale =
      dbTtl > 0 &&
      sources.includes('database') &&
      now - (session.databaseLoadedAt ?? session.createdAt) >= dbTtl;
    if (!endpointStale && !dbStale) return session;
    return this.apply(session, 'stale', undefined, dbStale);
  }
}
