import { Injectable } from '@nestjs/common';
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
  constructor(
    private readonly registry: ProviderRegistry,
    private readonly permissions: PermissionsService,
  ) {}

  resolve(
    ctx: PermissionContext,
    mode: ResolveMode,
    previous: AuthSession | undefined,
    atLogin = false,
  ): Promise<Resolution> {
    return this.permissions.resolve(ctx, {
      mode,
      atLogin,
      ...(previous?.permissionParts
        ? {
            previous: {
              parts: previous.permissionParts,
              endpointFetchedAt: previous.endpointFetchedAt,
            },
          }
        : {}),
    });
  }

  async apply(
    session: AuthSession,
    mode: 'reload' | 'stale',
    accessToken: string | undefined = session.tokens.accessToken || undefined,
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
    };
  }

  /** Recarga el endpoint de permisos sólo si su cache venció; si el proveedor ya no existe, deja la sesión. */
  async reloadStale(session: AuthSession): Promise<AuthSession> {
    let provider;
    try {
      provider = this.registry.get(session.provider);
    } catch {
      return session; // proveedor ya no configurado: se mantiene hasta que expire
    }
    const endpoint = provider.config.endpoint;
    if (!endpoint || !provider.config.permissionsSource.includes('endpoint')) return session;
    const fetchedAt = session.endpointFetchedAt;
    if (fetchedAt !== undefined && Date.now() - fetchedAt < endpoint.ttlSeconds * 1000)
      return session;
    return this.apply(session, 'stale');
  }
}
