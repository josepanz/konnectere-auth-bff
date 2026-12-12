import { Inject, Injectable, Logger } from '@nestjs/common';
import { isPermission } from '@konnectere/contracts';
import { extractStrings } from '../common/claim-path.js';
import type {
  EndpointSourceConfig,
  PermissionSourceName,
  ProviderConfig,
} from '../config/providers-config.js';
import { OidcProvider } from '../providers/oidc.provider.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import { AuthRepository } from '../repository/auth.repository.js';

export const HTTP_FETCH = Symbol('HTTP_FETCH');
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PermissionContext {
  provider: ProviderConfig;
  userId: string;
  subject: string;
  email?: string | undefined;
  /** Claims del IdP (sólo OIDC). */
  claims?: Record<string, unknown> | undefined;
  accessToken?: string | undefined;
}

export interface PermissionState {
  /** Resultado por fuente (permisos ya filtrados por formato). */
  parts: Partial<Record<PermissionSourceName, string[]>>;
  endpointFetchedAt?: number | undefined;
}

export interface Resolution extends PermissionState {
  permissions: string[];
  roles: string[];
}

export type ResolveMode = 'all' | 'reload' | 'stale';

export class PermissionSourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PermissionSourceError';
  }
}

/** Resuelve permisos por proveedor combinando claims, base de datos y endpoint (lista ordenada). */
@Injectable()
export class PermissionsService {
  private readonly logger = new Logger(PermissionsService.name);

  constructor(
    private readonly registry: ProviderRegistry,
    private readonly repo: AuthRepository,
    @Inject(HTTP_FETCH) private readonly fetchImpl: FetchLike,
  ) {}

  /**
   * - `all`: recalcula todas las fuentes (login y refresh de tokens; claims sólo si hay claims frescos).
   * - `reload`: reutiliza los claims y recarga base de datos y endpoint (recarga forzada).
   * - `stale`: reutiliza todo y recarga el endpoint sólo si venció su cache.
   * `atLogin` + `onFailure=fail_login` convierte un fallo del endpoint en error; si no, se aplica `deny`.
   */
  async resolve(
    ctx: PermissionContext,
    options: {
      mode: ResolveMode;
      previous?: PermissionState | undefined;
      atLogin?: boolean;
      now?: number;
    },
  ): Promise<Resolution> {
    const now = options.now ?? Date.now();
    const parts: PermissionState['parts'] = {};
    let roles: string[] = [];
    let endpointFetchedAt = options.previous?.endpointFetchedAt;

    for (const source of ctx.provider.permissionsSource) {
      if (source === 'claims' || source === 'database') {
        const recompute =
          source === 'claims'
            ? options.mode === 'all' && ctx.claims !== undefined
            : options.mode !== 'stale';
        const kept = options.previous?.parts[source];
        if (!recompute && kept) {
          parts[source] = kept;
        } else {
          const result = source === 'claims' ? this.fromClaims(ctx) : await this.fromDatabase(ctx);
          parts[source] = result.permissions;
          roles = roles.concat(result.roles);
        }
        continue;
      }
      const cfg = ctx.provider.endpoint as EndpointSourceConfig;
      const previous = options.previous?.parts.endpoint;
      const stale =
        endpointFetchedAt === undefined || now - endpointFetchedAt >= cfg.ttlSeconds * 1000;
      const reload = options.mode !== 'stale' || stale || !previous;
      if (!reload) {
        parts.endpoint = previous;
        continue;
      }
      try {
        parts.endpoint = await this.fromEndpoint(ctx, cfg);
        endpointFetchedAt = now;
      } catch (error) {
        if (options.atLogin && cfg.onFailure === 'fail_login') throw error;
        this.logger.warn(
          `Endpoint de permisos falló (${ctx.provider.id}): ${error instanceof Error ? error.message : 'error'}; se aplica deny`,
        );
        parts.endpoint = [];
        endpointFetchedAt = now;
      }
    }

    const permissions = [...new Set(Object.values(parts).flat())];
    return { parts, permissions, roles: [...new Set(roles)], endpointFetchedAt };
  }

  private fromClaims(ctx: PermissionContext): { permissions: string[]; roles: string[] } {
    const provider = this.registry.get(ctx.provider.id);
    const cfg = ctx.provider;
    if (cfg.type !== 'oidc' || !(provider instanceof OidcProvider) || !ctx.claims) {
      return { permissions: [], roles: [] };
    }
    const permissions = cfg.permissionsClaimPath
      ? provider.extract(ctx.claims, cfg.permissionsClaimPath).filter(isPermission)
      : [];
    const roles = cfg.rolesClaimPath
      ? provider.extract(ctx.claims, cfg.rolesClaimPath).filter((r) => !isBuiltInRole(r))
      : [];
    return { permissions, roles };
  }

  private async fromDatabase(
    ctx: PermissionContext,
  ): Promise<{ permissions: string[]; roles: string[] }> {
    const result = await this.repo.getRolesAndPermissions(ctx.userId);
    return { permissions: result.permissions.filter(isPermission), roles: result.roles };
  }

  private async fromEndpoint(ctx: PermissionContext, cfg: EndpointSourceConfig): Promise<string[]> {
    const fill = (value: string): string =>
      value
        .replaceAll('{subject}', encodeURIComponent(ctx.subject))
        .replaceAll('{email}', encodeURIComponent(ctx.email ?? ''))
        .replaceAll('{provider}', encodeURIComponent(ctx.provider.id));
    const headers: Record<string, string> = { accept: 'application/json' };
    if (cfg.auth === 'bearer_user_token') {
      if (!ctx.accessToken)
        throw new PermissionSourceError('No hay access token del usuario para el endpoint');
      headers.authorization = `Bearer ${ctx.accessToken}`;
    } else if (cfg.auth === 'client_credentials') {
      headers.authorization = `Bearer ${await this.registry.oidc(ctx.provider.id).machineToken()}`;
    }
    const init: RequestInit = { method: cfg.method, headers };
    if (cfg.method === 'POST') {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify({
        subject: ctx.subject,
        email: ctx.email,
        provider: ctx.provider.id,
      });
    }
    let lastError: unknown;
    for (let attempt = 0; attempt <= cfg.retries; attempt += 1) {
      try {
        const response = await this.fetchImpl(fill(cfg.url), {
          ...init,
          signal: AbortSignal.timeout(cfg.timeoutMs),
        });
        if (!response.ok) throw new PermissionSourceError(`HTTP ${response.status}`);
        const body: unknown = await response.json();
        const names = extractStrings(body, cfg.path);
        return [...new Set(names.map((name) => cfg.map[name] ?? name).filter(isPermission))];
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError instanceof Error ? lastError : new PermissionSourceError('fallo desconocido');
  }
}

/** Roles que Keycloak agrega por defecto y que no aportan información. */
function isBuiltInRole(role: string): boolean {
  return (
    role === 'offline_access' || role === 'uma_authorization' || role.startsWith('default-roles-')
  );
}
