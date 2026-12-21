import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { isPermission, type PermissionMapper } from '@konnectere/contracts';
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
/** `PermissionMapper` global (`PERMISSIONS_MAP`) o `null` si no está configurado. */
export const PERMISSION_MAPPER = Symbol('PERMISSION_MAPPER');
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
  /** Última lectura de la fuente `database` (epoch ms). */
  databaseLoadedAt?: number | undefined;
}

export interface Resolution extends PermissionState {
  permissions: string[];
  roles: string[];
}

export type ResolveMode = 'all' | 'reload' | 'stale';

export interface ResolveOptions {
  mode: ResolveMode;
  previous?: PermissionState | undefined;
  atLogin?: boolean;
  now?: number;
  /** Con `stale`: fuerza releer la fuente `database` (su recarga periódica venció). */
  refreshDatabase?: boolean;
}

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
    @Optional()
    @Inject(PERMISSION_MAPPER)
    private readonly mapper: PermissionMapper | null = null,
  ) {}

  /**
   * Permisos de un proveedor externo (claims o endpoint) en formato nativo. Sin `PERMISSIONS_MAP` solo
   * quedan los que ya son nativos (comportamiento previo). Con el mapper: los nativos pasan tal cual y
   * además se suma lo que el mapper traduce de las entradas y de los roles; lo intraducible nunca se otorga.
   */
  private external(providerId: string, raw: readonly string[], roles: readonly string[]): string[] {
    const native = raw.filter(isPermission);
    if (!this.mapper) return [...new Set(native)];
    const report = this.mapper.mapWithReport(raw, roles);
    const unmapped = report.unmapped.filter((entry) => !isPermission(entry));
    if (unmapped.length > 0) {
      this.logger.debug(
        `PERMISSIONS_MAP (${providerId}): ${unmapped.length} permiso(s) sin traducción: ${unmapped.join(', ')}`,
      );
    }
    return [...new Set([...native, ...report.permissions])];
  }

  /**
   * - `all`: recalcula todas las fuentes (login y refresh de tokens; claims sólo si hay claims frescos).
   * - `reload`: reutiliza los claims y recarga base de datos y endpoint (recarga forzada).
   * - `stale`: reutiliza todo y recarga el endpoint sólo si venció su cache.
   * `atLogin` + `onFailure=fail_login` convierte un fallo del endpoint en error; si no, se aplica `deny`.
   */
  async resolve(ctx: PermissionContext, options: ResolveOptions): Promise<Resolution> {
    const now = options.now ?? Date.now();
    const parts: PermissionState['parts'] = {};
    let roles: string[] = [];
    let endpointFetchedAt = options.previous?.endpointFetchedAt;
    let databaseLoadedAt = options.previous?.databaseLoadedAt;

    for (const source of ctx.provider.permissionsSource) {
      if (source === 'endpoint') {
        const outcome = await this.resolveEndpoint(ctx, options, endpointFetchedAt, now);
        parts.endpoint = outcome.permissions;
        endpointFetchedAt = outcome.fetchedAt;
        continue;
      }
      const outcome = await this.resolveLocalSource(source, ctx, options);
      if (source === 'database' && outcome.loaded) databaseLoadedAt = now;
      parts[source] = outcome.permissions;
      roles = roles.concat(outcome.roles);
    }

    const permissions = [...new Set(Object.values(parts).flat())];
    return { parts, permissions, roles: [...new Set(roles)], endpointFetchedAt, databaseLoadedAt };
  }

  /** Fuentes `claims` y `database`: se recalculan o se reutiliza lo previo según el modo. */
  private async resolveLocalSource(
    source: 'claims' | 'database',
    ctx: PermissionContext,
    options: ResolveOptions,
  ): Promise<{ permissions: string[]; roles: string[]; loaded: boolean }> {
    const recompute =
      source === 'claims'
        ? options.mode === 'all' && ctx.claims !== undefined
        : options.mode !== 'stale' || options.refreshDatabase === true;
    const kept = options.previous?.parts[source];
    if (!recompute && kept) return { permissions: kept, roles: [], loaded: false };
    const result = source === 'claims' ? this.fromClaims(ctx) : await this.fromDatabase(ctx);
    return { ...result, loaded: true };
  }

  /** Fuente `endpoint`: reutiliza la parte previa si no venció; ante fallo aplica `deny` salvo `fail_login`. */
  private async resolveEndpoint(
    ctx: PermissionContext,
    options: ResolveOptions,
    fetchedAt: number | undefined,
    now: number,
  ): Promise<{ permissions: string[]; fetchedAt: number | undefined }> {
    const cfg = ctx.provider.endpoint as EndpointSourceConfig;
    const previous = options.previous?.parts.endpoint;
    const stale = fetchedAt === undefined || now - fetchedAt >= cfg.ttlSeconds * 1000;
    if (options.mode === 'stale' && !stale && previous) {
      return { permissions: previous, fetchedAt };
    }
    try {
      return { permissions: await this.fromEndpoint(ctx, cfg), fetchedAt: now };
    } catch (error) {
      if (options.atLogin && cfg.onFailure === 'fail_login') throw error;
      this.logger.warn(
        `Endpoint de permisos falló (${ctx.provider.id}): ${error instanceof Error ? error.message : 'error'}; se aplica deny`,
      );
      return { permissions: [], fetchedAt: now };
    }
  }

  private fromClaims(ctx: PermissionContext): { permissions: string[]; roles: string[] } {
    const provider = this.registry.get(ctx.provider.id);
    const cfg = ctx.provider;
    if (cfg.type !== 'oidc' || !(provider instanceof OidcProvider) || !ctx.claims) {
      return { permissions: [], roles: [] };
    }
    const raw = cfg.permissionsClaimPath
      ? provider.extract(ctx.claims, cfg.permissionsClaimPath)
      : [];
    const roles = cfg.rolesClaimPath
      ? provider.extract(ctx.claims, cfg.rolesClaimPath).filter((r) => !isBuiltInRole(r))
      : [];
    return { permissions: this.external(cfg.id, raw, roles), roles };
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
        // Orden: primero el mapa propio del proveedor (`AUTH_<ID>_ENDPOINT_MAP`), luego `PERMISSIONS_MAP`.
        return this.external(
          ctx.provider.id,
          names.map((name) => cfg.map[name] ?? name),
          [],
        );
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
