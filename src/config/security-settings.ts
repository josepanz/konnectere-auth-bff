import { Injectable, Logger } from '@nestjs/common';
import { SERVICE_API_KEY_HEADER } from '@konnectere/bff-kit';
import type { FetchLike } from '../permissions/permissions.service.js';

export interface SecuritySettingsOptions {
  /** `.../api/admin/v1/internal` (sin barra final). */
  baseUrl: string;
  apiKey: string;
  cacheSeconds: number;
  timeoutMs: number;
}

export interface SecurityValues {
  idleTtlSeconds?: number;
  passwordMinLength?: number;
}

/**
 * Lee `security.sessionIdleMinutes` y `security.passwordMinLength` de `GET /internal/settings` de admin-bff
 * (M2M) y los cachea en memoria `cacheSeconds`. Si admin-bff no responde se conserva el último valor bueno
 * (o, si nunca hubo, se usa la configuración por env): una caída de admin no debe tirar los logins.
 * Sin opciones (admin no configurado) siempre devuelve vacío.
 */
@Injectable()
export class SecuritySettings {
  private readonly logger = new Logger(SecuritySettings.name);
  private cached: { at: number; values: SecurityValues } | undefined;
  private inFlight: Promise<SecurityValues> | undefined;

  constructor(
    private readonly options: SecuritySettingsOptions | undefined,
    private readonly fetchImpl: FetchLike,
  ) {}

  get enabled(): boolean {
    return this.options !== undefined;
  }

  async values(): Promise<SecurityValues> {
    const options = this.options;
    if (!options) return {};
    const now = Date.now();
    if (this.cached && now - this.cached.at < options.cacheSeconds * 1000)
      return this.cached.values;
    this.inFlight ??= this.load(options).finally(() => {
      this.inFlight = undefined;
    });
    return this.inFlight;
  }

  async idleTtlSeconds(): Promise<number | undefined> {
    return (await this.values()).idleTtlSeconds;
  }

  async passwordMinLength(): Promise<number | undefined> {
    return (await this.values()).passwordMinLength;
  }

  private async load(options: SecuritySettingsOptions): Promise<SecurityValues> {
    try {
      const response = await this.fetchImpl(`${options.baseUrl}/settings`, {
        headers: { accept: 'application/json', [SERVICE_API_KEY_HEADER]: options.apiKey },
        signal: AbortSignal.timeout(options.timeoutMs),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body = (await response.json()) as { settings?: Record<string, unknown> };
      const values = parseSecurity(body.settings ?? {});
      this.cached = { at: Date.now(), values };
      return values;
    } catch (error) {
      this.logger.warn(
        `No se pudieron leer los settings de admin-bff: ${error instanceof Error ? error.message : 'error'}; ` +
          (this.cached ? 'se mantiene el último valor' : 'se usa la configuración por env'),
      );
      // Reintento acotado: se renueva la marca para no golpear a admin en cada request.
      const values = this.cached?.values ?? {};
      this.cached = { at: Date.now(), values };
      return values;
    }
  }
}

function positiveInt(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : undefined;
}

export function parseSecurity(settings: Record<string, unknown>): SecurityValues {
  const idleMinutes = positiveInt(settings['security.sessionIdleMinutes']);
  const minLength = positiveInt(settings['security.passwordMinLength']);
  return {
    ...(idleMinutes ? { idleTtlSeconds: idleMinutes * 60 } : {}),
    ...(minLength ? { passwordMinLength: minLength } : {}),
  };
}
