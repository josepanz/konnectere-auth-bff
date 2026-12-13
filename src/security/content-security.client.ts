import { createHash } from 'node:crypto';
import { Injectable, Logger } from '@nestjs/common';
import { SERVICE_API_KEY_HEADER } from '@konnectere/bff-kit';
import type { NotifierConfig } from '../config/app-config.js';
import type { FetchLike } from '../permissions/permissions.service.js';
import { deviceFingerprint, deviceLabel, maskIp } from './device.js';

export interface HierarchyAttributes {
  tenantId?: string;
  groupId?: string;
  unitId?: string;
}

export interface LoginContext {
  userId: string;
  email?: string | undefined;
  deviceId: string;
  userAgent?: string | undefined;
  ip?: string | undefined;
  requestId?: string | undefined;
}

/**
 * Cliente M2M hacia content para los eventos de seguridad (mismo `CONTENT_INTERNAL_URL` y API key que el notifier).
 * Todo es best-effort: nunca lanza ni demora al llamador (los métodos devuelven una promesa que siempre resuelve y el
 * flujo de login no la espera). Deshabilitado (no-op) si el notifier no es `content` o `CONTENT_SECURITY_EVENTS=false`.
 */
@Injectable()
export class ContentSecurityClient {
  private readonly logger = new Logger('ContentSecurity');

  constructor(
    private readonly notifier: NotifierConfig,
    private readonly enabled: boolean,
    private readonly fetchImpl: FetchLike,
  ) {}

  get active(): boolean {
    return this.enabled && this.notifier.kind === 'content';
  }

  /** Informa un login exitoso; content decide si el dispositivo es nuevo y alerta. */
  deviceSeen(ctx: LoginContext): Promise<void> {
    return this.call('POST', '/security/device-seen', undefined, {
      userId: ctx.userId,
      fingerprint: deviceFingerprint(ctx.deviceId, ctx.userAgent),
      label: deviceLabel(ctx.userAgent),
      ...(maskIp(ctx.ip) ? { ip: maskIp(ctx.ip) } : {}),
      ...(ctx.email ? { contact: { email: ctx.email } } : {}),
      ...(this.notifier.kind === 'content' ? { locale: this.notifier.locale } : {}),
    });
  }

  /** `security.password-changed`; `changeId` (p. ej. el hash del token de reset) hace idempotente el reintento. */
  passwordChanged(userId: string, email: string | undefined, changeId: string): Promise<void> {
    const key = `pwchanged-${createHash('sha256').update(`${userId}:${changeId}`).digest('hex').slice(0, 40)}`;
    return this.call('POST', '/notify-user/event', key, {
      eventKey: 'security.password-changed',
      userId,
      ...(email ? { contact: { email } } : {}),
      ...(this.notifier.kind === 'content' ? { locale: this.notifier.locale } : {}),
    });
  }

  /** Atributos de jerarquía del usuario (`PUT /internal/users/attributes`). No hace nada si no hay ninguno. */
  setAttributes(userId: string, attrs: HierarchyAttributes): Promise<void> {
    if (!attrs.tenantId && !attrs.groupId && !attrs.unitId) return Promise.resolve();
    return this.call('PUT', '/users/attributes', undefined, { users: [{ userId, ...attrs }] });
  }

  private async call(
    method: 'POST' | 'PUT',
    path: string,
    idempotencyKey: string | undefined,
    body: unknown,
  ): Promise<void> {
    if (!this.active || this.notifier.kind !== 'content') return;
    try {
      const response = await this.fetchImpl(`${this.notifier.baseUrl}${path}`, {
        method,
        headers: {
          'content-type': 'application/json',
          [SERVICE_API_KEY_HEADER]: this.notifier.apiKey,
          'x-source-service': 'konnectere-auth-bff',
          ...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}),
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.notifier.timeoutMs),
      });
      if (!response.ok)
        this.logger.warn(`content ${method} ${path} respondió HTTP ${response.status}`);
    } catch (error) {
      this.logger.warn(
        `content ${method} ${path} falló: ${error instanceof Error ? error.message : 'error'}`,
      );
    }
  }
}
