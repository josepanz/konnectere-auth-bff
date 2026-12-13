import { createHash } from 'node:crypto';
import { Injectable, Logger } from '@nestjs/common';
import { SERVICE_API_KEY_HEADER } from '@konnectere/bff-kit';
import type { FetchLike } from '../permissions/permissions.service.js';
import { Notifier, type NotifyResult, type PasswordResetNotice } from './local.provider.js';

export interface ContentNotifierOptions {
  baseUrl: string;
  apiKey: string;
  resetTemplate: string;
  locale: string;
  timeoutMs: number;
}

interface ContentMessageResult {
  status?: string;
  simulated?: boolean;
}

/**
 * Envía por el servicio content (`POST {baseUrl}/messages`, M2M con `X-Api-Key`). Nunca lanza: un fallo de
 * content no debe romper el flujo ni revelar si el usuario existe; devuelve `delivered: false` y lo registra.
 * La Idempotency-Key deriva del enlace (que contiene el token único), así un reintento no duplica el correo.
 */
@Injectable()
export class ContentNotifier extends Notifier {
  private readonly logger = new Logger('ContentNotifier');

  constructor(
    private readonly options: ContentNotifierOptions,
    private readonly fetchImpl: FetchLike,
  ) {
    super();
  }

  async sendPasswordReset(params: PasswordResetNotice): Promise<NotifyResult> {
    const minutes = Math.max(1, Math.round((params.expiresAt.getTime() - Date.now()) / 60_000));
    const key = `pwreset-${createHash('sha256').update(params.link).digest('hex').slice(0, 40)}`;
    try {
      const response = await this.fetchImpl(`${this.options.baseUrl}/messages`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          [SERVICE_API_KEY_HEADER]: this.options.apiKey,
          'idempotency-key': key,
          'x-source-service': 'konnectere-auth-bff',
          'x-user-reference': params.userId,
        },
        body: JSON.stringify({
          channel: 'email',
          to: params.to,
          template: this.options.resetTemplate,
          locale: this.options.locale,
          templateData: { url: params.link, expiresInMinutes: minutes },
        }),
        signal: AbortSignal.timeout(this.options.timeoutMs),
      });
      if (!response.ok) {
        this.logger.error(
          `content respondió HTTP ${response.status}; correo no enviado (${params.userId})`,
        );
        return { delivered: false };
      }
      const body = (await response.json()) as ContentMessageResult;
      if (body.status !== 'ACCEPTED' || body.simulated === true) {
        this.logger.error(
          `content no entregó el correo (status=${body.status ?? '?'}, simulated=${String(body.simulated)}; ${params.userId})`,
        );
        return { delivered: false };
      }
      return { delivered: true };
    } catch (error) {
      this.logger.error(
        `no se pudo contactar a content: ${error instanceof Error ? error.message : 'error'} (${params.userId})`,
      );
      return { delivered: false };
    }
  }
}
