import { randomUUID } from 'node:crypto';
import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import {
  AUDIT_EVENT_SINK,
  currentAuditContext,
  maskIp,
  summarizeUserAgent,
  type AuditEventDraft,
  type AuditEventSink,
} from '@konnectere/bff-kit';
import type { AuditDetail, AuditOutcome } from '@konnectere/contracts';

/** Contexto de la request que origina el evento (la IP llega cruda; aquí se enmascara). */
export interface AuditMeta {
  ip?: string | undefined;
  userAgent?: string | undefined;
  requestId?: string | undefined;
}

export interface SecurityEventInput {
  /** Código del catálogo base (`LOGIN_SUCCEEDED`, `PASSWORD_CHANGED`...). */
  code: string;
  outcome: AuditOutcome;
  /** Id interno del usuario afectado; sin él el actor es `system:anonymous`. */
  userId?: string | undefined;
  /** Actor explícito; por defecto `userId`, luego el actor de la request en curso (`service:<id>` en M2M). */
  actor?: string | undefined;
  /** Recurso afectado (`user:<id>`, `session:<id>`...). */
  resource?: string | undefined;
  meta?: AuditMeta | undefined;
  /** Solo escalares y sin secretos: el catálogo genera los textos a partir de aquí. */
  detail?: AuditDetail | undefined;
}

/** Actor del evento: explícito, el usuario afectado, el de la request en curso o anónimo. */
function actorOf(input: SecurityEventInput, ambient: string | undefined): string {
  if (input.actor) return input.actor;
  if (input.userId) return `user:${input.userId}`;
  return ambient || 'system:anonymous';
}

/**
 * Emite los eventos de seguridad de §1.A hacia el sink de auditoría (outbox, variables AUDIT_EVENTS_*).
 * Es best-effort: nunca lanza ni bloquea la request, y sin sink configurado (o con eventos apagados) no hace nada.
 */
@Injectable()
export class SecurityAudit {
  private readonly logger = new Logger(SecurityAudit.name);

  constructor(@Optional() @Inject(AUDIT_EVENT_SINK) private readonly sink?: AuditEventSink) {}

  emit(input: SecurityEventInput): void {
    if (!this.sink) return;
    try {
      const draft = this.draft(input);
      void Promise.resolve(this.sink.emit(draft)).catch((error: unknown) => this.onError(error));
    } catch (error) {
      this.onError(error);
    }
  }

  /** Atajos de los eventos de credenciales (mantienen los servicios de negocio cortos). */
  loginLocked(userId: string | undefined, provider: string, phase: string, meta: AuditMeta): void {
    this.emit({
      code: 'LOGIN_LOCKED',
      outcome: 'denied',
      userId,
      meta,
      detail: { provider, phase },
    });
  }

  passwordResetRequested(userId: string, provider: string, meta: AuditMeta): void {
    this.emit({
      code: 'PASSWORD_RESET_REQUESTED',
      outcome: 'success',
      userId,
      meta,
      detail: { provider },
    });
  }

  passwordChanged(userId: string, provider: string, meta: AuditMeta): void {
    this.emit({
      code: 'PASSWORD_CHANGED',
      outcome: 'success',
      userId,
      meta,
      detail: { provider, via: 'reset' },
    });
  }

  private draft(input: SecurityEventInput): AuditEventDraft {
    // En requests mutantes el interceptor de auditoría ya dejó actor, traza, IP y UA (ya enmascarados).
    const ambient = currentAuditContext();
    const { meta } = input;
    const traceId = meta?.requestId ?? ambient?.traceId;
    const ip = meta ? maskIp(meta.ip) : ambient?.ip;
    const userAgent = meta ? summarizeUserAgent(meta.userAgent) : ambient?.userAgent;
    return {
      eventId: randomUUID(),
      code: input.code,
      outcome: input.outcome,
      actor: actorOf(input, ambient?.actor),
      module: 'auth',
      ...(input.resource ? { resource: input.resource } : {}),
      ...(traceId ? { traceId } : {}),
      ...(ip ? { ip } : {}),
      ...(userAgent ? { userAgent } : {}),
      ...(input.detail ? { detail: input.detail } : {}),
    };
  }

  private onError(error: unknown): void {
    this.logger.warn(
      `No se pudo emitir el evento de auditoría: ${error instanceof Error ? error.message : 'error'}`,
    );
  }
}
