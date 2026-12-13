import { Injectable, Logger, Optional } from '@nestjs/common';
import { SecurityAudit } from '../audit/security-audit.service.js';
import { AuthRepository, type LoginEventInput } from '../repository/auth.repository.js';

/** Tipo de `login_event` -> código del catálogo de auditoría (§1.A). */
const AUDIT_CODE: Record<
  LoginEventInput['type'],
  { code: string; outcome: 'success' | 'failure' }
> = {
  LOGIN: { code: 'LOGIN_SUCCEEDED', outcome: 'success' },
  LOGOUT: { code: 'LOGOUT', outcome: 'success' },
  LOGIN_FAILED: { code: 'LOGIN_FAILED', outcome: 'failure' },
  REFRESH_FAILED: { code: 'SESSION_EXPIRED', outcome: 'failure' },
  PASSWORD_RESET: { code: 'PASSWORD_RESET_COMPLETED', outcome: 'success' },
};

export interface RequestMeta {
  ip?: string | undefined;
  userAgent?: string | undefined;
  requestId?: string | undefined;
  /** Id de dispositivo de la cookie `knx_did` (no se persiste en login_event). */
  deviceId?: string | undefined;
  /** La cookie de dispositivo no existía: primer login visto desde este navegador. */
  newDevice?: boolean | undefined;
}

/** Auditoría append-only. Escritura no bloqueante: si falla la base se registra y el login sigue. */
@Injectable()
export class LoginEventsService {
  private readonly logger = new Logger(LoginEventsService.name);

  constructor(
    private readonly repo: AuthRepository,
    @Optional() private readonly audit?: SecurityAudit,
  ) {}

  record(event: LoginEventInput & Pick<RequestMeta, 'deviceId' | 'newDevice'>): void {
    const { deviceId: _deviceId, newDevice: _newDevice, ...rest } = event;
    const safe: LoginEventInput = {
      ...rest,
      userAgent: event.userAgent?.slice(0, 512),
    };
    this.emitAudit(event);
    try {
      void this.repo.recordLoginEvent(safe).catch((error: unknown) => this.onError(error));
    } catch (error) {
      this.onError(error);
    }
  }

  /** Además de `login_event`, el mismo hecho viaja al centro de auditoría (outbox). */
  private emitAudit(event: LoginEventInput & Pick<RequestMeta, 'newDevice'>): void {
    const mapped = AUDIT_CODE[event.type];
    const known = event.subject !== 'anonymous' && event.subject.length > 0;
    this.audit?.emit({
      code: mapped.code,
      outcome: mapped.outcome,
      ...(known ? { userId: event.subject } : {}),
      meta: event,
      detail: {
        ...(event.provider ? { provider: event.provider } : {}),
        ...(event.method ? { method: event.method } : {}),
        ...(event.type === 'LOGIN_FAILED' ? { reason: 'rejected' } : {}),
        ...(event.type === 'REFRESH_FAILED' ? { reason: 'refresh_failed' } : {}),
      },
    });
    if (event.type === 'LOGIN' && event.newDevice) {
      this.audit?.emit({
        code: 'NEW_DEVICE',
        outcome: 'success',
        userId: event.subject,
        meta: event,
        detail: { ...(event.provider ? { provider: event.provider } : {}) },
      });
    }
  }

  private onError(error: unknown): void {
    this.logger.error(
      `No se pudo registrar login_event: ${error instanceof Error ? error.message : 'error'}`,
    );
  }
}
