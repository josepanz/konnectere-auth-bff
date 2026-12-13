import { Injectable, Logger } from '@nestjs/common';
import { AuthRepository, type LoginEventInput } from '../repository/auth.repository.js';

export interface RequestMeta {
  ip?: string | undefined;
  userAgent?: string | undefined;
  requestId?: string | undefined;
  /** Id de dispositivo de la cookie `knx_did` (no se persiste en login_event). */
  deviceId?: string | undefined;
}

/** Auditoría append-only. Escritura no bloqueante: si falla la base se registra y el login sigue. */
@Injectable()
export class LoginEventsService {
  private readonly logger = new Logger(LoginEventsService.name);

  constructor(private readonly repo: AuthRepository) {}

  record(event: LoginEventInput & Pick<RequestMeta, 'deviceId'>): void {
    const { deviceId: _deviceId, ...rest } = event;
    const safe: LoginEventInput = {
      ...rest,
      userAgent: event.userAgent?.slice(0, 512),
    };
    try {
      void this.repo.recordLoginEvent(safe).catch((error: unknown) => this.onError(error));
    } catch (error) {
      this.onError(error);
    }
  }

  private onError(error: unknown): void {
    this.logger.error(
      `No se pudo registrar login_event: ${error instanceof Error ? error.message : 'error'}`,
    );
  }
}
