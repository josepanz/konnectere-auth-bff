import { BadRequestException, Inject, Injectable, Logger } from '@nestjs/common';
import { resolveReturnTo } from '../common/return-to.js';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import type { AuthSession } from './auth-session.js';
import { LoginStateService } from './login-state.service.js';
import {
  type AuthContext,
  authContextOf,
  isAllowedStepUpAcr,
  isValidAcr,
  type StepUpRequest,
  stepUpRejection,
} from './step-up.js';

export interface StepUpInput {
  acr?: string | undefined;
  maxAge?: number | undefined;
  returnTo?: string | undefined;
}

/**
 * Inicio del step-up (RFC 9470): nueva autorización contra el IdP de la sesión con `acr_values` y `max_age`. Lo pedido
 * y el sujeto actual quedan sellados en la cookie de estado; `AuthService.completeOidcLogin` valida en el callback que
 * el IdP lo haya cumplido.
 */
@Injectable()
export class StepUpService {
  private readonly logger = new Logger(StepUpService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: ProviderRegistry,
    private readonly loginState: LoginStateService,
  ) {}

  async begin(
    session: AuthSession,
    input: StepUpInput,
  ): Promise<{ redirectUrl: string; stateCookie: string }> {
    if (session.authMethod !== 'oidc') {
      throw new BadRequestException(
        'El step-up requiere una sesión iniciada con un proveedor OIDC',
      );
    }
    const settings = this.config.stepUp;
    const acr = input.acr ?? settings.defaultAcr;
    if (!isValidAcr(acr) || !isAllowedStepUpAcr(acr, settings)) {
      throw new BadRequestException('acr no permitido');
    }
    // Anti open-redirect: la misma allowlist que el login.
    const returnTo = resolveReturnTo(input.returnTo, {
      appBaseUrl: this.config.appBaseUrl,
      allowedOrigins: this.config.allowedReturnOrigins,
    });
    const maxAge = input.maxAge ?? settings.defaultMaxAgeSeconds ?? undefined;
    const stepUp: StepUpRequest = {
      acr,
      subject: session.subject,
      ...(maxAge !== undefined ? { maxAge } : {}),
    };
    const provider = this.registry.oidc(session.provider);
    const auth = await provider.begin(stepUp);
    const stateCookie = await this.loginState.seal({
      providerId: session.provider,
      state: auth.state,
      nonce: auth.nonce,
      codeVerifier: auth.codeVerifier,
      returnTo,
      stepUp,
    });
    return { redirectUrl: auth.url.toString(), stateCookie };
  }

  /**
   * `acr` y `auth_time` del id_token para guardar en la sesión. Si hay un step-up pendiente y no se cumple (otro
   * usuario, `acr` menor o `auth_time` fuera de ventana), llama a `reject`, que corta el callback con 401.
   */
  verify(
    stepUp: StepUpRequest | undefined,
    result: { identity: { subject: string }; tokens: { idClaims: Record<string, unknown> } },
    reject: () => never,
  ): AuthContext {
    const context = authContextOf(result.tokens.idClaims);
    if (!stepUp) return context;
    const reason = stepUpRejection(
      stepUp,
      { subject: result.identity.subject, ...context },
      this.config.stepUp,
    );
    if (reason) {
      this.logger.warn(`Step-up rechazado: ${reason}`);
      return reject();
    }
    return context;
  }
}
