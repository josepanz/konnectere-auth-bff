import {
  BadRequestException,
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import { SessionStore } from '@konnectere/bff-kit';
import { resolveReturnTo } from '../common/return-to.js';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import { SecurityAudit } from '../audit/security-audit.service.js';
import { SessionRevoker } from '../admin/session-revoker.js';
import { LoginEventsService, type RequestMeta } from '../events/login-events.service.js';
import { InvalidCredentialsError } from '../providers/local.provider.js';
import { isIdpUnavailable } from '../providers/oidc.port.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import type { PublicProvider } from '../providers/provider.types.js';
import { CAPTCHA_VERIFIER, enforceCaptcha, type CaptchaVerifier } from '../security/captcha.js';
import { SecurityEvents } from '../security/security-events.service.js';
import { slidingExpiry, type SessionTtl } from '../session/session-policy.js';
import { SecuritySettings } from '../config/security-settings.js';
import { type AuthSession, toPublicSession } from './auth-session.js';
import { SessionPermissions } from './session-permissions.js';
import { buildLoginSession } from './login-session.js';
import { IdentityService } from './identity.service.js';
import { LoginStateService } from './login-state.service.js';
import type {
  LocalLoginInput,
  LoginResult,
  OidcCallbackInput,
  SessionResult,
} from './auth.types.js';
import { revokeAtIdp } from './idp-revocation.js';
import { StepUpService } from './step-up.service.js';

export type { LocalLoginInput, LoginResult, OidcCallbackInput, SessionResult };

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private readonly refreshing = new Map<string, Promise<AuthSession>>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: ProviderRegistry,
    private readonly store: SessionStore,
    private readonly identities: IdentityService,
    private readonly events: LoginEventsService,
    private readonly loginState: LoginStateService,
    private readonly sessionPerms: SessionPermissions,
    private readonly revoker: SessionRevoker,
    private readonly security: SecuritySettings,
    private readonly securityEvents: SecurityEvents,
    private readonly audit: SecurityAudit,
    @Inject(CAPTCHA_VERIFIER) private readonly captcha: CaptchaVerifier,
    private readonly stepUps: StepUpService,
  ) {}

  /** TTL de sesión vigente: la inactividad máxima de admin-bff (si está) acotada por el TTL absoluto. */
  private async policy(): Promise<SessionTtl> {
    const { absoluteTtlSeconds, idleTtlSeconds } = this.config.session;
    const idle = (await this.security.idleTtlSeconds()) ?? idleTtlSeconds;
    return { idleTtlSeconds: Math.min(idle, absoluteTtlSeconds), absoluteTtlSeconds };
  }

  listProviders(): PublicProvider[] {
    return this.registry.list();
  }

  private returnTo(raw: string | undefined): string {
    return resolveReturnTo(raw, {
      appBaseUrl: this.config.appBaseUrl,
      allowedOrigins: this.config.allowedReturnOrigins,
    });
  }

  // ---------------------------------------------------------------- OIDC

  /** Inicia Authorization Code + PKCE. Devuelve la URL del IdP y el valor sellado de la cookie de estado. */
  async beginOidcLogin(providerId: string, rawReturnTo: string | undefined) {
    const provider = this.registry.oidc(providerId);
    const returnTo = this.returnTo(rawReturnTo);
    const auth = await provider.begin();
    const cookie = await this.loginState.seal({
      providerId,
      state: auth.state,
      nonce: auth.nonce,
      codeVerifier: auth.codeVerifier,
      returnTo,
    });
    return { redirectUrl: auth.url.toString(), stateCookie: cookie };
  }

  async completeOidcLogin(input: OidcCallbackInput): Promise<LoginResult> {
    const { providerId, search, stateCookie, previousSid, meta } = input;
    const provider = this.registry.oidc(providerId);
    const fail = (reason: string, subject = 'anonymous'): never => {
      this.recordFailure(providerId, 'oidc', subject, meta);
      throw new UnauthorizedException(reason);
    };
    const state = await this.loginState.open(stateCookie);
    if (!state || state.providerId !== providerId)
      return fail('Estado de login inválido o expirado');
    const params = new URLSearchParams(search);
    if (params.get('error')) return fail(`El proveedor rechazó el login (${params.get('error')})`);
    if (params.get('state') !== state.state) return fail('Estado de login inválido o expirado');

    const result = await provider
      .complete(search, {
        codeVerifier: state.codeVerifier,
        state: state.state,
        nonce: state.nonce,
        ...(state.stepUp?.maxAge !== undefined ? { maxAge: state.stepUp.maxAge } : {}),
      })
      .catch((error: unknown) => {
        this.logger.warn(
          `Callback ${providerId} falló: ${error instanceof Error ? error.message : 'error'}`,
        );
        return fail('No se pudo completar el login');
      });
    // Step-up: antes de tocar la sesión anterior (si falla, no se eleva ni se reemplaza).
    const authContext = this.stepUps.verify(state.stepUp, result, () =>
      fail('El proveedor no cumplió la autenticación reforzada pedida', result.identity.subject),
    );
    const user = await this.identities
      .resolveUser(provider.config, result.identity, meta)
      .catch((error: unknown) => {
        if (error instanceof ForbiddenException) {
          this.recordFailure(providerId, 'oidc', result.identity.subject, meta);
        }
        throw error;
      });
    const resolution = await this.sessionPerms
      .resolve(
        {
          provider: provider.config,
          userId: user.id,
          subject: result.identity.subject,
          email: result.identity.email,
          claims: result.claims,
          accessToken: result.tokens.accessToken,
        },
        'all',
        undefined,
        { atLogin: true },
      )
      .catch(() => fail('No se pudieron resolver los permisos', user.id));

    const now = Date.now();
    const data = buildLoginSession({
      userId: user.id,
      provider: providerId,
      authMethod: 'oidc',
      username: result.identity.username ?? result.identity.email ?? result.identity.subject,
      subject: result.identity.subject,
      email: result.identity.email,
      displayName: user.displayName,
      avatarUrl: user.avatarUrl,
      resolution,
      policy: await this.policy(),
      ...authContext,
      tokens: {
        accessToken: result.tokens.accessToken,
        ...(result.tokens.refreshToken ? { refreshToken: result.tokens.refreshToken } : {}),
        ...(result.tokens.idToken ? { idToken: result.tokens.idToken } : {}),
        accessTokenExpiresAt: now + result.tokens.expiresIn * 1000,
      },
    });
    const handle = await this.store.rotate(previousSid, data);
    await this.revoker.track(user.id, handle.sid);
    this.recordOidcLogin(user.id, { providerId, config: provider.config, result }, meta);
    return { handle, session: toPublicSession(handle.session), returnTo: state.returnTo };
  }

  private recordOidcLogin(
    userId: string,
    login: {
      providerId: string;
      config: { hierarchyClaimPaths?: { tenant?: string; group?: string; unit?: string } };
      result: { identity: { email?: string | undefined }; claims: unknown };
    },
    meta: RequestMeta,
  ): void {
    this.events.record({
      subject: userId,
      type: 'LOGIN',
      provider: login.providerId,
      method: 'oidc',
      ...meta,
    });
    this.securityEvents.afterLogin(userId, login.result.identity.email, meta, {
      config: login.config,
      claims: login.result.claims,
    });
  }

  private recordFailure(
    provider: string,
    method: 'oidc' | 'local',
    subject: string,
    meta: RequestMeta,
  ): void {
    this.events.record({ subject, type: 'LOGIN_FAILED', provider, method, ...meta });
  }

  // ---------------------------------------------------------------- local

  async loginLocal(input: LocalLoginInput): Promise<LoginResult> {
    const { identifier, password, previousSid, meta } = input;
    const returnTo = this.returnTo(input.returnTo);
    const provider = this.registry.local(input.providerId);
    const id = provider.config.id;
    // Captcha antes de tocar la contraseña: sin token válido no se gasta un intento ni se revela nada.
    await enforceCaptcha(this.captcha, { token: input.captchaToken, ...meta }, () =>
      this.recordFailure(id, 'local', 'anonymous', meta),
    );
    const user = await provider.authenticate(identifier, password).catch((error: unknown) => {
      const subject =
        error instanceof InvalidCredentialsError ? (error.userId ?? 'anonymous') : 'anonymous';
      this.recordFailure(id, 'local', subject, meta);
      if (error instanceof InvalidCredentialsError && error.lock) {
        this.audit.loginLocked(error.userId, id, error.lock, meta);
      }
      throw error;
    });
    const resolution = await this.sessionPerms
      .resolve(
        {
          provider: provider.config,
          userId: user.id,
          subject: user.id,
          email: user.email ?? undefined,
        },
        'all',
        undefined,
        { atLogin: true },
      )
      .catch(() => {
        this.recordFailure(id, 'local', user.id, meta);
        throw new ForbiddenException('No se pudieron resolver los permisos');
      });
    const data = buildLoginSession({
      userId: user.id,
      provider: id,
      authMethod: 'local',
      username: user.username ?? user.email ?? user.id,
      subject: user.id,
      email: user.email,
      displayName: user.displayName,
      avatarUrl: user.avatarUrl,
      resolution,
      policy: await this.policy(),
      // Sin tokens de IdP: contrato de StoredSession cumplido con valores vacíos.
      tokens: { accessToken: '', accessTokenExpiresAt: 0 },
    });
    const handle = await this.store.rotate(previousSid, data);
    await this.revoker.track(user.id, handle.sid);
    this.events.record({ subject: user.id, type: 'LOGIN', provider: id, method: 'local', ...meta });
    this.securityEvents.afterLogin(user.id, user.email ?? undefined, meta);
    return { handle, session: toPublicSession(handle.session), returnTo };
  }

  async requestPasswordReset(
    providerId: string | undefined,
    identifier: string,
    meta: RequestMeta = {},
  ): Promise<void> {
    const provider = this.registry.local(providerId);
    const userId = await provider.requestPasswordReset(identifier);
    // Solo se audita si el usuario existe; la respuesta HTTP sigue sin revelarlo.
    if (userId) {
      this.audit.passwordResetRequested(userId, provider.config.id, meta);
    }
  }

  async resetPassword(
    providerId: string | undefined,
    token: string,
    password: string,
    meta: RequestMeta,
  ): Promise<void> {
    const provider = this.registry.local(providerId);
    const userId = await provider.resetPassword(token, password);
    void this.securityEvents.passwordChanged(userId);
    this.audit.passwordChanged(userId, provider.config.id, meta);
    this.events.record({
      subject: userId,
      type: 'PASSWORD_RESET',
      provider: provider.config.id,
      method: 'local',
      ...meta,
    });
  }

  // ---------------------------------------------------------------- sesión

  /** Devuelve la sesión vigente, refrescando tokens/permisos si hace falta y deslizando el vencimiento. */
  async currentSession(
    sid: string,
    stored: AuthSession,
    meta: RequestMeta,
  ): Promise<SessionResult> {
    let session = stored;
    const skewMs = this.config.session.tokenRefreshSkewSeconds * 1000;
    const canRefresh = session.authMethod === 'oidc' && Boolean(session.tokens.refreshToken);
    if (canRefresh && session.tokens.accessTokenExpiresAt - skewMs <= Date.now()) {
      session = await this.refreshTokens(sid, session, meta);
    } else {
      session = await this.sessionPerms.reloadStale(session);
    }
    return this.slide(sid, session);
  }

  /** Refresh explícito: siempre usa el refresh token. 400 si la sesión no lo tiene. */
  async refresh(sid: string, stored: AuthSession, meta: RequestMeta): Promise<SessionResult> {
    if (stored.authMethod !== 'oidc' || !stored.tokens.refreshToken) {
      throw new BadRequestException('La sesión no tiene refresh token (sólo aplica a OIDC)');
    }
    const session = await this.refreshTokens(sid, stored, meta);
    return this.slide(sid, session);
  }

  /** Recarga forzada de permisos (base de datos y endpoint). */
  async refreshPermissions(sid: string, stored: AuthSession): Promise<SessionResult> {
    const session = await this.sessionPerms.apply(stored, 'reload');
    return this.slide(sid, session);
  }

  async logout(sid: string, session: AuthSession, meta: RequestMeta): Promise<string | null> {
    await this.store.destroy(sid);
    this.events.record({
      subject: session.userId,
      type: 'LOGOUT',
      provider: session.provider,
      method: session.authMethod,
      ...meta,
    });
    if (session.authMethod !== 'oidc') return null;
    await revokeAtIdp(this.registry, session, this.logger);
    try {
      const provider = this.registry.oidc(session.provider);
      if (!provider.config.endSession) return null;
      const url = await provider.port.endSessionUrl({
        ...(session.tokens.idToken ? { idTokenHint: session.tokens.idToken } : {}),
        postLogoutRedirectUri: this.config.postLogoutRedirectUri,
      });
      return url ? url.toString() : null;
    } catch (error) {
      this.logger.warn(
        `No se pudo armar endSessionUrl: ${error instanceof Error ? error.message : 'error'}`,
      );
      return null;
    }
  }

  // ---------------------------------------------------------------- internos

  private async slide(sid: string, session: AuthSession): Promise<SessionResult> {
    const now = Date.now();
    const next: AuthSession = {
      ...session,
      expiresAt: slidingExpiry(session.createdAt, await this.policy(), now),
    };
    const handle = await this.store.touch(sid, next);
    return { handle, session: toPublicSession(handle.session) };
  }

  /**
   * Refresca los tokens del IdP de la sesión (deduplicado por `sid` dentro del proceso) y recalcula permisos.
   * No persiste: lo hace quien llama. Si el IdP lo rechaza (`invalid_grant`, 4xx) destruye la sesión y lanza 401
   * genérico; si no está disponible (red, timeout, 5xx) conserva la sesión y lanza 503.
   */
  refreshTokens(sid: string, session: AuthSession, meta: RequestMeta): Promise<AuthSession> {
    const inFlight = this.refreshing.get(sid);
    if (inFlight) return inFlight;
    const promise = this.doRefresh(sid, session, meta).finally(() => this.refreshing.delete(sid));
    this.refreshing.set(sid, promise);
    return promise;
  }

  private async doRefresh(
    sid: string,
    session: AuthSession,
    meta: RequestMeta,
  ): Promise<AuthSession> {
    const fail = async (reason: string): Promise<never> => {
      await this.store.destroy(sid);
      this.events.record({
        subject: session.userId,
        type: 'REFRESH_FAILED',
        provider: session.provider,
        method: 'oidc',
        ...meta,
      });
      throw new UnauthorizedException(reason);
    };
    const refreshToken = session.tokens.refreshToken;
    if (!refreshToken) return fail('Sesión sin refresh token');
    let result;
    try {
      result = await this.registry.oidc(session.provider).refresh(refreshToken);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'error';
      if (isIdpUnavailable(error)) {
        // Red caída, timeout o 5xx del IdP: el refresh token sigue siendo válido, la sesión se conserva.
        this.logger.warn(`Refresh no disponible (${session.provider}): ${message}`);
        throw new ServiceUnavailableException(
          'El proveedor de identidad no está disponible; reintentá en unos segundos',
        );
      }
      this.logger.warn(`Refresh rechazado (${session.provider}): ${message}`);
      return fail('No se pudo refrescar la sesión');
    }
    if (result.identity.subject !== session.subject)
      return fail('El token refrescado pertenece a otro sujeto');
    const now = Date.now();
    const updated: AuthSession = {
      ...session,
      tokens: {
        accessToken: result.tokens.accessToken,
        refreshToken: result.tokens.refreshToken ?? refreshToken,
        ...((result.tokens.idToken ?? session.tokens.idToken)
          ? { idToken: (result.tokens.idToken ?? session.tokens.idToken) as string }
          : {}),
        accessTokenExpiresAt: now + result.tokens.expiresIn * 1000,
      },
    };
    const provider = this.registry.get(session.provider);
    const resolution = await this.sessionPerms.resolve(
      {
        provider: provider.config,
        userId: session.userId,
        subject: session.subject,
        email: session.email,
        claims: result.claims,
        accessToken: result.tokens.accessToken,
      },
      'all',
      session,
    );
    return this.sessionPerms.withResolution(updated, resolution);
  }
}
