import {
  BadRequestException,
  Inject,
  Injectable,
  Logger,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import { SessionStore, type SessionHandle, type NewSession } from '@konnectere/bff-kit';
import type { Permission } from '@konnectere/contracts';
import { resolveReturnTo } from '../common/return-to.js';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import { LoginEventsService, type RequestMeta } from '../events/login-events.service.js';
import {
  PermissionsService,
  type PermissionContext,
  type Resolution,
} from '../permissions/permissions.service.js';
import { InvalidCredentialsError } from '../providers/local.provider.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import type { PublicProvider } from '../providers/provider.types.js';
import { slidingExpiry } from '../session/session-policy.js';
import { type AuthSession, toPublicSession, type PublicSession } from './auth-session.js';
import { IdentityService } from './identity.service.js';
import { LoginStateService } from './login-state.service.js';

export interface LoginResult {
  handle: SessionHandle;
  session: PublicSession;
  returnTo: string;
}

export interface SessionResult {
  handle: SessionHandle;
  session: PublicSession;
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private readonly refreshing = new Map<string, Promise<AuthSession>>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: ProviderRegistry,
    private readonly store: SessionStore,
    private readonly identities: IdentityService,
    private readonly permissions: PermissionsService,
    private readonly events: LoginEventsService,
    private readonly loginState: LoginStateService,
  ) {}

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

  async completeOidcLogin(
    providerId: string,
    search: string,
    stateCookie: string | undefined,
    previousSid: string | undefined,
    meta: RequestMeta,
  ): Promise<LoginResult> {
    const provider = this.registry.oidc(providerId);
    const fail = (reason: string, subject = 'anonymous'): never => {
      this.events.record({
        subject,
        type: 'LOGIN_FAILED',
        provider: providerId,
        method: 'oidc',
        ...meta,
      });
      throw new UnauthorizedException(reason);
    };
    const state = await this.loginState.open(stateCookie);
    if (!state || state.providerId !== providerId)
      return fail('Estado de login inválido o expirado');
    const params = new URLSearchParams(search);
    if (params.get('error')) return fail(`El proveedor rechazó el login (${params.get('error')})`);
    if (params.get('state') !== state.state) return fail('Estado de login inválido o expirado');

    let result;
    try {
      result = await provider.complete(search, {
        codeVerifier: state.codeVerifier,
        state: state.state,
        nonce: state.nonce,
      });
    } catch (error) {
      this.logger.warn(
        `Callback ${providerId} falló: ${error instanceof Error ? error.message : 'error'}`,
      );
      return fail('No se pudo completar el login');
    }

    const user = await this.identities
      .resolveUser(provider.config, result.identity)
      .catch((error: unknown) => {
        if (error instanceof ForbiddenException) {
          this.events.record({
            subject: result.identity.subject,
            type: 'LOGIN_FAILED',
            provider: providerId,
            method: 'oidc',
            ...meta,
          });
        }
        throw error;
      });

    const resolution = await this.resolvePermissions(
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
      true,
    ).catch(() => fail('No se pudieron resolver los permisos', user.id));

    const now = Date.now();
    const data: NewSession & Partial<AuthSession> = {
      userId: user.id,
      provider: providerId,
      authMethod: 'oidc',
      username: result.identity.username ?? result.identity.email ?? result.identity.subject,
      ...(result.identity.email ? { email: result.identity.email } : {}),
      ...(user.displayName ? { displayName: user.displayName } : {}),
      ...(user.avatarUrl ? { avatarUrl: user.avatarUrl } : {}),
      subject: result.identity.subject,
      roles: resolution.roles,
      permissions: resolution.permissions as Permission[],
      permissionParts: resolution.parts,
      ...(resolution.endpointFetchedAt ? { endpointFetchedAt: resolution.endpointFetchedAt } : {}),
      expiresAt: slidingExpiry(now, this.config.session, now),
      createdAt: now,
      tokens: {
        accessToken: result.tokens.accessToken,
        ...(result.tokens.refreshToken ? { refreshToken: result.tokens.refreshToken } : {}),
        ...(result.tokens.idToken ? { idToken: result.tokens.idToken } : {}),
        accessTokenExpiresAt: now + result.tokens.expiresIn * 1000,
      },
    };
    const handle = await this.store.rotate(previousSid, data);
    this.events.record({
      subject: user.id,
      type: 'LOGIN',
      provider: providerId,
      method: 'oidc',
      ...meta,
    });
    return { handle, session: toPublicSession(handle.session), returnTo: state.returnTo };
  }

  // ---------------------------------------------------------------- local

  async loginLocal(
    providerId: string | undefined,
    identifier: string,
    password: string,
    rawReturnTo: string | undefined,
    previousSid: string | undefined,
    meta: RequestMeta,
  ): Promise<LoginResult> {
    const returnTo = this.returnTo(rawReturnTo);
    const provider = this.registry.local(providerId);
    const id = provider.config.id;
    let user;
    try {
      user = await provider.authenticate(identifier, password);
    } catch (error) {
      const subject =
        error instanceof InvalidCredentialsError ? (error.userId ?? 'anonymous') : 'anonymous';
      this.events.record({ subject, type: 'LOGIN_FAILED', provider: id, method: 'local', ...meta });
      throw error;
    }
    const resolution = await this.resolvePermissions(
      {
        provider: provider.config,
        userId: user.id,
        subject: user.id,
        email: user.email ?? undefined,
      },
      'all',
      undefined,
      true,
    ).catch(() => {
      this.events.record({
        subject: user.id,
        type: 'LOGIN_FAILED',
        provider: id,
        method: 'local',
        ...meta,
      });
      throw new ForbiddenException('No se pudieron resolver los permisos');
    });
    const now = Date.now();
    const data: NewSession & Partial<AuthSession> = {
      userId: user.id,
      provider: id,
      authMethod: 'local',
      username: user.username ?? user.email ?? user.id,
      ...(user.email ? { email: user.email } : {}),
      ...(user.displayName ? { displayName: user.displayName } : {}),
      ...(user.avatarUrl ? { avatarUrl: user.avatarUrl } : {}),
      subject: user.id,
      roles: resolution.roles,
      permissions: resolution.permissions as Permission[],
      permissionParts: resolution.parts,
      ...(resolution.endpointFetchedAt ? { endpointFetchedAt: resolution.endpointFetchedAt } : {}),
      expiresAt: slidingExpiry(now, this.config.session, now),
      createdAt: now,
      // Sin tokens de IdP: contrato de StoredSession cumplido con valores vacíos.
      tokens: { accessToken: '', accessTokenExpiresAt: 0 },
    };
    const handle = await this.store.rotate(previousSid, data);
    this.events.record({ subject: user.id, type: 'LOGIN', provider: id, method: 'local', ...meta });
    return { handle, session: toPublicSession(handle.session), returnTo };
  }

  async requestPasswordReset(providerId: string | undefined, identifier: string): Promise<void> {
    await this.registry.local(providerId).requestPasswordReset(identifier);
  }

  async resetPassword(
    providerId: string | undefined,
    token: string,
    password: string,
    meta: RequestMeta,
  ): Promise<void> {
    const provider = this.registry.local(providerId);
    const userId = await provider.resetPassword(token, password);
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
      session = await this.reloadStalePermissions(session);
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
    const session = await this.applyPermissions(stored, 'reload');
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

  private slide(sid: string, session: AuthSession): Promise<SessionResult> {
    const now = Date.now();
    const next: AuthSession = {
      ...session,
      expiresAt: slidingExpiry(session.createdAt, this.config.session, now),
    };
    return this.store.touch(sid, next).then((handle) => ({
      handle,
      session: toPublicSession(handle.session),
    }));
  }

  private resolvePermissions(
    ctx: PermissionContext,
    mode: 'all' | 'reload' | 'stale',
    previous: AuthSession | undefined,
    atLogin = false,
  ): Promise<Resolution> {
    return this.permissions.resolve(ctx, {
      mode,
      atLogin,
      ...(previous?.permissionParts
        ? {
            previous: {
              parts: previous.permissionParts,
              endpointFetchedAt: previous.endpointFetchedAt,
            },
          }
        : {}),
    });
  }

  private async applyPermissions(
    session: AuthSession,
    mode: 'reload' | 'stale',
    accessToken: string | undefined = session.tokens.accessToken || undefined,
  ): Promise<AuthSession> {
    const provider = this.registry.get(session.provider);
    const resolution = await this.resolvePermissions(
      {
        provider: provider.config,
        userId: session.userId,
        subject: session.subject,
        email: session.email,
        accessToken,
      },
      mode,
      session,
    );
    return this.withResolution(session, resolution);
  }

  private withResolution(session: AuthSession, resolution: Resolution): AuthSession {
    return {
      ...session,
      roles: resolution.roles.length > 0 ? resolution.roles : session.roles,
      permissions: resolution.permissions as Permission[],
      permissionParts: resolution.parts,
      ...(resolution.endpointFetchedAt ? { endpointFetchedAt: resolution.endpointFetchedAt } : {}),
    };
  }

  private async reloadStalePermissions(session: AuthSession): Promise<AuthSession> {
    let provider;
    try {
      provider = this.registry.get(session.provider);
    } catch {
      return session; // proveedor ya no configurado: se mantiene hasta que expire
    }
    const endpoint = provider.config.endpoint;
    if (!endpoint || !provider.config.permissionsSource.includes('endpoint')) return session;
    const fetchedAt = session.endpointFetchedAt;
    if (fetchedAt !== undefined && Date.now() - fetchedAt < endpoint.ttlSeconds * 1000)
      return session;
    return this.applyPermissions(session, 'stale');
  }

  private refreshTokens(
    sid: string,
    session: AuthSession,
    meta: RequestMeta,
  ): Promise<AuthSession> {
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
      this.logger.warn(
        `Refresh falló (${session.provider}): ${error instanceof Error ? error.message : 'error'}`,
      );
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
    const resolution = await this.resolvePermissions(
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
    return this.withResolution(updated, resolution);
  }
}
