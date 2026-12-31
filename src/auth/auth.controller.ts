import {
  Body,
  Controller,
  Get,
  HttpCode,
  Param,
  Post,
  Query,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { ApiCookieAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  AllowAnySession,
  CsrfGuard,
  CurrentSession,
  parseCookies,
  RateLimit,
  SessionGuard,
  type StoredSession,
} from '@konnectere/bff-kit';
import { Inject } from '@nestjs/common';
import type { Request, Response } from 'express';
import {
  authCookieNames,
  clearLoginStateCookie,
  clearSessionCookies,
  newCsrfToken,
  SESSION_SECURITY_SCHEME,
  type AuthCookieNames,
  setCsrfCookie,
  setDeviceCookie,
  setLoginStateCookie,
  setSessionCookie,
} from '../common/cookies.js';
import { parseOrBadRequest } from '../common/zod.js';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import type { RequestMeta } from '../events/login-events.service.js';
import type { SessionHandle } from '@konnectere/bff-kit';
import type { AuthSession } from './auth-session.js';
import { DEVICE_COOKIE_MAX_AGE_SECONDS, resolveDeviceId } from '../security/device.js';
import { forgotBody, localLoginBody, resetBody, returnToQuery, stepUpQuery } from './auth.dto.js';
import { AuthService } from './auth.service.js';
import { StepUpService } from './step-up.service.js';

/** Cupo de rate limit por sesión e IP (refresh, recarga de permisos, step-up). */
const PER_SESSION_AND_IP = 'ip+session';

export function metaOf(req: Request): RequestMeta {
  return {
    ip: req.ip,
    userAgent: req.get('user-agent') ?? undefined,
    requestId: (req as Request & { requestId?: string }).requestId,
  };
}

@ApiTags('auth')
@Controller()
export class AuthController {
  /** Nombres según `COOKIE_PREFIX`/`COOKIE_SECURE`/`COOKIE_DOMAIN` (`knx_sid`, `__Host-knx_csrf`, ...). */
  private readonly cookieNames: AuthCookieNames;

  constructor(
    private readonly auth: AuthService,
    private readonly stepUps: StepUpService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {
    this.cookieNames = authCookieNames(config.cookies);
  }

  /** Meta del login con el id de dispositivo de la cookie `<prefijo>_did` (se crea y escribe si falta). */
  private loginMeta(req: Request, res: Response): RequestMeta {
    const device = resolveDeviceId(parseCookies(req.headers.cookie)[this.cookieNames.device]);
    if (device.fresh) {
      setDeviceCookie(res, device.id, DEVICE_COOKIE_MAX_AGE_SECONDS, this.config.cookies);
    }
    return { ...metaOf(req), deviceId: device.id, newDevice: device.fresh };
  }

  private sidOf(req: Request): string | undefined {
    return parseCookies(req.headers.cookie)[this.cookieNames.session];
  }

  private writeSessionCookies(res: Response, handle: SessionHandle, csrf?: string): void {
    const remaining = Math.max(
      1,
      Math.ceil(
        (handle.session.createdAt + this.config.session.absoluteTtlSeconds * 1000 - Date.now()) /
          1000,
      ),
    );
    setSessionCookie(res, handle.sid, remaining, this.config.cookies);
    if (csrf) setCsrfCookie(res, csrf, remaining, this.config.cookies);
  }

  @Get('providers')
  @ApiOperation({ summary: 'Proveedores de autenticación habilitados (público)' })
  providers(): { providers: ReturnType<AuthService['listProviders']> } {
    return { providers: this.auth.listProviders() };
  }

  @Get('login/:providerId')
  @ApiOperation({
    summary: 'Inicia login OIDC (Authorization Code + PKCE) y redirige al proveedor',
  })
  async login(
    @Param('providerId') providerId: string,
    @Query() query: unknown,
    @Res() res: Response,
  ): Promise<void> {
    const { returnTo } = parseOrBadRequest(returnToQuery, query);
    const { redirectUrl, stateCookie } = await this.auth.beginOidcLogin(providerId, returnTo);
    setLoginStateCookie(res, stateCookie, this.config.cookies);
    res.redirect(302, redirectUrl);
  }

  @Get('step-up')
  @UseGuards(SessionGuard)
  @AllowAnySession()
  // Cada step-up arranca un login contra el IdP: tope por sesión e IP.
  @RateLimit({ max: 10, windowMs: 60_000, key: PER_SESSION_AND_IP })
  @ApiCookieAuth(SESSION_SECURITY_SCHEME)
  @ApiOperation({
    summary:
      'Reautenticación reforzada (RFC 9470): redirige al IdP con acr_values y max_age; vuelve por /callback',
  })
  async stepUp(
    @CurrentSession() stored: StoredSession,
    @Query() query: unknown,
    @Res() res: Response,
  ): Promise<void> {
    const input = parseOrBadRequest(stepUpQuery, query);
    const { redirectUrl, stateCookie } = await this.stepUps.begin(stored as AuthSession, input);
    setLoginStateCookie(res, stateCookie, this.config.cookies);
    res.redirect(302, redirectUrl);
  }

  @Get('callback/:providerId')
  @ApiOperation({ summary: 'Callback OIDC: crea la sesión, setea cookies y redirige a returnTo' })
  async callback(
    @Param('providerId') providerId: string,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    const cookies = parseCookies(req.headers.cookie);
    const search = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
    clearLoginStateCookie(res, this.config.cookies);
    const result = await this.auth.completeOidcLogin({
      providerId,
      search,
      stateCookie: cookies[this.cookieNames.login],
      previousSid: cookies[this.cookieNames.session],
      meta: this.loginMeta(req, res),
    });
    this.writeSessionCookies(res, result.handle, newCsrfToken());
    res.redirect(302, result.returnTo);
  }

  @Post('login/local')
  @HttpCode(200)
  // Además del límite `auth` por IP: tope corto por IP para frenar el password spraying.
  @RateLimit({ max: 10, windowMs: 60_000, key: 'ip' })
  @ApiOperation({ summary: 'Login con usuario y contraseña (proveedor local)' })
  async loginLocal(
    @Body() body: unknown,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const input = parseOrBadRequest(localLoginBody, body);
    const result = await this.auth.loginLocal({
      providerId: input.provider,
      identifier: input.identifier,
      password: input.password,
      returnTo: input.returnTo,
      captchaToken: input.captchaToken,
      previousSid: this.sidOf(req),
      meta: this.loginMeta(req, res),
    });
    this.writeSessionCookies(res, result.handle, newCsrfToken());
    return { session: result.session, returnTo: result.returnTo };
  }

  @Post('password/forgot')
  @HttpCode(202)
  // Cada pedido puede mandar un email: cupo chico por IP.
  @RateLimit({ max: 5, windowMs: 15 * 60_000, key: 'ip' })
  @ApiOperation({
    summary: 'Solicita reset de contraseña (siempre 202, no revela si el usuario existe)',
  })
  async forgot(@Body() body: unknown, @Req() req: Request): Promise<{ accepted: true }> {
    const input = parseOrBadRequest(forgotBody, body);
    await this.auth.requestPasswordReset(input.provider, input.identifier, metaOf(req));
    return { accepted: true };
  }

  @Post('password/reset')
  @HttpCode(204)
  @ApiOperation({ summary: 'Cambia la contraseña con un token de un solo uso' })
  async reset(@Body() body: unknown, @Req() req: Request): Promise<void> {
    const input = parseOrBadRequest(resetBody, body);
    await this.auth.resetPassword(input.provider, input.token, input.password, metaOf(req));
  }

  @Get('session')
  @UseGuards(SessionGuard)
  @AllowAnySession()
  @ApiCookieAuth(SESSION_SECURITY_SCHEME)
  @ApiOperation({ summary: 'Sesión pública (sin tokens); refresca y desliza el vencimiento' })
  async session(
    @CurrentSession() stored: StoredSession,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const sid = this.requireSid(req);
    const result = await this.auth.currentSession(sid, stored as AuthSession, metaOf(req));
    this.writeSessionCookies(res, result.handle);
    return result.session;
  }

  @Post('refresh')
  @HttpCode(200)
  @UseGuards(SessionGuard, CsrfGuard)
  @AllowAnySession()
  // Cada refresh pega al IdP: tope por sesión e IP.
  @RateLimit({ max: 20, windowMs: 60_000, key: PER_SESSION_AND_IP })
  @ApiCookieAuth(SESSION_SECURITY_SCHEME)
  @ApiOperation({ summary: 'Refresca los tokens del IdP (sólo OIDC con refresh token)' })
  async refresh(
    @CurrentSession() stored: StoredSession,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.auth.refresh(
      this.requireSid(req),
      stored as AuthSession,
      metaOf(req),
    );
    this.writeSessionCookies(res, result.handle);
    return result.session;
  }

  @Post('session/permissions/refresh')
  @HttpCode(200)
  @UseGuards(SessionGuard, CsrfGuard)
  @AllowAnySession()
  // Recarga forzada: base de datos y endpoint de permisos externo.
  @RateLimit({ max: 10, windowMs: 60_000, key: PER_SESSION_AND_IP })
  @ApiCookieAuth(SESSION_SECURITY_SCHEME)
  @ApiOperation({ summary: 'Fuerza la recarga de permisos (base de datos y endpoint)' })
  async refreshPermissions(
    @CurrentSession() stored: StoredSession,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.auth.refreshPermissions(this.requireSid(req), stored as AuthSession);
    this.writeSessionCookies(res, result.handle);
    return result.session;
  }

  @Post('logout')
  @HttpCode(200)
  @UseGuards(SessionGuard, CsrfGuard)
  @AllowAnySession()
  @ApiCookieAuth(SESSION_SECURITY_SCHEME)
  @ApiOperation({ summary: 'Cierra la sesión; devuelve endSessionUrl si el proveedor lo soporta' })
  async logout(
    @CurrentSession() stored: StoredSession,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<{ endSessionUrl: string | null }> {
    const endSessionUrl = await this.auth.logout(
      this.requireSid(req),
      stored as AuthSession,
      metaOf(req),
    );
    clearSessionCookies(res, this.config.cookies);
    return { endSessionUrl };
  }

  private requireSid(req: Request): string {
    const sid = this.sidOf(req);
    if (!sid) throw new UnauthorizedException('Sesión requerida');
    return sid;
  }
}
