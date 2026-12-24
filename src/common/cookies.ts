import {
  cookieNames,
  csrfCookieOptions,
  sessionCookieOptions,
  type CookieSettings,
} from '@konnectere/bff-kit';
import type { Response } from 'express';
import { randomBytes } from 'node:crypto';

export type { CookieSettings } from '@konnectere/bff-kit';

export const LOGIN_STATE_PATH = '/api/auth/v1';

/** Esquema de seguridad de Swagger para la cookie de sesión (su `name` es el nombre real de la cookie). */
export const SESSION_SECURITY_SCHEME = 'session';

/**
 * Nombres de las cookies que emite auth-bff según `COOKIE_PREFIX`/`COOKIE_SECURE`/`COOKIE_DOMAIN`:
 * - `session` y `csrf` (`__Host-<prefijo>_sid`/`__Host-<prefijo>_csrf` con `Secure` y sin dominio; si no, sin `__Host-`),
 *   las mismas que leen `SessionGuard`/`CsrfGuard` de todos los BFFs (`cookieNames` de bff-kit);
 * - `login` (`<prefijo>_login`, estado del login OIDC) y `device` (`<prefijo>_did`), propias de auth-bff.
 */
export interface AuthCookieNames {
  session: string;
  csrf: string;
  login: string;
  device: string;
}

export function authCookieNames(settings: CookieSettings): AuthCookieNames {
  return {
    ...cookieNames(settings),
    login: `${settings.prefix}_login`,
    device: `${settings.prefix}_did`,
  };
}

export function newCsrfToken(): string {
  return randomBytes(24).toString('base64url');
}

/** Cookie de sesión `__Host-<prefijo>_sid` o `<prefijo>_sid` (httpOnly). */
export function setSessionCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(cookieNames(settings).session, value, sessionCookieOptions(settings, maxAgeSeconds));
}

/** Cookie CSRF legible (double-submit); `__Host-` con `Secure` y sin dominio. */
export function setCsrfCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(cookieNames(settings).csrf, value, csrfCookieOptions(settings, maxAgeSeconds));
}

export function clearSessionCookies(res: Response, settings: CookieSettings): void {
  const names = cookieNames(settings);
  res.clearCookie(names.session, sessionCookieOptions(settings));
  res.clearCookie(names.csrf, csrfCookieOptions(settings));
}

function loginStateOptions(settings: CookieSettings) {
  return {
    httpOnly: true,
    secure: settings.secure,
    sameSite: 'lax' as const,
    path: LOGIN_STATE_PATH,
  };
}

export function setLoginStateCookie(res: Response, state: string, settings: CookieSettings): void {
  res.cookie(authCookieNames(settings).login, state, {
    ...loginStateOptions(settings),
    maxAge: 10 * 60 * 1000,
  });
}

export function clearLoginStateCookie(res: Response, settings: CookieSettings): void {
  res.clearCookie(authCookieNames(settings).login, loginStateOptions(settings));
}

/** Cookie de dispositivo (id aleatorio de larga vida, httpOnly): base de la huella de "dispositivo nuevo". */
export function setDeviceCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(
    authCookieNames(settings).device,
    value,
    sessionCookieOptions(settings, maxAgeSeconds),
  );
}
