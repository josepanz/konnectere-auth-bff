import { CSRF_COOKIE, SESSION_COOKIE } from '@konnectere/bff-kit';
import type { Response } from 'express';
import { randomBytes } from 'node:crypto';
import { DEVICE_COOKIE } from '../security/device.js';

export const LOGIN_STATE_COOKIE = 'knx_login';
export const LOGIN_STATE_PATH = '/api/auth/v1';

export interface CookieSettings {
  secure: boolean;
  domain?: string;
}

export function newCsrfToken(): string {
  return randomBytes(24).toString('base64url');
}

/** Cookies de sesión: `knx_sid` httpOnly y `knx_csrf` legible (double-submit). */
export function setSessionCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(SESSION_COOKIE, value, {
    httpOnly: true,
    secure: settings.secure,
    sameSite: 'lax',
    path: '/',
    maxAge: maxAgeSeconds * 1000,
    ...(settings.domain ? { domain: settings.domain } : {}),
  });
}

export function setCsrfCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(CSRF_COOKIE, value, {
    httpOnly: false,
    secure: settings.secure,
    sameSite: 'lax',
    path: '/',
    maxAge: maxAgeSeconds * 1000,
    ...(settings.domain ? { domain: settings.domain } : {}),
  });
}

export function clearSessionCookies(res: Response, settings: CookieSettings): void {
  for (const name of [SESSION_COOKIE, CSRF_COOKIE]) {
    res.clearCookie(name, {
      path: '/',
      secure: settings.secure,
      sameSite: 'lax',
      httpOnly: name === SESSION_COOKIE,
      ...(settings.domain ? { domain: settings.domain } : {}),
    });
  }
}

export function setLoginStateCookie(res: Response, state: string, settings: CookieSettings): void {
  res.cookie(LOGIN_STATE_COOKIE, state, {
    httpOnly: true,
    secure: settings.secure,
    sameSite: 'lax',
    path: LOGIN_STATE_PATH,
    maxAge: 10 * 60 * 1000,
  });
}

export function clearLoginStateCookie(res: Response, settings: CookieSettings): void {
  res.clearCookie(LOGIN_STATE_COOKIE, {
    path: LOGIN_STATE_PATH,
    httpOnly: true,
    secure: settings.secure,
    sameSite: 'lax',
  });
}

/** Cookie de dispositivo (id aleatorio de larga vida, httpOnly): base de la huella de "dispositivo nuevo". */
export function setDeviceCookie(
  res: Response,
  value: string,
  maxAgeSeconds: number,
  settings: CookieSettings,
): void {
  res.cookie(DEVICE_COOKIE, value, {
    httpOnly: true,
    secure: settings.secure,
    sameSite: 'lax',
    path: '/',
    maxAge: maxAgeSeconds * 1000,
    ...(settings.domain ? { domain: settings.domain } : {}),
  });
}
