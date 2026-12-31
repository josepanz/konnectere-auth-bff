import type { SessionHandle } from '@konnectere/bff-kit';
import type { RequestMeta } from '../events/login-events.service.js';
import type { PublicSession } from './auth-session.js';

export interface LoginResult {
  handle: SessionHandle;
  session: PublicSession;
  returnTo: string;
}

export interface OidcCallbackInput {
  providerId: string;
  search: string;
  stateCookie: string | undefined;
  previousSid: string | undefined;
  meta: RequestMeta;
}

export interface LocalLoginInput {
  providerId: string | undefined;
  identifier: string;
  password: string;
  returnTo: string | undefined;
  /** Token del widget de captcha (solo se exige si hay un `CaptchaVerifier` activo). */
  captchaToken?: string | undefined;
  previousSid: string | undefined;
  meta: RequestMeta;
}

export interface SessionResult {
  handle: SessionHandle;
  session: PublicSession;
}
