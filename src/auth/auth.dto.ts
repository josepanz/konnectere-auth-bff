import { z } from 'zod';

export const returnToQuery = z.object({ returnTo: z.string().max(2048).optional() });

export const localLoginBody = z.object({
  provider: z.string().max(32).optional(),
  identifier: z.string().min(1).max(254),
  password: z.string().min(1).max(256),
  returnTo: z.string().max(2048).optional(),
  /** Token del widget de captcha; obligatorio solo si `LOGIN_CAPTCHA_PROVIDER` está activo. */
  captchaToken: z.string().max(4096).optional(),
});

export const forgotBody = z.object({
  provider: z.string().max(32).optional(),
  identifier: z.string().min(1).max(254),
});

export const resetBody = z.object({
  provider: z.string().max(32).optional(),
  token: z.string().min(16).max(256),
  password: z.string().min(1).max(256),
});

export const eventsQuery = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.uuid().optional(),
});

/**
 * Refresh M2M del token de sesión (proxy en modo `session-token`): `sid` es el valor de la cookie
 * `knx_sid` (id opaco con `redis`, JWE completo con `jwt`, por eso el máximo holgado).
 */
export const sessionTokenRefreshBody = z.strictObject({
  sid: z.string().min(16).max(8192),
});
