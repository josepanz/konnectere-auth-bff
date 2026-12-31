import { randomUUID } from 'node:crypto';
import { ForbiddenException, ServiceUnavailableException } from '@nestjs/common';
import type { FetchLike } from '../permissions/permissions.service.js';

/** Datos del intento de login que se le pasan al verificador. */
export interface CaptchaCheck {
  /** Token que el widget entregó al navegador (`captchaToken` del cuerpo). */
  token: string | undefined;
  ip?: string | undefined;
  userAgent?: string | undefined;
}

/** `ok`: válido; `rejected`: token ausente o inválido (403); `unavailable`: el verificador no respondió (503). */
export type CaptchaOutcome = 'ok' | 'rejected' | 'unavailable';

/**
 * Punto de extensión: verificación de captcha antes de comprobar la contraseña del login local. Implementá esta
 * interfaz y proveela con el token `CAPTCHA_VERIFIER` para usar otro proveedor.
 */
export interface CaptchaVerifier {
  readonly enabled: boolean;
  verify(check: CaptchaCheck): Promise<CaptchaOutcome>;
}

export const CAPTCHA_VERIFIER = Symbol('CAPTCHA_VERIFIER');

/**
 * Exige el captcha si el verificador está activo: `rejected` → 403, `unavailable` → 503. `onFailure` corre antes de
 * lanzar (p. ej. para registrar el intento fallido).
 */
export async function enforceCaptcha(
  verifier: CaptchaVerifier,
  check: CaptchaCheck,
  onFailure: () => void,
): Promise<void> {
  if (!verifier.enabled) return;
  const outcome = await verifier.verify({
    token: check.token,
    ip: check.ip,
    userAgent: check.userAgent,
  });
  if (outcome === 'ok') return;
  onFailure();
  if (outcome === 'unavailable') {
    throw new ServiceUnavailableException('La verificación captcha no está disponible');
  }
  throw new ForbiddenException('Verificación captcha requerida o inválida');
}

/** Por defecto: captcha apagado. */
export class DisabledCaptchaVerifier implements CaptchaVerifier {
  readonly enabled = false;
  verify(): Promise<CaptchaOutcome> {
    return Promise.resolve('ok');
  }
}

export interface SiteverifyCaptchaConfig {
  /** URL de `siteverify` (guardian: `https://<host>/captcha/v1/siteverify`; también sirve Turnstile). */
  url: string;
  /** Secreta del sitio. Nunca se loguea. */
  secret: string;
  /** Acción esperada en la respuesta (`login`); vacía = no se compara. */
  action?: string;
  /** Hostnames aceptados en la respuesta; vacío = no se compara. */
  hostnames?: readonly string[];
  timeoutMs: number;
}

interface SiteverifyResponse {
  success?: unknown;
  action?: unknown;
  hostname?: unknown;
}

/**
 * Verificador compatible con `siteverify` (contrato Turnstile) del captcha de guardian. Cada verificación usa una
 * `idempotency_key` propia (nunca un dato del cliente) para que el token siga siendo de un solo uso.
 */
export class SiteverifyCaptchaVerifier implements CaptchaVerifier {
  readonly enabled = true;

  constructor(
    private readonly config: SiteverifyCaptchaConfig,
    private readonly fetchImpl: FetchLike,
  ) {}

  async verify(check: CaptchaCheck): Promise<CaptchaOutcome> {
    const token = check.token?.trim();
    if (!token || token.length > 4096) return 'rejected';
    const form = new URLSearchParams({
      secret: this.config.secret,
      response: token,
      idempotency_key: randomUUID(),
    });
    if (check.ip) form.set('remoteip', check.ip.slice(0, 64));
    if (check.userAgent) form.set('remoteua', check.userAgent.slice(0, 2048));
    let body: SiteverifyResponse;
    try {
      const res = await this.fetchImpl(this.config.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        },
        body: form.toString(),
        signal: AbortSignal.timeout(this.config.timeoutMs),
      });
      if (res.status >= 500) return 'unavailable';
      if (!res.ok) return 'rejected';
      body = (await res.json()) as SiteverifyResponse;
    } catch {
      return 'unavailable';
    }
    return this.accepts(body) ? 'ok' : 'rejected';
  }

  private accepts(body: SiteverifyResponse): boolean {
    if (body.success !== true) return false;
    const { action, hostnames } = this.config;
    if (action && body.action !== action) return false;
    if (hostnames && hostnames.length > 0) {
      return typeof body.hostname === 'string' && hostnames.includes(body.hostname);
    }
    return true;
  }
}

/** Configuración desde el entorno; `undefined` si el captcha está apagado. */
export type CaptchaConfig = { provider: 'guardian' } & SiteverifyCaptchaConfig;

export function captchaVerifierFor(
  config: CaptchaConfig | undefined,
  fetchImpl: FetchLike,
): CaptchaVerifier {
  return config ? new SiteverifyCaptchaVerifier(config, fetchImpl) : new DisabledCaptchaVerifier();
}
