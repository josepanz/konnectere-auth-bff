import { BadRequestException } from '@nestjs/common';
import { stripTrailingSlashes } from './strip-slashes.js';

export interface ReturnToPolicy {
  appBaseUrl: string;
  allowedOrigins: readonly string[];
}

/**
 * Anti open-redirect. Acepta:
 * - rutas relativas (`/crm/contacts`), nunca `//host` ni con `\`;
 * - URLs absolutas http(s) cuyo origen esté en la allowlist.
 * Devuelve siempre una URL absoluta bajo `appBaseUrl` o un origen permitido. Sin valor => `appBaseUrl/`.
 */
export function resolveReturnTo(raw: string | undefined, policy: ReturnToPolicy): string {
  const base = stripTrailingSlashes(policy.appBaseUrl);
  if (raw === undefined || raw === '') return `${base}/`;
  if (raw.length > 2048 || hasForbiddenChars(raw)) throw invalid();
  if (raw.startsWith('/')) {
    if (raw.startsWith('//')) throw invalid();
    return `${base}${raw}`;
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw invalid();
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw invalid();
  if (url.username || url.password) throw invalid();
  if (!policy.allowedOrigins.includes(url.origin)) throw invalid();
  return url.toString();
}

function invalid(): BadRequestException {
  return new BadRequestException('returnTo no permitido');
}

/** Caracteres de control o backslash (los navegadores los normalizan a `/` o los descartan). */
function hasForbiddenChars(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 0x1f || code === 0x7f || char === '\\') return true;
  }
  return false;
}
