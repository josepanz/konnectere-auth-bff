import { isRecord } from './claim-path.js';

/** Decodifica (sin verificar) el payload de un JWT. Úsese sólo con tokens recibidos directamente del endpoint de tokens del IdP. */
export function decodeJwtPayload(token: string | undefined): Record<string, unknown> {
  if (!token) return {};
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return {};
  try {
    const parsed: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
