import type { Logger } from '@nestjs/common';
import type { ProviderRegistry } from '../providers/provider.registry.js';
import type { AuthSession } from './auth-session.js';

/** Tope de espera de la revocación en el IdP durante el logout (no se bloquea la respuesta más que esto). */
export const REVOKE_TIMEOUT_MS = 3000;

/**
 * RFC 7009: revoca el refresh token (o, sin él, el access token) en el IdP si publica `revocation_endpoint`.
 * Best-effort: la sesión local ya está destruida; un fallo del IdP solo se registra.
 */
export async function revokeAtIdp(
  registry: ProviderRegistry,
  session: AuthSession,
  logger: Pick<Logger, 'warn'>,
): Promise<void> {
  const { refreshToken, accessToken } = session.tokens;
  const token = refreshToken ?? (accessToken || undefined);
  if (!token) return;
  let timer: NodeJS.Timeout | undefined;
  try {
    const revoke = registry
      .oidc(session.provider)
      .port.revoke(token, refreshToken ? 'refresh_token' : 'access_token');
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('timeout')), REVOKE_TIMEOUT_MS);
    });
    await Promise.race([revoke, timeout]);
  } catch (error) {
    logger.warn(
      `No se pudo revocar el token en ${session.provider}: ${error instanceof Error ? error.message : 'error'}`,
    );
  } finally {
    clearTimeout(timer);
  }
}
