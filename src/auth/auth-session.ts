import type { Session } from '@konnectere/contracts';
import type { StoredSession } from '@konnectere/bff-kit';
import type { PermissionSourceName } from '../config/providers-config.js';

/** `StoredSession` de bff-kit + campos propios de auth-bff (los demás BFFs los ignoran). */
export interface AuthSession extends StoredSession {
  avatarUrl?: string;
  /** Sujeto en el proveedor (para placeholders del endpoint de permisos). */
  subject: string;
  permissionParts?: Partial<Record<PermissionSourceName, string[]>>;
  endpointFetchedAt?: number;
  /** Cuándo se leyó por última vez la fuente `database` (epoch ms); gobierna la recarga periódica. */
  databaseLoadedAt?: number;
  /** `acr` del id_token del último login o step-up (lo lee `StrongAuthGuard` de bff-kit). */
  acr?: string;
  /** `auth_time` del id_token del último login o step-up, en epoch **segundos**. */
  authTime?: number;
}

/** Sesión pública: sin tokens ni datos internos. */
export type PublicSession = Session & { avatarUrl?: string; acr?: string; authTime?: number };

export function toPublicSession(session: StoredSession): PublicSession {
  const s = session as AuthSession;
  return {
    userId: s.userId,
    provider: s.provider,
    authMethod: s.authMethod,
    username: s.username,
    ...(s.email ? { email: s.email } : {}),
    ...(s.displayName ? { displayName: s.displayName } : {}),
    ...(s.avatarUrl ? { avatarUrl: s.avatarUrl } : {}),
    roles: s.roles,
    permissions: s.permissions,
    expiresAt: s.expiresAt,
    ...(s.acr ? { acr: s.acr } : {}),
    ...(s.authTime !== undefined ? { authTime: s.authTime } : {}),
  };
}
