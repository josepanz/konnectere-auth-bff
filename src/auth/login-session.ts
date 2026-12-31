import type { NewSession } from '@konnectere/bff-kit';
import type { Permission } from '@konnectere/contracts';
import type { SessionTtl } from '../session/session-policy.js';
import { slidingExpiry } from '../session/session-policy.js';
import type { Resolution } from '../permissions/permissions.service.js';
import type { AuthSession } from './auth-session.js';

export interface LoginSessionInput {
  userId: string;
  provider: string;
  authMethod: 'oidc' | 'local';
  username: string;
  subject: string;
  email?: string | null | undefined;
  displayName?: string | null | undefined;
  avatarUrl?: string | null | undefined;
  resolution: Resolution;
  tokens: AuthSession['tokens'];
  policy: SessionTtl;
  /** `acr` y `auth_time` del id_token (solo OIDC). */
  acr?: string | undefined;
  authTime?: number | undefined;
}

/** Datos de la sesión nueva tras un login (OIDC o local): identidad, permisos resueltos y tokens. */
export function buildLoginSession(input: LoginSessionInput): NewSession & Partial<AuthSession> {
  const { resolution } = input;
  const now = Date.now();
  return {
    userId: input.userId,
    provider: input.provider,
    authMethod: input.authMethod,
    username: input.username,
    ...(input.email ? { email: input.email } : {}),
    ...(input.displayName ? { displayName: input.displayName } : {}),
    ...(input.avatarUrl ? { avatarUrl: input.avatarUrl } : {}),
    subject: input.subject,
    roles: resolution.roles,
    permissions: resolution.permissions as Permission[],
    permissionParts: resolution.parts,
    ...(resolution.endpointFetchedAt ? { endpointFetchedAt: resolution.endpointFetchedAt } : {}),
    ...(resolution.databaseLoadedAt ? { databaseLoadedAt: resolution.databaseLoadedAt } : {}),
    expiresAt: slidingExpiry(now, input.policy, now),
    createdAt: now,
    tokens: input.tokens,
    ...(input.acr ? { acr: input.acr } : {}),
    ...(input.authTime !== undefined ? { authTime: input.authTime } : {}),
  };
}
