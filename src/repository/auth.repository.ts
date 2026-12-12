export type UserStatus = 'ACTIVE' | 'DISABLED';
export type LoginEventType =
  'LOGIN' | 'LOGOUT' | 'REFRESH_FAILED' | 'LOGIN_FAILED' | 'PASSWORD_RESET';

export interface UserRecord {
  id: string;
  email: string | null;
  username: string | null;
  displayName: string | null;
  avatarUrl: string | null;
  status: UserStatus;
  passwordHash: string | null;
  failedAttempts: number;
  lockedUntil: Date | null;
}

export interface NewUser {
  email?: string | null;
  username?: string | null;
  displayName?: string | null;
  avatarUrl?: string | null;
  passwordHash?: string | null;
}

export interface IdentityInput {
  provider: string;
  subject: string;
  email?: string | null;
}

export interface LoginEventInput {
  subject: string;
  type: LoginEventType;
  provider?: string | undefined;
  method?: string | undefined;
  ip?: string | undefined;
  userAgent?: string | undefined;
  requestId?: string | undefined;
}

export interface LoginEventRecord extends Required<Pick<LoginEventInput, 'subject' | 'type'>> {
  id: string;
  provider: string | null;
  method: string | null;
  ip: string | null;
  userAgent: string | null;
  requestId: string | null;
  createdAt: Date;
}

export interface RolesAndPermissions {
  roles: string[];
  permissions: string[];
}

/** Puerto de persistencia (Prisma en runtime, memoria en tests). */
export abstract class AuthRepository {
  abstract ping(): Promise<void>;
  abstract findUserById(id: string): Promise<UserRecord | null>;
  abstract findUserByEmail(email: string): Promise<UserRecord | null>;
  /** Busca por email o por username (insensible a mayúsculas). */
  abstract findUserByIdentifier(identifier: string): Promise<UserRecord | null>;
  abstract findUserByIdentity(provider: string, subject: string): Promise<UserRecord | null>;
  abstract createUser(user: NewUser, identity?: IdentityInput): Promise<UserRecord>;
  abstract linkIdentity(userId: string, identity: IdentityInput): Promise<void>;
  abstract updateProfile(
    userId: string,
    patch: { email?: string | null; displayName?: string | null; avatarUrl?: string | null },
  ): Promise<void>;
  /** Incrementa los intentos fallidos y, al llegar al máximo, bloquea hasta `lockUntil`. */
  abstract recordFailedLogin(
    userId: string,
    maxAttempts: number,
    lockUntil: Date,
  ): Promise<{ failedAttempts: number; lockedUntil: Date | null }>;
  abstract resetFailedLogin(userId: string): Promise<void>;
  abstract setPassword(userId: string, passwordHash: string): Promise<void>;
  /** Invalida los tokens de reset previos del usuario y crea uno nuevo. */
  abstract createResetToken(userId: string, tokenHash: string, expiresAt: Date): Promise<void>;
  /** Consume atómicamente un token vigente y no usado; devuelve el userId o `null`. */
  abstract consumeResetToken(tokenHash: string, now: Date): Promise<string | null>;
  abstract getRolesAndPermissions(userId: string): Promise<RolesAndPermissions>;
  abstract recordLoginEvent(event: LoginEventInput): Promise<void>;
  /** Más recientes primero; `cursor` = id del último elemento de la página anterior. */
  abstract listLoginEvents(
    subject: string,
    limit: number,
    cursor?: string,
  ): Promise<LoginEventRecord[]>;
}
