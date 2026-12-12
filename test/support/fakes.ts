import { randomUUID } from 'node:crypto';
import type { RedisWritable } from '@konnectere/bff-kit';
import type { OidcProviderConfig } from '../../src/config/providers-config.js';
import {
  AuthRepository,
  type IdentityInput,
  type LoginEventInput,
  type LoginEventRecord,
  type NewUser,
  type RolesAndPermissions,
  type UserRecord,
} from '../../src/repository/auth.repository.js';
import {
  OidcPortFactory,
  type OidcAuthorization,
  type OidcPort,
  type OidcTokenSet,
} from '../../src/providers/oidc.port.js';

export class FakeRedis implements RedisWritable {
  readonly data = new Map<string, string>();
  async get(key: string) {
    return this.data.get(key) ?? null;
  }
  async set(key: string, value: string) {
    this.data.set(key, value);
    return 'OK';
  }
  async del(...keys: string[]) {
    keys.forEach((k) => this.data.delete(k));
    return keys.length;
  }
  async ping() {
    return 'PONG';
  }
}

/** JWT sin firma (sólo para tests; el BFF decodifica sin verificar el access token). */
export function fakeJwt(payload: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${enc({ alg: 'none' })}.${enc(payload)}.sig`;
}

export interface FakePortState {
  tokens: OidcTokenSet;
  refreshTokens?: OidcTokenSet;
  refreshError?: Error;
  exchangeError?: Error;
  endSession: boolean;
  clientCredentialsCalls: number;
  refreshCalls: number;
  lastCheck?: { codeVerifier: string; state: string; nonce: string };
}

export class FakeOidcPort implements OidcPort {
  readonly state: FakePortState;
  constructor(
    readonly cfg: OidcProviderConfig,
    tokens: OidcTokenSet,
  ) {
    this.state = { tokens, endSession: true, clientCredentialsCalls: 0, refreshCalls: 0 };
  }
  async createAuthorization(): Promise<OidcAuthorization> {
    const state = 'state-' + randomUUID();
    return {
      url: new URL(`${this.cfg.issuer}/authorize?client_id=${this.cfg.clientId}&state=${state}`),
      state,
      nonce: 'nonce-' + randomUUID(),
      codeVerifier: 'verifier-' + randomUUID(),
    };
  }
  async exchange(_url: URL, checks: { codeVerifier: string; state: string; nonce: string }) {
    this.state.lastCheck = checks;
    if (this.state.exchangeError) throw this.state.exchangeError;
    return this.state.tokens;
  }
  async refresh(_token: string) {
    this.state.refreshCalls += 1;
    if (this.state.refreshError) throw this.state.refreshError;
    return this.state.refreshTokens ?? this.state.tokens;
  }
  async clientCredentials() {
    this.state.clientCredentialsCalls += 1;
    return { accessToken: 'm2m-token', expiresIn: 300 };
  }
  async endSessionUrl(p: { idTokenHint?: string; postLogoutRedirectUri: string }) {
    if (!this.state.endSession) return null;
    return new URL(
      `${this.cfg.issuer}/logout?post_logout_redirect_uri=${encodeURIComponent(p.postLogoutRedirectUri)}&id_token_hint=${p.idTokenHint ?? ''}`,
    );
  }
  async ready() {}
}

export class FakeOidcPortFactory extends OidcPortFactory {
  readonly ports = new Map<string, FakeOidcPort>();
  constructor(private readonly tokensFor: (cfg: OidcProviderConfig) => OidcTokenSet) {
    super();
  }
  create(config: OidcProviderConfig): OidcPort {
    const port = new FakeOidcPort(config, this.tokensFor(config));
    this.ports.set(config.id, port);
    return port;
  }
}

interface RoleDef {
  name: string;
  permissions: string[];
}

export class InMemoryAuthRepository extends AuthRepository {
  readonly users = new Map<string, UserRecord>();
  readonly identities: (IdentityInput & { userId: string })[] = [];
  readonly roles = new Map<string, RoleDef>();
  readonly userRoles: { userId: string; role: string }[] = [];
  readonly resetTokens: { userId: string; hash: string; expiresAt: Date; usedAt?: Date }[] = [];
  readonly events: (LoginEventRecord & { seq: number })[] = [];
  failEvents = false;
  private seq = 0;

  async ping() {}

  async findUserById(id: string) {
    return this.users.get(id) ?? null;
  }
  async findUserByEmail(email: string) {
    return [...this.users.values()].find((u) => u.email === email.toLowerCase()) ?? null;
  }
  async findUserByIdentifier(identifier: string) {
    const v = identifier.toLowerCase();
    return [...this.users.values()].find((u) => u.email === v || u.username === v) ?? null;
  }
  async findUserByIdentity(provider: string, subject: string) {
    const link = this.identities.find((i) => i.provider === provider && i.subject === subject);
    return link ? (this.users.get(link.userId) ?? null) : null;
  }
  async createUser(user: NewUser, identity?: IdentityInput) {
    const record: UserRecord = {
      id: randomUUID(),
      email: user.email?.toLowerCase() ?? null,
      username: user.username?.toLowerCase() ?? null,
      displayName: user.displayName ?? null,
      avatarUrl: user.avatarUrl ?? null,
      status: 'ACTIVE',
      passwordHash: user.passwordHash ?? null,
      failedAttempts: 0,
      lockedUntil: null,
    };
    this.users.set(record.id, record);
    if (identity) this.identities.push({ ...identity, userId: record.id });
    return record;
  }
  async linkIdentity(userId: string, identity: IdentityInput) {
    this.identities.push({ ...identity, userId });
  }
  async updateProfile(userId: string, patch: Partial<UserRecord>) {
    Object.assign(this.users.get(userId) as UserRecord, patch);
  }
  async recordFailedLogin(userId: string, max: number, lockUntil: Date) {
    const user = this.users.get(userId) as UserRecord;
    user.failedAttempts += 1;
    if (user.failedAttempts >= max) user.lockedUntil = lockUntil;
    return { failedAttempts: user.failedAttempts, lockedUntil: user.lockedUntil };
  }
  async resetFailedLogin(userId: string) {
    Object.assign(this.users.get(userId) as UserRecord, { failedAttempts: 0, lockedUntil: null });
  }
  async setPassword(userId: string, passwordHash: string) {
    Object.assign(this.users.get(userId) as UserRecord, {
      passwordHash,
      failedAttempts: 0,
      lockedUntil: null,
    });
  }
  async createResetToken(userId: string, hash: string, expiresAt: Date) {
    this.resetTokens.filter((t) => t.userId === userId).forEach((t) => (t.usedAt = new Date()));
    this.resetTokens.push({ userId, hash, expiresAt });
  }
  async consumeResetToken(hash: string, now: Date) {
    const token = this.resetTokens.find((t) => t.hash === hash);
    if (!token || token.usedAt || token.expiresAt <= now) return null;
    token.usedAt = now;
    return token.userId;
  }
  async getRolesAndPermissions(userId: string): Promise<RolesAndPermissions> {
    const names = this.userRoles.filter((r) => r.userId === userId).map((r) => r.role);
    const permissions = names.flatMap((n) => this.roles.get(n)?.permissions ?? []);
    return { roles: names, permissions: [...new Set(permissions)] };
  }
  async recordLoginEvent(event: LoginEventInput) {
    if (this.failEvents) throw new Error('db caída');
    this.seq += 1;
    this.events.push({
      id: `${String(this.seq).padStart(8, '0')}-0000-7000-8000-000000000000`,
      seq: this.seq,
      subject: event.subject,
      type: event.type,
      provider: event.provider ?? null,
      method: event.method ?? null,
      ip: event.ip ?? null,
      userAgent: event.userAgent ?? null,
      requestId: event.requestId ?? null,
      createdAt: new Date(),
    });
  }
  async listLoginEvents(subject: string, limit: number, cursor?: string) {
    return this.events
      .filter((e) => e.subject === subject && (!cursor || e.id < cursor))
      .sort((a, b) => b.seq - a.seq)
      .slice(0, limit);
  }

  grant(userId: string, role: string, permissions: string[]): void {
    this.roles.set(role, { name: role, permissions });
    this.userRoles.push({ userId, role });
  }
}
