import { randomUUID } from 'node:crypto';
import { ConflictException, NotFoundException } from '@nestjs/common';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import type { RedisWritable } from '@konnectere/bff-kit';
import type { OidcProviderConfig } from '../../src/config/providers-config.js';
import {
  AdminRepository,
  type AdminPermission,
  type AdminRole,
  type AdminUserDetail,
  type AdminUserSummary,
  type LoginEventFilter,
  type NewAdminUser,
  type UserListFilter,
} from '../../src/admin/admin.repository.js';
import {
  AuthRepository,
  type IdentityInput,
  type LoginEventInput,
  type LoginEventRecord,
  type NewUser,
  type RolesAndPermissions,
  type UserRecord,
} from '../../src/repository/auth.repository.js';
import { verifyAccessToken } from '../../src/providers/access-token.js';
import {
  OidcPortFactory,
  resourceParameters,
  type OidcAuthorization,
  type OidcPort,
  type OidcTokenSet,
} from '../../src/providers/oidc.port.js';

export class FakeRedis implements RedisWritable {
  readonly data = new Map<string, string>();
  async get(key: string) {
    return this.data.get(key) ?? null;
  }
  async set(key: string, value: string, ...args: (string | number)[]) {
    if (args.includes('NX') && this.data.has(key)) return null;
    this.data.set(key, value);
    return 'OK';
  }
  readonly sets = new Map<string, Set<string>>();
  readonly ttls = new Map<string, number>();
  scanCalls = 0;
  /** Claves de sesión (excluye la marca del índice). */
  sessionKeys(): string[] {
    return [...this.data.keys()].filter((k) => k.startsWith('knx:sess:'));
  }
  async sadd(key: string, ...members: string[]) {
    const set = this.sets.get(key) ?? new Set<string>();
    members.forEach((m) => set.add(m));
    this.sets.set(key, set);
    return members.length;
  }
  async smembers(key: string) {
    return [...(this.sets.get(key) ?? [])];
  }
  async expire(key: string, seconds: number) {
    this.ttls.set(key, seconds);
    return 1;
  }
  async del(...keys: string[]) {
    keys.forEach((k) => {
      this.data.delete(k);
      this.sets.delete(k);
    });
    return keys.length;
  }
  async ping() {
    return 'PONG';
  }
  async scan(_cursor: string, ..._args: (string | number)[]): Promise<[string, string[]]> {
    this.scanCalls += 1;
    return ['0', [...this.data.keys()].filter((k) => k.startsWith('knx:sess:'))];
  }
}

/** JWT sin firma (sólo para tests; el BFF decodifica sin verificar el access token). */
export function fakeJwt(payload: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${enc({ alg: 'none' })}.${enc(payload)}.sig`;
}

type SigningKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
interface TestKeys {
  privateKey: SigningKey;
  jwks: { keys: JWK[] };
}
let testKeys: Promise<TestKeys> | undefined;

/** Par de claves ES256 de los tests (el "JWKS del issuer" del IdP falso). */
export function testSigningKeys(): Promise<TestKeys> {
  testKeys ??= (async () => {
    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const jwk: JWK = { ...(await exportJWK(publicKey)), kid: 'test-key', alg: 'ES256', use: 'sig' };
    return { privateKey, jwks: { keys: [jwk] } };
  })();
  return testKeys;
}

/** Access token JWT firmado (`typ: at+jwt`) como el de guardian. `exp` default: +5 min. */
export async function signedAccessToken(
  payload: Record<string, unknown>,
  options: { issuer: string; audience: string | string[]; expiresAt?: number; key?: SigningKey },
): Promise<string> {
  const key = options.key ?? (await testSigningKeys()).privateKey;
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'ES256', kid: 'test-key', typ: 'at+jwt' })
    .setIssuer(options.issuer)
    .setAudience(options.audience)
    .setIssuedAt()
    .setExpirationTime(options.expiresAt ?? Math.floor(Date.now() / 1000) + 300)
    .sign(key);
}

export interface FakePortState {
  tokens: OidcTokenSet;
  refreshTokens?: OidcTokenSet;
  refreshError?: Error;
  exchangeError?: Error;
  endSession: boolean;
  clientCredentialsCalls: number;
  refreshCalls: number;
  verifyCalls: number;
  /** Tokens revocados (RFC 7009); `revocation: false` simula un IdP sin `revocation_endpoint`. */
  revoked: { token: string; hint: string }[];
  revocation: boolean;
  revokeError?: Error;
  lastCheck?: { codeVerifier: string; state: string; nonce: string; maxAge?: number };
}

export class FakeOidcPort implements OidcPort {
  readonly state: FakePortState;
  constructor(
    readonly cfg: OidcProviderConfig,
    tokens: OidcTokenSet,
  ) {
    this.state = {
      tokens,
      endSession: true,
      clientCredentialsCalls: 0,
      refreshCalls: 0,
      verifyCalls: 0,
      revoked: [],
      revocation: true,
    };
  }
  async createAuthorization(params?: {
    resource?: readonly string[];
    acrValues?: string;
    maxAge?: number;
  }): Promise<OidcAuthorization> {
    const state = 'state-' + randomUUID();
    const url = new URL(
      `${this.cfg.issuer}/authorize?client_id=${this.cfg.clientId}&state=${state}`,
    );
    for (const [key, value] of resourceParameters(params?.resource)) {
      url.searchParams.append(key, value);
    }
    if (params?.acrValues) url.searchParams.set('acr_values', params.acrValues);
    if (params?.maxAge !== undefined) url.searchParams.set('max_age', String(params.maxAge));
    return {
      url,
      state,
      nonce: 'nonce-' + randomUUID(),
      codeVerifier: 'verifier-' + randomUUID(),
    };
  }
  async exchange(
    _url: URL,
    checks: { codeVerifier: string; state: string; nonce: string; maxAge?: number },
  ) {
    this.state.lastCheck = checks;
    if (this.state.exchangeError) throw this.state.exchangeError;
    return this.state.tokens;
  }
  async refresh(_token: string) {
    this.state.refreshCalls += 1;
    if (this.state.refreshError) throw this.state.refreshError;
    return this.state.refreshTokens ?? this.state.tokens;
  }
  /** Verificación real (jose) contra el JWKS de `testSigningKeys()`, con el issuer y la audiencia configurados. */
  async verifyAccessToken(token: string) {
    this.state.verifyCalls += 1;
    const { jwks } = await testSigningKeys();
    return verifyAccessToken(token, createLocalJWKSet(jwks), {
      issuer: this.cfg.issuer,
      audience: this.cfg.accessTokenAudience ?? [],
    });
  }
  async clientCredentials() {
    this.state.clientCredentialsCalls += 1;
    return { accessToken: 'm2m-token', expiresIn: 300 };
  }
  async revoke(token: string, hint: 'refresh_token' | 'access_token') {
    if (this.state.revokeError) throw this.state.revokeError;
    if (!this.state.revocation) return false;
    this.state.revoked.push({ token, hint });
    return true;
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

/** Repositorio administrativo en memoria sobre los usuarios del `InMemoryAuthRepository`. */
export class InMemoryAdminRepository extends AdminRepository {
  readonly roles = new Map<string, { id: string; name: string; description: string | null }>();
  readonly permissions = new Map<string, AdminPermission>();
  readonly rolePerms = new Set<string>(); // `${roleId}|${permissionId}`
  readonly userRoleLinks = new Set<string>(); // `${userId}|${roleId}`
  private seq = 0;

  constructor(private readonly auth: InMemoryAuthRepository) {
    super();
  }

  private id(): string {
    this.seq += 1;
    return `00000000-0000-7000-8000-${String(this.seq).padStart(12, '0')}`;
  }

  private user(id: string) {
    const user = this.auth.users.get(id);
    if (!user) throw new NotFoundException('Usuario no encontrado');
    return user;
  }

  private summary(id: string): AdminUserSummary {
    const u = this.user(id);
    return {
      id: u.id,
      email: u.email,
      username: u.username,
      displayName: u.displayName,
      status: u.status,
      lockedUntil: u.lockedUntil,
      createdAt: new Date(0),
      providers: [
        ...new Set(this.auth.identities.filter((i) => i.userId === id).map((i) => i.provider)),
      ],
      roles: [...this.userRoleLinks]
        .filter((l) => l.startsWith(`${id}|`))
        .map((l) => this.roles.get(l.split('|')[1] as string) as { id: string; name: string })
        .map((r) => ({ id: r.id, name: r.name })),
    };
  }

  async listUsers(f: UserListFilter) {
    const q = f.q?.toLowerCase();
    return [...this.auth.users.values()]
      .filter((u) => !f.status || u.status === f.status)
      .filter(
        (u) => !q || [u.email, u.username, u.displayName].some((v) => v?.toLowerCase().includes(q)),
      )
      .map((u) => u.id)
      .sort()
      .reverse()
      .filter((id) => !f.cursor || id < f.cursor)
      .slice(0, f.limit)
      .map((id) => this.summary(id));
  }

  async getUser(id: string): Promise<AdminUserDetail> {
    const u = this.user(id);
    const sum = this.summary(id);
    const permissions = sum.roles.flatMap((r) =>
      [...this.rolePerms]
        .filter((l) => l.startsWith(`${r.id}|`))
        .map((l) => this.permissions.get(l.split('|')[1] as string)?.name as string),
    );
    return {
      ...sum,
      avatarUrl: u.avatarUrl,
      failedAttempts: u.failedAttempts,
      hasPassword: u.passwordHash !== null,
      updatedAt: new Date(0),
      identities: this.auth.identities
        .filter((i) => i.userId === id)
        .map((i, n) => ({
          id: `00000000-0000-4000-8000-${String(n + 1).padStart(12, '0')}`,
          provider: i.provider,
          subject: i.subject,
          email: i.email ?? null,
          createdAt: new Date(0),
        })),
      permissions: [...new Set(permissions)].sort(),
    };
  }

  async createUser(user: NewAdminUser) {
    for (const roleId of user.roleIds) {
      if (![...this.roles.values()].some((r) => r.id === roleId)) {
        throw new NotFoundException('Rol no encontrado');
      }
    }
    const created = await this.auth.createUser({
      email: user.email ?? null,
      username: user.username ?? null,
      displayName: user.displayName ?? null,
      passwordHash: user.passwordHash,
    });
    user.roleIds.forEach((r) => this.userRoleLinks.add(`${created.id}|${r}`));
    return this.getUser(created.id);
  }

  async updateUser(
    id: string,
    patch: { email?: string | null; username?: string | null; displayName?: string | null },
  ) {
    Object.assign(this.user(id), patch);
  }
  async setUserStatus(id: string, status: 'ACTIVE' | 'DISABLED') {
    this.user(id).status = status;
  }
  async unlockUser(id: string) {
    Object.assign(this.user(id), { failedAttempts: 0, lockedUntil: null });
  }
  async deleteIdentity(userId: string, identityId: string) {
    const index = Number(identityId.slice(-12)) - 1;
    const mine = this.auth.identities.filter((i) => i.userId === userId);
    const target = mine[index];
    if (!target) throw new NotFoundException('Identidad no encontrada');
    this.auth.identities.splice(this.auth.identities.indexOf(target), 1);
  }
  async addUserRole(userId: string, roleId: string) {
    this.user(userId);
    if (![...this.roles.values()].some((r) => r.id === roleId)) throw new NotFoundException('Rol');
    this.userRoleLinks.add(`${userId}|${roleId}`);
  }
  async removeUserRole(userId: string, roleId: string) {
    this.userRoleLinks.delete(`${userId}|${roleId}`);
  }

  private role(id: string): AdminRole {
    const r = this.roles.get(id);
    if (!r) throw new NotFoundException('Rol no encontrado');
    return {
      ...r,
      createdAt: new Date(0),
      userCount: [...this.userRoleLinks].filter((l) => l.endsWith(`|${id}`)).length,
      permissions: [...this.rolePerms]
        .filter((l) => l.startsWith(`${id}|`))
        .map((l) => this.permissions.get(l.split('|')[1] as string) as AdminPermission),
    };
  }
  async listRoles() {
    return [...this.roles.keys()].map((id) => this.role(id));
  }
  async getRole(id: string) {
    return this.role(id);
  }
  async createRole(data: {
    name: string;
    description?: string | undefined;
    permissionIds: string[];
  }) {
    if ([...this.roles.values()].some((r) => r.name === data.name))
      throw new ConflictException('dup');
    const id = this.id();
    this.roles.set(id, { id, name: data.name, description: data.description ?? null });
    data.permissionIds.forEach((p) => this.rolePerms.add(`${id}|${p}`));
    return this.role(id);
  }
  async updateRole(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ) {
    const r = this.roles.get(id);
    if (!r) throw new NotFoundException('Rol no encontrado');
    if (patch.name !== undefined) r.name = patch.name;
    if (patch.description !== undefined) r.description = patch.description;
    return this.role(id);
  }
  async deleteRole(id: string) {
    if (!this.roles.delete(id)) throw new NotFoundException('Rol no encontrado');
  }
  async setRolePermissions(roleId: string, permissionIds: string[]) {
    this.role(roleId);
    [...this.rolePerms]
      .filter((l) => l.startsWith(`${roleId}|`))
      .forEach((l) => this.rolePerms.delete(l));
    permissionIds.forEach((p) => this.rolePerms.add(`${roleId}|${p}`));
    return this.role(roleId);
  }
  async addRolePermission(roleId: string, permissionId: string) {
    this.role(roleId);
    this.rolePerms.add(`${roleId}|${permissionId}`);
  }
  async removeRolePermission(roleId: string, permissionId: string) {
    this.rolePerms.delete(`${roleId}|${permissionId}`);
  }

  async listPermissions() {
    return [...this.permissions.values()];
  }
  async createPermission(data: { name: string; description?: string | undefined }) {
    if ([...this.permissions.values()].some((p) => p.name === data.name))
      throw new ConflictException('dup');
    const permission = {
      id: this.id(),
      name: data.name,
      description: data.description ?? null,
      createdAt: new Date(0),
    };
    this.permissions.set(permission.id, permission);
    return permission;
  }
  async updatePermission(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ) {
    const p = this.permissions.get(id);
    if (!p) throw new NotFoundException('Permiso no encontrado');
    if (patch.name !== undefined) p.name = patch.name;
    if (patch.description !== undefined) p.description = patch.description;
    return p;
  }
  async deletePermission(id: string) {
    if (!this.permissions.delete(id)) throw new NotFoundException('Permiso no encontrado');
  }
  async listLoginEvents(f: LoginEventFilter) {
    return this.auth.events
      .filter((e) => (!f.subject || e.subject === f.subject) && (!f.type || e.type === f.type))
      .filter((e) => !f.cursor || e.id < f.cursor)
      .sort((a, b) => b.seq - a.seq)
      .slice(0, f.limit);
  }
}
