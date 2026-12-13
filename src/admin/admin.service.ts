import { randomBytes } from 'node:crypto';
import {
  ConflictException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { SecurityAudit } from '../audit/security-audit.service.js';
import { hashResetToken, Notifier } from '../providers/local.provider.js';
import { PasswordService } from '../providers/local.provider.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import { AuthRepository } from '../repository/auth.repository.js';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';
import { Inject } from '@nestjs/common';
import { AdminRepository, type AdminUserDetail } from './admin.repository.js';
import { SessionRevoker } from './session-revoker.js';

export interface CreateUserInput {
  email?: string | undefined;
  username?: string | undefined;
  displayName?: string | undefined;
  password?: string | undefined;
  invite: boolean;
  roleIds: string[];
  provider?: string | undefined;
}

export interface UserCreated {
  user: AdminUserDetail;
  invitation: { sent: boolean; expiresAt: string } | null;
}

/** Orquesta operaciones de la API interna que combinan repositorio, proveedor local, notificador y sesiones. */
@Injectable()
export class AdminService {
  constructor(
    private readonly admin: AdminRepository,
    private readonly repo: AuthRepository,
    private readonly registry: ProviderRegistry,
    private readonly passwords: PasswordService,
    private readonly notifier: Notifier,
    private readonly sessions: SessionRevoker,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly audit: SecurityAudit,
  ) {}

  async createUser(input: CreateUserInput): Promise<UserCreated> {
    const provider = this.registry.local(input.provider);
    if (input.email && (await this.repo.findUserByEmail(input.email))) {
      throw new ConflictException('Ya existe un usuario con ese email');
    }
    if (input.username && (await this.repo.findUserByIdentifier(input.username))) {
      throw new ConflictException('Ya existe un usuario con ese username');
    }
    let password = input.password;
    if (password) {
      const problems = await this.passwords.check(password, provider.config, [
        input.username ?? '',
        input.email?.split('@')[0] ?? '',
      ]);
      if (problems.length > 0) {
        throw new UnprocessableEntityException(`Contraseña inválida: ${problems.join('; ')}`);
      }
    } else {
      // Invitación: contraseña aleatoria inutilizable; el usuario define la suya con el enlace.
      password = randomBytes(48).toString('base64url');
    }
    const user = await this.admin.createUser({
      email: input.email,
      username: input.username,
      displayName: input.displayName,
      passwordHash: await this.passwords.hash(password),
      roleIds: input.roleIds,
    });
    const invitation = input.invite
      ? await this.sendResetLink(user.id, user.email, provider.config.resetTokenTtlMinutes)
      : null;
    return { user, invitation };
  }

  /** Genera un token de un solo uso y lo entrega por el `Notifier`. */
  async forceReset(
    userId: string,
    revokeSessions: boolean,
    providerId?: string,
  ): Promise<{ expiresAt: string; sessionsRevoked: number | null }> {
    const provider = this.registry.local(providerId);
    const user = await this.repo.findUserById(userId);
    if (!user) throw new NotFoundException('Usuario no encontrado');
    if (!user.email) throw new UnprocessableEntityException('El usuario no tiene email');
    if (user.status !== 'ACTIVE') throw new ConflictException('El usuario está deshabilitado');
    const { expiresAt } = await this.sendResetLink(
      user.id,
      user.email,
      provider.config.resetTokenTtlMinutes,
    );
    this.audit.emit({
      code: 'PASSWORD_RESET_REQUESTED',
      outcome: 'success',
      resource: `user:${user.id}`,
      detail: { provider: provider.config.id, via: 'admin' },
    });
    return {
      expiresAt,
      sessionsRevoked: revokeSessions ? await this.tryRevoke(user.id, 'forced_reset') : null,
    };
  }

  /** Deshabilita y corta las sesiones vivas si la estrategia lo permite. */
  async disable(userId: string): Promise<{ sessionsRevoked: number | null }> {
    await this.admin.setUserStatus(userId, 'DISABLED');
    return { sessionsRevoked: await this.tryRevoke(userId, 'user_disabled') };
  }

  async enable(userId: string): Promise<void> {
    await this.admin.setUserStatus(userId, 'ACTIVE');
  }

  async unlock(userId: string): Promise<void> {
    await this.admin.unlockUser(userId);
  }

  async revokeSessions(userId: string): Promise<{ revoked: number }> {
    await this.admin.getUser(userId);
    const revoked = await this.sessions.revokeUser(userId);
    this.emitRevoked(userId, revoked, 'admin');
    return { revoked };
  }

  async addRole(userId: string, roleId: string): Promise<void> {
    await this.admin.addUserRole(userId, roleId);
    await this.emitRole('ROLE_ASSIGNED', userId, roleId);
  }

  async removeRole(userId: string, roleId: string): Promise<void> {
    await this.admin.removeUserRole(userId, roleId);
    await this.emitRole('ROLE_REVOKED', userId, roleId);
  }

  async unlinkIdentity(userId: string, identityId: string): Promise<void> {
    const detail = await this.admin.getUser(userId).catch(() => null);
    const provider = detail?.identities.find((identity) => identity.id === identityId)?.provider;
    await this.admin.deleteIdentity(userId, identityId);
    this.audit.emit({
      code: 'IDENTITY_UNLINKED',
      outcome: 'success',
      resource: `user:${userId}`,
      detail: { provider: provider ?? 'unknown' },
    });
  }

  private async tryRevoke(userId: string, reason: string): Promise<number | null> {
    if (!this.sessions.supported) return null;
    const revoked = await this.sessions.revokeUser(userId);
    this.emitRevoked(userId, revoked, reason);
    return revoked;
  }

  private emitRevoked(userId: string, revoked: number, reason: string): void {
    this.audit.emit({
      code: 'SESSION_REVOKED',
      outcome: 'success',
      resource: `user:${userId}`,
      detail: { reason, count: revoked },
    });
  }

  /** El rol se resuelve por nombre para el texto del evento; si no se puede leer se usa su id. */
  private async emitRole(code: 'ROLE_ASSIGNED' | 'ROLE_REVOKED', userId: string, roleId: string) {
    const role = await this.admin.getRole(roleId).catch(() => null);
    this.audit.emit({
      code,
      outcome: 'success',
      resource: `user:${userId}`,
      detail: { role: role?.name ?? roleId },
    });
  }

  private async sendResetLink(
    userId: string,
    email: string | null,
    ttlMinutes: number,
  ): Promise<{ sent: boolean; expiresAt: string }> {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + ttlMinutes * 60_000);
    await this.repo.createResetToken(userId, hashResetToken(token), expiresAt);
    let sent = false;
    if (email) {
      const result = await this.notifier.sendPasswordReset({
        to: email,
        link: this.config.passwordResetUrlTemplate.replace('{token}', encodeURIComponent(token)),
        expiresAt,
        userId,
      });
      sent = result.delivered;
    }
    return { sent, expiresAt: expiresAt.toISOString() };
  }
}
