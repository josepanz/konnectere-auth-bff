import { randomBytes } from 'node:crypto';
import {
  ConflictException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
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
    return {
      expiresAt,
      sessionsRevoked: revokeSessions ? await this.tryRevoke(user.id) : null,
    };
  }

  /** Deshabilita y corta las sesiones vivas si la estrategia lo permite. */
  async disable(userId: string): Promise<{ sessionsRevoked: number | null }> {
    await this.admin.setUserStatus(userId, 'DISABLED');
    return { sessionsRevoked: await this.tryRevoke(userId) };
  }

  async enable(userId: string): Promise<void> {
    await this.admin.setUserStatus(userId, 'ACTIVE');
  }

  async unlock(userId: string): Promise<void> {
    await this.admin.unlockUser(userId);
  }

  async revokeSessions(userId: string): Promise<{ revoked: number }> {
    await this.admin.getUser(userId);
    return { revoked: await this.sessions.revokeUser(userId) };
  }

  private async tryRevoke(userId: string): Promise<number | null> {
    return this.sessions.supported ? this.sessions.revokeUser(userId) : null;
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
