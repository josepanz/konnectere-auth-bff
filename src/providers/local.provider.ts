import { createHash, randomBytes } from 'node:crypto';
import {
  ForbiddenException,
  Injectable,
  Logger,
  UnauthorizedException,
  UnprocessableEntityException,
} from '@nestjs/common';
import argon2 from 'argon2';
import type { LocalProviderConfig } from '../config/providers-config.js';
import { AuthRepository, type UserRecord } from '../repository/auth.repository.js';
import type { AuthProvider, PublicProvider } from './provider.types.js';

/** Envío de notificaciones (reset de contraseña). Sin proveedor de mail atado: se inyecta la implementación. */
export interface PasswordResetNotice {
  to: string;
  link: string;
  expiresAt: Date;
  userId: string;
}

/** `delivered` es verdadero sólo si el mensaje salió de verdad (no simulado ni rechazado). Nunca lanza. */
export interface NotifyResult {
  delivered: boolean;
}

export abstract class Notifier {
  abstract sendPasswordReset(params: PasswordResetNotice): Promise<NotifyResult>;
}

/** Implementación por defecto: registra el evento; el enlace sólo se imprime fuera de producción. */
@Injectable()
export class LogNotifier extends Notifier {
  private readonly logger = new Logger('Notifier');

  constructor(private readonly printLinks: boolean) {
    super();
  }

  async sendPasswordReset(params: PasswordResetNotice): Promise<NotifyResult> {
    if (this.printLinks) {
      this.logger.warn(`[DEV] reset de contraseña para ${params.to}: ${params.link}`);
    } else {
      this.logger.warn(
        `Reset solicitado para el usuario ${params.userId} pero no hay Notifier configurado: no se envió nada`,
      );
    }
    return Promise.resolve({ delivered: false });
  }
}

/** 401 genérico; `userId` (si el usuario existe) sólo se usa para auditar, nunca se expone. */
export class InvalidCredentialsError extends UnauthorizedException {
  /** `just-locked`: este intento agotó los reintentos; `while-locked`: el intento llegó con la cuenta ya bloqueada. */
  constructor(
    readonly userId?: string,
    readonly lock?: 'just-locked' | 'while-locked',
  ) {
    super('Credenciales inválidas');
  }
}

export class PasswordService {
  constructor(
    private readonly options: { memoryKiB: number; timeCost: number },
    /** Piso global de largo mínimo (`security.passwordMinLength` de admin-bff); gana el mayor. */
    private readonly minLengthFloor?: () => Promise<number | undefined>,
  ) {}

  /** Como `violations`, aplicando el piso global de largo mínimo si hay. */
  async check(
    password: string,
    config: LocalProviderConfig,
    hints: string[] = [],
  ): Promise<string[]> {
    const floor = (await this.minLengthFloor?.()) ?? 0;
    const effective = { ...config, passwordMinLength: Math.max(config.passwordMinLength, floor) };
    return this.violations(password, effective, hints);
  }

  hash(password: string): Promise<string> {
    return argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: this.options.memoryKiB,
      timeCost: this.options.timeCost,
      parallelism: 1,
    });
  }

  async verify(hash: string, password: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, password);
    } catch {
      return false;
    }
  }

  private dummy?: Promise<string>;

  /** Gasta el mismo tiempo que una verificación real (evita enumerar usuarios por timing). */
  async verifyDummy(password: string): Promise<void> {
    this.dummy ??= this.hash('dummy-password-for-timing');
    await this.verify(await this.dummy, password);
  }

  /** Devuelve las violaciones de la política (vacío = válida). */
  violations(password: string, config: LocalProviderConfig, hints: string[] = []): string[] {
    const out: string[] = [];
    if (password.length < config.passwordMinLength) {
      out.push(`mínimo ${config.passwordMinLength} caracteres`);
    }
    if (password.length > 128) out.push('máximo 128 caracteres');
    if (!/[a-z]/.test(password) || !/[A-Z]/.test(password))
      out.push('debe mezclar mayúsculas y minúsculas');
    if (!/\d/.test(password)) out.push('debe incluir un dígito');
    if (!/[^A-Za-z0-9]/.test(password)) out.push('debe incluir un símbolo');
    const lowered = password.toLowerCase();
    if (hints.some((hint) => hint.length >= 3 && lowered.includes(hint.toLowerCase()))) {
      out.push('no debe contener su usuario o email');
    }
    return out;
  }
}

export const hashResetToken = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

/** Proveedor de usuarios propios en Postgres: argon2id, política, lockout y reset por token de un uso. */
export class LocalProvider implements AuthProvider<LocalProviderConfig> {
  constructor(
    readonly config: LocalProviderConfig,
    private readonly repo: AuthRepository,
    private readonly passwords: PasswordService,
    private readonly notifier: Notifier,
    private readonly resetUrlTemplate: string,
  ) {}

  info(): PublicProvider {
    return {
      id: this.config.id,
      type: 'local',
      displayName: this.config.displayName,
      icon: this.config.icon,
      flow: 'credentials',
    };
  }

  /** Verifica credenciales. Cualquier fallo devuelve el mismo 401 genérico (sin enumeración). */
  async authenticate(
    identifier: string,
    password: string,
    now: Date = new Date(),
  ): Promise<UserRecord> {
    const user = await this.repo.findUserByIdentifier(identifier);
    if (!user?.passwordHash) {
      await this.passwords.verifyDummy(password);
      throw new InvalidCredentialsError(user?.id);
    }
    if (user.lockedUntil && user.lockedUntil > now) {
      await this.passwords.verifyDummy(password);
      throw new InvalidCredentialsError(user.id, 'while-locked');
    }
    const ok = await this.passwords.verify(user.passwordHash, password);
    if (!ok) {
      const state = await this.repo.recordFailedLogin(
        user.id,
        this.config.maxFailedAttempts,
        new Date(now.getTime() + this.config.lockoutMinutes * 60_000),
      );
      throw new InvalidCredentialsError(user.id, state.lockedUntil ? 'just-locked' : undefined);
    }
    if (user.status !== 'ACTIVE') throw new ForbiddenException('Usuario deshabilitado');
    if (user.failedAttempts > 0 || user.lockedUntil) await this.repo.resetFailedLogin(user.id);
    return user;
  }

  /** Genera un token de un solo uso y lo entrega por el `Notifier`. No revela si el usuario existe. */
  async requestPasswordReset(identifier: string, now: Date = new Date()): Promise<string | null> {
    const user = await this.repo.findUserByIdentifier(identifier);
    if (!user?.email || user.status !== 'ACTIVE' || !user.passwordHash) return null;
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(now.getTime() + this.config.resetTokenTtlMinutes * 60_000);
    await this.repo.createResetToken(user.id, hashResetToken(token), expiresAt);
    await this.notifier.sendPasswordReset({
      to: user.email,
      link: this.resetUrlTemplate.replace('{token}', encodeURIComponent(token)),
      expiresAt,
      userId: user.id,
    });
    return user.id;
  }

  /** Aplica la nueva contraseña con un token válido; devuelve el userId. */
  async resetPassword(token: string, newPassword: string, now: Date = new Date()): Promise<string> {
    const tokenHash = hashResetToken(token);
    // Se valida la política antes de gastar el token.
    const problems = await this.passwords.check(newPassword, this.config);
    if (problems.length > 0)
      throw new UnprocessableEntityException(`Contraseña inválida: ${problems.join('; ')}`);
    const userId = await this.repo.consumeResetToken(tokenHash, now);
    if (!userId) throw new UnauthorizedException('Token inválido o expirado');
    await this.repo.setPassword(userId, await this.passwords.hash(newPassword));
    return userId;
  }

  async createUserWithPassword(params: {
    email?: string;
    username?: string;
    displayName?: string;
    password: string;
  }): Promise<UserRecord> {
    const problems = await this.passwords.check(params.password, this.config, [
      params.username ?? '',
      params.email?.split('@')[0] ?? '',
    ]);
    if (problems.length > 0)
      throw new UnprocessableEntityException(`Contraseña inválida: ${problems.join('; ')}`);
    return this.repo.createUser({
      ...(params.email ? { email: params.email } : {}),
      ...(params.username ? { username: params.username } : {}),
      ...(params.displayName ? { displayName: params.displayName } : {}),
      passwordHash: await this.passwords.hash(params.password),
    });
  }
}
