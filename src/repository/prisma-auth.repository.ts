import { Injectable, type OnModuleDestroy } from '@nestjs/common';
import { PrismaPg } from '@prisma/adapter-pg';
import { auditPrisma } from '@konnectere/bff-kit';
import { PrismaClient, Prisma } from '../generated/prisma/client.js';
import {
  AuthRepository,
  type IdentityInput,
  type LoginEventInput,
  type LoginEventRecord,
  type NewUser,
  type RolesAndPermissions,
  type UserRecord,
} from './auth.repository.js';

const userSelect = {
  id: true,
  email: true,
  username: true,
  displayName: true,
  avatarUrl: true,
  status: true,
  passwordHash: true,
  failedAttempts: true,
  lockedUntil: true,
} satisfies Prisma.UserSelect;

/**
 * Cliente de Prisma con la extensión de auditoría (`auditPrisma`): las escrituras y `$transaction` toman el contexto
 * ambiente (actor, motivo, traza) y lo fijan como `knx.*` para el trigger. Sin la migración de auditoría o sin
 * contexto no cambia nada: el trigger registra `system:<application_name>`.
 */
export function createPrismaClient(databaseUrl: string): PrismaClient {
  return auditPrisma(
    new PrismaClient({ adapter: new PrismaPg({ connectionString: databaseUrl }) }),
  );
}

export const PRISMA_CLIENT = Symbol('PRISMA_CLIENT');

const lower = (value: string | null | undefined): string | null =>
  value ? value.trim().toLowerCase() : null;

@Injectable()
export class PrismaAuthRepository extends AuthRepository implements OnModuleDestroy {
  private readonly prisma: PrismaClient;

  /** Acepta la URL de la base o un cliente compartido (ver `PRISMA_CLIENT`). */
  constructor(source: string | PrismaClient) {
    super();
    this.prisma = typeof source === 'string' ? createPrismaClient(source) : source;
  }

  async onModuleDestroy(): Promise<void> {
    await this.prisma.$disconnect();
  }

  async ping(): Promise<void> {
    await this.prisma.$queryRaw`SELECT 1`;
  }

  findUserById(id: string): Promise<UserRecord | null> {
    return this.prisma.user.findUnique({ where: { id }, select: userSelect });
  }

  findUserByEmail(email: string): Promise<UserRecord | null> {
    return this.prisma.user.findUnique({
      where: { email: lower(email) as string },
      select: userSelect,
    });
  }

  findUserByIdentifier(identifier: string): Promise<UserRecord | null> {
    const value = identifier.trim().toLowerCase();
    return this.prisma.user.findFirst({
      where: { OR: [{ email: value }, { username: value }] },
      select: userSelect,
    });
  }

  async findUserByIdentity(provider: string, subject: string): Promise<UserRecord | null> {
    const identity = await this.prisma.userIdentity.findUnique({
      where: { provider_subject: { provider, subject } },
      select: { user: { select: userSelect } },
    });
    return identity?.user ?? null;
  }

  async createUser(user: NewUser, identity?: IdentityInput): Promise<UserRecord> {
    return this.prisma.user.create({
      data: {
        email: lower(user.email),
        username: lower(user.username),
        displayName: user.displayName ?? null,
        avatarUrl: user.avatarUrl ?? null,
        passwordHash: user.passwordHash ?? null,
        ...(identity
          ? {
              identities: {
                create: {
                  provider: identity.provider,
                  subject: identity.subject,
                  email: lower(identity.email),
                },
              },
            }
          : {}),
      },
      select: userSelect,
    });
  }

  async linkIdentity(userId: string, identity: IdentityInput): Promise<void> {
    await this.prisma.userIdentity.create({
      data: {
        userId,
        provider: identity.provider,
        subject: identity.subject,
        email: lower(identity.email),
      },
    });
  }

  async updateProfile(
    userId: string,
    patch: { email?: string | null; displayName?: string | null; avatarUrl?: string | null },
  ): Promise<void> {
    await this.prisma.user.update({
      where: { id: userId },
      data: {
        ...(patch.email !== undefined ? { email: lower(patch.email) } : {}),
        ...(patch.displayName !== undefined ? { displayName: patch.displayName } : {}),
        ...(patch.avatarUrl !== undefined ? { avatarUrl: patch.avatarUrl } : {}),
      },
    });
  }

  async recordFailedLogin(
    userId: string,
    maxAttempts: number,
    lockUntil: Date,
  ): Promise<{ failedAttempts: number; lockedUntil: Date | null }> {
    return this.prisma.$transaction(async (tx) => {
      const updated = await tx.user.update({
        where: { id: userId },
        data: { failedAttempts: { increment: 1 } },
        select: { failedAttempts: true },
      });
      if (updated.failedAttempts < maxAttempts) {
        return { failedAttempts: updated.failedAttempts, lockedUntil: null };
      }
      await tx.user.update({ where: { id: userId }, data: { lockedUntil: lockUntil } });
      return { failedAttempts: updated.failedAttempts, lockedUntil: lockUntil };
    });
  }

  async resetFailedLogin(userId: string): Promise<void> {
    await this.prisma.user.update({
      where: { id: userId },
      data: { failedAttempts: 0, lockedUntil: null },
    });
  }

  async setPassword(userId: string, passwordHash: string): Promise<void> {
    await this.prisma.user.update({
      where: { id: userId },
      data: { passwordHash, failedAttempts: 0, lockedUntil: null },
    });
  }

  async createResetToken(userId: string, tokenHash: string, expiresAt: Date): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.passwordResetToken.updateMany({
        where: { userId, usedAt: null },
        data: { usedAt: new Date() },
      }),
      this.prisma.passwordResetToken.create({ data: { userId, tokenHash, expiresAt } }),
    ]);
  }

  async consumeResetToken(tokenHash: string, now: Date): Promise<string | null> {
    const token = await this.prisma.passwordResetToken.findUnique({ where: { tokenHash } });
    if (!token) return null;
    const result = await this.prisma.passwordResetToken.updateMany({
      where: { id: token.id, usedAt: null, expiresAt: { gt: now } },
      data: { usedAt: now },
    });
    return result.count === 1 ? token.userId : null;
  }

  async getRolesAndPermissions(userId: string): Promise<RolesAndPermissions> {
    const roles = await this.prisma.userRole.findMany({
      where: { userId },
      select: {
        role: {
          select: {
            name: true,
            permissions: { select: { permission: { select: { name: true } } } },
          },
        },
      },
    });
    const permissions = new Set<string>();
    for (const { role } of roles) {
      for (const link of role.permissions) permissions.add(link.permission.name);
    }
    return { roles: roles.map((r) => r.role.name), permissions: [...permissions] };
  }

  async recordLoginEvent(event: LoginEventInput): Promise<void> {
    await this.prisma.loginEvent.create({
      data: {
        subject: event.subject,
        type: event.type,
        provider: event.provider ?? null,
        method: event.method ?? null,
        ip: event.ip ?? null,
        userAgent: event.userAgent ?? null,
        requestId: event.requestId ?? null,
      },
    });
  }

  async listLoginEvents(
    subject: string,
    limit: number,
    cursor?: string,
  ): Promise<LoginEventRecord[]> {
    return this.prisma.loginEvent.findMany({
      where: { subject, ...(cursor ? { id: { lt: cursor } } : {}) },
      orderBy: { id: 'desc' },
      take: limit,
    });
  }
}
