import {
  ConflictException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import type { LoginEventRecord, UserStatus } from '../repository/auth.repository.js';
import {
  AdminRepository,
  type AdminPermission,
  type AdminRole,
  type AdminUserDetail,
  type AdminUserSummary,
  type LoginEventFilter,
  type NewAdminUser,
  type UserListFilter,
} from './admin.repository.js';

const lower = (value: string | null | undefined): string | null =>
  value ? value.trim().toLowerCase() : null;

const summarySelect = {
  id: true,
  email: true,
  username: true,
  displayName: true,
  status: true,
  lockedUntil: true,
  createdAt: true,
  identities: { select: { provider: true } },
  roles: { select: { role: { select: { id: true, name: true } } } },
} satisfies Prisma.UserSelect;

const detailSelect = {
  ...summarySelect,
  avatarUrl: true,
  failedAttempts: true,
  passwordHash: true,
  updatedAt: true,
  identities: {
    select: { id: true, provider: true, subject: true, email: true, createdAt: true },
    orderBy: { createdAt: 'asc' },
  },
  roles: {
    select: {
      role: {
        select: {
          id: true,
          name: true,
          permissions: { select: { permission: { select: { name: true } } } },
        },
      },
    },
  },
} satisfies Prisma.UserSelect;

type SummaryRow = Prisma.UserGetPayload<{ select: typeof summarySelect }>;
type DetailRow = Prisma.UserGetPayload<{ select: typeof detailSelect }>;

const roleInclude = {
  permissions: { select: { permission: true }, orderBy: { permission: { name: 'asc' } } },
  _count: { select: { users: true } },
} satisfies Prisma.RoleInclude;

type RoleRow = Prisma.RoleGetPayload<{ include: typeof roleInclude }>;

function toSummary(row: SummaryRow): AdminUserSummary {
  return {
    id: row.id,
    email: row.email,
    username: row.username,
    displayName: row.displayName,
    status: row.status,
    lockedUntil: row.lockedUntil,
    createdAt: row.createdAt,
    providers: [...new Set(row.identities.map((i) => i.provider))],
    roles: row.roles.map((r) => r.role),
  };
}

function toDetail(row: DetailRow): AdminUserDetail {
  const permissions = new Set<string>();
  for (const { role } of row.roles) {
    for (const link of role.permissions) permissions.add(link.permission.name);
  }
  return {
    ...toSummary({ ...row, roles: row.roles.map((r) => ({ role: r.role })) }),
    providers: [...new Set(row.identities.map((i) => i.provider))],
    roles: row.roles.map((r) => ({ id: r.role.id, name: r.role.name })),
    avatarUrl: row.avatarUrl,
    failedAttempts: row.failedAttempts,
    hasPassword: row.passwordHash !== null,
    updatedAt: row.updatedAt,
    identities: row.identities,
    permissions: [...permissions].sort(),
  };
}

function toRole(row: RoleRow): AdminRole {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    createdAt: row.createdAt,
    userCount: row._count.users,
    permissions: row.permissions.map((p) => p.permission),
  };
}

/** Traduce errores de Prisma a excepciones HTTP. */
async function mapped<T>(what: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError) {
      if (error.code === 'P2002') throw new ConflictException(`${what}: valor duplicado`);
      if (error.code === 'P2025') throw new NotFoundException(`${what} no encontrado`);
      if (error.code === 'P2003') {
        throw new UnprocessableEntityException(`${what}: referencia inexistente`);
      }
    }
    throw error;
  }
}

@Injectable()
export class PrismaAdminRepository extends AdminRepository {
  constructor(private readonly prisma: PrismaClient) {
    super();
  }

  async listUsers(filter: UserListFilter): Promise<AdminUserSummary[]> {
    const q = filter.q?.trim();
    const rows = await this.prisma.user.findMany({
      where: {
        ...(filter.status ? { status: filter.status } : {}),
        ...(filter.cursor ? { id: { lt: filter.cursor } } : {}),
        ...(q
          ? {
              OR: [
                { email: { contains: q, mode: 'insensitive' } },
                { username: { contains: q, mode: 'insensitive' } },
                { displayName: { contains: q, mode: 'insensitive' } },
              ],
            }
          : {}),
      },
      orderBy: { id: 'desc' },
      take: filter.limit,
      select: summarySelect,
    });
    return rows.map(toSummary);
  }

  async getUser(id: string): Promise<AdminUserDetail> {
    const row = await this.prisma.user.findUnique({ where: { id }, select: detailSelect });
    if (!row) throw new NotFoundException('Usuario no encontrado');
    return toDetail(row);
  }

  async createUser(user: NewAdminUser): Promise<AdminUserDetail> {
    const created = await mapped('Usuario', () =>
      this.prisma.user.create({
        data: {
          email: lower(user.email),
          username: lower(user.username),
          displayName: user.displayName ?? null,
          passwordHash: user.passwordHash,
          roles: { create: user.roleIds.map((roleId) => ({ roleId })) },
        },
        select: { id: true },
      }),
    );
    return this.getUser(created.id);
  }

  async updateUser(
    id: string,
    patch: { email?: string | null; username?: string | null; displayName?: string | null },
  ): Promise<void> {
    await mapped('Usuario', () =>
      this.prisma.user.update({
        where: { id },
        data: {
          ...(patch.email !== undefined ? { email: lower(patch.email) } : {}),
          ...(patch.username !== undefined ? { username: lower(patch.username) } : {}),
          ...(patch.displayName !== undefined ? { displayName: patch.displayName } : {}),
        },
      }),
    );
  }

  async setUserStatus(id: string, status: UserStatus): Promise<void> {
    await mapped('Usuario', () => this.prisma.user.update({ where: { id }, data: { status } }));
  }

  async unlockUser(id: string): Promise<void> {
    await mapped('Usuario', () =>
      this.prisma.user.update({ where: { id }, data: { failedAttempts: 0, lockedUntil: null } }),
    );
  }

  async deleteIdentity(userId: string, identityId: string): Promise<void> {
    const result = await this.prisma.userIdentity.deleteMany({ where: { id: identityId, userId } });
    if (result.count === 0) throw new NotFoundException('Identidad no encontrada');
  }

  async addUserRole(userId: string, roleId: string): Promise<void> {
    await mapped('Asignación', () =>
      this.prisma.userRole.upsert({
        where: { userId_roleId: { userId, roleId } },
        create: { userId, roleId },
        update: {},
      }),
    );
  }

  async removeUserRole(userId: string, roleId: string): Promise<void> {
    await this.prisma.userRole.deleteMany({ where: { userId, roleId } });
  }

  async listRoles(): Promise<AdminRole[]> {
    const rows = await this.prisma.role.findMany({
      orderBy: { name: 'asc' },
      include: roleInclude,
    });
    return rows.map(toRole);
  }

  async getRole(id: string): Promise<AdminRole> {
    const row = await this.prisma.role.findUnique({ where: { id }, include: roleInclude });
    if (!row) throw new NotFoundException('Rol no encontrado');
    return toRole(row);
  }

  async createRole(data: {
    name: string;
    description?: string | undefined;
    permissionIds: string[];
  }): Promise<AdminRole> {
    const row = await mapped('Rol', () =>
      this.prisma.role.create({
        data: {
          name: data.name,
          description: data.description ?? null,
          permissions: { create: data.permissionIds.map((permissionId) => ({ permissionId })) },
        },
        include: roleInclude,
      }),
    );
    return toRole(row);
  }

  async updateRole(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ): Promise<AdminRole> {
    const row = await mapped('Rol', () =>
      this.prisma.role.update({
        where: { id },
        data: {
          ...(patch.name !== undefined ? { name: patch.name } : {}),
          ...(patch.description !== undefined ? { description: patch.description } : {}),
        },
        include: roleInclude,
      }),
    );
    return toRole(row);
  }

  async deleteRole(id: string): Promise<void> {
    await mapped('Rol', () => this.prisma.role.delete({ where: { id } }));
  }

  async setRolePermissions(roleId: string, permissionIds: string[]): Promise<AdminRole> {
    await mapped('Rol', () =>
      this.prisma.$transaction([
        this.prisma.rolePermission.deleteMany({ where: { roleId } }),
        this.prisma.rolePermission.createMany({
          data: permissionIds.map((permissionId) => ({ roleId, permissionId })),
        }),
      ]),
    );
    return this.getRole(roleId);
  }

  async addRolePermission(roleId: string, permissionId: string): Promise<void> {
    await mapped('Asignación', () =>
      this.prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId, permissionId } },
        create: { roleId, permissionId },
        update: {},
      }),
    );
  }

  async removeRolePermission(roleId: string, permissionId: string): Promise<void> {
    await this.prisma.rolePermission.deleteMany({ where: { roleId, permissionId } });
  }

  listPermissions(): Promise<AdminPermission[]> {
    return this.prisma.permission.findMany({ orderBy: { name: 'asc' } });
  }

  createPermission(data: { name: string; description?: string | undefined }) {
    return mapped('Permiso', () =>
      this.prisma.permission.create({
        data: { name: data.name, description: data.description ?? null },
      }),
    );
  }

  updatePermission(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ) {
    return mapped('Permiso', () =>
      this.prisma.permission.update({
        where: { id },
        data: {
          ...(patch.name !== undefined ? { name: patch.name } : {}),
          ...(patch.description !== undefined ? { description: patch.description } : {}),
        },
      }),
    );
  }

  async deletePermission(id: string): Promise<void> {
    await mapped('Permiso', () => this.prisma.permission.delete({ where: { id } }));
  }

  async listLoginEvents(filter: LoginEventFilter): Promise<LoginEventRecord[]> {
    return this.prisma.loginEvent.findMany({
      where: {
        ...(filter.subject ? { subject: filter.subject } : {}),
        ...(filter.type ? { type: filter.type } : {}),
        ...(filter.provider ? { provider: filter.provider } : {}),
        ...(filter.from || filter.to
          ? {
              createdAt: {
                ...(filter.from ? { gte: filter.from } : {}),
                ...(filter.to ? { lte: filter.to } : {}),
              },
            }
          : {}),
        ...(filter.cursor ? { id: { lt: filter.cursor } } : {}),
      },
      orderBy: { id: 'desc' },
      take: filter.limit,
    });
  }
}
