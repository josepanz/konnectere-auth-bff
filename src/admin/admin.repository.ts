import type {
  LoginEventRecord,
  LoginEventType,
  UserStatus,
} from '../repository/auth.repository.js';

export interface RoleRef {
  id: string;
  name: string;
}

export interface AdminUserSummary {
  id: string;
  email: string | null;
  username: string | null;
  displayName: string | null;
  status: UserStatus;
  lockedUntil: Date | null;
  createdAt: Date;
  providers: string[];
  roles: RoleRef[];
}

export interface AdminIdentity {
  id: string;
  provider: string;
  subject: string;
  email: string | null;
  createdAt: Date;
}

export interface AdminUserDetail extends AdminUserSummary {
  avatarUrl: string | null;
  failedAttempts: number;
  hasPassword: boolean;
  updatedAt: Date;
  identities: AdminIdentity[];
  permissions: string[];
}

export interface AdminPermission {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
}

export interface AdminRole {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
  userCount: number;
  permissions: AdminPermission[];
}

export interface UserListFilter {
  q?: string | undefined;
  status?: UserStatus | undefined;
  limit: number;
  cursor?: string | undefined;
}

export interface NewAdminUser {
  email?: string | undefined;
  username?: string | undefined;
  displayName?: string | undefined;
  passwordHash: string;
  roleIds: string[];
}

export interface LoginEventFilter {
  subject?: string | undefined;
  type?: LoginEventType | undefined;
  provider?: string | undefined;
  from?: Date | undefined;
  to?: Date | undefined;
  limit: number;
  cursor?: string | undefined;
}

/**
 * Puerto de persistencia de la API interna de administración. Los métodos lanzan excepciones HTTP de Nest:
 * 404 si el recurso no existe, 409 ante unicidad violada y 422 ante referencias inexistentes.
 */
export abstract class AdminRepository {
  abstract listUsers(filter: UserListFilter): Promise<AdminUserSummary[]>;
  abstract getUser(id: string): Promise<AdminUserDetail>;
  abstract createUser(user: NewAdminUser): Promise<AdminUserDetail>;
  abstract updateUser(
    id: string,
    patch: { email?: string | null; username?: string | null; displayName?: string | null },
  ): Promise<void>;
  abstract setUserStatus(id: string, status: UserStatus): Promise<void>;
  abstract unlockUser(id: string): Promise<void>;
  abstract deleteIdentity(userId: string, identityId: string): Promise<void>;
  abstract addUserRole(userId: string, roleId: string): Promise<void>;
  abstract removeUserRole(userId: string, roleId: string): Promise<void>;

  abstract listRoles(): Promise<AdminRole[]>;
  abstract getRole(id: string): Promise<AdminRole>;
  abstract createRole(data: {
    name: string;
    description?: string | undefined;
    permissionIds: string[];
  }): Promise<AdminRole>;
  abstract updateRole(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ): Promise<AdminRole>;
  abstract deleteRole(id: string): Promise<void>;
  abstract setRolePermissions(roleId: string, permissionIds: string[]): Promise<AdminRole>;
  abstract addRolePermission(roleId: string, permissionId: string): Promise<void>;
  abstract removeRolePermission(roleId: string, permissionId: string): Promise<void>;

  abstract listPermissions(): Promise<AdminPermission[]>;
  abstract createPermission(data: {
    name: string;
    description?: string | undefined;
  }): Promise<AdminPermission>;
  abstract updatePermission(
    id: string,
    patch: { name?: string | undefined; description?: string | null | undefined },
  ): Promise<AdminPermission>;
  abstract deletePermission(id: string): Promise<void>;

  abstract listLoginEvents(filter: LoginEventFilter): Promise<LoginEventRecord[]>;
}
