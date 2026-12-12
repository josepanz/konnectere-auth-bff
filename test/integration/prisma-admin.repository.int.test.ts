import { randomUUID } from 'node:crypto';
import { afterAll, describe, expect, it } from 'vitest';
import { PrismaAdminRepository } from '../../src/admin/prisma-admin.repository.js';
import { createPrismaClient } from '../../src/repository/prisma-auth.repository.js';

// Requiere Postgres con la migración aplicada: TEST_DATABASE_URL=postgresql://... pnpm test:integration
const url = process.env.TEST_DATABASE_URL;

describe.skipIf(!url)('PrismaAdminRepository (Postgres real)', () => {
  const client = createPrismaClient(url as string);
  const repo = new PrismaAdminRepository(client);
  afterAll(async () => client.$disconnect());
  const tag = randomUUID().slice(0, 8);

  it('roles, permisos y usuarios con unicidad y cursor', async () => {
    const perm = await repo.createPermission({ name: `it-${tag}:items.read`, description: 'x' });
    await expect(repo.createPermission({ name: perm.name })).rejects.toMatchObject({ status: 409 });
    const role = await repo.createRole({ name: `rol-${tag}`, permissionIds: [perm.id] });
    expect(role.permissions.map((p) => p.name)).toEqual([perm.name]);
    await expect(repo.createRole({ name: `rol-${tag}`, permissionIds: [] })).rejects.toMatchObject({
      status: 409,
    });
    await expect(
      repo.createRole({ name: `rol2-${tag}`, permissionIds: [randomUUID()] }),
    ).rejects.toMatchObject({ status: 422 });
    expect((await repo.setRolePermissions(role.id, [])).permissions).toHaveLength(0);

    const user = await repo.createUser({
      email: `Adm-${tag}@example.test`,
      displayName: `Nombre ${tag}`,
      passwordHash: 'h',
      roleIds: [role.id],
    });
    expect(user.email).toBe(`adm-${tag}@example.test`);
    expect(user.hasPassword).toBe(true);
    await repo.addRolePermission(role.id, perm.id);
    expect((await repo.getUser(user.id)).permissions).toEqual([perm.name]);
    const found = await repo.listUsers({ q: `NOMBRE ${tag}`, limit: 10 });
    expect(found.map((u) => u.id)).toEqual([user.id]);
    await repo.setUserStatus(user.id, 'DISABLED');
    expect((await repo.listUsers({ q: tag, status: 'ACTIVE', limit: 5 })).length).toBe(0);
    await repo.removeUserRole(user.id, role.id);
    await expect(repo.addUserRole(user.id, randomUUID())).rejects.toMatchObject({ status: 422 });
    await expect(repo.getUser(randomUUID())).rejects.toMatchObject({ status: 404 });
    await expect(repo.deleteRole(randomUUID())).rejects.toMatchObject({ status: 404 });
    await repo.deleteRole(role.id);
    await repo.deletePermission(perm.id);
  });

  it('login_event filtrable por tipo y rango', async () => {
    const subject = `adm-ev-${tag}`;
    await client.loginEvent.create({ data: { subject, type: 'LOGIN' } });
    await client.loginEvent.create({ data: { subject, type: 'LOGIN_FAILED' } });
    const failed = await repo.listLoginEvents({ subject, type: 'LOGIN_FAILED', limit: 10 });
    expect(failed).toHaveLength(1);
    const range = await repo.listLoginEvents({
      subject,
      from: new Date(Date.now() - 60_000),
      to: new Date(Date.now() + 60_000),
      limit: 10,
    });
    expect(range).toHaveLength(2);
  });
});
