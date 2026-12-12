import { randomUUID } from 'node:crypto';
import { afterAll, describe, expect, it } from 'vitest';
import { PrismaAuthRepository } from '../../src/repository/prisma-auth.repository.js';

// Requiere Postgres con la migración aplicada: TEST_DATABASE_URL=postgresql://... pnpm test:integration
const url = process.env.TEST_DATABASE_URL;

describe.skipIf(!url)('PrismaAuthRepository (Postgres real)', () => {
  const repo = new PrismaAuthRepository(url as string);
  afterAll(async () => repo.onModuleDestroy());
  const tag = randomUUID().slice(0, 8);

  it('usuarios, identidades, lockout y reset de un solo uso', async () => {
    await repo.ping();
    const email = `it-${tag}@example.test`;
    const user = await repo.createUser(
      { email: email.toUpperCase(), username: `u${tag}`, passwordHash: 'h' },
      { provider: 'p', subject: `s-${tag}`, email },
    );
    expect(user.email).toBe(email);
    expect((await repo.findUserByIdentity('p', `s-${tag}`))?.id).toBe(user.id);
    expect((await repo.findUserByIdentifier(`U${tag}`))?.id).toBe(user.id);
    expect((await repo.findUserByEmail(email))?.id).toBe(user.id);
    await repo.linkIdentity(user.id, { provider: 'q', subject: `s2-${tag}` });
    await repo.updateProfile(user.id, { displayName: 'Nombre' });
    expect((await repo.findUserById(user.id))?.displayName).toBe('Nombre');

    const lock = new Date(Date.now() + 60_000);
    expect((await repo.recordFailedLogin(user.id, 2, lock)).lockedUntil).toBeNull();
    expect((await repo.recordFailedLogin(user.id, 2, lock)).lockedUntil).toEqual(lock);
    await repo.resetFailedLogin(user.id);
    expect((await repo.findUserById(user.id))?.failedAttempts).toBe(0);

    await repo.createResetToken(user.id, `hash-${tag}`, new Date(Date.now() + 60_000));
    expect(await repo.consumeResetToken(`hash-${tag}`, new Date())).toBe(user.id);
    expect(await repo.consumeResetToken(`hash-${tag}`, new Date())).toBeNull();
    expect(await repo.consumeResetToken('inexistente', new Date())).toBeNull();
    await repo.setPassword(user.id, 'nuevo');
    expect((await repo.findUserById(user.id))?.passwordHash).toBe('nuevo');
  });

  it('login_event append-only con paginación por cursor', async () => {
    const subject = `ev-${tag}`;
    for (const type of ['LOGIN', 'LOGOUT', 'LOGIN_FAILED'] as const) {
      await repo.recordLoginEvent({
        subject,
        type,
        provider: 'local',
        method: 'local',
        ip: '::1',
        userAgent: 'vitest',
        requestId: 'r',
      });
    }
    const page1 = await repo.listLoginEvents(subject, 2);
    expect(page1.map((e) => e.type)).toEqual(['LOGIN_FAILED', 'LOGOUT']);
    const page2 = await repo.listLoginEvents(subject, 2, page1[1]?.id);
    expect(page2.map((e) => e.type)).toEqual(['LOGIN']);
  });

  it('roles y permisos del usuario', async () => {
    const user = await repo.createUser({ email: `rp-${tag}@example.test` });
    expect(await repo.getRolesAndPermissions(user.id)).toEqual({ roles: [], permissions: [] });
  });
});
