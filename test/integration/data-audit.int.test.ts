import { randomUUID } from 'node:crypto';
import { afterAll, describe, expect, it } from 'vitest';
import {
  AuditEventDispatcher,
  DataAuditService,
  OutboxAuditEventSink,
  dataAuditConfigFromEnv,
  runWithAuditContext,
  type AuditContext,
} from '@konnectere/bff-kit';
import { createPrismaClient } from '../../src/repository/prisma-auth.repository.js';

// Prisma 7 real + Postgres con la migración aplicada (`prisma migrate deploy`). Valida `auditPrisma` (que en
// bff-kit solo se prueba con un cliente simulado). En CI (`CI=true`) NO se saltea: sin TEST_DATABASE_URL falla.
const url = process.env.TEST_DATABASE_URL ?? '';
const enabled = url !== '' || Boolean(process.env.CI);

interface LogRow {
  seq: string;
  operation: 'I' | 'U' | 'D';
  aud_version: number;
  changed_columns: string[];
  old_data: Record<string, unknown> | null;
  new_data: Record<string, unknown> | null;
  actor: string;
  reason: string | null;
  trace_id: string | null;
  ip: string | null;
  user_agent: string | null;
  source: string | null;
  tx_id: string;
}

describe.skipIf(!enabled)('auditPrisma contra Prisma 7 y Postgres reales', () => {
  it('TEST_DATABASE_URL está definida', () => {
    expect(url).not.toBe('');
  });

  if (url === '') return;
  const prisma = createPrismaClient(url);
  const tag = randomUUID().slice(0, 8);
  afterAll(async () => prisma.$disconnect());

  const ctx = (extra: Partial<AuditContext> = {}): AuditContext => ({
    actor: `user:${tag}-admin`,
    reason: 'alta por soporte',
    traceId: `trace-${tag}-0001`,
    ip: '203.0.113.x',
    userAgent: 'Chrome / Windows',
    source: 'http',
    ...extra,
  });

  // Las operaciones de modelo de Prisma son perezosas: hay que esperarlas DENTRO del contexto (como hace un handler
  // de Nest bajo el interceptor); devolver la PrismaPromise sin esperar la ejecutaría fuera del AsyncLocalStorage.
  const inCtx = <T>(context: AuditContext, work: () => Promise<T>): Promise<T> =>
    runWithAuditContext(context, async () => await work());

  const log = (table: string, recordId: string): Promise<LogRow[]> =>
    prisma.$queryRawUnsafe<LogRow[]>(
      `SELECT seq::text, operation, aud_version, changed_columns, old_data, new_data, actor, reason,
              trace_id, ip, user_agent, source, tx_id::text
         FROM data_audit_log l WHERE table_name = $1 AND record_id = $2 ORDER BY l.seq`,
      table,
      recordId,
    );

  it('create, update y delete dejan actor, motivo, traza, IP y user-agent en data_audit_log', async () => {
    const email = `a-${tag}@example.test`;
    const user = await inCtx(ctx(), () =>
      prisma.user.create({
        data: { email, username: `a${tag}`, passwordHash: 'argon2id$super-secreto' },
      }),
    );
    await inCtx(ctx({ actor: `user:${tag}-editor`, reason: 'corrección de nombre' }), () =>
      prisma.user.update({ where: { id: user.id }, data: { displayName: 'Ana' } }),
    );
    await inCtx(ctx({ actor: `service:admin-bff`, reason: 'baja', source: 'm2m' }), () =>
      prisma.user.delete({ where: { id: user.id } }),
    );

    const rows = await log('user', user.id);
    expect(rows.map((r) => [r.operation, r.aud_version])).toEqual([
      ['I', 1],
      ['U', 2],
      ['D', 3],
    ]);
    expect(rows[0]).toMatchObject({
      actor: `user:${tag}-admin`,
      reason: 'alta por soporte',
      trace_id: `trace-${tag}-0001`,
      ip: '203.0.113.x',
      user_agent: 'Chrome / Windows',
      source: 'http',
    });
    expect(rows[1]).toMatchObject({ actor: `user:${tag}-editor`, reason: 'corrección de nombre' });
    expect(rows[1]?.changed_columns).toContain('display_name');
    expect(rows[1]?.new_data).toMatchObject({ display_name: 'Ana' });
    expect(rows[2]).toMatchObject({ actor: 'service:admin-bff', reason: 'baja', source: 'm2m' });
    expect(rows[2]?.old_data).toMatchObject({ email });
    // El hash de la clave nunca llega al log.
    expect(JSON.stringify(rows)).not.toContain('super-secreto');
    expect(rows[0]?.new_data).not.toHaveProperty('password_hash');
  });

  it('$transaction interactivo: todas las filas comparten transacción, actor y traza; el rollback no deja nada', async () => {
    const roleName = `rol-${tag}`;
    const created = await inCtx(ctx({ traceId: `trace-${tag}-tx` }), () =>
      prisma.$transaction(async (tx) => {
        const role = await tx.role.create({ data: { name: roleName } });
        const permission = await tx.permission.create({ data: { name: `crm:${tag}.read` } });
        await tx.rolePermission.create({
          data: { roleId: role.id, permissionId: permission.id },
        });
        return { role, permission };
      }),
    );
    const roleRows = await log('role', created.role.id);
    const permissionRows = await log('permission', created.permission.id);
    expect(roleRows).toHaveLength(1);
    expect(permissionRows).toHaveLength(1);
    expect(roleRows[0]).toMatchObject({
      operation: 'I',
      actor: `user:${tag}-admin`,
      trace_id: `trace-${tag}-tx`,
      reason: 'alta por soporte',
    });
    expect(permissionRows[0]?.tx_id).toBe(roleRows[0]?.tx_id);

    const rolledBack = `rol-rb-${tag}`;
    await expect(
      inCtx(ctx(), () =>
        prisma.$transaction(async (tx) => {
          await tx.role.create({ data: { name: rolledBack } });
          throw new Error('rollback a propósito');
        }),
      ),
    ).rejects.toThrow('rollback a propósito');
    const leftovers = await prisma.$queryRawUnsafe<{ n: number }[]>(
      `SELECT count(*)::int AS n FROM data_audit_log WHERE table_name = 'role' AND new_data->>'name' = $1`,
      rolledBack,
    );
    expect(leftovers[0]?.n).toBe(0);

    // Limpieza: el borrado también queda auditado.
    await inCtx(ctx({ reason: 'limpieza' }), () =>
      prisma.$transaction(async (tx) => {
        await tx.role.delete({ where: { id: created.role.id } });
        await tx.permission.delete({ where: { id: created.permission.id } });
      }),
    );
    expect((await log('role', created.role.id)).map((r) => r.operation)).toEqual(['I', 'D']);
  });

  it('$transaction por lote ([...]) también lleva el contexto', async () => {
    const [first, second] = await inCtx(ctx({ traceId: `trace-${tag}-batch` }), () =>
      prisma.$transaction([
        prisma.role.create({ data: { name: `lote-a-${tag}` } }),
        prisma.role.create({ data: { name: `lote-b-${tag}` } }),
      ]),
    );
    for (const role of [first, second]) {
      const rows = await log('role', role.id);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ actor: `user:${tag}-admin`, trace_id: `trace-${tag}-batch` });
    }
    await prisma.role.deleteMany({ where: { name: { in: [`lote-a-${tag}`, `lote-b-${tag}`] } } });
  });

  it('sin contexto el actor es system:<application_name>; columnas volátiles no versionan solas', async () => {
    const user = await prisma.user.create({ data: { email: `v-${tag}@example.test` } });
    const [insert] = await log('user', user.id);
    expect(insert?.actor).toMatch(/^system:/);

    // Sin actor, un cambio solo de columnas volátiles (failed_attempts) no genera versión ni fila.
    await prisma.user.update({ where: { id: user.id }, data: { failedAttempts: 2 } });
    expect(await log('user', user.id)).toHaveLength(1);

    // Con actor explícito sí queda registrado.
    await inCtx(ctx({ reason: 'desbloqueo' }), () =>
      prisma.user.update({ where: { id: user.id }, data: { failedAttempts: 0 } }),
    );
    const rows = await log('user', user.id);
    expect(rows).toHaveLength(2);
    expect(rows[1]?.aud_version).toBe(2);

    // Un no-op (mismos valores) tampoco genera versión.
    await inCtx(ctx(), () =>
      prisma.user.update({ where: { id: user.id }, data: { failedAttempts: 0 } }),
    );
    expect(await log('user', user.id)).toHaveLength(2);

    const service = new DataAuditService(
      prisma,
      dataAuditConfigFromEnv({ AUDIT_SOURCE_ID: 'auth-bff' }),
    );
    const verified = await service.verify({ table: 'user', recordId: user.id });
    expect(verified).toMatchObject({ ok: true, scope: 'record' });
    const anchor = await service.anchor();
    expect(anchor === null || typeof anchor.id === 'number').toBe(true);
    expect((await service.verify({ table: 'user', recordId: user.id })).ok).toBe(true);
    expect((await service.history('user', user.id)).versions).toHaveLength(2);
    await prisma.user.delete({ where: { id: user.id } });
  });

  it('el borrado en cascada de un usuario audita también sus identidades', async () => {
    const user = await inCtx(ctx(), () =>
      prisma.user.create({
        data: {
          email: `c-${tag}@example.test`,
          identities: { create: { provider: 'keycloak', subject: `sub-${tag}` } },
        },
        include: { identities: true },
      }),
    );
    const identityId = user.identities[0]?.id as string;
    await inCtx(ctx({ actor: `service:admin-bff` }), () =>
      prisma.user.delete({ where: { id: user.id } }),
    );
    const rows = await log('user_identity', identityId);
    expect(rows.map((r) => r.operation)).toEqual(['I', 'D']);
    expect(rows[1]?.actor).toBe('service:admin-bff');
  });

  it('el outbox de eventos guarda el evento (también dentro de la transacción auditada) y el despachador lo entrega', async () => {
    const sink = new OutboxAuditEventSink(prisma);
    const eventId = randomUUID();
    await inCtx(ctx(), () =>
      prisma.$transaction(async (tx) => {
        await tx.role.create({ data: { name: `outbox-${tag}` } });
        await sink.emit({
          eventId,
          code: 'ROLE_ASSIGNED',
          outcome: 'success',
          actor: `user:${tag}-admin`,
          module: 'auth',
          detail: { role: `outbox-${tag}` },
        });
      }),
    );
    const stored = await prisma.$queryRawUnsafe<{ payload: { code: string } }[]>(
      'SELECT payload FROM audit_event_outbox WHERE event_id = $1',
      eventId,
    );
    expect(stored[0]?.payload.code).toBe('ROLE_ASSIGNED');

    const sent: { source: string; events: { eventId: string }[] }[] = [];
    const dispatcher = new AuditEventDispatcher(
      prisma,
      dataAuditConfigFromEnv({
        AUDIT_SOURCE_ID: 'auth-bff',
        AUDIT_EVENTS_ENABLED: 'true',
        AUDIT_EVENTS_INGEST_URL: 'http://admin.test/internal/audit-events',
        AUDIT_EVENTS_API_KEY: 'k',
      }),
      async (_url, init) => {
        sent.push(JSON.parse(init.body));
        return { ok: true, status: 202 };
      },
    );
    const result = await dispatcher.dispatchOnce();
    expect(result.sent).toBeGreaterThanOrEqual(1);
    expect(sent[0]?.source).toBe('auth-bff');
    expect(sent.flatMap((batch) => batch.events.map((e) => e.eventId))).toContain(eventId);
    const after = await prisma.$queryRawUnsafe<{ n: number }[]>(
      'SELECT count(*)::int AS n FROM audit_event_outbox WHERE event_id = $1',
      eventId,
    );
    expect(after[0]?.n).toBe(0);
    await prisma.role.deleteMany({ where: { name: `outbox-${tag}` } });
  });
});
