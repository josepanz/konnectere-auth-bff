import { describe, expect, it, vi } from 'vitest';
import {
  runWithAuditContext,
  type AuditEventDraft,
  type DataAuditService,
} from '@konnectere/bff-kit';
import { AuditAnchorJob, anchorIntervalFromEnv } from './audit-anchor.job.js';
import { SecurityAudit } from './security-audit.service.js';

const sinkOf = () => {
  const events: AuditEventDraft[] = [];
  return { events, emit: (event: AuditEventDraft) => void events.push(event) };
};

describe('SecurityAudit', () => {
  it('enmascara la IP, resume el user-agent y no filtra el resto', () => {
    const sink = sinkOf();
    new SecurityAudit(sink).emit({
      code: 'LOGIN_SUCCEEDED',
      outcome: 'success',
      userId: 'u1',
      meta: {
        ip: '198.51.100.23',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/130.0',
        requestId: 'req-12345678',
      },
      detail: { provider: 'local' },
    });
    expect(sink.events).toHaveLength(1);
    expect(sink.events[0]).toMatchObject({
      code: 'LOGIN_SUCCEEDED',
      actor: 'user:u1',
      module: 'auth',
      ip: '198.51.100.x',
      userAgent: 'Firefox / macOS',
      traceId: 'req-12345678',
    });
    expect(sink.events[0]?.eventId).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('sin usuario ni contexto el actor es system:anonymous; con contexto toma el de la request', () => {
    const sink = sinkOf();
    const audit = new SecurityAudit(sink);
    audit.emit({ code: 'LOGIN_FAILED', outcome: 'failure' });
    runWithAuditContext(
      { actor: 'service:admin-bff', traceId: 't-1', ip: '10.0.0.0', userAgent: 'curl' },
      () => audit.emit({ code: 'ROLE_ASSIGNED', outcome: 'success', resource: 'user:9' }),
    );
    expect(sink.events[0]?.actor).toBe('system:anonymous');
    expect(sink.events[1]).toMatchObject({
      actor: 'service:admin-bff',
      traceId: 't-1',
      ip: '10.0.0.0',
      userAgent: 'curl',
      resource: 'user:9',
    });
  });

  it('es best-effort: un sink que falla (sync o async) nunca lanza, y sin sink no hace nada', async () => {
    const boom = new SecurityAudit({
      emit: () => {
        throw new Error('sync');
      },
    });
    expect(() => boom.emit({ code: 'LOGOUT', outcome: 'success' })).not.toThrow();
    const rejects = new SecurityAudit({ emit: () => Promise.reject(new Error('async')) });
    expect(() => rejects.emit({ code: 'LOGOUT', outcome: 'success' })).not.toThrow();
    await new Promise((resolve) => setTimeout(resolve));
    expect(() => new SecurityAudit().emit({ code: 'LOGOUT', outcome: 'success' })).not.toThrow();
  });
});

describe('AuditAnchorJob', () => {
  const config = (enabled: boolean) => ({ enabled }) as never;

  it('lee DATA_AUDIT_ANCHOR_INTERVAL_MS: default 1 h, 0 lo apaga, inválido falla', () => {
    expect(anchorIntervalFromEnv({})).toBe(3_600_000);
    expect(anchorIntervalFromEnv({ DATA_AUDIT_ANCHOR_INTERVAL_MS: '0' })).toBe(0);
    expect(anchorIntervalFromEnv({ DATA_AUDIT_ANCHOR_INTERVAL_MS: '60000' })).toBe(60_000);
    expect(() => anchorIntervalFromEnv({ DATA_AUDIT_ANCHOR_INTERVAL_MS: 'x' })).toThrow('inválida');
    expect(() => anchorIntervalFromEnv({ DATA_AUDIT_ANCHOR_INTERVAL_MS: '-1' })).toThrow(
      'inválida',
    );
  });

  it('tick crea el ancla, tolera errores y no se solapa', async () => {
    const anchor = vi
      .fn()
      .mockResolvedValueOnce({ id: 1, rows: 4, digest: 'd' })
      .mockResolvedValueOnce(null)
      .mockRejectedValueOnce(new Error('db caída'));
    const job = new AuditAnchorJob({ anchor } as unknown as DataAuditService, config(true), 10);
    expect(await job.tick()).toBe(true);
    expect(await job.tick()).toBe(false);
    expect(await job.tick()).toBe(false);
    expect(anchor).toHaveBeenCalledTimes(3);
  });

  it('programa el intervalo solo si la auditoría está activa y el intervalo es > 0', async () => {
    vi.useFakeTimers();
    try {
      const anchor = vi.fn().mockResolvedValue(null);
      const service = { anchor } as unknown as DataAuditService;
      const off = new AuditAnchorJob(service, config(false), 10);
      off.onModuleInit();
      const zero = new AuditAnchorJob(service, config(true), 0);
      zero.onModuleInit();
      await vi.advanceTimersByTimeAsync(100);
      expect(anchor).not.toHaveBeenCalled();
      const on = new AuditAnchorJob(service, config(true), 10);
      on.onModuleInit();
      await vi.advanceTimersByTimeAsync(35);
      expect(anchor).toHaveBeenCalledTimes(3);
      on.onModuleDestroy();
      await vi.advanceTimersByTimeAsync(100);
      expect(anchor).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });
});
