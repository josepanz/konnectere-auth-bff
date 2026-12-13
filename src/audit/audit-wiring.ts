import type { DynamicModule, Provider } from '@nestjs/common';
import { DataAuditModule, dataAuditConfigFromEnv } from '@konnectere/bff-kit';
import { PRISMA_CLIENT, createPrismaClient } from '../repository/prisma-auth.repository.js';
import {
  AUDIT_ANCHOR_INTERVAL,
  AuditAnchorJob,
  anchorIntervalFromEnv,
} from './audit-anchor.job.js';
import { SecurityAudit } from './security-audit.service.js';

/**
 * Cableado de la auditoría: un solo cliente de Prisma (con `auditPrisma`) compartido por el repositorio, el módulo de
 * auditoría y el job de ancla. Todo es opcional por DATA_AUDIT_* / AUDIT_EVENTS_*: apagado no monta interceptor,
 * endpoints, relay ni despachador, y `SecurityAudit` queda sin sink (no emite).
 */
export function auditWiring(
  env: Record<string, string | undefined>,
  databaseUrl: string,
): { imports: DynamicModule[]; providers: Provider[] } {
  const prisma = createPrismaClient(databaseUrl);
  return {
    imports: [DataAuditModule.forRoot({ client: prisma, config: dataAuditConfigFromEnv(env) })],
    providers: [
      { provide: PRISMA_CLIENT, useValue: prisma },
      { provide: AUDIT_ANCHOR_INTERVAL, useValue: anchorIntervalFromEnv(env) },
      AuditAnchorJob,
      SecurityAudit,
    ],
  };
}
