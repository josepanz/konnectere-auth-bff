import { randomUUID } from 'node:crypto';
import { Injectable, Logger } from '@nestjs/common';
import { extractFirst } from '../common/claim-path.js';
import type { RequestMeta } from '../events/login-events.service.js';
import { AuthRepository } from '../repository/auth.repository.js';
import { ContentSecurityClient, type HierarchyAttributes } from './content-security.client.js';

/** Orquesta los eventos de seguridad hacia content tras login y cambio de contraseña. Nunca lanza ni bloquea. */
@Injectable()
export class SecurityEvents {
  private readonly logger = new Logger(SecurityEvents.name);

  constructor(
    private readonly content: ContentSecurityClient,
    private readonly repo: AuthRepository,
  ) {}

  /** Atributos de jerarquía de los claims del IdP, según las rutas configuradas del proveedor (si las hay). */
  private hierarchyOf(
    config: { hierarchyClaimPaths?: { tenant?: string; group?: string; unit?: string } },
    claims: unknown,
  ): HierarchyAttributes {
    const paths = config.hierarchyClaimPaths;
    if (!paths) return {};
    const tenantId = paths.tenant ? extractFirst(claims, paths.tenant) : undefined;
    const groupId = paths.group ? extractFirst(claims, paths.group) : undefined;
    const unitId = paths.unit ? extractFirst(claims, paths.unit) : undefined;
    return {
      ...(tenantId ? { tenantId } : {}),
      ...(groupId ? { groupId } : {}),
      ...(unitId ? { unitId } : {}),
    };
  }

  /** Tras un login exitoso: dispositivo visto y atributos. No se espera y nunca falla el login. */
  afterLogin(
    userId: string,
    email: string | undefined,
    meta: RequestMeta,
    oidc?: {
      config: { hierarchyClaimPaths?: { tenant?: string; group?: string; unit?: string } };
      claims: unknown;
    },
  ): void {
    if (!this.content.active) return;
    if (meta.deviceId) {
      void this.content.deviceSeen({
        userId,
        email,
        deviceId: meta.deviceId,
        userAgent: meta.userAgent,
        ip: meta.ip,
        requestId: meta.requestId,
      });
    }
    if (oidc) void this.content.setAttributes(userId, this.hierarchyOf(oidc.config, oidc.claims));
  }

  async passwordChanged(userId: string): Promise<void> {
    if (!this.content.active) return;
    try {
      const email = (await this.repo.findUserById(userId))?.email ?? undefined;
      await this.content.passwordChanged(userId, email, randomUUID());
    } catch (error) {
      this.logger.warn(
        `No se pudo notificar el cambio de contraseña: ${error instanceof Error ? error.message : 'error'}`,
      );
    }
  }
}
