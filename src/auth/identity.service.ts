import { ForbiddenException, Injectable } from '@nestjs/common';
import type { ProviderConfig } from '../config/providers-config.js';
import type { ExternalIdentity } from '../providers/provider.types.js';
import { AuthRepository, type UserRecord } from '../repository/auth.repository.js';

/** Vincula identidades externas con usuarios internos (opcionalmente por email verificado). */
@Injectable()
export class IdentityService {
  constructor(private readonly repo: AuthRepository) {}

  async resolveUser(provider: ProviderConfig, external: ExternalIdentity): Promise<UserRecord> {
    try {
      return await this.resolveOnce(provider, external);
    } catch (error) {
      if (error instanceof ForbiddenException) throw error;
      // Carrera de creación concurrente (unique): una segunda lectura debe encontrarla.
      const existing = await this.repo.findUserByIdentity(provider.id, external.subject);
      if (existing) return this.assertActive(existing);
      throw error;
    }
  }

  private async resolveOnce(
    provider: ProviderConfig,
    external: ExternalIdentity,
  ): Promise<UserRecord> {
    const existing = await this.repo.findUserByIdentity(provider.id, external.subject);
    if (existing) return this.refreshProfile(existing, external);
    const identity = {
      provider: provider.id,
      subject: external.subject,
      email: external.email ?? null,
    };
    if (provider.linkByEmail && external.email && external.emailVerified) {
      const linked = await this.linkByEmail(external.email, identity);
      if (linked) return linked;
    }
    const emailTaken = external.email ? await this.repo.findUserByEmail(external.email) : null;
    return this.repo.createUser(
      {
        email: emailTaken ? null : (external.email ?? null),
        username: null,
        displayName: external.name ?? external.username ?? null,
        avatarUrl: external.picture ?? null,
      },
      identity,
    );
  }

  /** Usuario ya vinculado: actualiza nombre y avatar si el IdP trae valores distintos. */
  private async refreshProfile(
    existing: UserRecord,
    external: ExternalIdentity,
  ): Promise<UserRecord> {
    this.assertActive(existing);
    const patch: { displayName?: string; avatarUrl?: string } = {};
    if (external.name && external.name !== existing.displayName) patch.displayName = external.name;
    if (external.picture && external.picture !== existing.avatarUrl)
      patch.avatarUrl = external.picture;
    if (Object.keys(patch).length > 0) await this.repo.updateProfile(existing.id, patch);
    return { ...existing, ...patch };
  }

  /** Vincula la identidad a un usuario existente con el mismo email verificado, si lo hay. */
  private async linkByEmail(
    email: string,
    identity: { provider: string; subject: string; email: string | null },
  ): Promise<UserRecord | null> {
    const byEmail = await this.repo.findUserByEmail(email);
    if (!byEmail) return null;
    this.assertActive(byEmail);
    await this.repo.linkIdentity(byEmail.id, identity);
    return byEmail;
  }

  private assertActive(user: UserRecord): UserRecord {
    if (user.status !== 'ACTIVE') throw new ForbiddenException('Usuario deshabilitado');
    return user;
  }
}
