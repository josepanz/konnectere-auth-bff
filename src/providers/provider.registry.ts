import { Injectable, NotFoundException } from '@nestjs/common';
import type { ProviderConfig } from '../config/providers-config.js';
import { LocalProvider } from './local.provider.js';
import { OidcProvider } from './oidc.provider.js';
import type { AuthProvider, PublicProvider } from './provider.types.js';

/**
 * Fábrica de un tipo de proveedor. Para agregar uno nuevo: implementar `AuthProvider`,
 * escribir su `ProviderFactory` y registrarla en `AuthModule` (ver README, "Agregar un proveedor").
 */
export interface ProviderFactory {
  readonly type: ProviderConfig['type'];
  create(config: ProviderConfig): AuthProvider;
}

@Injectable()
export class ProviderRegistry {
  private readonly providers = new Map<string, AuthProvider>();

  constructor(configs: readonly ProviderConfig[], factories: readonly ProviderFactory[]) {
    for (const config of configs) {
      const factory = factories.find((f) => f.type === config.type);
      if (!factory) throw new Error(`No hay fábrica para el tipo de proveedor ${config.type}`);
      this.providers.set(config.id, factory.create(config));
    }
  }

  list(): PublicProvider[] {
    return [...this.providers.values()].map((p) => p.info());
  }

  all(): AuthProvider[] {
    return [...this.providers.values()];
  }

  get(id: string): AuthProvider {
    const provider = this.providers.get(id);
    if (!provider) throw new NotFoundException('Proveedor no encontrado');
    return provider;
  }

  oidc(id: string): OidcProvider {
    const provider = this.get(id);
    if (!(provider instanceof OidcProvider)) throw new NotFoundException('Proveedor no encontrado');
    return provider;
  }

  local(id?: string): LocalProvider {
    const candidates = id ? [this.get(id)] : this.all();
    const found = candidates.find((p): p is LocalProvider => p instanceof LocalProvider);
    if (!found) throw new NotFoundException('Proveedor local no encontrado');
    return found;
  }
}
