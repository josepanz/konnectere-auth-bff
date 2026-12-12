import type {
  LocalProviderConfig,
  OidcProviderConfig,
  ProviderConfig,
} from '../config/providers-config.js';

/** Datos públicos de un proveedor (los consume auth-web para pintar los botones de login). */
export interface PublicProvider {
  id: string;
  type: ProviderConfig['type'];
  displayName: string;
  /** Ícono sugerido (nombre simple, la UI decide el asset). */
  icon: string;
  /** `redirect` => `GET /login/:id`; `credentials` => `POST /login/local`. */
  flow: 'redirect' | 'credentials';
}

/** Identidad normalizada que devuelve un proveedor externo. */
export interface ExternalIdentity {
  subject: string;
  email?: string;
  emailVerified: boolean;
  name?: string;
  username?: string;
  picture?: string;
}

export interface AuthProvider<C extends ProviderConfig = ProviderConfig> {
  readonly config: C;
  info(): PublicProvider;
}

export type { LocalProviderConfig, OidcProviderConfig };
