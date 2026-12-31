import { Injectable } from '@nestjs/common';
import { EncryptJWT, jwtDecrypt } from 'jose';
import type { StepUpRequest } from './step-up.js';

export interface LoginState {
  providerId: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  returnTo: string;
  /** Presente solo en un step-up: lo pedido y el sujeto de la sesión que lo pidió. */
  stepUp?: StepUpRequest;
}

function stepUpOf(value: unknown): StepUpRequest | undefined | null {
  if (value === undefined) return undefined;
  if (typeof value !== 'object' || value === null) return null;
  const { acr, maxAge, subject } = value as Record<string, unknown>;
  if (typeof acr !== 'string' || typeof subject !== 'string') return null;
  if (maxAge !== undefined && (typeof maxAge !== 'number' || !Number.isInteger(maxAge)))
    return null;
  return { acr, subject, ...(typeof maxAge === 'number' ? { maxAge } : {}) };
}

const LIFETIME_SECONDS = 600;

/**
 * Estado del flujo OIDC (state, nonce, PKCE, returnTo) sellado en la cookie `knx_login` (JWE A256GCM).
 * Sin almacenamiento en servidor: funciona igual con la estrategia de sesión `redis` o `jwt` y liga el
 * callback al navegador que inició el login (anti login-CSRF).
 */
@Injectable()
export class LoginStateService {
  private readonly key: Uint8Array;

  constructor(secret: string) {
    this.key = new Uint8Array(Buffer.from(secret, 'base64url'));
    if (this.key.length !== 32) throw new Error('LOGIN_STATE_SECRET debe ser de 32 bytes (base64)');
  }

  seal(state: LoginState): Promise<string> {
    return new EncryptJWT({ ...state })
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuedAt()
      .setExpirationTime(`${LIFETIME_SECONDS}s`)
      .encrypt(this.key);
  }

  async open(token: string | undefined): Promise<LoginState | null> {
    if (!token) return null;
    try {
      const { payload } = await jwtDecrypt(token, this.key, {
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      });
      const { providerId, state, nonce, codeVerifier, returnTo } = payload;
      const stepUp = stepUpOf(payload.stepUp);
      if (
        typeof providerId === 'string' &&
        typeof state === 'string' &&
        typeof nonce === 'string' &&
        typeof codeVerifier === 'string' &&
        typeof returnTo === 'string' &&
        stepUp !== null
      ) {
        return { providerId, state, nonce, codeVerifier, returnTo, ...(stepUp ? { stepUp } : {}) };
      }
      return null;
    } catch {
      return null;
    }
  }
}
