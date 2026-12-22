import { jwtVerify, type JWTVerifyGetKey } from 'jose';

/** Access token rechazado (opaco, firma inválida, `iss`/`aud` ajenos o vencido). Nunca incluye el token. */
export class AccessTokenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AccessTokenError';
  }
}

export interface AccessTokenExpectations {
  /** `issuer` del discovery. */
  issuer: string;
  /** `aud` aceptadas: alcanza con que el token nombre una. */
  audience: readonly string[];
  /** Tolerancia de reloj en segundos (default 30, como openid-client). */
  clockToleranceSec?: number;
}

/** JWS compacto (`header.payload.firma`). Un JWE (5 partes) o un token opaco no lo son. */
export function isCompactJws(token: string): boolean {
  return token.split('.').length === 3;
}

/**
 * Verifica el access token y devuelve sus claims. Solo con esto se confía en un claim del access token: firma con la
 * clave del issuer (sin `alg: none`), `iss`, `aud` y `exp` obligatorio.
 */
export async function verifyAccessToken(
  token: string,
  keys: JWTVerifyGetKey,
  expected: AccessTokenExpectations,
): Promise<Record<string, unknown>> {
  if (!isCompactJws(token)) {
    throw new AccessTokenError(
      'El access token no es un JWT (token opaco): CLAIMS_TOKEN=access necesita un JWT firmado. ' +
        'Usá PERMISSIONS_SOURCE=endpoint (o CLAIMS_TOKEN=id) con este IdP',
    );
  }
  if (expected.audience.length === 0) {
    throw new AccessTokenError('No hay audiencia esperada para verificar el access token');
  }
  try {
    const { payload } = await jwtVerify(token, keys, {
      issuer: expected.issuer,
      audience: [...expected.audience],
      requiredClaims: ['exp'],
      clockTolerance: expected.clockToleranceSec ?? 30,
    });
    return { ...payload };
  } catch (error) {
    throw new AccessTokenError(`Access token rechazado: ${reason(error)}`);
  }
}

function reason(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code;
    const claim = (error as { claim?: unknown }).claim;
    const parts = [typeof code === 'string' ? code : error.name];
    if (typeof claim === 'string') parts.push(`claim ${claim}`);
    return parts.join(' ');
  }
  return 'error desconocido';
}
