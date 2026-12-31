/**
 * Reautenticación reforzada (step-up, RFC 9470). Mismas variables y semántica que `StrongAuthGuard` de bff-kit:
 * `STEP_UP_ACR`, `STEP_UP_ACR_LEVELS`, `STEP_UP_MAX_AGE_SECONDS` (`none` la desactiva) y `STEP_UP_CLOCK_SKEW_SECONDS`.
 */

/** Niveles de `acr` de guardian, de menor a mayor. */
export const DEFAULT_ACR_LEVELS: readonly string[] = [
  'urn:guardian:acr:1',
  'urn:guardian:acr:2',
  'urn:guardian:acr:3',
];

export interface StepUpConfig {
  defaultAcr: string;
  /** De menor a mayor: un `acr` cumple si es igual o está más adelante. */
  acrLevels: readonly string[];
  /** `null` = sin exigencia de antigüedad por defecto. */
  defaultMaxAgeSeconds: number | null;
  clockSkewSeconds: number;
}

/** Lo pedido en un step-up; viaja sellado en la cookie de estado del login. */
export interface StepUpRequest {
  acr: string;
  maxAge?: number;
  /** Sujeto en el IdP de la sesión que pidió el step-up: el callback exige el mismo usuario. */
  subject: string;
}

/** Máximo aceptado para `maxAge` (1 día): un step-up "reciente" de más no tiene sentido. */
export const MAX_STEP_UP_AGE_SECONDS = 86_400;

/** Sin espacios, comillas ni `\` (va dentro de `acr_values` y de `WWW-Authenticate`). */
const ACR_PATTERN = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;

export function isValidAcr(value: string): boolean {
  return ACR_PATTERN.test(value);
}

function seconds(raw: string, name: string, max: number): number {
  const value = Number(raw.trim());
  if (raw.trim() === '' || !Number.isInteger(value) || value < 0 || value > max) {
    throw new Error(`${name} inválido: ${raw} (entero entre 0 y ${max})`);
  }
  return value;
}

function acr(raw: string, name: string): string {
  if (!isValidAcr(raw)) throw new Error(`${name} inválido: ${JSON.stringify(raw)}`);
  return raw;
}

function maxAgeFrom(raw: string | undefined): number | null {
  const value = raw?.trim();
  if (value === undefined || value === '') return 900;
  if (value.toLowerCase() === 'none') return null;
  return seconds(value, 'STEP_UP_MAX_AGE_SECONDS', MAX_STEP_UP_AGE_SECONDS);
}

/** Lee `STEP_UP_*`; lanza ante valores inválidos (frena el arranque). */
export function stepUpConfigFromEnv(env: Record<string, string | undefined>): StepUpConfig {
  const levels = (env.STEP_UP_ACR_LEVELS ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => acr(part, 'STEP_UP_ACR_LEVELS'));
  const acrLevels = levels.length > 0 ? levels : DEFAULT_ACR_LEVELS;
  const defaultAcr = acr(env.STEP_UP_ACR?.trim() || 'urn:guardian:acr:2', 'STEP_UP_ACR');
  return {
    defaultAcr,
    acrLevels,
    defaultMaxAgeSeconds: maxAgeFrom(env.STEP_UP_MAX_AGE_SECONDS),
    clockSkewSeconds: env.STEP_UP_CLOCK_SKEW_SECONDS
      ? seconds(env.STEP_UP_CLOCK_SKEW_SECONDS, 'STEP_UP_CLOCK_SKEW_SECONDS', 600)
      : 30,
  };
}

/** `acr` que se puede pedir en `GET /step-up`: uno de los niveles configurados o el `acr` por defecto. */
export function isAllowedStepUpAcr(value: string, config: StepUpConfig): boolean {
  return value === config.defaultAcr || config.acrLevels.includes(value);
}

/** Igual que `acrSatisfies` de bff-kit: un `acr` desconocido solo cumple por igualdad exacta. */
export function acrSatisfies(
  actual: string | undefined,
  required: string,
  levels: readonly string[],
): boolean {
  if (!actual) return false;
  if (actual === required) return true;
  const have = levels.indexOf(actual);
  const need = levels.indexOf(required);
  return have >= 0 && need >= 0 && have >= need;
}

/** `acr` y `auth_time` (epoch segundos) de una autenticación. */
export interface AuthContext {
  acr?: string;
  authTime?: number;
}

/** `acr` y `auth_time` del id_token (solo si tienen el tipo correcto). */
export function authContextOf(idClaims: Record<string, unknown>): AuthContext {
  const { acr: rawAcr, auth_time: rawAuthTime } = idClaims;
  return {
    ...(typeof rawAcr === 'string' && rawAcr !== '' ? { acr: rawAcr } : {}),
    ...(typeof rawAuthTime === 'number' && Number.isFinite(rawAuthTime)
      ? { authTime: Math.floor(rawAuthTime) }
      : {}),
  };
}

/**
 * Motivo por el que el resultado del IdP no cumple el step-up pedido, o `null` si cumple: `acr` igual o mayor y, si se
 * pidió `maxAge`, `auth_time` presente, no futuro y dentro de la ventana (con tolerancia de reloj).
 */
export function stepUpShortfall(
  request: Pick<StepUpRequest, 'acr' | 'maxAge'>,
  context: { acr?: string; authTime?: number },
  config: Pick<StepUpConfig, 'acrLevels' | 'clockSkewSeconds'>,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): string | null {
  if (!acrSatisfies(context.acr, request.acr, config.acrLevels)) {
    return `acr insuficiente (${context.acr ?? 'ausente'})`;
  }
  if (request.maxAge === undefined) return null;
  if (context.authTime === undefined) return 'auth_time ausente';
  const skew = config.clockSkewSeconds;
  if (context.authTime > nowSeconds + skew) return 'auth_time en el futuro';
  if (nowSeconds - context.authTime > request.maxAge + skew) return 'autenticación demasiado vieja';
  return null;
}

/**
 * Motivo para rechazar el callback de un step-up, o `null`: tiene que ser el **mismo usuario** que pidió el step-up y
 * el IdP tiene que haber cumplido lo pedido (ver `stepUpShortfall`).
 */
export function stepUpRejection(
  request: StepUpRequest,
  result: { subject: string; acr?: string; authTime?: number },
  config: Pick<StepUpConfig, 'acrLevels' | 'clockSkewSeconds'>,
  nowSeconds?: number,
): string | null {
  if (result.subject !== request.subject) return 'el IdP devolvió otro usuario';
  return stepUpShortfall(request, result, config, nowSeconds);
}
