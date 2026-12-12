export interface SessionTtl {
  idleTtlSeconds: number;
  absoluteTtlSeconds: number;
}

/** Vencimiento deslizante acotado por el absoluto: min(ahora + idle, creación + absoluto). */
export function slidingExpiry(
  createdAt: number,
  ttl: SessionTtl,
  now: number = Date.now(),
): number {
  return Math.min(now + ttl.idleTtlSeconds * 1000, createdAt + ttl.absoluteTtlSeconds * 1000);
}

export function secondsUntil(epochMs: number, now: number = Date.now()): number {
  return Math.max(1, Math.ceil((epochMs - now) / 1000));
}
