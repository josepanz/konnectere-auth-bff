import {
  ConflictException,
  Inject,
  Injectable,
  Logger,
  type OnModuleInit,
  Optional,
} from '@nestjs/common';
import { REDIS_CLIENT, SESSION_KEY_PREFIX, SESSION_OPTIONS } from '@konnectere/bff-kit';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';

/** Subconjunto de ioredis necesario para localizar y borrar sesiones. */
export interface ScannableRedis {
  scan(cursor: string, ...args: (string | number)[]): Promise<[string, string[]]>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ...args: (string | number)[]): Promise<unknown>;
  del(...keys: string[]): Promise<unknown>;
  sadd(key: string, ...members: string[]): Promise<unknown>;
  smembers(key: string): Promise<string[]>;
  expire(key: string, seconds: number): Promise<unknown>;
}

/** Índice usuario -> sids (set de Redis). Permite revocar en O(sesiones del usuario) en vez de O(N) con SCAN. */
export const USER_INDEX_PREFIX = 'knx:usess:';
/** Marca (epoch ms) de cuándo se empezó a indexar: antes de ella pudo haber sesiones sin índice. */
export const INDEX_SINCE_KEY = 'knx:usess-since';

/**
 * Revoca todas las sesiones de un usuario. Sólo es posible con `SESSION_STRATEGY=redis`: con `jwt` la sesión vive
 * en la cookie del cliente y no hay forma de invalidarla del lado servidor (ADR 0004) -> 409.
 */
@Injectable()
export class SessionRevoker implements OnModuleInit {
  private readonly logger = new Logger(SessionRevoker.name);
  private readonly prefix: string;
  /** Hasta cuándo (epoch ms) pueden existir sesiones previas al índice; null = desconocido -> escanear. */
  private legacyUntil: number | null = null;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Optional() @Inject(REDIS_CLIENT) private readonly redis?: Partial<ScannableRedis>,
    @Optional() @Inject(SESSION_OPTIONS) options?: { keyPrefix?: string },
  ) {
    this.prefix = options?.keyPrefix ?? SESSION_KEY_PREFIX;
  }

  get supported(): boolean {
    return this.config.session.strategy === 'redis' && typeof this.redis?.scan === 'function';
  }

  /**
   * Fija la marca de inicio del índice (SET NX, compartida entre réplicas). Las sesiones creadas antes no están
   * indexadas pero expiran como máximo a los `absoluteTtlSeconds`: hasta entonces `revokeUser` complementa con SCAN.
   */
  async onModuleInit(): Promise<void> {
    if (!this.supported) return;
    const redis = this.redis as ScannableRedis;
    try {
      await redis.set(INDEX_SINCE_KEY, String(Date.now()), 'NX');
      const since = Number(await redis.get(INDEX_SINCE_KEY));
      if (Number.isFinite(since) && since > 0) {
        this.legacyUntil = since + this.config.session.absoluteTtlSeconds * 1000;
      }
    } catch (error) {
      this.logger.warn(
        `No se pudo fijar la marca del índice de sesiones; se usará SCAN: ${error instanceof Error ? error.message : 'error'}`,
      );
    }
  }

  /** Registra la sesión en el índice del usuario (no-op con la estrategia jwt). El TTL del set cubre la vida máxima. */
  async track(userId: string, sid: string): Promise<void> {
    if (!this.supported) return;
    const redis = this.redis as ScannableRedis;
    const key = `${USER_INDEX_PREFIX}${userId}`;
    await redis.sadd(key, sid);
    await redis.expire(key, this.config.session.absoluteTtlSeconds);
  }

  /** Devuelve la cantidad de sesiones borradas. */
  async revokeUser(userId: string): Promise<number> {
    if (!this.supported) {
      throw new ConflictException(
        'La estrategia de sesión jwt no permite revocar sesiones del lado servidor; usar SESSION_STRATEGY=redis',
      );
    }
    const redis = this.redis as ScannableRedis;
    const indexKey = `${USER_INDEX_PREFIX}${userId}`;
    const sids = await redis.smembers(indexKey);
    const keys = new Set(sids.map((sid) => `${this.prefix}${sid}`));
    let revoked = 0;
    for (const key of keys) {
      const raw = await redis.get(key);
      if (!raw) continue;
      await redis.del(key);
      revoked += 1;
    }
    await redis.del(indexKey);
    if (this.legacyUntil === null || Date.now() < this.legacyUntil) {
      revoked += await this.revokeLegacy(userId, keys);
    }
    return revoked;
  }

  /** Compatibilidad: sesiones anteriores al índice (SCAN completo, sólo durante la ventana de transición). */
  private async revokeLegacy(userId: string, already: Set<string>): Promise<number> {
    const redis = this.redis as ScannableRedis;
    let cursor = '0';
    let revoked = 0;
    do {
      const [next, found] = await redis.scan(cursor, 'MATCH', `${this.prefix}*`, 'COUNT', 200);
      cursor = next;
      for (const key of found) {
        if (already.has(key)) continue;
        const raw = await redis.get(key);
        if (!raw) continue;
        if (ownedBy(raw, userId)) {
          await redis.del(key);
          revoked += 1;
        }
      }
    } while (cursor !== '0');
    return revoked;
  }
}

function ownedBy(raw: string, userId: string): boolean {
  try {
    const session: unknown = JSON.parse(raw);
    return (
      typeof session === 'object' &&
      session !== null &&
      (session as { userId?: unknown }).userId === userId
    );
  } catch {
    return false;
  }
}
