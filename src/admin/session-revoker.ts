import { ConflictException, Inject, Injectable, Optional } from '@nestjs/common';
import { REDIS_CLIENT, SESSION_KEY_PREFIX, SESSION_OPTIONS } from '@konnectere/bff-kit';
import { APP_CONFIG, type AppConfig } from '../config/app-config.js';

/** Subconjunto de ioredis necesario para localizar y borrar sesiones. */
export interface ScannableRedis {
  scan(cursor: string, ...args: (string | number)[]): Promise<[string, string[]]>;
  get(key: string): Promise<string | null>;
  del(...keys: string[]): Promise<unknown>;
}

/**
 * Revoca todas las sesiones de un usuario. Sólo es posible con `SESSION_STRATEGY=redis`: con `jwt` la sesión vive
 * en la cookie del cliente y no hay forma de invalidarla del lado servidor (ADR 0004) -> 409.
 */
@Injectable()
export class SessionRevoker {
  private readonly prefix: string;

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

  /** Devuelve la cantidad de sesiones borradas. */
  async revokeUser(userId: string): Promise<number> {
    if (!this.supported) {
      throw new ConflictException(
        'La estrategia de sesión jwt no permite revocar sesiones del lado servidor; usar SESSION_STRATEGY=redis',
      );
    }
    const redis = this.redis as ScannableRedis;
    let cursor = '0';
    let revoked = 0;
    do {
      const [next, keys] = await redis.scan(cursor, 'MATCH', `${this.prefix}*`, 'COUNT', 200);
      cursor = next;
      for (const key of keys) {
        const raw = await redis.get(key);
        if (!raw) continue;
        let session: unknown;
        try {
          session = JSON.parse(raw);
        } catch {
          continue;
        }
        if (
          typeof session === 'object' &&
          session !== null &&
          (session as { userId?: unknown }).userId === userId
        ) {
          await redis.del(key);
          revoked += 1;
        }
      }
    } while (cursor !== '0');
    return revoked;
  }
}
