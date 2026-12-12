import { Controller, Get, Inject } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  HealthCheck,
  HealthCheckService,
  HealthIndicatorService,
  type HealthIndicatorResult,
} from '@nestjs/terminus';
import { REDIS_CLIENT } from '@konnectere/bff-kit';
import { Optional } from '@nestjs/common';
import { OidcProvider } from '../providers/oidc.provider.js';
import { ProviderRegistry } from '../providers/provider.registry.js';
import { AuthRepository } from '../repository/auth.repository.js';

interface Pingable {
  ping(): Promise<unknown>;
}

const withTimeout = <T>(promise: Promise<T>, ms: number): Promise<T> =>
  Promise.race([
    promise,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timeout')), ms).unref()),
  ]);

@ApiTags('health')
@Controller('health')
export class HealthController {
  constructor(
    private readonly health: HealthCheckService,
    private readonly indicators: HealthIndicatorService,
    private readonly repo: AuthRepository,
    private readonly registry: ProviderRegistry,
    @Optional() @Inject(REDIS_CLIENT) private readonly redis?: Partial<Pingable>,
  ) {}

  /** Liveness: el proceso responde. */
  @Get()
  @HealthCheck()
  @ApiOperation({ summary: 'Liveness' })
  live() {
    return this.health.check([]);
  }

  /** Readiness: Redis (si la estrategia es redis), Postgres y discovery de cada proveedor OIDC. */
  @Get('ready')
  @HealthCheck()
  @ApiOperation({ summary: 'Readiness (Redis, Postgres, discovery OIDC)' })
  ready() {
    const checks: (() => Promise<HealthIndicatorResult>)[] = [
      () => this.probe('postgres', () => this.repo.ping()),
    ];
    if (this.redis && typeof this.redis.ping === 'function') {
      const redis = this.redis as Pingable;
      checks.push(() => this.probe('redis', () => redis.ping()));
    }
    for (const provider of this.registry.all()) {
      if (provider instanceof OidcProvider) {
        checks.push(() => this.probe(`oidc:${provider.config.id}`, () => provider.port.ready()));
      }
    }
    return this.health.check(checks);
  }

  private async probe(key: string, fn: () => Promise<unknown>): Promise<HealthIndicatorResult> {
    const session = this.indicators.check(key);
    try {
      await withTimeout(fn(), 3000);
      return session.up();
    } catch (error) {
      return session.down(error instanceof Error ? error.message : 'error');
    }
  }
}
