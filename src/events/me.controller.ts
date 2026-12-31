import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { ApiCookieAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  AllowAnySession,
  CurrentSession,
  SessionGuard,
  type StoredSession,
} from '@konnectere/bff-kit';
import { eventsQuery } from '../auth/auth.dto.js';
import { SESSION_SECURITY_SCHEME } from '../common/cookies.js';
import { parseOrBadRequest } from '../common/zod.js';
import { AuthRepository } from '../repository/auth.repository.js';

@ApiTags('me')
@Controller('me')
@UseGuards(SessionGuard)
@AllowAnySession()
@ApiCookieAuth(SESSION_SECURITY_SCHEME)
export class MeController {
  constructor(private readonly repo: AuthRepository) {}

  @Get('login-events')
  @ApiOperation({ summary: 'Historial de eventos de autenticación propios (paginado por cursor)' })
  async loginEvents(@CurrentSession() session: StoredSession, @Query() query: unknown) {
    const { limit, cursor } = parseOrBadRequest(eventsQuery, query);
    const rows = await this.repo.listLoginEvents(session.userId, limit + 1, cursor);
    const page = rows.slice(0, limit);
    return {
      items: page.map((row) => ({
        id: row.id,
        type: row.type,
        provider: row.provider,
        method: row.method,
        ip: row.ip,
        userAgent: row.userAgent,
        createdAt: row.createdAt.toISOString(),
      })),
      nextCursor: rows.length > limit ? (page.at(-1)?.id ?? null) : null,
    };
  }
}
