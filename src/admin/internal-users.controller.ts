import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Put,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiHeader, ApiOperation, ApiSecurity, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { ServiceAuthGuard } from '@konnectere/bff-kit';
import { parseOrBadRequest } from '../common/zod.js';
import { AdminRepository } from './admin.repository.js';
import {
  createUserBody,
  forceResetBody,
  idParam,
  loginEventsQuery,
  updateUserBody,
  userListQuery,
} from './admin.dto.js';
import { AdminService } from './admin.service.js';

/** API interna M2M (`X-Api-Key`) para administrar usuarios. No pasa por sesión de usuario ni CSRF. */
@ApiTags('internal')
@Controller('internal')
@UseGuards(ServiceAuthGuard)
@SkipThrottle()
@ApiSecurity('api-key')
@ApiHeader({ name: 'X-Api-Key', required: true })
export class InternalUsersController {
  constructor(
    private readonly admin: AdminRepository,
    private readonly service: AdminService,
  ) {}

  @Get('users')
  @ApiOperation({ summary: 'Lista usuarios (cursor por id descendente, búsqueda q)' })
  async list(@Query() query: unknown) {
    const filter = parseOrBadRequest(userListQuery, query);
    const rows = await this.admin.listUsers({ ...filter, limit: filter.limit + 1 });
    const items = rows.slice(0, filter.limit);
    return { items, nextCursor: rows.length > filter.limit ? (items.at(-1)?.id ?? null) : null };
  }

  @Get('users/:id')
  @ApiOperation({ summary: 'Detalle con identidades, roles y permisos efectivos (base de datos)' })
  get(@Param('id') id: string) {
    return this.admin.getUser(parseOrBadRequest(idParam, id));
  }

  @Post('users')
  @ApiOperation({
    summary: 'Crea un usuario local (password temporal o invitación por reset-token)',
  })
  create(@Body() body: unknown) {
    return this.service.createUser(parseOrBadRequest(createUserBody, body));
  }

  @Patch('users/:id')
  @ApiOperation({ summary: 'Edita email, username y nombre' })
  async update(@Param('id') id: string, @Body() body: unknown) {
    const uid = parseOrBadRequest(idParam, id);
    await this.admin.updateUser(uid, parseOrBadRequest(updateUserBody, body));
    return this.admin.getUser(uid);
  }

  @Post('users/:id/enable')
  @HttpCode(204)
  @ApiOperation({ summary: 'Habilita el usuario' })
  enable(@Param('id') id: string) {
    return this.service.enable(parseOrBadRequest(idParam, id));
  }

  @Post('users/:id/disable')
  @HttpCode(200)
  @ApiOperation({
    summary: 'Deshabilita el usuario y revoca sus sesiones si la estrategia lo permite',
  })
  disable(@Param('id') id: string) {
    return this.service.disable(parseOrBadRequest(idParam, id));
  }

  @Post('users/:id/unlock')
  @HttpCode(204)
  @ApiOperation({ summary: 'Limpia intentos fallidos y bloqueo' })
  unlock(@Param('id') id: string) {
    return this.service.unlock(parseOrBadRequest(idParam, id));
  }

  @Post('users/:id/force-reset')
  @HttpCode(200)
  @ApiOperation({ summary: 'Emite un token de reset de un solo uso y lo envía por el Notifier' })
  forceReset(@Param('id') id: string, @Body() body: unknown) {
    const parsed = parseOrBadRequest(forceResetBody, body ?? {});
    return this.service.forceReset(
      parseOrBadRequest(idParam, id),
      parsed.revokeSessions,
      parsed.provider,
    );
  }

  @Post('users/:id/sessions/revoke')
  @HttpCode(200)
  @ApiOperation({ summary: 'Revoca las sesiones del usuario (409 con SESSION_STRATEGY=jwt)' })
  revokeSessions(@Param('id') id: string) {
    return this.service.revokeSessions(parseOrBadRequest(idParam, id));
  }

  @Delete('users/:id/identities/:identityId')
  @HttpCode(204)
  @ApiOperation({ summary: 'Desvincula una identidad' })
  deleteIdentity(@Param('id') id: string, @Param('identityId') identityId: string) {
    return this.admin.deleteIdentity(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(idParam, identityId),
    );
  }

  @Put('users/:id/roles/:roleId')
  @HttpCode(204)
  @ApiOperation({ summary: 'Asigna un rol (idempotente)' })
  addRole(@Param('id') id: string, @Param('roleId') roleId: string) {
    return this.admin.addUserRole(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(idParam, roleId),
    );
  }

  @Delete('users/:id/roles/:roleId')
  @HttpCode(204)
  @ApiOperation({ summary: 'Quita un rol (idempotente)' })
  removeRole(@Param('id') id: string, @Param('roleId') roleId: string) {
    return this.admin.removeUserRole(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(idParam, roleId),
    );
  }

  @Get('login-events')
  @ApiOperation({
    summary: 'Eventos de autenticación filtrables (subject, type, provider, from, to)',
  })
  async loginEvents(@Query() query: unknown) {
    const filter = parseOrBadRequest(loginEventsQuery, query);
    const rows = await this.admin.listLoginEvents({ ...filter, limit: filter.limit + 1 });
    const items = rows.slice(0, filter.limit);
    return {
      items: items.map((row) => ({
        id: row.id,
        subject: row.subject,
        type: row.type,
        provider: row.provider,
        method: row.method,
        ip: row.ip,
        userAgent: row.userAgent,
        requestId: row.requestId,
        createdAt: row.createdAt.toISOString(),
      })),
      nextCursor: rows.length > filter.limit ? (items.at(-1)?.id ?? null) : null,
    };
  }
}
