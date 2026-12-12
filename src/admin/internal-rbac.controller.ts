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
  UseGuards,
} from '@nestjs/common';
import { ApiHeader, ApiOperation, ApiSecurity, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { ServiceAuthGuard } from '@konnectere/bff-kit';
import { parseOrBadRequest } from '../common/zod.js';
import { AdminRepository } from './admin.repository.js';
import {
  createPermissionBody,
  createRoleBody,
  idParam,
  setRolePermissionsBody,
  updatePermissionBody,
  updateRoleBody,
} from './admin.dto.js';

/** API interna M2M para roles y permisos de la base de datos de auth. */
@ApiTags('internal')
@Controller('internal')
@UseGuards(ServiceAuthGuard)
@SkipThrottle()
@ApiSecurity('api-key')
@ApiHeader({ name: 'X-Api-Key', required: true })
export class InternalRbacController {
  constructor(private readonly admin: AdminRepository) {}

  @Get('roles')
  @ApiOperation({ summary: 'Lista roles con sus permisos y cantidad de usuarios' })
  async roles() {
    return { items: await this.admin.listRoles() };
  }

  @Get('roles/:id')
  role(@Param('id') id: string) {
    return this.admin.getRole(parseOrBadRequest(idParam, id));
  }

  @Post('roles')
  createRole(@Body() body: unknown) {
    return this.admin.createRole(parseOrBadRequest(createRoleBody, body));
  }

  @Patch('roles/:id')
  updateRole(@Param('id') id: string, @Body() body: unknown) {
    return this.admin.updateRole(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(updateRoleBody, body),
    );
  }

  @Delete('roles/:id')
  @HttpCode(204)
  deleteRole(@Param('id') id: string) {
    return this.admin.deleteRole(parseOrBadRequest(idParam, id));
  }

  @Put('roles/:id/permissions')
  @ApiOperation({ summary: 'Reemplaza el conjunto de permisos del rol (transacción)' })
  setPermissions(@Param('id') id: string, @Body() body: unknown) {
    return this.admin.setRolePermissions(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(setRolePermissionsBody, body).permissionIds,
    );
  }

  @Put('roles/:id/permissions/:permissionId')
  @HttpCode(204)
  addPermission(@Param('id') id: string, @Param('permissionId') permissionId: string) {
    return this.admin.addRolePermission(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(idParam, permissionId),
    );
  }

  @Delete('roles/:id/permissions/:permissionId')
  @HttpCode(204)
  removePermission(@Param('id') id: string, @Param('permissionId') permissionId: string) {
    return this.admin.removeRolePermission(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(idParam, permissionId),
    );
  }

  @Get('permissions')
  async permissions() {
    return { items: await this.admin.listPermissions() };
  }

  @Post('permissions')
  @ApiOperation({ summary: 'Crea un permiso (formato modulo:recurso.accion o platform:admin)' })
  createPermission(@Body() body: unknown) {
    return this.admin.createPermission(parseOrBadRequest(createPermissionBody, body));
  }

  @Patch('permissions/:id')
  updatePermission(@Param('id') id: string, @Body() body: unknown) {
    return this.admin.updatePermission(
      parseOrBadRequest(idParam, id),
      parseOrBadRequest(updatePermissionBody, body),
    );
  }

  @Delete('permissions/:id')
  @HttpCode(204)
  deletePermission(@Param('id') id: string) {
    return this.admin.deletePermission(parseOrBadRequest(idParam, id));
  }
}
