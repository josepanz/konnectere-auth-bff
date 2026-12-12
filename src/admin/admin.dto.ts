import { isPermission } from '@konnectere/contracts';
import { z } from 'zod';

export const permissionName = z
  .string()
  .max(128)
  .refine(isPermission, 'formato inválido: debe ser modulo:recurso.accion o platform:admin');

const optionalText = (max: number) => z.string().trim().min(1).max(max);

export const userListQuery = z.object({
  q: z.string().trim().max(100).optional(),
  status: z.enum(['ACTIVE', 'DISABLED']).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.uuid().optional(),
});

export const createUserBody = z
  .object({
    email: z.email().max(254).optional(),
    username: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[A-Za-z0-9._-]+$/, 'sólo letras, dígitos, punto, guion y guion bajo')
      .optional(),
    displayName: optionalText(128).optional(),
    /** Contraseña temporal; debe cumplir la política del proveedor local. */
    password: z.string().min(1).max(256).optional(),
    /** Alternativa a `password`: envía un enlace de un solo uso (requiere `email`). */
    invite: z.boolean().default(false),
    roleIds: z.array(z.uuid()).max(50).default([]),
    provider: z.string().max(32).optional(),
  })
  .refine((v) => v.email || v.username, 'se requiere email o username')
  .refine(
    (v) => (v.password ? !v.invite : v.invite),
    'indicar `password` o `invite: true`, no ambos',
  )
  .refine((v) => !v.invite || v.email, 'la invitación requiere email');

export const updateUserBody = z
  .object({
    email: z.email().max(254).nullable().optional(),
    username: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[A-Za-z0-9._-]+$/)
      .nullable()
      .optional(),
    displayName: optionalText(128).nullable().optional(),
  })
  .refine((v) => Object.keys(v).length > 0, 'sin cambios');

export const forceResetBody = z.object({
  revokeSessions: z.boolean().default(true),
  provider: z.string().max(32).optional(),
});

export const createRoleBody = z.object({
  name: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/, 'sólo letras, dígitos, punto, guion y guion bajo'),
  description: optionalText(256).optional(),
  permissionIds: z.array(z.uuid()).max(500).default([]),
});

export const updateRoleBody = z
  .object({
    name: createRoleBody.shape.name.optional(),
    description: optionalText(256).nullable().optional(),
  })
  .refine((v) => Object.keys(v).length > 0, 'sin cambios');

export const setRolePermissionsBody = z.object({ permissionIds: z.array(z.uuid()).max(500) });

export const createPermissionBody = z.object({
  name: permissionName,
  description: optionalText(256).optional(),
});

export const updatePermissionBody = z
  .object({
    name: permissionName.optional(),
    description: optionalText(256).nullable().optional(),
  })
  .refine((v) => Object.keys(v).length > 0, 'sin cambios');

export const loginEventsQuery = z.object({
  subject: z.string().max(128).optional(),
  type: z.enum(['LOGIN', 'LOGOUT', 'REFRESH_FAILED', 'LOGIN_FAILED', 'PASSWORD_RESET']).optional(),
  provider: z.string().max(32).optional(),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.uuid().optional(),
});

export const idParam = z.uuid();
