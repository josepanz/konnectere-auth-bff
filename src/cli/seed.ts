/**
 * Seed de DESARROLLO: roles/permisos de ejemplo y un usuario admin local.
 * Uso: `pnpm build && pnpm db:seed` (lee .env). Se niega a correr en producción.
 */
import { PrismaPg } from '@prisma/adapter-pg';
import { PasswordService } from '../providers/local.provider.js';
import { PrismaClient } from '../generated/prisma/client.js';

const ROLES: Record<string, string[]> = {
  'platform-admin': ['platform:admin', 'admin:audit.verify', 'admin:data-audit.read'],
  // Consulta y verifica la auditoría (eventos, cambios de datos e integridad) sin ser administrador total.
  'admin-auditor': ['admin:audit.read', 'admin:audit.verify', 'admin:data-audit.read'],
  'content-manager': [
    'content:templates.read',
    'content:templates.write',
    'content:messages.read',
    'content:messages.read-content',
    'content:notifications.send',
    'content:broadcasts.read',
    'content:broadcasts.write',
    'content:announcements.read',
    'content:announcements.write',
    'content:events.read',
    'content:events.write',
    // Motor de reglas de notificación: reglas, vista previa, prueba y ejecuciones.
    'content:rules.read',
    'content:rules.write',
  ],
  'crm-manager': [
    'crm:contacts.read',
    'crm:contacts.write',
    'crm:contacts.remove',
    'crm:deals.read',
    'crm:deals.write',
  ],
  'crm-viewer': ['crm:contacts.read', 'crm:deals.read'],
};

async function main(): Promise<void> {
  if (process.env.NODE_ENV === 'production') throw new Error('El seed no corre en producción');
  const url = process.env.DATABASE_URL;
  const email = process.env.SEED_ADMIN_EMAIL;
  const password = process.env.SEED_ADMIN_PASSWORD;
  if (!url || !email || !password) {
    throw new Error('Faltan DATABASE_URL, SEED_ADMIN_EMAIL o SEED_ADMIN_PASSWORD');
  }
  const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: url }) });
  try {
    for (const [roleName, permissions] of Object.entries(ROLES)) {
      const role = await prisma.role.upsert({
        where: { name: roleName },
        update: {},
        create: { name: roleName },
      });
      for (const name of permissions) {
        const permission = await prisma.permission.upsert({
          where: { name },
          update: {},
          create: { name },
        });
        await prisma.rolePermission.upsert({
          where: { roleId_permissionId: { roleId: role.id, permissionId: permission.id } },
          update: {},
          create: { roleId: role.id, permissionId: permission.id },
        });
      }
    }
    const hasher = new PasswordService({
      memoryKiB: Number(process.env.ARGON2_MEMORY_KIB ?? 19456),
      timeCost: Number(process.env.ARGON2_TIME_COST ?? 2),
    });
    const normalized = email.toLowerCase();
    const user = await prisma.user.upsert({
      where: { email: normalized },
      update: {},
      create: {
        email: normalized,
        username: 'admin',
        displayName: 'Admin (DEV)',
        passwordHash: await hasher.hash(password),
      },
    });
    const admin = await prisma.role.findUniqueOrThrow({ where: { name: 'platform-admin' } });
    await prisma.userRole.upsert({
      where: { userId_roleId: { userId: user.id, roleId: admin.id } },
      update: {},
      create: { userId: user.id, roleId: admin.id },
    });
    process.stdout.write(`Seed OK: usuario ${normalized} con rol platform-admin\n`);
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
