import { createHash, randomUUID } from 'node:crypto';

export const DEVICE_COOKIE = 'knx_did';
export const DEVICE_COOKIE_MAX_AGE_SECONDS = 400 * 24 * 3600;
const DEVICE_ID = /^[0-9a-f-]{36}$/;

/** Id de dispositivo de la cookie si es válido; si no, uno nuevo (`fresh` indica que hay que escribir la cookie). */
export function resolveDeviceId(raw: string | undefined): { id: string; fresh: boolean } {
  return raw && DEVICE_ID.test(raw) ? { id: raw, fresh: false } : { id: randomUUID(), fresh: true };
}

/** Familia de navegador y sistema (sin versiones, para que una actualización no cuente como dispositivo nuevo). */
export function describeUserAgent(userAgent: string | undefined): { browser: string; os: string } {
  const ua = userAgent ?? '';
  const browser =
    [
      ['Edg/', 'Edge'],
      ['OPR/', 'Opera'],
      ['Firefox/', 'Firefox'],
      ['Chrome/', 'Chrome'],
      ['Safari/', 'Safari'],
    ].find(([token]) => ua.includes(token as string))?.[1] ?? 'Navegador';
  const os =
    [
      ['Windows', 'Windows'],
      ['Android', 'Android'],
      ['iPhone', 'iOS'],
      ['iPad', 'iOS'],
      ['Mac OS X', 'macOS'],
      ['Linux', 'Linux'],
    ].find(([token]) => ua.includes(token as string))?.[1] ?? 'SO desconocido';
  return { browser, os };
}

/**
 * Huella estable del dispositivo: id de la cookie + familia de navegador/SO. SHA-256 hex (64 caracteres). Content la
 * vuelve a hashear con su pepper; nunca recibe el user-agent crudo ni el id de la cookie.
 */
export function deviceFingerprint(deviceId: string, userAgent: string | undefined): string {
  const { browser, os } = describeUserAgent(userAgent);
  return createHash('sha256').update(`${deviceId}|${browser}|${os}`).digest('hex');
}

export function deviceLabel(userAgent: string | undefined): string {
  const { browser, os } = describeUserAgent(userAgent);
  return `${browser} en ${os}`;
}

/** Enmascara la IP: IPv4 sin el último octeto; IPv6 sólo los primeros tres grupos. */
export function maskIp(ip: string | undefined): string | undefined {
  if (!ip) return undefined;
  const v4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0`;
  if (ip.includes(':')) {
    const groups = ip.split(':').filter(Boolean).slice(0, 3);
    return groups.length > 0 ? `${groups.join(':')}::` : undefined;
  }
  return undefined;
}
