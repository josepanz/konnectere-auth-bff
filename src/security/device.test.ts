import { describe, expect, it } from 'vitest';
import {
  describeUserAgent,
  deviceFingerprint,
  deviceLabel,
  maskIp,
  resolveDeviceId,
} from './device.js';

const WIN =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36';

describe('huella de dispositivo', () => {
  it('estable ante cambios de versión; distinta entre cookie, navegador o SO', () => {
    const base = deviceFingerprint('id-1', WIN);
    expect(base).toMatch(/^[0-9a-f]{64}$/);
    expect(deviceFingerprint('id-1', WIN.replace('120.0', '121.0'))).toBe(base);
    expect(deviceFingerprint('id-2', WIN)).not.toBe(base);
    expect(deviceFingerprint('id-1', WIN.replace('Windows NT 10.0', 'Linux'))).not.toBe(base);
    expect(deviceFingerprint('id-1', 'Mozilla/5.0 (X11; Linux) Firefox/120.0')).not.toBe(base);
    expect(base).not.toContain('Mozilla');
  });

  it.each([
    [WIN, 'Chrome', 'Windows'],
    ['Mozilla/5.0 (Windows NT 10.0) Edg/120.0 Chrome/120.0 Safari/537', 'Edge', 'Windows'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Safari/605', 'Safari', 'macOS'],
    ['Mozilla/5.0 (iPhone; CPU iPhone OS 17) Safari/605', 'Safari', 'iOS'],
    [undefined, 'Navegador', 'SO desconocido'],
  ])('describe %s', (ua, browser, os) => {
    expect(describeUserAgent(ua)).toEqual({ browser, os });
    expect(deviceLabel(ua)).toBe(`${browser} en ${os}`);
  });

  it('enmascara la IP (v4, v4-mapeada y v6)', () => {
    expect(maskIp('203.0.113.77')).toBe('203.0.113.0');
    expect(maskIp('::ffff:203.0.113.77')).toBe('203.0.113.0');
    expect(maskIp('2001:db8:85a3:8d3:1319:8a2e:370:7348')).toBe('2001:db8:85a3::');
    expect(maskIp(undefined)).toBeUndefined();
    expect(maskIp('no-es-ip')).toBeUndefined();
  });

  it('resolveDeviceId reutiliza un id válido y crea otro si falta o es inválido', () => {
    const fresh = resolveDeviceId(undefined);
    expect(fresh.fresh).toBe(true);
    expect(resolveDeviceId(fresh.id)).toEqual({ id: fresh.id, fresh: false });
    expect(resolveDeviceId('../../x').fresh).toBe(true);
  });
});
