import { describe, expect, it, vi } from 'vitest';
import {
  DisabledCaptchaVerifier,
  SiteverifyCaptchaVerifier,
  captchaVerifierFor,
} from './captcha.js';

const CONFIG = {
  url: 'https://captcha.acme.test/captcha/v1/siteverify',
  secret: 'site-secret-example',
  action: 'login',
  hostnames: ['app.acme.test'],
  timeoutMs: 1000,
};

const reply = (status: number, body: unknown) =>
  vi.fn(async () => new Response(JSON.stringify(body), { status }));

describe('captcha del login local', () => {
  it('apagado por defecto: no verifica nada', async () => {
    const verifier = captchaVerifierFor(undefined, vi.fn());
    expect(verifier).toBeInstanceOf(DisabledCaptchaVerifier);
    expect(verifier.enabled).toBe(false);
    await expect(verifier.verify({ token: undefined })).resolves.toBe('ok');
  });

  it('siteverify: manda secreta, token, IP, UA e idempotency_key propia', async () => {
    const fetchImpl = reply(200, { success: true, action: 'login', hostname: 'app.acme.test' });
    const verifier = new SiteverifyCaptchaVerifier(CONFIG, fetchImpl);
    await expect(
      verifier.verify({ token: 'GCT1.token', ip: '203.0.113.9', userAgent: 'Firefox' }),
    ).resolves.toBe('ok');
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(CONFIG.url);
    const form = new URLSearchParams(init.body as string);
    expect(form.get('secret')).toBe(CONFIG.secret);
    expect(form.get('response')).toBe('GCT1.token');
    expect(form.get('remoteip')).toBe('203.0.113.9');
    expect(form.get('remoteua')).toBe('Firefox');
    expect(form.get('idempotency_key')).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('rechaza sin token, con success false, otra acción u otro hostname', async () => {
    const ok = { success: true, action: 'login', hostname: 'app.acme.test' };
    const cases: Array<[unknown, string | undefined]> = [
      [ok, undefined],
      [{ ...ok, success: false }, 't'],
      [{ ...ok, action: 'signup' }, 't'],
      [{ ...ok, hostname: 'evil.test' }, 't'],
    ];
    for (const [body, token] of cases) {
      const fetchImpl = reply(200, body);
      await expect(
        new SiteverifyCaptchaVerifier(CONFIG, fetchImpl).verify({ token }),
      ).resolves.toBe('rejected');
    }
    await expect(
      new SiteverifyCaptchaVerifier(CONFIG, reply(400, {})).verify({ token: 't' }),
    ).resolves.toBe('rejected');
  });

  it('verificador caído o 5xx -> unavailable', async () => {
    await expect(
      new SiteverifyCaptchaVerifier(CONFIG, reply(503, {})).verify({ token: 't' }),
    ).resolves.toBe('unavailable');
    const down = vi.fn(async () => {
      throw new TypeError('fetch failed');
    });
    await expect(new SiteverifyCaptchaVerifier(CONFIG, down).verify({ token: 't' })).resolves.toBe(
      'unavailable',
    );
  });
});
