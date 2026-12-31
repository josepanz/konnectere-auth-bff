import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { parseProviders, type OidcProviderConfig } from '../config/providers-config.js';
import { AccessTokenError } from './access-token.js';
import {
  OpenIdClientPortFactory,
  authorizationParameters,
  isIdpUnavailable,
  resourceParameters,
  type OidcPort,
} from './oidc.port.js';

const API = 'https://api.acme.test';
const BILLING = 'urn:acme:billing';

describe('resourceParameters / authorizationParameters', () => {
  it('repite resource por cada indicador y mantiene PKCE S256', () => {
    expect(resourceParameters(undefined).toString()).toBe('');
    const params = authorizationParameters({
      redirectUri: 'https://app.acme.test/cb',
      scope: 'openid email',
      codeChallenge: 'challenge',
      state: 's',
      nonce: 'n',
      resource: [API, BILLING],
    });
    expect(params.getAll('resource')).toEqual([API, BILLING]);
    expect(params.get('code_challenge')).toBe('challenge');
    expect(params.get('code_challenge_method')).toBe('S256');
    expect(params.get('redirect_uri')).toBe('https://app.acme.test/cb');
  });
});

/** IdP falso mínimo (discovery, JWKS y /token) para probar el puerto real de openid-client. */
describe('OpenIdClientPort contra un IdP falso', () => {
  let server: Server;
  let issuer: string;
  let privateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
  let jwk: JWK;
  const tokenRequests: URLSearchParams[] = [];
  let nextAccessToken = '';
  /** Respuesta forzada del endpoint de tokens (simula invalid_grant o un 5xx). */
  let tokenReply: { status: number; body: unknown } | undefined;
  const revocations: URLSearchParams[] = [];
  let port: OidcPort;
  let cfg: OidcProviderConfig;

  const body = (req: IncomingMessage) =>
    new Promise<string>((resolve) => {
      let data = '';
      req.on('data', (chunk: Buffer) => (data += chunk.toString('utf8')));
      req.on('end', () => resolve(data));
    });

  const sign = (payload: Record<string, unknown>, aud: string | string[]) =>
    new SignJWT(payload)
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setAudience(aud)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);

  beforeAll(async () => {
    const pair = await generateKeyPair('RS256');
    privateKey = pair.privateKey;
    jwk = { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
    server = createServer((req, res) => {
      void (async () => {
        const json = (status: number, value: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(JSON.stringify(value));
        };
        if (req.url === '/.well-known/openid-configuration') {
          return json(200, {
            issuer,
            authorization_endpoint: `${issuer}/oauth2/authorize`,
            token_endpoint: `${issuer}/oauth2/token`,
            jwks_uri: `${issuer}/jwks`,
            revocation_endpoint: `${issuer}/oauth2/revoke`,
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['RS256'],
          });
        }
        if (req.url === '/jwks') return json(200, { keys: [jwk] });
        if (req.url === '/oauth2/revoke' && req.method === 'POST') {
          revocations.push(new URLSearchParams(await body(req)));
          res.writeHead(200);
          return res.end();
        }
        if (req.url === '/oauth2/token' && req.method === 'POST') {
          const form = new URLSearchParams(await body(req));
          tokenRequests.push(form);
          if (tokenReply) return json(tokenReply.status, tokenReply.body);
          const idToken =
            form.get('grant_type') === 'authorization_code'
              ? await sign({ sub: 'usr_1', nonce: 'n-1', email: 'ana@acme.test' }, 'cl_acme')
              : undefined;
          return json(200, {
            access_token: nextAccessToken,
            token_type: 'Bearer',
            expires_in: 900,
            refresh_token: 'grt1_next',
            ...(idToken ? { id_token: idToken } : {}),
          });
        }
        return json(404, { error: 'not_found' });
      })();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    cfg = parseProviders(
      ['acme'],
      {
        AUTH_ACME_PRESET: 'guardian',
        AUTH_ACME_ISSUER: issuer,
        AUTH_ACME_ALLOW_INSECURE: 'true',
        AUTH_ACME_CLIENT_ID: 'cl_acme',
        AUTH_ACME_CLIENT_SECRET: 'secret',
        AUTH_ACME_RESOURCE: `${API},${BILLING}`,
      },
      { publicApiUrl: 'http://localhost:3001', isProduction: false },
    )[0] as OidcProviderConfig;
    port = new OpenIdClientPortFactory().create(cfg);
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('la URL de autorización lleva resource, PKCE S256, state y nonce', async () => {
    const auth = await port.createAuthorization({
      redirectUri: cfg.redirectUri,
      scope: cfg.scopes,
      resource: cfg.resource ?? [],
    });
    expect(auth.url.origin + auth.url.pathname).toBe(`${issuer}/oauth2/authorize`);
    expect(auth.url.searchParams.getAll('resource')).toEqual([API, BILLING]);
    expect(auth.url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(auth.url.searchParams.get('code_challenge')).toBeTruthy();
    expect(auth.url.searchParams.get('state')).toBe(auth.state);
    expect(auth.url.searchParams.get('nonce')).toBe(auth.nonce);
  });

  it('el canje del código y el refresh envían resource y code_verifier', async () => {
    nextAccessToken = await sign({ sub: 'usr_1', permissions: ['orders:read'] }, [API, issuer]);
    const callback = new URL(cfg.redirectUri);
    callback.search = '?code=c-1&state=s-1';
    const tokens = await port.exchange(callback, {
      codeVerifier: 'verifier-1',
      state: 's-1',
      nonce: 'n-1',
    });
    expect(tokens.idClaims).toMatchObject({ sub: 'usr_1' });
    const exchange = tokenRequests.at(-1) as URLSearchParams;
    expect(exchange.get('grant_type')).toBe('authorization_code');
    expect(exchange.get('code_verifier')).toBe('verifier-1');
    expect(exchange.getAll('resource')).toEqual([API, BILLING]);

    await port.refresh('grt1_prev');
    const refresh = tokenRequests.at(-1) as URLSearchParams;
    expect(refresh.get('grant_type')).toBe('refresh_token');
    expect(refresh.get('refresh_token')).toBe('grt1_prev');
    expect(refresh.getAll('resource')).toEqual([API, BILLING]);
  });

  it('clasifica el fallo del refresh: invalid_grant es definitivo, 5xx y red son transitorios', async () => {
    tokenReply = { status: 400, body: { error: 'invalid_grant' } };
    const rejected = await port.refresh('grt1_prev').catch((e: unknown) => e);
    expect(isIdpUnavailable(rejected)).toBe(false);
    tokenReply = { status: 503, body: { error: 'temporarily_unavailable' } };
    const unavailable = await port.refresh('grt1_prev').catch((e: unknown) => e);
    expect(isIdpUnavailable(unavailable)).toBe(true);
    tokenReply = undefined;
    expect(isIdpUnavailable(new TypeError('fetch failed'))).toBe(true);
    expect(isIdpUnavailable(Object.assign(new Error('x'), { cause: { code: 'ETIMEDOUT' } }))).toBe(
      true,
    );
    expect(isIdpUnavailable(Object.assign(new Error('x'), { name: 'TimeoutError' }))).toBe(true);
    expect(isIdpUnavailable(new Error('invalid_grant'))).toBe(false);
    expect(isIdpUnavailable(undefined)).toBe(false);
  });

  it('revoca el refresh token en el revocation_endpoint (RFC 7009)', async () => {
    await expect(port.revoke('grt1_prev', 'refresh_token')).resolves.toBe(true);
    const sent = revocations.at(-1) as URLSearchParams;
    expect(sent.get('token')).toBe('grt1_prev');
    expect(sent.get('token_type_hint')).toBe('refresh_token');
  });

  it('verifica el access token con el JWKS del discovery', async () => {
    const token = await sign({ sub: 'usr_1', permissions: ['orders:read'] }, [API, issuer]);
    await expect(port.verifyAccessToken(token)).resolves.toMatchObject({
      permissions: ['orders:read'],
    });
    const wrongAud = await sign({ sub: 'usr_1' }, 'https://otra.acme.test');
    await expect(port.verifyAccessToken(wrongAud)).rejects.toBeInstanceOf(AccessTokenError);
    const forgedKey = (await generateKeyPair('RS256')).privateKey;
    const forged = await new SignJWT({ sub: 'usr_1' })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setAudience(API)
      .setExpirationTime('5m')
      .sign(forgedKey);
    await expect(port.verifyAccessToken(forged)).rejects.toThrow(/Access token rechazado/);
  });
});
