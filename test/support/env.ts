export const LOGIN_SECRET = Buffer.alloc(32, 7).toString('base64');
export const JWT_KEY = Buffer.alloc(32, 9).toString('base64url');

/** Entorno base de tests: keycloak (claims), auth0 (claims + endpoint), google (database) y local. */
export function testEnv(extra: Record<string, string> = {}): Record<string, string> {
  return {
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: 'postgresql://u:p@localhost:5432/db',
    REDIS_URL: 'redis://localhost:6379',
    LOGIN_STATE_SECRET: LOGIN_SECRET,
    COOKIE_SECURE: 'false',
    APP_BASE_URL: 'http://localhost:5173',
    PUBLIC_API_URL: 'http://localhost:3001',
    ARGON2_MEMORY_KIB: '1024',
    ARGON2_TIME_COST: '1',
    AUTH_PROVIDERS: 'keycloak,auth0,google,local',

    AUTH_KEYCLOAK_TYPE: 'oidc',
    AUTH_KEYCLOAK_ISSUER: 'http://kc.test/realms/konnectere',
    AUTH_KEYCLOAK_ALLOW_INSECURE: 'true',
    AUTH_KEYCLOAK_CLIENT_ID: 'knx',
    AUTH_KEYCLOAK_CLIENT_SECRET: 'secret',
    AUTH_KEYCLOAK_PERMISSIONS_CLAIM_PATH: 'resource_access.*.roles',
    AUTH_KEYCLOAK_ROLES_CLAIM_PATH: 'realm_access.roles',

    AUTH_AUTH0_TYPE: 'oidc',
    AUTH_AUTH0_ISSUER: 'https://tenant.auth0.test/',
    AUTH_AUTH0_CLIENT_ID: 'a0',
    AUTH_AUTH0_CLIENT_SECRET: 'a0secret',
    AUTH_AUTH0_SCOPES: 'openid profile email offline_access',
    AUTH_AUTH0_PERMISSIONS_SOURCE: 'claims,endpoint',
    AUTH_AUTH0_PERMISSIONS_CLAIM_PATH: "['https://konnectere.test/permissions']",
    AUTH_AUTH0_ROLES_CLAIM_PATH: "['https://konnectere.test/roles']",
    AUTH_AUTH0_ENDPOINT_URL: 'https://authz.test/users/{subject}/permissions?p={provider}',
    AUTH_AUTH0_ENDPOINT_AUTH: 'bearer_user_token',
    AUTH_AUTH0_ENDPOINT_PATH: 'data.scopes',
    AUTH_AUTH0_ENDPOINT_MAP: '{"contacts_read":"crm:contacts.read"}',
    AUTH_AUTH0_ENDPOINT_TTL_SECONDS: '300',
    AUTH_AUTH0_ENDPOINT_TIMEOUT_MS: '200',
    AUTH_AUTH0_ENDPOINT_RETRIES: '1',

    AUTH_GOOGLE_TYPE: 'oidc',
    AUTH_GOOGLE_ISSUER: 'https://accounts.google.test',
    AUTH_GOOGLE_CLIENT_ID: 'g',
    AUTH_GOOGLE_CLIENT_SECRET: 'gsecret',
    AUTH_GOOGLE_PERMISSIONS_SOURCE: 'database',
    AUTH_GOOGLE_LINK_BY_EMAIL: 'true',

    AUTH_LOCAL_TYPE: 'local',
    AUTH_LOCAL_PERMISSIONS_SOURCE: 'database',
    AUTH_LOCAL_PASSWORD_MIN_LENGTH: '12',
    AUTH_LOCAL_MAX_FAILED_ATTEMPTS: '3',
    AUTH_LOCAL_LOCKOUT_MINUTES: '15',
    ...extra,
  };
}
