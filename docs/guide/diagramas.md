# Diagramas de konnectere-auth-bff

Todos los diagramas están en Mermaid y reflejan el código de `src/auth`, `src/providers`, `src/admin` y `prisma/schema.prisma`.

## 1. Login OIDC (Authorization Code + PKCE) y sesión

```mermaid
sequenceDiagram
    autonumber
    actor U as Usuario
    participant SH as Shell (app web)
    participant AU as auth-bff
    participant ST as Redis (sesiones)
    participant ID as IdP (OIDC)

    U->>SH: Elige proveedor "keycloak"
    SH->>AU: GET /api/auth/v1/login/keycloak?returnTo=/crm
    AU->>AU: PKCE (code_verifier, code_challenge), state, nonce
    AU-->>SH: 302 a authorize del IdP + Set-Cookie knx_login (10 min, sellada)
    SH->>ID: Redirect al authorize
    U->>ID: Credenciales
    ID-->>SH: 302 callback?code=...&state=...
    SH->>AU: GET /api/auth/v1/callback/keycloak?code&state (cookie knx_login)
    AU->>AU: Abre knx_login, valida state y proveedor
    AU->>ID: Token exchange (code + code_verifier)
    ID-->>AU: id_token, access_token, refresh_token?
    AU->>AU: Valida id_token (nonce) y resuelve usuario interno
    AU->>AU: Resuelve permisos (claims / database / endpoint)
    AU->>ST: Rota sid (SET knx:sess:<nuevo>, borra el anterior)
    AU-->>SH: 302 a returnTo + Set-Cookie knx_sid (httpOnly) + knx_csrf (legible)
    Note over AU: Registra LOGIN en login_event

    SH->>AU: GET /api/auth/v1/session (cookie knx_sid)
    AU->>ST: GET knx:sess:<sid>
    alt access token por vencer y hay refresh token
        AU->>ID: refresh_token grant
        ID-->>AU: nuevos tokens
    end
    AU->>ST: touch (vencimiento deslizante)
    AU-->>SH: 200 Session (sin tokens)

    SH->>AU: POST /api/auth/v1/logout (X-CSRF-Token = knx_csrf)
    AU->>AU: CsrfGuard compara cookie y header
    AU->>ST: DEL knx:sess:<sid>
    AU-->>SH: 200 { endSessionUrl } + borra knx_sid y knx_csrf
    SH->>ID: Redirect a endSessionUrl (RP-initiated logout)
```

Login local (sin IdP) es el mismo esquema sin los pasos 3 a 9: `POST /login/local` valida argon2id, aplica lockout (`MAX_FAILED_ATTEMPTS`, `LOCKOUT_MINUTES`), resuelve permisos desde la base y rota el `sid`.

## 2. Llamada M2M entre BFF (API interna)

```mermaid
sequenceDiagram
    autonumber
    participant AD as admin-bff
    participant AU as auth-bff (/internal/*)
    participant DB as Postgres (auth)

    Note over AD: AUTH_INTERNAL_URL=<base>/api/auth/v1/internal<br/>AUTH_SERVICE_API_KEY (clave en claro)
    AD->>AU: POST /api/auth/v1/internal/users<br/>X-Api-Key: <clave>
    AU->>AU: ServiceAuthGuard: SHA-256(clave) vs SERVICE_API_KEYS (tiempo constante)
    alt clave ausente o inválida
        AU-->>AD: 401 application/problem+json
    else clave válida (request.service.id = "admin-bff")
        AU->>AU: Zod valida el body
        AU->>DB: INSERT user + user_role (transacción)
        AU-->>AD: 201 { user, invitation }
    end
    Note over AU: Sin CSRF ni cookie. Sin permisos por rol:<br/>la clave es el único control.
```

## 3. Modelo de datos (Prisma)

```mermaid
erDiagram
    USER ||--o{ USER_IDENTITY : "vincula"
    USER ||--o{ USER_ROLE : "tiene"
    USER ||--o{ PASSWORD_RESET_TOKEN : "emite"
    ROLE ||--o{ USER_ROLE : "asignado en"
    ROLE ||--o{ ROLE_PERMISSION : "concede"
    PERMISSION ||--o{ ROLE_PERMISSION : "incluido en"

    USER {
        uuid id PK "uuidv7()"
        string email UK "nullable"
        string username UK "nullable"
        string display_name
        string avatar_url
        enum status "ACTIVE | DISABLED"
        string password_hash "argon2id, sólo local"
        int failed_attempts
        timestamptz locked_until
        timestamptz created_at
        timestamptz updated_at
    }
    USER_IDENTITY {
        uuid id PK
        uuid user_id FK
        string provider "id de instancia, ej. keycloak"
        string subject "id externo"
        string email
        timestamptz created_at
    }
    ROLE {
        uuid id PK
        string name UK
        string description
        timestamptz created_at
    }
    PERMISSION {
        uuid id PK
        string name UK "modulo:recurso.accion"
        string description
        timestamptz created_at
    }
    ROLE_PERMISSION {
        uuid role_id PK, FK
        uuid permission_id PK, FK
    }
    USER_ROLE {
        uuid user_id PK, FK
        uuid role_id PK, FK
    }
    PASSWORD_RESET_TOKEN {
        uuid id PK
        uuid user_id FK
        string token_hash UK "SHA-256, nunca el token"
        timestamptz expires_at
        timestamptz used_at
    }
    LOGIN_EVENT {
        uuid id PK "uuidv7(), cursor"
        string subject "id interno o anonymous"
        enum type "LOGIN | LOGOUT | REFRESH_FAILED | LOGIN_FAILED | PASSWORD_RESET"
        string provider
        string method "oidc | local"
        string ip
        string user_agent
        string request_id
        timestamptz created_at
    }
```

`LOGIN_EVENT` no tiene relación declarada con `USER` a propósito: el `subject` puede ser `anonymous` o un identificador externo. Es append-only por trigger (`login_event_no_update_delete`).
