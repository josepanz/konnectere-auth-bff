<!-- konnectere:keep -->

# Política de seguridad

## Versiones soportadas

Se corrigen vulnerabilidades en la última versión estable (`master`) y en la rama `qa` vigente.

## Reportar una vulnerabilidad

No abras issues públicos con detalles de la vulnerabilidad. Usá **GitHub Security Advisories** del repositorio
(pestaña _Security_ > _Report a vulnerability_) o un issue privado dirigido al responsable.

Incluí: descripción, pasos de reproducción, impacto estimado y versión afectada.
Respondemos en un plazo objetivo de 5 días hábiles y coordinamos la divulgación una vez publicado el fix.

## Buenas prácticas del proyecto

- Sin secretos en el repositorio; se cargan como secrets de CI o variables de entorno.
- Dependencias actualizadas y auditadas (`pnpm audit`).
- Los tokens de sesión nunca llegan al navegador (patrón BFF + cookie httpOnly).

## Modelo de amenazas (resumen)

| Amenaza                          | Mitigación                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Session fixation**             | El sid/JWE se regenera en cada login (`SessionStore.rotate`) y el sid previo se invalida. El sid no se acepta desde URL ni cabeceras, sólo desde la cookie `knx_sid` (httpOnly).                                                                                                                                                                                                                                                                                                              |
| **CSRF**                         | Cookies `SameSite=Lax` + validación de origen (`Origin`/`Sec-Fetch-Site` contra el propio host y `ALLOWED_ORIGINS`/`APP_BASE_URL`; evento `CSRF_REJECTED`) + double-submit (`__Host-knx_csrf` con `Secure`, inmune a cookie tossing desde subdominios, y `X-CSRF-Token`, comparación en tiempo constante) en todo método no seguro con sesión. CORS cerrado. `POST /login/local` sólo acepta JSON. El callback OIDC se liga al navegador con la cookie sellada `knx_login` (anti login-CSRF). |
| **Open redirect**                | `returnTo` se valida contra una allowlist de orígenes (`ALLOWED_RETURN_ORIGINS`); rutas relativas sólo `/x` (no `//`, no `\\`). El resto responde 400.                                                                                                                                                                                                                                                                                                                                        |
| **Fuga de tokens**               | Los tokens del IdP viven sólo en el store de sesión (Redis o dentro del JWE cifrado); nunca en respuestas JSON, URLs ni cookies legibles. pino redacta cookies, `authorization` y campos token/password.                                                                                                                                                                                                                                                                                      |
| **Fuerza bruta / enumeración**   | Throttling estricto en login/callback/password; lockout por usuario; 401 genérico idéntico (con verificación de hash simulada) para usuario inexistente, clave errónea y cuenta bloqueada; `forgot` siempre responde 202.                                                                                                                                                                                                                                                                     |
| **Robo de la cookie de sesión**  | httpOnly + Secure (obligatorio en producción) + SameSite=Lax; TTL idle y absoluto. Con `jwt` no hay revocación del lado servidor (ver ADR 0004): usar TTL cortos o `redis`.                                                                                                                                                                                                                                                                                                                   |
| **Reset de contraseña**          | Token aleatorio de 256 bits, guardado sólo como hash SHA-256, un solo uso, vigencia corta; el enlace sólo se imprime en dev.                                                                                                                                                                                                                                                                                                                                                                  |
| **Manipulación de la auditoría** | `login_event` es append-only (trigger que rechaza UPDATE/DELETE).                                                                                                                                                                                                                                                                                                                                                                                                                             |

## Auditoría de dependencias

El CI corre `pnpm audit --audit-level=high --prod=false` antes del build y falla ante vulnerabilidades altas o
críticas, también en `devDependencies`. Dependabot abre PRs semanales (ver `dependabot.yml`).

**Si hay fix**: actualizar la dependencia directa o, si el problema está en una transitiva, forzar la versión corregida
con `overrides` en `pnpm-workspace.yaml` (ej. `effect: '>=3.22.1 <4'` para GHSA-7589-6fvf-x4pw) y quitar el override
cuando la dependencia directa ya la incluya.

**Si NO hay fix**: se puede ignorar el advisory de forma explícita, nunca en silencio. En `pnpm-workspace.yaml`:

```yaml
auditConfig:
  ignoreGhsas:
    - GHSA-xxxx-xxxx-xxxx # por qué no aplica o no es explotable aquí, quién lo evaluó, fecha de revisión
```

Reglas: un comentario con la justificación y la fecha de revisión en la misma línea, un issue de seguimiento enlazado
en el PR, y retirar la entrada apenas exista el fix. Sólo se ignoran advisories sin versión corregida
(`pnpm audit --ignore-unfixable` lista cuáles son).
