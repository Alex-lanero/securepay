# SPEC-001 — Autenticación con contraseña y segundo factor (TOTP)

| Campo | Valor |
|---|---|
| Estado | APROBADA |
| Autor | Alex García |
| Revisores | Arquitectura · Seguridad |
| Contrato | `api/openapi.yaml` → tag `Authentication` |
| ADRs relacionados | ADR-0004 (tokens), ADR-0005 (hash de contraseñas) |
| Fecha | 2026-12-14 |

## 1. Intención
Permitir que un cliente acceda a su banca digital demostrando **dos factores independientes**
(algo que sabe: contraseña; algo que posee: app autenticadora TOTP), de forma que el robo de uno solo
de ellos no permita acceder a la cuenta.

## 2. Contexto de negocio y normativa
- PSD2 / RTS de SCA (Reglamento Delegado UE 2018/389): el acceso online a la cuenta exige autenticación reforzada
  con dos elementos de categorías distintas, independientes entre sí.
- RTS art. 4: tras **5 intentos fallidos consecutivos** como máximo, bloqueo temporal o permanente.
- RTS art. 4: inactividad máxima de sesión de **5 minutos** sin actividad.
- GDPR: minimización de datos personales en logs.

## 3. Alcance
**Incluye:**
- Registro de cliente (email + contraseña) — simplificado, sin KYC.
- Alta (enrolment) del factor TOTP (RFC 6238) y su confirmación.
- Login en dos pasos: contraseña → challenge MFA → tokens.
- Renovación de sesión con refresh token rotatorio.
- Logout (revocación del refresh token).

**Excluye explícitamente:**
- Recuperación de contraseña y de segundo factor (SPEC futura).
- SMS OTP, push, biometría, WebAuthn.
- Firma de operaciones (SPEC-003).
- Gestión de usuarios por administrador.

## 4. Actores y permisos
| Actor | Puede | No puede |
|---|---|---|
| Anónimo | Registrarse, iniciar login, verificar MFA con un challenge válido, renovar sesión con refresh token | Acceder a cualquier recurso de cuenta |
| Cliente con contraseña verificada pero sin MFA completado | Completar enrolment / verificación MFA | Acceder a cualquier recurso de cuenta |
| Cliente autenticado (contraseña + TOTP) | Acceder a sus recursos, logout | Acceder a recursos de otros clientes |

## 5. Reglas de negocio
- **RN-01** Email único, normalizado a minúsculas y sin espacios. Formato validado.
- **RN-02** Contraseña: 12–128 caracteres; no puede contener el email; se comprueba contra una lista de contraseñas comunes
  (fichero local derivado de la lista de 1 millón de SecLists, filtrado a 12–128 caracteres; comparación tras NFKC
  y en minúsculas; ver P-06).
- **RN-03** Tras registrarse, el cliente está en estado `PENDING_MFA` y **no puede** obtener access token hasta confirmar el TOTP.
- **RN-04** TOTP: SHA-1, 6 dígitos, periodo 30 s (compatibilidad con Google Authenticator / Microsoft Authenticator).
  Se acepta una deriva de reloj de **±1 periodo**.
- **RN-05** Un código TOTP aceptado **no puede reutilizarse** (anti-replay): se guarda el último *time step* usado y se rechaza cualquiera ≤ a él.
- **RN-06** El login correcto con contraseña devuelve un **challenge token** opaco de un solo uso, válido **5 minutos**, ligado al usuario.
  No devuelve access token. El challenge se **consume** al completar `verifyMfa` o `confirmMfaEnrollment`.
  En el enrolment, `startMfaEnrollment` genera el secreto **una sola vez por challenge** sin consumirlo
  (una segunda llamada con el mismo challenge devuelve 401); ver P-05.
- **RN-07** Tras verificar el TOTP se emite: access token JWT (validez **5 minutos**) y refresh token opaco (validez **30 minutos** absolutos,
  rotatorio). "Absolutos": cada token rotado **hereda la caducidad** del primero de su familia; la sesión dura como máximo
  30 minutos desde el login, se rote o no (P-09).
- **RN-08** **5 fallos consecutivos** (contraseña o TOTP, contador común) bloquean la cuenta **15 minutos**. Un login completo correcto pone el contador a 0.
  Durante el bloqueo, la respuesta es la misma que para credenciales inválidas (no se revela el bloqueo al atacante); el cliente es
  notificado por otro canal (fuera de alcance: solo se emite evento).
  El bloqueo afecta a **todo** el flujo: `login`, `verifyMfa` y `confirmMfaEnrollment`, aunque el challenge siga vigente (P-07).
  Los intentos durante el bloqueo no cuentan como fallos ni alargan el bloqueo (P-10).
- **RN-09** Cada uso de refresh token lo invalida y emite uno nuevo de la misma *familia*. Si se presenta un refresh token ya usado,
  se **revoca toda la familia** (detección de robo) y se registra evento de seguridad.
- **RN-10** Logout revoca la familia del refresh token presentado. El access token expira por sí solo (máx. 5 min).
  El refresh token presentado debe pertenecer al mismo cliente que el access token; si no, 401 (P-10).

## 6. Modelo de dominio
- `Customer` (id UUID, email, passwordHash, status, failedAttempts, lockedUntil, createdAt)
  - `status`: `PENDING_MFA` → `ACTIVE`; `ACTIVE` ↔ `LOCKED` (temporal, derivado de `lockedUntil`).
- `TotpFactor` (customerId, secret cifrado en reposo, confirmed, lastUsedTimeStep)
- `MfaChallenge` (id, customerId, tokenHash, expiresAt, consumed)
- `RefreshToken` (id, customerId, familyId, tokenHash, expiresAt, usedAt, revokedAt)

## 7. Contrato de API
Ver `api/openapi.yaml`, tag `Authentication`:

| operationId | Método y ruta | Éxito | Errores |
|---|---|---|---|
| `registerCustomer` | `POST /api/v1/auth/register` | 202 | 400 |
| `startMfaEnrollment` | `POST /api/v1/auth/mfa/enrollment` | 200 | 401 |
| `confirmMfaEnrollment` | `POST /api/v1/auth/mfa/enrollment/confirm` | 200 | 400, 401 |
| `login` | `POST /api/v1/auth/login` | 200 | 400, 401 |
| `verifyMfa` | `POST /api/v1/auth/mfa/verify` | 200 | 400, 401 |
| `refreshSession` | `POST /api/v1/auth/token/refresh` | 200 | 401 |
| `logout` | `POST /api/v1/auth/logout` | 204 | 401 |

Nota de diseño: el registro responde **202 Accepted con el mismo cuerpo** aunque el email ya exista (anti-enumeración).
Si el email ya existe no se crea nada y se emite un evento de auditoría.

## 8. Requisitos de seguridad
Ver `docs/threat-model/SPEC-001-stride.md`. Controles obligatorios:
- Hash Argon2id (ADR-0005). Verificación de contraseña ejecutada **aunque el usuario no exista** (contra un hash ficticio) para igualar tiempos.
- Secreto TOTP: 160 bits de `SecureRandom`, cifrado en reposo con AES-GCM; clave fuera del código.
- El secreto TOTP solo se devuelve **una vez**, en `startMfaEnrollment`.
- Challenge y refresh tokens: 256 bits aleatorios, Base64URL; en BD solo su SHA-256.
- JWT firmado con ES256; claims mínimos (`sub`, `iat`, `exp`, `jti`, `amr: ["pwd","otp"]`). Sin datos personales en el token.
- Rate limiting por IP en `login`, `verifyMfa`, `confirmMfaEnrollment` y `registerCustomer`: 20 peticiones/minuto
  por IP y endpoint (respuesta 429 con `Retry-After`). Ampliado en P-08: `confirmMfaEnrollment` también prueba códigos TOTP
  y `registerCustomer` también ejecuta Argon2 (DoS en el STRIDE).

## 9. Requisitos no funcionales
- p95 < 300 ms en `verifyMfa` y `refreshSession`; `login` está acotado por Argon2 (objetivo p95 < 800 ms).
- Concurrencia: dos `verifyMfa` simultáneos con el mismo challenge → solo uno tiene éxito (bloqueo optimista o actualización condicional).
- Dos `refreshSession` simultáneos con el mismo token → uno tiene éxito y el otro dispara RN-09.

## 10. Observabilidad
- **Eventos de auditoría:** `CUSTOMER_REGISTERED`, `REGISTRATION_DUPLICATE_EMAIL`, `MFA_ENROLLED`, `LOGIN_PASSWORD_OK`,
  `LOGIN_PASSWORD_FAILED`, `MFA_VERIFIED`, `MFA_FAILED`, `ACCOUNT_LOCKED`, `REFRESH_TOKEN_REUSE_DETECTED`, `LOGOUT`.
  Campos: customerId (si se conoce), resultado, IP, user-agent, correlationId, timestamp.
- **Métricas:** `auth_login_total{result}`, `auth_mfa_verify_total{result}`, `auth_lockouts_total`, `auth_refresh_reuse_total`,
  histograma de latencia por endpoint.
- **Logs:** nunca contraseñas, secretos, códigos OTP, tokens ni email completo (enmascarado `a***@dominio.com`).

## 11. Edge cases
| # | Situación | Comportamiento esperado |
|---|---|---|
| EC-01 | Email con mayúsculas/espacios en login | Se normaliza y funciona |
| EC-02 | Código TOTP del periodo anterior | Aceptado (deriva ±1) si no fue usado |
| EC-03 | Código TOTP de hace 2 periodos | Rechazado |
| EC-04 | Mismo código TOTP enviado dos veces | Segundo rechazado (RN-05) |
| EC-05 | Challenge expirado o ya consumido | 401 genérico |
| EC-06 | Challenge de otro usuario | 401 genérico |
| EC-07 | Login de usuario en `PENDING_MFA` | Devuelve challenge con `nextStep: MFA_ENROLLMENT` |
| EC-08 | Bloqueo expira mientras el usuario reintenta | Tras `lockedUntil`, se permite intento y el contador vuelve a 0 |
| EC-09 | Refresh token expirado | 401; no revoca familia |
| EC-10 | Refresh token reutilizado | 401 y revocación de familia (RN-09) |
| EC-11 | Contraseña de 129 caracteres o con caracteres Unicode | 400 si > 128; Unicode permitido (normalizado NFKC) |
| EC-12 | Cuerpo JSON con campos desconocidos | 400 `validation-error` (`additionalProperties: false` en el contrato); no hay mass assignment. Ver P-04 |

## 12. Riesgos y dependencias
- TOTP con implementación propia sobre `javax.crypto` (decisión P-01): riesgo de error criptográfico → mitigado con los vectores de prueba del RFC 6238 y comparación en tiempo constante.
- Bucket4j como nueva dependencia (decisión P-02): debe justificarse en el PR y pasar OWASP Dependency-Check.
- Desincronización de reloj del servidor → usar NTP; `Clock` inyectable para tests.
- Argon2 consume CPU: riesgo de DoS en login → mitigado con rate limiting.

## 13. Criterios de aceptación
- **AC-001-01** Given un email nuevo y contraseña válida, When me registro, Then recibo 202 y el cliente queda en `PENDING_MFA`.
- **AC-001-02** Given un email ya registrado, When me registro, Then recibo 202 con el mismo cuerpo y no se crea un segundo cliente.
- **AC-001-03** Given contraseña de 11 caracteres, When me registro, Then recibo 400 con `type` `.../validation-error`.
- **AC-001-04** Given un cliente `PENDING_MFA` con challenge válido, When inicio el enrolment, Then recibo el secreto y la URI `otpauth://`.
- **AC-001-05** Given enrolment iniciado, When confirmo con un TOTP válido, Then el cliente pasa a `ACTIVE` y recibo tokens.
- **AC-001-06** Given cliente `ACTIVE`, When hago login con contraseña correcta, Then recibo un challenge y **no** un access token.
- **AC-001-07** Given challenge válido, When verifico con TOTP correcto, Then recibo access token (exp 5 min, `amr` = pwd+otp) y refresh token.
- **AC-001-08** Given un TOTP ya usado, When lo envío de nuevo con otro challenge, Then recibo 401.
- **AC-001-09** Given 4 fallos previos, When fallo por 5ª vez, Then la cuenta queda bloqueada 15 min y se emite `ACCOUNT_LOCKED`.
- **AC-001-10** Given cuenta bloqueada, When hago login con contraseña correcta, Then recibo el mismo 401 genérico que con contraseña errónea.
- **AC-001-11** Given email inexistente, When hago login, Then recibo el mismo 401 y tiempo de respuesta comparable (±20 %) al de contraseña errónea.
- **AC-001-12** Given refresh token válido, When lo renuevo, Then recibo un par nuevo y el anterior queda invalidado.
- **AC-001-13** Given refresh token ya usado, When lo presento, Then recibo 401 y todos los tokens de su familia quedan revocados.
- **AC-001-14** Given sesión activa, When hago logout, Then el refresh token deja de servir.
- **AC-001-15** Given cualquier flujo de esta spec, When reviso los logs, Then no aparece ninguna contraseña, secreto, OTP ni token.
- **AC-001-16** Given access token sin `otp` en `amr` o expirado, When llamo a un endpoint protegido, Then recibo 401.

## 14. Preguntas abiertas
Ninguna pendiente. Decisiones tomadas en la revisión del 2026-12-14:

- **P-01** ¿Librería TOTP (p. ej. `dev.samstevens.totp`) o implementación propia sobre `javax.crypto`?
  **Resuelta:** implementación propia (HMAC-SHA1, 6 dígitos, paso de 30 s), con tests de los vectores del RFC 6238. Evita una dependencia más.
- **P-02** ¿El rate limiting se implementa en la app (Bucket4j) o se delega al Gateway en la fase 6?
  **Resuelta:** en la app con Bucket4j ahora; se moverá al Gateway en la fase 6.
- **P-03** ¿Códigos de recuperación de un solo uso al hacer enrolment?
  **Resuelta:** fuera de alcance de SPEC-001; se tratará en una spec futura (añadir al backlog).

Detectadas durante la implementación y resueltas el 2026-12-15 (la spec sigue `APROBADA`; cambios en RN-02, RN-06 y EC-12):

- **P-04** EC-12 decía que los campos desconocidos "se ignoran", pero el contrato y el STRIDE declaran `additionalProperties: false`.
  **Resuelta:** se rechazan con 400 `validation-error`. Manda el contrato; se corrige EC-12.
- **P-05** RN-06 dice que el challenge es de un solo uso, pero el contrato usa el mismo `challengeToken` en
  `startMfaEnrollment` y en `confirmMfaEnrollment`.
  **Resuelta:** `startMfaEnrollment` no lo consume, pero solo genera secreto una vez por challenge; `confirmMfaEnrollment`
  lo consume. No cambia el contrato; se aclara RN-06.
- **P-06** RN-02 no indicaba qué lista de contraseñas comunes usar.
  **Resuelta:** fichero local, sin dependencia de red, derivado de SecLists (licencia MIT). Se eligió primero la lista
  de 10.000, pero al medirla solo 10 entradas tenían 12 o más caracteres: con el mínimo de RN-02 no protegía de nada.
  Se usa la de 1 millón (`xato-net`) filtrada a 12–128 caracteres: unas 46.000 entradas.

Detectadas al planificar el cierre de SPEC-001 y resueltas el 2026-12-15 (cambios en RN-07, RN-08, RN-10, §8 y contrato 0.2.0):

- **P-07** RN-08 no decía si un challenge ya emitido sigue sirviendo cuando la cuenta se bloquea.
  **Resuelta:** no. El bloqueo rechaza también `verifyMfa` y `confirmMfaEnrollment`; si no, se podrían seguir probando
  códigos con el challenge en curso.
- **P-08** El rate limiting solo cubría `login` y `verifyMfa`, pero `confirmMfaEnrollment` también prueba códigos TOTP
  y `registerCustomer` también ejecuta Argon2.
  **Resuelta:** se aplica a los cuatro. El contrato añade la respuesta 429 a `registerCustomer` y `confirmMfaEnrollment`.
- **P-09** "30 minutos absolutos, rotatorio" no aclaraba si cada rotación da otros 30 minutos.
  **Resuelta:** no; el token rotado hereda la caducidad de la familia (la sesión no se alarga indefinidamente).
- **P-10** Decisiones por defecto del agente, **pendientes de confirmar en la revisión de la PR**:
  - Los intentos durante el bloqueo no cuentan ni lo alargan (si no, un atacante mantendría bloqueada una cuenta ajena
    para siempre; el STRIDE acepta el bloqueo abusivo solo porque es temporal).
  - En logout, el refresh token debe ser del mismo cliente que el access token.
  - El límite de 20 peticiones/minuto es por IP **y endpoint**.
- **P-11** Detectada por el test de contrato: `startMfaEnrollment`, `refreshSession` y `logout` no declaraban 400,
  pero un cuerpo mal formado (campo ausente, desconocido o demasiado largo) recibe 400 `validation-error` como en el resto
  de operaciones. Responder 401 mezclaría errores de formato con errores de credenciales. Decisión por defecto del agente,
  **pendiente de confirmar en la revisión de la PR**: se añade 400 a las tres operaciones (contrato 0.2.1).
