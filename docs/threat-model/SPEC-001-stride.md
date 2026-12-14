# Modelo de amenazas STRIDE — SPEC-001 Autenticación MFA

**Activos:** credenciales, secretos TOTP, tokens de sesión, cuenta del cliente.
**Fronteras de confianza:** Internet ↔ API · API ↔ base de datos.

| STRIDE | Amenaza | Control | Verificado por |
|---|---|---|---|
| **S**poofing | Credential stuffing / fuerza bruta de contraseña | Bloqueo tras 5 fallos (RN-08), rate limiting por IP, segundo factor obligatorio | AC-001-09, AC-001-10 |
| **S**poofing | Fuerza bruta del TOTP (10⁶ combinaciones) | Contador de fallos común con la contraseña, challenge de un solo uso y 5 min | AC-001-09, EC-05 |
| **S**poofing | Replay de un código TOTP interceptado | Registro de `lastUsedTimeStep` (RN-05) | AC-001-08 |
| **T**ampering | Manipulación del JWT (claims, `alg: none`) | Firma ES256, algoritmo fijado en servidor, validación de `exp` y `amr` | AC-001-16 |
| **T**ampering | Mass assignment (p. ej. enviar `status: ACTIVE`) | DTOs explícitos, `additionalProperties: false`, sin bind a entidades | EC-12 |
| **R**epudiation | El cliente niega haber iniciado sesión | Eventos de auditoría inmutables con IP, user-agent y correlationId | §10 de la spec |
| **I**nformation disclosure | Enumeración de usuarios (registro / login / tiempos) | Respuestas idénticas y hash ficticio para igualar tiempos | AC-001-02, AC-001-11 |
| **I**nformation disclosure | Fuga de secretos en logs o errores | Prohibido registrar secretos (CLAUDE.md §4), RFC 9457 sin trazas | AC-001-15 |
| **I**nformation disclosure | Volcado de la base de datos | Argon2id para contraseñas, SHA-256 para tokens, AES-GCM para secretos TOTP | Revisión de código |
| **D**enial of service | Agotar CPU con Argon2 en logins masivos | Rate limiting (20/min/IP), parámetros de Argon2 acotados | Test de carga (fase 5) |
| **D**enial of service | Bloquear a propósito cuentas ajenas (lockout abuse) | Bloqueo temporal (15 min) y no permanente; alertas por métrica `auth_lockouts_total` | Riesgo aceptado |
| **E**levation of privilege | Usar el challenge token como si fuera un access token | Tipos de token distintos; el challenge es opaco y solo lo aceptan los endpoints MFA | AC-001-06, AC-001-16 |
| **E**levation of privilege | Robo del refresh token | Rotación y detección de reutilización con revocación de la familia (RN-09) | AC-001-13 |

## Riesgos residuales aceptados
- Phishing en tiempo real (un proxy que captura contraseña y TOTP a la vez): TOTP no lo mitiga. Mitigación futura: WebAuthn.
- Lockout abuse: aceptado y mitigado con bloqueo temporal y monitorización.
