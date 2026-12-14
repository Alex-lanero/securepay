# CLAUDE.md — Contexto para agentes de IA

Este fichero es el **contrato de trabajo** entre el equipo humano y los agentes de IA que implementan SecurePay.
Todo agente debe leerlo antes de generar, modificar o refactorizar código.

## 1. Qué es SecurePay

API de banca digital para gestión de cuentas y transferencias, con autenticación reforzada (SCA, PSD2)
y firma de operaciones. Proyecto de aprendizaje con estándares de sector financiero.

## 2. Flujo de trabajo obligatorio (Spec-Driven Development)

1. **No se implementa nada sin una spec en estado `APROBADA`** en `specs/`. Si una petición no tiene spec, detente y pídela.
2. La spec manda. Si el código y la spec discrepan, la spec es la fuente de verdad; si la spec es ambigua o incompleta,
   **pregunta** en lugar de suponer, y propón el cambio en la sección "Preguntas abiertas" de la spec.
3. El contrato de API (`api/openapi.yaml`) se escribe y aprueba **antes** que el código. No cambies el contrato
   para que encaje con la implementación: cambia la implementación.
4. Orden de implementación: tests derivados de los criterios de aceptación → código de producción → refactor.
   Cada criterio de aceptación (`AC-xxx-nn`) debe tener al menos un test que lo referencie en su nombre o `@DisplayName`.
5. Respeta las decisiones de `docs/adr/`. Si una tarea exige contradecir un ADR, detente y avisa.
6. Commits: `<tipo>(<spec-id>): <descripción>` — p. ej. `feat(SPEC-001): verificación TOTP`.

## 3. Stack y arquitectura

- Java 21 (records, sealed interfaces, pattern matching; virtual threads habilitados).
- Spring Boot, Spring Security, Spring Data JPA (Hibernate), Flyway, Bean Validation. Ver `docs/adr/0003-stack-tecnologico.md`.
- Arquitectura **hexagonal** por módulo de dominio:

```
com.securepay.<modulo>/
  domain/          # entidades, value objects, reglas. SIN dependencias de Spring/JPA
  application/     # casos de uso (puertos de entrada), orquestación, transacciones
  infrastructure/  # adaptadores: persistencia JPA, clientes externos, config
  api/             # controladores REST, DTOs, mapeo de errores
```

- Reglas verificadas con ArchUnit: `domain` no depende de ninguna otra capa; `api` no accede a `infrastructure`;
  `application` no depende de `infrastructure` ni de `api` (los casos de uso dependen de puertos, no de adaptadores).

## 4. Reglas de seguridad (no negociables)

- **Nunca** registres en logs: contraseñas, secretos TOTP, códigos OTP, tokens (access/refresh/challenge), IBAN completos ni datos personales.
  Enmascara (`ES91****1332`) o usa identificadores internos.
- **Nunca** hardcodees secretos, claves ni credenciales. Usa variables de entorno / configuración externa.
- Contraseñas: Argon2id vía `PasswordEncoder` de Spring Security (ADR-0005). Tokens opacos: almacena solo su hash (SHA-256).
- Comparaciones de secretos en tiempo constante (`MessageDigest.isEqual`).
- Importes: `BigDecimal` con escala 2 y `RoundingMode.HALF_EVEN`. Nunca `double`/`float` para dinero.
- Valida toda entrada en el borde (Bean Validation en DTOs) y de nuevo las invariantes en el dominio.
- Errores en formato RFC 9457 (`application/problem+json`). **Sin** stack traces ni detalles internos en la respuesta.
- Mensajes de error de autenticación genéricos: no reveles si un usuario existe (anti-enumeración).
- Autorización por defecto denegada: cada endpoint declara explícitamente quién puede invocarlo.
- Toda operación sensible genera un **evento de auditoría** (quién, qué, cuándo, resultado, IP, correlation-id).
- Dependencias nuevas: justifícalas en el PR; deben pasar OWASP Dependency-Check sin CVEs altas/críticas.

## 5. Calidad y Definition of Done

Una tarea está terminada cuando:
- [ ] Todos los criterios de aceptación de la spec tienen test y pasan.
- [ ] Cobertura de líneas ≥ 80 % en `domain` y `application`.
- [ ] Los tests de ArchUnit y el análisis estático pasan sin nuevos hallazgos.
- [ ] El contrato OpenAPI y la implementación coinciden (test de contrato).
- [ ] Logs, métricas y eventos de auditoría definidos en la spec están implementados.
- [ ] `docs/ai-workflow.md` actualizado con lo delegado, lo corregido y por qué.

## 6. Convenciones

- Código, identificadores y contrato de API en **inglés**. Documentación y specs en español.
- Tests: JUnit 5 + AssertJ + Mockito. Nombre: `should<Resultado>_when<Condición>`.
- Sin Lombok en `domain` (usa records). Inyección por constructor.
- Fechas en UTC con `Instant`; usa un `Clock` inyectado para poder testear tiempo (TOTP, expiraciones, bloqueos).

## 7. Comandos

```bash
mvn verify            # build + tests + análisis (a partir de la fase 2)
mvn spring-boot:run   # arranque local
```
