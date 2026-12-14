# Registro del flujo de trabajo con IA

Bitácora de cómo se delega el desarrollo en agentes de IA y cómo se controla el resultado.
Es la evidencia de "delegar bajo control y criterio propio".

## Cómo trabajo
1. Escribo (o refino con ayuda de la IA) la spec y el contrato. **La decisión final es mía.**
2. Pido al agente que implemente una spec concreta, siempre con referencia a `CLAUDE.md` y a los ADRs.
3. Reviso el diff frente a los criterios de aceptación, el modelo de amenazas y la Definition of Done.
4. Anoto aquí qué acepté, qué corregí y por qué.

## Entradas

### 2026-12-14 — Fase 1: especificación
- **Delegado:** primer borrador de `CLAUDE.md`, plantilla de spec, SPEC-001, contrato OpenAPI, ADRs y STRIDE.
- **Revisado y decidido por mí:** Decidí P-01..P-03 eligiendo entre alternativas (motivo: evitar dependencias y acotar el alcance). Aprobé la spec mediante PR #1.
- **Preguntas abiertas resueltas:** P-01: TOTP propio (sin dependencia), validado con vectores RFC 6238 · P-02: rate limiting en la app con Bucket4j, al Gateway en fase 6 · P-03: códigos de recuperación fuera de alcance → HU-08.
- **Lección:** Una spec no está lista mientras tenga preguntas abiertas: el agente no debe suponer, así que cada duda se resuelve antes de aprobar.

### 2026-12-14 — SPEC-001 / paso 1: esqueleto del proyecto
- **Prompt / instrucción dada al agente:** crear el esqueleto Maven (Spring Boot 4.2, Java 21) con estructura hexagonal,
  reglas ArchUnit de `CLAUDE.md` §3, umbral JaCoCo del 80 % en `domain`/`application` y seguridad denegada por defecto.
- **Resultado:** `pom.xml`, configuración por entorno (sin secretos), perfil `local` con H2 (no hay Docker, ADR-0003),
  `SecurityFilterChain` `denyAll` con 401 genérico RFC 9457 del contrato, 12 tests en verde.
- **Correcciones (qué estaba mal y por qué):**
  - Con la configuración inicial, Spring Boot **escribía en el log una contraseña generada** al arrancar
    (`UserDetailsServiceAutoConfiguration`). Los tests pasaban igual: ningún test miraba los logs. Incumple `CLAUDE.md` §4.
    Se excluye esa autoconfiguración.
  - El primer test que escribió el agente para detectarlo fallaba **por un motivo equivocado** (buscaba el texto
    "Started SecurePayApplication", que en Surefire sale como "Started ForkedBooter"). Un rojo por la razón equivocada
    no demuestra nada: se corrigió la aserción y se comprobó que, sin la exclusión, falla justo por la contraseña.
  - Un fixture de ArchUnit usaba `@Component` dentro de `com.securepay`: Spring lo habría registrado como bean en los tests.
- **Tests que lo detectaron / que añadí:**
  - `StartupLogTest`: falla si aparece una contraseña generada en el log de arranque.
  - `ArchitectureRulesSelfTest`: cada regla ArchUnit se ejecuta contra una clase que la incumple a propósito. Las reglas
    usan `allowEmptyShould(true)` (aún no hay módulos), y sin este test una errata en un patrón de paquete pasaría en verde sin comprobar nada.
- **Decisión:** se añade la regla "`application` no depende de `infrastructure` ni de `api`",
  propia de la arquitectura hexagonal y que no estaba escrita en `CLAUDE.md` §3. Aceptada e incorporada a `CLAUDE.md` §3.
- **Revisado y decidido por mí:** Revisé la configuración de seguridad: acepto desactivar CSRF porque la API es stateless y usa bearer tokens, no cookies. Acepto la regla extra de ArchUnit y la añado al CLAUDE.md
- **Lección para mejorar la spec o el CLAUDE.md:** "nunca registrar secretos" no basta como regla escrita: hay que
  verificarlo con un test desde el primer día, porque los valores por defecto del framework también escriben en el log.

### 2026-12-14 — SPEC-001 / paso 2: TOTP en el dominio
- **Prompt / instrucción dada al agente:** implementar TOTP propio (decisión P-01) en `auth.domain`, sin Spring, según RN-04
  (SHA-1, 6 dígitos, 30 s, deriva ±1) y RN-05 (anti-replay), con tests primero y vectores oficiales de los RFC.
- **Resultado:** `TotpSecret`, `TotpCode`, `TotpGenerator`, `TotpVerifier`. 52 tests nuevos (64 en total), cobertura del dominio 97 %.
  La entidad `TotpFactor`, el cifrado AES-GCM y la persistencia quedan para el paso 3 (enrolment).
- **Cómo se verificó que los tests sirven (mutación manual):** se introdujeron a propósito 4 errores y se comprobó que los tests fallan:

  | Error introducido | Tests que fallan |
  |---|---|
  | Ventana de deriva ±2 en vez de ±1 | 2 (EC-03 y +2 periodos) |
  | Anti-replay con `<` en vez de `<=` | 1 (AC-001-08 / EC-04) |
  | Truncado dinámico sin la máscara `0x7f` | 4 (vectores RFC) |
  | Offset del truncado mal calculado | 10 (vectores RFC) |

- **Decisiones de diseño a revisar:**
  - `TotpCode` acepta solo dígitos ASCII: `Character.isDigit` aceptaría dígitos árabes o de ancho completo, que ninguna app genera.
  - `TotpVerifier` compara los 3 periodos de la ventana siempre, en tiempo constante, antes de decidir.
  - `Rejected` no lleva motivo, a propósito: quien lo use debe responder con el mismo 401 genérico.
  - `toString()` de `TotpSecret` y `TotpCode` y los mensajes de error no muestran el valor (CLAUDE.md §4).
  - AC-001-08 queda cubierto aquí a nivel de dominio; su test de extremo a extremo (HTTP, con otro challenge) llega en el paso 4.
- **Correcciones:** un comentario de test decía que el instante fijado estaba "en mitad del periodo" y no era cierto (1 s tras su inicio).
- **Revisado y decidido por mí:** Revisé el verificador: acepto comparar siempre los 3 periodos en tiempo constante para no filtrar información por tiempos de respuesta, y que el rechazo no indique el motivo (401 genérico). Acepto limitar el código a dígitos ASCII. Comprobé que los tests usan los vectores oficiales de los RFC.
- **Lección:** que todo salga en verde a la primera no prueba nada; la mutación manual sí demuestra que los tests detectan errores reales.

<!--
Plantilla de entrada:
### AAAA-MM-DD — SPEC-XXX / tarea
- **Prompt / instrucción dada al agente:**
- **Resultado:**
- **Correcciones (qué estaba mal y por qué):**
- **Tests que lo detectaron / que añadí:**
- **Lección para mejorar la spec o el CLAUDE.md:**
-->
