# SecurePay

API de banca digital (cuentas y transferencias) con **autenticación reforzada PSD2/SCA** y **firma de operaciones**,
desarrollada con **especificaciones primero y agentes de IA como ejecutores**.

> Proyecto de aprendizaje: Java 21 · Spring Boot · Spring Security · JPA · Spring Cloud · seguridad financiera · SSDLC.

## Cómo se construye este proyecto

```
 spec (intención, reglas, edge cases, criterios)  ──►  contrato OpenAPI  ──►  agente IA: tests ──► código
        ▲                                                                          │
        └──────────────  revisión humana frente a spec, ADRs y STRIDE  ◄───────────┘
```

| Carpeta | Contenido |
|---|---|
| [`CLAUDE.md`](CLAUDE.md) | Reglas de arquitectura, seguridad y calidad que siguen los agentes |
| [`specs/`](specs/) | Especificaciones de intención por funcionalidad |
| [`api/openapi.yaml`](api/openapi.yaml) | Contrato de la API (contract-first) |
| [`docs/adr/`](docs/adr/) | Decisiones de arquitectura |
| [`docs/threat-model/`](docs/threat-model/) | Modelos de amenazas STRIDE |
| [`docs/ai-workflow.md`](docs/ai-workflow.md) | Bitácora de qué se delegó a la IA y cómo se controló |
| [`docs/backlog.md`](docs/backlog.md) | Historias de usuario |

## Ejecutar en local

Requisitos: Java 21 y Maven 3.9+.

```bash
mvn verify                                          # build, tests, ArchUnit y cobertura (JaCoCo ≥ 80 % en domain/application)
mvn spring-boot:run -Dspring-boot.run.profiles=local   # arranque con H2 en memoria (sin Docker)
```

Fuera del perfil `local`, la base de datos se configura solo por variables de entorno: `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`.

## Hoja de ruta
- [x] **Fase 1** — Especificación: SPEC-001, contrato, ADRs, STRIDE
- [ ] **Fase 2** — Núcleo: autenticación JWT y TOTP, cuentas (JPA, Flyway)
- [ ] **Fase 3** — Transferencias con firma SCA, límites, idempotencia y auditoría
- [ ] **Fase 4** — SSDLC: CI con OWASP Dependency-Check, análisis estático y ArchUnit
- [ ] **Fase 5** — Observabilidad y agente de IA que analiza logs y métricas
- [ ] **Fase 6** — Spring Cloud Gateway y Config
