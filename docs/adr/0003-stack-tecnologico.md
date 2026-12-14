# ADR-0003 — Stack tecnológico

- **Estado:** Aceptada
- **Fecha:** 2026-12-14

## Contexto
Stack habitual en banca española y exigido por el puesto objetivo: Java y ecosistema Spring.

## Decisión
- **Java 21 LTS**, con virtual threads habilitados.
- **Spring Boot** (última versión estable al iniciar la fase 2), Spring Security y Spring Data JPA (Hibernate).
- **PostgreSQL** en ejecución; H2 solo como alternativa local si no hay Docker. Migraciones con **Flyway** (sin `ddl-auto`).
- **Maven** como herramienta de build.
- **Monolito modular hexagonal** al principio. La separación en servicios con Spring Cloud (Gateway, Config) llega en la fase 6,
  cuando haya más de un servicio que lo justifique.
- Tests: JUnit 5, AssertJ, Mockito, ArchUnit; Testcontainers cuando haya Docker disponible.

## Consecuencias
- Empezar con un monolito modular evita la complejidad distribuida prematura. Los límites de módulo, verificados con ArchUnit,
  facilitan extraerlos después.
