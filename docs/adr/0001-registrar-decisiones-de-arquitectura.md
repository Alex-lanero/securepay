# ADR-0001 — Registrar las decisiones de arquitectura

- **Estado:** Aceptada
- **Fecha:** 2026-12-14

## Contexto
Los agentes de IA que implementan el código no conservan memoria entre sesiones. Si una decisión técnica no está escrita,
el agente la volverá a tomar en cada tarea, quizá de forma distinta.

## Decisión
Registramos cada decisión relevante como ADR en `docs/adr/` (formato de Michael Nygard): contexto, decisión y consecuencias.
`CLAUDE.md` obliga a los agentes a respetarlos.

## Consecuencias
- Las decisiones forman parte explícita del contexto de los agentes.
- Cambiar una decisión exige un ADR nuevo que sustituya al anterior (no se editan los aceptados).
