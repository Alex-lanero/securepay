# ADR-0002 — Desarrollo dirigido por especificaciones con agentes de IA

- **Estado:** Aceptada
- **Fecha:** 2026-12-14

## Contexto
La implementación se delega en agentes de IA (Claude Code). Su calidad depende de la precisión del contexto que reciben.
Las peticiones vagas producen código plausible pero con edge cases y requisitos de seguridad sin cubrir.

## Decisión
1. Toda funcionalidad empieza con una spec (`specs/`, plantilla `_TEMPLATE.md`) con intención, reglas numeradas,
   edge cases y criterios de aceptación verificables.
2. El contrato OpenAPI se aprueba antes del código (*contract-first*).
3. El agente escribe primero los tests derivados de los criterios de aceptación y después la implementación.
4. El humano revisa cada entrega frente a la spec y registra en `docs/ai-workflow.md` lo delegado y lo corregido.

## Consecuencias
- Más esfuerzo inicial en análisis; menos retrabajo y trazabilidad completa spec → test → código.
- Las ambigüedades salen a la luz en "Preguntas abiertas" antes de llegar al código.
