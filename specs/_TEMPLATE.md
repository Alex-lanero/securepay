# SPEC-XXX — <Título>

| Campo | Valor |
|---|---|
| Estado | BORRADOR · EN REVISIÓN · APROBADA · IMPLEMENTADA |
| Autor | |
| Revisores | Arquitectura · Seguridad |
| Contrato | `api/openapi.yaml` → tags / operationIds |
| ADRs relacionados | |
| Fecha | |

## 1. Intención
Qué problema de negocio resuelve y por qué importa. Una o dos frases. Qué resultado debe obtener el usuario.

## 2. Contexto de negocio y normativa
Reglas del dominio financiero y requisitos regulatorios aplicables (PSD2/SCA, GDPR, etc.).

## 3. Alcance
**Incluye:**
**Excluye explícitamente:** (lo que el agente NO debe implementar)

## 4. Actores y permisos
| Actor | Puede | No puede |
|---|---|---|

## 5. Reglas de negocio
Numeradas (`RN-01`, `RN-02`…), verificables y sin ambigüedad. Incluye valores concretos (tiempos, límites, intentos).

## 6. Modelo de dominio
Entidades, value objects, estados y transiciones válidas.

## 7. Contrato de API
Referencia a los `operationId` del OpenAPI. Resumen de códigos de respuesta y errores (`type` RFC 9457).

## 8. Requisitos de seguridad
Amenazas relevantes (ver modelo de amenazas) y controles obligatorios.

## 9. Requisitos no funcionales
Latencia objetivo (p95), concurrencia, idempotencia, consistencia.

## 10. Observabilidad
- **Eventos de auditoría:**
- **Métricas:**
- **Logs:** (qué se registra y qué NUNCA se registra)

## 11. Edge cases
Lista explícita de situaciones límite y el comportamiento esperado.

## 12. Riesgos y dependencias

## 13. Criterios de aceptación
Formato Given/When/Then con ID `AC-XXX-nn`. Cada uno se convierte en al menos un test.

## 14. Preguntas abiertas
Dudas a resolver antes de aprobar. Un agente que detecte ambigüedad la añade aquí en vez de suponer.
