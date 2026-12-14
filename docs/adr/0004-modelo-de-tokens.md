# ADR-0004 — Modelo de tokens de sesión

- **Estado:** Aceptada
- **Fecha:** 2026-12-14

## Contexto
Necesitamos sesiones sin estado para escalar, pero con capacidad de revocación y detección de robo (sector financiero).

## Decisión
- **Access token:** JWT firmado con **ES256**, validez 5 min, claims mínimos (`sub`, `iat`, `exp`, `jti`, `amr`). No se almacena.
- **Refresh token:** opaco (256 bits), rotatorio, 30 min de validez absoluta, guardado como SHA-256 y agrupado en *familias*.
  Si se reutiliza un token ya consumido, se revoca la familia entera.
- **Challenge token** (entre el primer y el segundo factor): opaco, de un solo uso, 5 min.
- Algoritmo de firma fijado en el servidor; se rechaza cualquier `alg` distinto.

## Alternativas descartadas
- *Sesión con cookie en servidor:* más simple, pero acopla el estado al servidor y no encaja con la API para clientes móviles.
- *JWT como refresh token:* no se puede revocar sin una lista negra, que ya es estado.
- *HS256:* clave simétrica compartida; ES256 permite que otros servicios verifiquen solo con la clave pública (Gateway en la fase 6).

## Consecuencias
- Un access token robado vale como máximo 5 minutos. Es un riesgo aceptado a cambio de no tener estado.
