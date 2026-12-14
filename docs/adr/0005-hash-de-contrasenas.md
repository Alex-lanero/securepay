# ADR-0005 — Hash de contraseñas con Argon2id

- **Estado:** Aceptada
- **Fecha:** 2026-12-14

## Decisión
Argon2id mediante `Argon2PasswordEncoder` de Spring Security, con los parámetros recomendados por OWASP
(m=19 MiB, t=2, p=1) como mínimo, envuelto en `DelegatingPasswordEncoder` para poder migrar de algoritmo.

## Alternativas descartadas
- *bcrypt:* válido, pero limitado a 72 bytes y no es *memory-hard*.
- *PBKDF2:* recomendable solo cuando se exige FIPS-140.

## Consecuencias
- El coste de CPU y memoria por login exige rate limiting (SPEC-001 §8).
