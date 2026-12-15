package com.securepay.auth.application;

/** Who is calling, for audit events (CLAUDE.md §4: IP and correlation-id). Values come already sanitized from the API layer. */
public record RequestContext(String ip, String userAgent, String correlationId) {
}
