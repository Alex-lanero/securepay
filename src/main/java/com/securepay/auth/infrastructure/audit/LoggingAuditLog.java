package com.securepay.auth.infrastructure.audit;

import com.securepay.auth.application.AuditEvent;
import com.securepay.auth.application.port.AuditLog;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Audit events to a dedicated {@code AUDIT} logger, one line per event (SPEC-001 §10).
 * Only internal ids: no email, no credentials. Persisting them in an append-only store is a later step.
 * Request values were sanitized at the API edge; they are quoted here so a field cannot pose as another.
 */
@Component
public class LoggingAuditLog implements AuditLog {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");

    @Override
    public void record(AuditEvent event) {
        audit.info("event={} outcome={} customerId={} ip=\"{}\" userAgent=\"{}\" correlationId={} at={}",
                event.type(),
                event.outcome(),
                event.customerId() == null ? "-" : event.customerId(),
                event.context().ip(),
                event.context().userAgent(),
                event.context().correlationId(),
                event.at());
    }
}
