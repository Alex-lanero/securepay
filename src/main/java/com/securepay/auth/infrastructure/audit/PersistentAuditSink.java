package com.securepay.auth.infrastructure.audit;

import com.securepay.auth.application.AuditEvent;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Stores audit events in {@code audit_events} (STRIDE: Repudiation). Runs in the caller's transaction: the auth use
 * cases do not roll back on authentication failures, so failed attempts are stored too.
 */
@Component
class PersistentAuditSink implements AuditSink {

    private final SpringDataAuditEvents jpa;

    PersistentAuditSink(SpringDataAuditEvents jpa) {
        this.jpa = jpa;
    }

    @Override
    public void accept(AuditEvent event) {
        AuditEventEntity row = new AuditEventEntity();
        row.eventType = event.type().name();
        row.outcome = event.outcome().name();
        row.customerId = event.customerId() == null ? null : event.customerId().value();
        row.ip = truncate(event.context().ip(), 64);
        row.userAgent = truncate(event.context().userAgent(), 256);
        row.correlationId = truncate(event.context().correlationId(), 64);
        row.occurredAt = event.at();
        jpa.save(row);
    }

    /** For tests and future auditors: events of one customer, oldest first, as {@code TYPE/OUTCOME}. */
    List<String> eventsOf(UUID customerId) {
        return jpa.findByCustomerIdOrderByIdAsc(customerId).stream()
                .map(e -> e.eventType + "/" + e.outcome)
                .toList();
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }
}
