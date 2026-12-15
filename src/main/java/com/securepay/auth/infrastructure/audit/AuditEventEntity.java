package com.securepay.auth.infrastructure.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.Immutable;

/** Append-only row: {@link Immutable} makes Hibernate ignore any change after insert. */
@Entity
@Immutable
@Table(name = "audit_events")
class AuditEventEntity {

    /** Sequence, not UUID: several events of one request share the same instant and must keep their order. */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    Long id;

    @Column(name = "event_type", nullable = false, length = 40)
    String eventType;

    @Column(nullable = false, length = 20)
    String outcome;

    @Column(name = "customer_id")
    UUID customerId;

    @Column(nullable = false, length = 64)
    String ip;

    @Column(name = "user_agent", nullable = false, length = 256)
    String userAgent;

    @Column(name = "correlation_id", nullable = false, length = 64)
    String correlationId;

    @Column(name = "occurred_at", nullable = false)
    Instant occurredAt;

    protected AuditEventEntity() {
    }
}
