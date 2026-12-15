package com.securepay.auth.infrastructure.audit;

import com.securepay.auth.application.AuditEvent;

/** One destination for audit events (log, database, metrics). {@link AuditLogFanOut} sends each event to all of them. */
interface AuditSink {

    void accept(AuditEvent event);
}
