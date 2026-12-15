package com.securepay.auth.infrastructure.audit;

import com.securepay.auth.application.AuditEvent;
import com.securepay.auth.application.port.AuditLog;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * The application's single {@link AuditLog}: every event goes to the log, the audit table and the metrics.
 * Use cases stay unaware of how many destinations there are.
 */
@Component
class AuditLogFanOut implements AuditLog {

    private final List<AuditSink> sinks;

    AuditLogFanOut(List<AuditSink> sinks) {
        this.sinks = List.copyOf(sinks);
    }

    @Override
    public void record(AuditEvent event) {
        sinks.forEach(sink -> sink.accept(event));
    }
}
