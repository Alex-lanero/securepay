package com.securepay.auth.application.port;

import com.securepay.auth.application.AuditEvent;

public interface AuditLog {

    void record(AuditEvent event);
}
