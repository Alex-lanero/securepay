package com.securepay.auth.infrastructure.audit;

import com.securepay.auth.application.AuditEvent;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * SPEC-001 §10 metrics, derived from the audit events so both can never disagree. Prometheus names:
 * {@code auth_login_total{result}}, {@code auth_mfa_verify_total{result}}, {@code auth_lockouts_total},
 * {@code auth_refresh_reuse_total}. Latency per endpoint comes from Spring's {@code http.server.requests}.
 */
@Component
class MetricsAuditSink implements AuditSink {

    private final MeterRegistry registry;

    MetricsAuditSink(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void accept(AuditEvent event) {
        String result = event.outcome().name().toLowerCase(Locale.ROOT);
        switch (event.type()) {
            case LOGIN_PASSWORD_OK, LOGIN_PASSWORD_FAILED -> registry.counter("auth.login", "result", result).increment();
            case MFA_VERIFIED, MFA_ENROLLED, MFA_FAILED -> registry.counter("auth.mfa.verify", "result", result).increment();
            case ACCOUNT_LOCKED -> registry.counter("auth.lockouts").increment();
            case REFRESH_TOKEN_REUSE_DETECTED -> registry.counter("auth.refresh.reuse").increment();
            case CUSTOMER_REGISTERED, REGISTRATION_DUPLICATE_EMAIL, LOGOUT -> {
                // audited, no metric defined in the spec
            }
        }
    }
}
