package com.securepay.auth.application;

import com.securepay.auth.domain.CustomerId;
import java.time.Instant;
import java.util.Objects;

/** SPEC-001 §10. {@code customerId} is {@code null} when the customer is unknown. Never carries credentials. */
public record AuditEvent(Type type, Outcome outcome, CustomerId customerId, RequestContext context, Instant at) {

    public enum Type {
        CUSTOMER_REGISTERED,
        REGISTRATION_DUPLICATE_EMAIL,
        MFA_ENROLLED,
        LOGIN_PASSWORD_OK,
        LOGIN_PASSWORD_FAILED,
        MFA_VERIFIED,
        MFA_FAILED,
        ACCOUNT_LOCKED,
        REFRESH_TOKEN_REUSE_DETECTED,
        LOGOUT
    }

    /** {@code REJECTED_LOCKED}: refused because the account is locked (RN-08); the caller still sees a generic 401. */
    public enum Outcome {
        SUCCESS,
        FAILURE,
        REJECTED_LOCKED
    }

    public AuditEvent {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(context, "context");
        Objects.requireNonNull(at, "at");
    }
}
