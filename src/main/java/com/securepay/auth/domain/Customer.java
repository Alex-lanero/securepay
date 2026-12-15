package com.securepay.auth.domain;

import java.time.Instant;
import java.util.Objects;

/**
 * SPEC-001 §6. Immutable: state changes return a new instance.
 * {@code failedAttempts} and {@code lockedUntil} are part of the model now and are used by the lockout rule (RN-08).
 */
public record Customer(
        CustomerId id,
        Email email,
        String passwordHash,
        CustomerStatus status,
        int failedAttempts,
        Instant lockedUntil,
        Instant createdAt) {

    public Customer {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(email, "email");
        Objects.requireNonNull(passwordHash, "passwordHash");
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(createdAt, "createdAt");
        if (failedAttempts < 0) {
            throw new IllegalArgumentException("failedAttempts must be >= 0");
        }
    }

    /** RN-03: a new customer starts in {@code PENDING_MFA}. */
    public static Customer register(Email email, String passwordHash, Instant now) {
        return new Customer(CustomerId.newId(), email, passwordHash, CustomerStatus.PENDING_MFA, 0, null, now);
    }

    /** RN-03: only a {@code PENDING_MFA} customer can be activated, by confirming the TOTP factor. */
    public Customer activate() {
        if (status != CustomerStatus.PENDING_MFA) {
            throw new IllegalStateException("Only PENDING_MFA customers can be activated");
        }
        return new Customer(id, email, passwordHash, CustomerStatus.ACTIVE, failedAttempts, lockedUntil, createdAt);
    }

    @Override
    public String toString() {
        return "Customer[id=" + id + ", status=" + status + "]";
    }
}
