package com.securepay.auth.domain;

/** SPEC-001 §6. {@code LOCKED} is not stored: it is derived from {@code lockedUntil} (RN-08, next step). */
public enum CustomerStatus {
    PENDING_MFA,
    ACTIVE
}
