package com.securepay.auth.domain;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

/**
 * SPEC-001 §6. Immutable: state changes return a new instance.
 * Lockout (RN-08): 5 consecutive failures (password or TOTP, one shared counter) lock the account for 15 minutes.
 * {@code LOCKED} is not a stored status: it is derived from {@code lockedUntil}.
 */
public record Customer(
        CustomerId id,
        Email email,
        String passwordHash,
        CustomerStatus status,
        int failedAttempts,
        Instant lockedUntil,
        Instant createdAt) {

    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final Duration LOCK_DURATION = Duration.ofMinutes(15);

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

    /** RN-08: locked while {@code now < lockedUntil}. At {@code lockedUntil} itself the lock is over. */
    public boolean isLocked(Instant now) {
        return lockedUntil != null && now.isBefore(lockedUntil);
    }

    /** EC-08: once the lock has expired, the next attempt starts from a clean counter. */
    public Customer clearExpiredLock(Instant now) {
        if (lockedUntil == null || isLocked(now)) {
            return this;
        }
        return new Customer(id, email, passwordHash, status, 0, null, createdAt);
    }

    /**
     * RN-08: one more failure; the 5th locks the account for 15 minutes (truncated to the database precision, so it can
     * only end earlier, never later). Must not be called while locked: attempts during a lock do not count (P-10).
     */
    public Customer recordFailure(Instant now) {
        if (isLocked(now)) {
            throw new IllegalStateException("Failures are not counted while the account is locked");
        }
        Customer current = clearExpiredLock(now);
        int attempts = current.failedAttempts + 1;
        Instant lock = attempts >= MAX_FAILED_ATTEMPTS ? now.plus(LOCK_DURATION).truncatedTo(ChronoUnit.MICROS) : null;
        return new Customer(id, email, passwordHash, status, attempts, lock, createdAt);
    }

    /** RN-08: a complete login (password and TOTP) resets the counter. */
    public Customer recordSuccessfulLogin() {
        return new Customer(id, email, passwordHash, status, 0, null, createdAt);
    }

    @Override
    public String toString() {
        return "Customer[id=" + id + ", status=" + status + "]";
    }
}
