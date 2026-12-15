package com.securepay.auth.domain;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * Challenge between the first and the second factor (RN-06): single use, 5 minutes, bound to one customer.
 * {@code enrollmentStarted} implements P-05: the enrollment secret is issued at most once per challenge.
 */
public record MfaChallenge(
        UUID id,
        CustomerId customerId,
        String tokenHash,
        Instant expiresAt,
        boolean enrollmentStarted,
        boolean consumed) {

    public static final Duration VALIDITY = Duration.ofMinutes(5);

    public MfaChallenge {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(customerId, "customerId");
        Objects.requireNonNull(tokenHash, "tokenHash");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    /**
     * The expiry is truncated to microseconds, the precision of the database. Otherwise the database rounds it and can
     * push it later than 5 minutes (found by a test); truncating can only make the challenge expire earlier.
     */
    public static MfaChallenge issue(CustomerId customerId, OpaqueToken token, Instant now) {
        Instant expiresAt = now.plus(VALIDITY).truncatedTo(ChronoUnit.MICROS);
        return new MfaChallenge(UUID.randomUUID(), customerId, token.hash(), expiresAt, false, false);
    }

    /** EC-05: expired or consumed challenges are useless. The expiry instant itself is already expired. */
    public boolean isUsable(Instant now) {
        return !consumed && now.isBefore(expiresAt);
    }

    public MfaChallenge startEnrollment() {
        if (enrollmentStarted) {
            throw new IllegalStateException("Enrollment already started for this challenge");
        }
        return new MfaChallenge(id, customerId, tokenHash, expiresAt, true, consumed);
    }

    public MfaChallenge consume() {
        if (consumed) {
            throw new IllegalStateException("Challenge already consumed");
        }
        return new MfaChallenge(id, customerId, tokenHash, expiresAt, enrollmentStarted, true);
    }

    @Override
    public String toString() {
        return "MfaChallenge[id=" + id + ", customerId=" + customerId + "]";
    }
}
