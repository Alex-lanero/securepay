package com.securepay.auth.domain;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * SPEC-001 §6. The secret is plain here; encryption at rest (AES-GCM) is the persistence adapter's job.
 * {@code lastUsedTimeStep} implements RN-05 (anti-replay). {@code null} means "never used".
 */
public record TotpFactor(CustomerId customerId, TotpSecret secret, boolean confirmed, Long lastUsedTimeStep) {

    public TotpFactor {
        Objects.requireNonNull(customerId, "customerId");
        Objects.requireNonNull(secret, "secret");
    }

    public static TotpFactor pending(CustomerId customerId, TotpSecret secret) {
        return new TotpFactor(customerId, secret, false, null);
    }

    public OptionalLong lastUsed() {
        return lastUsedTimeStep == null ? OptionalLong.empty() : OptionalLong.of(lastUsedTimeStep);
    }

    /** Records an accepted code; confirms the factor if it was pending. */
    public TotpFactor accept(long timeStep) {
        if (lastUsedTimeStep != null && timeStep <= lastUsedTimeStep) {
            throw new IllegalArgumentException("RN-05: time step must be newer than the last used one");
        }
        return new TotpFactor(customerId, secret, true, timeStep);
    }

    @Override
    public String toString() {
        return "TotpFactor[customerId=" + customerId + ", confirmed=" + confirmed + "]";
    }
}
