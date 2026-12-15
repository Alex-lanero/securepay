package com.securepay.auth.domain;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * RN-07 / ADR-0004: opaque, 30 minutes absolute, stored as SHA-256 and grouped in families.
 * Rotation and reuse detection (RN-09) use {@code usedAt} and {@code revokedAt}.
 */
public record RefreshToken(
        UUID id,
        CustomerId customerId,
        UUID familyId,
        String tokenHash,
        Instant expiresAt,
        Instant usedAt,
        Instant revokedAt) {

    public static final Duration VALIDITY = Duration.ofMinutes(30);

    public RefreshToken {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(customerId, "customerId");
        Objects.requireNonNull(familyId, "familyId");
        Objects.requireNonNull(tokenHash, "tokenHash");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    /** First token of a new session: starts a new family. Expiry truncated to the database precision, as in MfaChallenge. */
    public static RefreshToken startFamily(CustomerId customerId, OpaqueToken token, Instant now) {
        Instant expiresAt = now.plus(VALIDITY).truncatedTo(ChronoUnit.MICROS);
        return new RefreshToken(UUID.randomUUID(), customerId, UUID.randomUUID(), token.hash(), expiresAt, null, null);
    }

    @Override
    public String toString() {
        return "RefreshToken[id=" + id + ", familyId=" + familyId + "]";
    }
}
