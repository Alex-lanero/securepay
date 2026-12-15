package com.securepay.auth.domain;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * RN-07 / RN-09 / ADR-0004: opaque, stored as SHA-256 and grouped in families.
 * <ul>
 *   <li>30 minutes absolute: rotated tokens inherit the family's expiry (P-09).</li>
 *   <li>Each use consumes the token ({@code usedAt}); presenting a used token again means theft (RN-09).</li>
 *   <li>Revocation applies to the whole family ({@code revokedAt}).</li>
 * </ul>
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

    public boolean isExpired(Instant now) {
        return !now.isBefore(expiresAt);
    }

    public boolean isUsed() {
        return usedAt != null;
    }

    public boolean isRevoked() {
        return revokedAt != null;
    }

    public RefreshToken markUsed(Instant now) {
        if (isUsed()) {
            throw new IllegalStateException("Refresh token already used");
        }
        return new RefreshToken(id, customerId, familyId, tokenHash, expiresAt, now, revokedAt);
    }

    /** RN-09 + P-09: next token of the same family, with the same absolute expiry. */
    public RefreshToken rotate(OpaqueToken next) {
        return new RefreshToken(UUID.randomUUID(), customerId, familyId, next.hash(), expiresAt, null, null);
    }

    @Override
    public String toString() {
        return "RefreshToken[id=" + id + ", familyId=" + familyId + "]";
    }
}
