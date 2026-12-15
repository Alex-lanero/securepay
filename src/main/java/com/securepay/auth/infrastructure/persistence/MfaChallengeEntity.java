package com.securepay.auth.infrastructure.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "mfa_challenges")
class MfaChallengeEntity {

    @Id
    UUID id;

    @Column(name = "customer_id", nullable = false)
    UUID customerId;

    @Column(name = "token_hash", nullable = false, length = 64)
    String tokenHash;

    @Column(name = "expires_at", nullable = false)
    Instant expiresAt;

    @Column(name = "enrollment_started", nullable = false)
    boolean enrollmentStarted;

    @Column(nullable = false)
    boolean consumed;

    @Version
    Long version;

    protected MfaChallengeEntity() {
    }
}
