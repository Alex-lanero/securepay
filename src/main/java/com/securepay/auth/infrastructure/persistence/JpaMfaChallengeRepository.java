package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.application.port.MfaChallengeRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.MfaChallenge;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
class JpaMfaChallengeRepository implements MfaChallengeRepository {

    private final SpringDataMfaChallenges jpa;

    JpaMfaChallengeRepository(SpringDataMfaChallenges jpa) {
        this.jpa = jpa;
    }

    @Override
    public Optional<MfaChallenge> findByTokenHash(String tokenHash) {
        return jpa.findByTokenHash(tokenHash).map(e -> new MfaChallenge(
                e.id, new CustomerId(e.customerId), e.tokenHash, e.expiresAt, e.enrollmentStarted, e.consumed));
    }

    /** Updates the managed entity (keeping its version): two concurrent consumers cannot both succeed (SPEC-001 §9). */
    @Override
    public void save(MfaChallenge challenge) {
        MfaChallengeEntity entity = jpa.findById(challenge.id()).orElseGet(() -> {
            MfaChallengeEntity created = new MfaChallengeEntity();
            created.id = challenge.id();
            return created;
        });
        entity.customerId = challenge.customerId().value();
        entity.tokenHash = challenge.tokenHash();
        entity.expiresAt = challenge.expiresAt();
        entity.enrollmentStarted = challenge.enrollmentStarted();
        entity.consumed = challenge.consumed();
        jpa.save(entity);
    }
}
