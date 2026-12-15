package com.securepay.auth.infrastructure.persistence;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Spring Data interface, private to the persistence adapters. */
interface SpringDataMfaChallenges extends JpaRepository<MfaChallengeEntity, UUID> {

    Optional<MfaChallengeEntity> findByTokenHash(String tokenHash);
}
