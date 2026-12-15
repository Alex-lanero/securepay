package com.securepay.auth.infrastructure.persistence;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Spring Data interface, private to the persistence adapters. */
interface SpringDataRefreshTokens extends JpaRepository<RefreshTokenEntity, UUID> {

    Optional<RefreshTokenEntity> findByTokenHash(String tokenHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from RefreshTokenEntity r where r.tokenHash = :hash")
    Optional<RefreshTokenEntity> lockByTokenHash(@Param("hash") String tokenHash);

    /** Bulk update; the version is bumped by hand so an in-flight save of the same row fails instead of undoing it. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("update RefreshTokenEntity r set r.revokedAt = :now, r.version = r.version + 1 "
            + "where r.familyId = :family and r.revokedAt is null")
    int revokeFamily(@Param("family") UUID familyId, @Param("now") Instant now);
}
