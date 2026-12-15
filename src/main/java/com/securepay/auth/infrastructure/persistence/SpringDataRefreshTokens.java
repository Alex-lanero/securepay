package com.securepay.auth.infrastructure.persistence;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Spring Data interface, private to the persistence adapters. */
interface SpringDataRefreshTokens extends JpaRepository<RefreshTokenEntity, UUID> {
}
