package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.RefreshToken;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
class JpaRefreshTokenRepository implements RefreshTokenRepository {

    private final SpringDataRefreshTokens jpa;

    JpaRefreshTokenRepository(SpringDataRefreshTokens jpa) {
        this.jpa = jpa;
    }

    @Override
    public Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash) {
        return jpa.lockByTokenHash(tokenHash).map(JpaRefreshTokenRepository::toDomain);
    }

    @Override
    public Optional<RefreshToken> findByTokenHash(String tokenHash) {
        return jpa.findByTokenHash(tokenHash).map(JpaRefreshTokenRepository::toDomain);
    }

    @Override
    public void save(RefreshToken token) {
        RefreshTokenEntity entity = jpa.findById(token.id()).orElseGet(() -> {
            RefreshTokenEntity created = new RefreshTokenEntity();
            created.id = token.id();
            return created;
        });
        entity.customerId = token.customerId().value();
        entity.familyId = token.familyId();
        entity.tokenHash = token.tokenHash();
        entity.expiresAt = token.expiresAt();
        entity.usedAt = token.usedAt();
        entity.revokedAt = token.revokedAt();
        jpa.save(entity);
    }

    @Override
    public void revokeFamily(UUID familyId, Instant now) {
        jpa.revokeFamily(familyId, now);
    }

    private static RefreshToken toDomain(RefreshTokenEntity e) {
        return new RefreshToken(e.id, new CustomerId(e.customerId), e.familyId, e.tokenHash, e.expiresAt, e.usedAt,
                e.revokedAt);
    }
}
