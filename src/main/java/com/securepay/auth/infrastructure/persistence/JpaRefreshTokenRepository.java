package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.RefreshToken;
import org.springframework.stereotype.Component;

@Component
class JpaRefreshTokenRepository implements RefreshTokenRepository {

    private final SpringDataRefreshTokens jpa;

    JpaRefreshTokenRepository(SpringDataRefreshTokens jpa) {
        this.jpa = jpa;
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
}
