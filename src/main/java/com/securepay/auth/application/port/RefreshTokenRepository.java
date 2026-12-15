package com.securepay.auth.application.port;

import com.securepay.auth.domain.RefreshToken;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository {

    /**
     * Locks the row until the caller's transaction ends. SPEC-001 §9: of two simultaneous refreshes with the same token,
     * the second must see it as used and trigger RN-09 (revoke the family), not fail with a version conflict.
     */
    Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash);

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    void save(RefreshToken token);

    /** RN-09 / RN-10: revokes every not-yet-revoked token of the family. */
    void revokeFamily(UUID familyId, Instant now);
}
