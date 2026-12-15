package com.securepay.auth.application.port;

import com.securepay.auth.domain.MfaChallenge;
import java.util.Optional;

public interface MfaChallengeRepository {

    Optional<MfaChallenge> findByTokenHash(String tokenHash);

    /** Concurrent updates of the same challenge must fail, not overwrite (SPEC-001 §9: only one verify succeeds). */
    void save(MfaChallenge challenge);
}
