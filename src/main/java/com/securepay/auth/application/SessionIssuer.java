package com.securepay.auth.application;

import com.securepay.auth.application.port.AccessTokenIssuer;
import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.RefreshToken;
import java.security.SecureRandom;
import java.time.Instant;
import org.springframework.stereotype.Component;

/** RN-07: access token (JWT, 5 min) + refresh token (opaque, 30 min, new family). */
@Component
public class SessionIssuer {

    public record SessionTokens(String accessToken, long expiresInSeconds, OpaqueToken refreshToken) {

        @Override
        public String toString() {
            return "SessionTokens[***]";
        }
    }

    private final AccessTokenIssuer accessTokens;
    private final RefreshTokenRepository refreshTokens;
    private final SecureRandom random;

    public SessionIssuer(AccessTokenIssuer accessTokens, RefreshTokenRepository refreshTokens, SecureRandom random) {
        this.accessTokens = accessTokens;
        this.refreshTokens = refreshTokens;
        this.random = random;
    }

    public SessionTokens open(CustomerId customerId, Instant now) {
        String accessToken = accessTokens.issue(customerId, now);
        OpaqueToken refresh = OpaqueToken.generate(random);
        refreshTokens.save(RefreshToken.startFamily(customerId, refresh, now));
        return new SessionTokens(accessToken, AccessTokenIssuer.VALIDITY.toSeconds(), refresh);
    }
}
