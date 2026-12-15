package com.securepay.auth.application;

import com.securepay.auth.application.port.AccessTokenIssuer;
import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.RefreshToken;
import java.security.SecureRandom;
import java.time.Instant;
import org.springframework.stereotype.Component;

/** RN-07: access token (JWT, 5 min) + refresh token (opaque; new family on login, same family on rotation). */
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

    /** After a complete login: a new refresh token family, valid 30 minutes from now. */
    public SessionTokens open(CustomerId customerId, Instant now) {
        OpaqueToken refresh = OpaqueToken.generate(random);
        refreshTokens.save(RefreshToken.startFamily(customerId, refresh, now));
        return new SessionTokens(accessTokens.issue(customerId, now), AccessTokenIssuer.VALIDITY.toSeconds(), refresh);
    }

    /** RN-09 / P-09: next token of the same family, keeping the family's absolute expiry. */
    public SessionTokens rotate(RefreshToken previous, Instant now) {
        OpaqueToken refresh = OpaqueToken.generate(random);
        refreshTokens.save(previous.rotate(refresh));
        return new SessionTokens(accessTokens.issue(previous.customerId(), now), AccessTokenIssuer.VALIDITY.toSeconds(),
                refresh);
    }
}
