package com.securepay.auth.application.port;

import com.securepay.auth.domain.CustomerId;
import java.time.Duration;
import java.time.Instant;

/** ADR-0004: ES256 JWT, 5 minutes, claims {@code sub, iat, exp, jti, amr}. */
public interface AccessTokenIssuer {

    Duration VALIDITY = Duration.ofMinutes(5);

    String issue(CustomerId customerId, Instant now);
}
