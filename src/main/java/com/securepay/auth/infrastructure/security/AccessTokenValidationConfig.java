package com.securepay.auth.infrastructure.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.JwtSigningKey;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * How protected endpoints check bearer tokens (AC-001-16, ADR-0004, STRIDE Tampering / Elevation of privilege):
 * <ul>
 *   <li>Signature verified with the PUBLIC key, and only ES256: {@code alg: none}, HS256 or any other alg is rejected
 *       before the signature is even looked at.</li>
 *   <li>{@code exp} checked against the application {@link Clock} with no tolerance: 5 minutes means 5 minutes.</li>
 *   <li>{@code amr} must contain both {@code pwd} and {@code otp}: a token without the second factor is useless.</li>
 * </ul>
 */
@Configuration
public class AccessTokenValidationConfig {

    static final List<String> REQUIRED_AMR = List.of("pwd", "otp");

    @Bean
    JwtDecoder jwtDecoder(JwtSigningKey signingKey, Clock clock) {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
                JWSAlgorithm.ES256, new ImmutableJWKSet<>(new JWKSet(signingKey.jwk().toPublicJWK()))));
        // Nimbus would also check exp, against the system clock and with 60 s of skew. Disabled so that the only
        // time check is the one below (application Clock, zero tolerance), as Spring's own builders do.
        processor.setJWTClaimsSetVerifier((claims, context) -> { });
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);

        JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ZERO);
        timestamps.setClock(clock);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(timestamps, bothFactors()));
        return decoder;
    }

    static OAuth2TokenValidator<Jwt> bothFactors() {
        OAuth2Error error = new OAuth2Error("invalid_token", "Strong authentication required", null);
        return jwt -> {
            List<String> amr = jwt.getClaimAsStringList("amr");
            return amr != null && amr.containsAll(REQUIRED_AMR)
                    ? OAuth2TokenValidatorResult.success()
                    : OAuth2TokenValidatorResult.failure(error);
        };
    }
}
