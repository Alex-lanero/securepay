package com.securepay.auth.infrastructure.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.securepay.auth.application.port.AccessTokenIssuer;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.JwtSigningKey;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Component;

/**
 * ADR-0004 / SPEC-001 §8: ES256 only, and only the minimum claims. {@code sub} is the internal customer id:
 * no email or any other personal data in the token. {@code amr = ["pwd","otp"]} records both factors.
 */
@Component
public class JwtAccessTokenIssuer implements AccessTokenIssuer {

    static final List<String> AMR = List.of("pwd", "otp");

    private final JwtEncoder encoder;
    private final String keyId;

    public JwtAccessTokenIssuer(JwtSigningKey signingKey) {
        this.encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(signingKey.jwk())));
        this.keyId = signingKey.jwk().getKeyID();
    }

    @Override
    public String issue(CustomerId customerId, Instant now) {
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.ES256).keyId(keyId).build();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .subject(customerId.toString())
                .issuedAt(now)
                .expiresAt(now.plus(VALIDITY))
                .id(UUID.randomUUID().toString())
                .claim("amr", AMR)
                .build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }
}
