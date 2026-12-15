package com.securepay.auth.infrastructure.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.security.SecureRandom;
import java.text.ParseException;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Keys come only from the environment (CLAUDE.md §4): {@code TOTP_ENCRYPTION_KEY} (Base64, 32 bytes, AES-256)
 * and {@code JWT_SIGNING_JWK} (EC P-256 private JWK). If one is missing the application refuses to start,
 * unless {@code securepay.keys.allow-ephemeral=true} (only the {@code local} and {@code test} profiles): then random
 * keys are generated in memory and lost on restart, which is fine with an in-memory database.
 * Key material is never logged.
 */
@Configuration
public class KeyMaterialConfig {

    private static final Logger log = LoggerFactory.getLogger(KeyMaterialConfig.class);

    /** Wrapper so the raw key is never printed by accident. */
    public record TotpEncryptionKey(SecretKey key) {
        @Override
        public String toString() {
            return "TotpEncryptionKey[***]";
        }
    }

    /** Wrapper so the private key is never printed by accident. */
    public record JwtSigningKey(ECKey jwk) {
        @Override
        public String toString() {
            return "JwtSigningKey[kid=" + jwk.getKeyID() + "]";
        }
    }

    private final boolean allowEphemeral;

    public KeyMaterialConfig(@Value("${securepay.keys.allow-ephemeral:false}") boolean allowEphemeral) {
        this.allowEphemeral = allowEphemeral;
    }

    @Bean
    TotpEncryptionKey totpEncryptionKey(@Value("${securepay.keys.totp-encryption:}") String base64, SecureRandom random) {
        byte[] bytes;
        if (base64.isBlank()) {
            requireEphemeralAllowed("securepay.keys.totp-encryption (TOTP_ENCRYPTION_KEY)");
            bytes = new byte[32];
            random.nextBytes(bytes);
        } else {
            bytes = Base64.getDecoder().decode(base64.strip());
            if (bytes.length != 32) {
                throw new IllegalStateException("TOTP_ENCRYPTION_KEY must be 32 bytes (AES-256) encoded in Base64");
            }
        }
        return new TotpEncryptionKey(new SecretKeySpec(bytes, "AES"));
    }

    @Bean
    JwtSigningKey jwtSigningKey(@Value("${securepay.keys.jwt-signing-jwk:}") String jwkJson) throws JOSEException {
        if (jwkJson.isBlank()) {
            requireEphemeralAllowed("securepay.keys.jwt-signing-jwk (JWT_SIGNING_JWK)");
            return new JwtSigningKey(new ECKeyGenerator(Curve.P_256)
                    .keyID(UUID.randomUUID().toString())
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256)
                    .generate());
        }
        try {
            ECKey key = ECKey.parse(jwkJson);
            if (!Curve.P_256.equals(key.getCurve()) || !key.isPrivate()) {
                throw new IllegalStateException("JWT_SIGNING_JWK must be a private EC P-256 key (ES256)");
            }
            return new JwtSigningKey(key);
        } catch (ParseException e) {
            // The parser message could quote the key: do not chain it.
            throw new IllegalStateException("JWT_SIGNING_JWK is not a valid JWK");
        }
    }

    private void requireEphemeralAllowed(String property) {
        if (!allowEphemeral) {
            throw new IllegalStateException("Missing required key " + property + ". Set it through the environment.");
        }
        log.warn("Using an ephemeral in-memory key for {} (allowed only in local/test profiles)", property);
    }
}
