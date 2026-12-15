package com.securepay.auth.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Challenge and refresh tokens (SPEC-001 §8, ADR-0004): 256 random bits, Base64URL without padding (43 chars).
 * Only {@link #hash()} is stored. {@link #toString()} never shows the value (CLAUDE.md §4).
 */
public record OpaqueToken(String value) {

    private static final int BYTES = 32;

    public OpaqueToken {
        Objects.requireNonNull(value, "value");
    }

    public static OpaqueToken generate(SecureRandom random) {
        byte[] bytes = new byte[BYTES];
        random.nextBytes(bytes);
        return new OpaqueToken(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
    }

    /** SHA-256, lowercase hex: the only form that reaches the database. */
    public String hash() {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    @Override
    public String toString() {
        return "OpaqueToken[***]";
    }
}
