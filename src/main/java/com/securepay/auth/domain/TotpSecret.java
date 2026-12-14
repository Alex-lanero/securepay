package com.securepay.auth.domain;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * Shared TOTP secret: 160 random bits (SPEC-001 §8).
 * Immutable through defensive copies; {@link #toString()} never reveals the bytes (CLAUDE.md §4).
 */
public record TotpSecret(byte[] bytes) {

    public static final int LENGTH_BYTES = 20;

    public TotpSecret {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length != LENGTH_BYTES) {
            throw new IllegalArgumentException("TOTP secret must be " + LENGTH_BYTES + " bytes");
        }
        bytes = bytes.clone();
    }

    public static TotpSecret of(byte[] bytes) {
        return new TotpSecret(bytes);
    }

    public static TotpSecret generate(SecureRandom random) {
        byte[] bytes = new byte[LENGTH_BYTES];
        random.nextBytes(bytes);
        return new TotpSecret(bytes);
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof TotpSecret that && MessageDigest.isEqual(bytes, that.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "TotpSecret[***]";
    }
}
