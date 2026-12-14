package com.securepay.auth.domain;

import java.util.Objects;

/**
 * A 6-digit TOTP code (RN-04). Only ASCII digits are accepted: {@code Character.isDigit} would also accept
 * other Unicode digits, which no authenticator app produces.
 * {@link #toString()} and validation messages never reveal the value (CLAUDE.md §4).
 */
public record TotpCode(String value) {

    public static final int DIGITS = 6;

    public TotpCode {
        Objects.requireNonNull(value, "value");
        if (!isSixAsciiDigits(value)) {
            throw new IllegalArgumentException("TOTP code must be exactly " + DIGITS + " ASCII digits");
        }
    }

    public static TotpCode of(String value) {
        return new TotpCode(value);
    }

    private static boolean isSixAsciiDigits(String value) {
        if (value.length() != DIGITS) {
            return false;
        }
        for (int i = 0; i < DIGITS; i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    @Override
    public String toString() {
        return "TotpCode[******]";
    }
}
