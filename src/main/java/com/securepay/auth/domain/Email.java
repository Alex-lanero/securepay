package com.securepay.auth.domain;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Customer email (RN-01): trimmed, lowercased and format-checked. The bean validation at the API edge is the first
 * filter; this is the domain invariant. {@link #toString()} is masked because emails are personal data (CLAUDE.md §4).
 */
public record Email(String value) {

    public static final int MAX_LENGTH = 254;
    private static final Pattern FORMAT = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    public Email {
        Objects.requireNonNull(value, "value");
        if (value.length() > MAX_LENGTH || !FORMAT.matcher(value).matches() || !value.equals(normalize(value))) {
            throw new InvalidEmailException();
        }
    }

    /** EC-01: "  Ana@Example.COM " and "ana@example.com" are the same customer. */
    public static Email of(String raw) {
        Objects.requireNonNull(raw, "raw");
        return new Email(normalize(raw));
    }

    private static String normalize(String raw) {
        return raw.strip().toLowerCase(Locale.ROOT);
    }

    /** SPEC-001 §10: {@code a***@dominio.com}. */
    public String masked() {
        int at = value.indexOf('@');
        return value.charAt(0) + "***" + value.substring(at);
    }

    @Override
    public String toString() {
        return "Email[" + masked() + "]";
    }

    /** Carries no input on purpose: the rejected value must not end up in logs or error responses. */
    public static final class InvalidEmailException extends IllegalArgumentException {
        public InvalidEmailException() {
            super("Invalid email format");
        }
    }
}
