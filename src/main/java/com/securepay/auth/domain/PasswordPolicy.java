package com.securepay.auth.domain;

import java.text.Normalizer;
import java.util.Locale;
import java.util.Objects;

/**
 * RN-02 and EC-11.
 * <ul>
 *   <li>Passwords are NFKC-normalized before anything else, at registration and at login: "ｐａｓｓ" and "pass" are the same.</li>
 *   <li>Length is counted in Unicode code points (as JSON Schema does), not in UTF-16 chars: an emoji counts as one.</li>
 *   <li>The password cannot contain the email; and it cannot be in the common-password list (P-06).</li>
 * </ul>
 * Violations name the rule, never the password.
 */
public final class PasswordPolicy {

    public static final int MIN_LENGTH = 12;
    public static final int MAX_LENGTH = 128;

    private final CommonPasswords commonPasswords;

    public PasswordPolicy(CommonPasswords commonPasswords) {
        this.commonPasswords = Objects.requireNonNull(commonPasswords, "commonPasswords");
    }

    public static String normalize(String rawPassword) {
        Objects.requireNonNull(rawPassword, "rawPassword");
        return Normalizer.normalize(rawPassword, Normalizer.Form.NFKC);
    }

    /** Returns the normalized password, which is what gets hashed. */
    public String validate(String rawPassword, Email email) {
        Objects.requireNonNull(email, "email");
        String password = normalize(rawPassword);
        int length = password.codePointCount(0, password.length());
        if (length < MIN_LENGTH || length > MAX_LENGTH) {
            throw new PasswordPolicyViolation(PasswordPolicyViolation.Rule.LENGTH);
        }
        String lowercase = password.toLowerCase(Locale.ROOT);
        if (lowercase.contains(email.value())) {
            throw new PasswordPolicyViolation(PasswordPolicyViolation.Rule.CONTAINS_EMAIL);
        }
        if (commonPasswords.contains(lowercase)) {
            throw new PasswordPolicyViolation(PasswordPolicyViolation.Rule.COMMON_PASSWORD);
        }
        return password;
    }

    public static final class PasswordPolicyViolation extends IllegalArgumentException {

        public enum Rule {
            LENGTH("must be between " + MIN_LENGTH + " and " + MAX_LENGTH + " characters"),
            CONTAINS_EMAIL("must not contain the email"),
            COMMON_PASSWORD("is too common");

            private final String message;

            Rule(String message) {
                this.message = message;
            }

            public String message() {
                return message;
            }
        }

        private final Rule rule;

        public PasswordPolicyViolation(Rule rule) {
            super("Password " + rule.message());
            this.rule = rule;
        }

        public Rule rule() {
            return rule;
        }
    }
}
